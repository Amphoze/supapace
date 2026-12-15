// Package wakesock is the wake socket: the gateway asks the daemon to wake a
// sleeping project and tells it which projects are idle. HTTP/1.1 over one
// Unix socket that the daemon listens on and the gateway's uid alone may
// open. The gateway faces the internet, so the listener bounds every request
// in size and time and trusts nothing in it but a ref of the fixed form.
//
//	POST /v1/wake/<ref>   no body   204 woken | 409 busy | 504 failed or not in time
//	POST /v1/wake-fn/<ref> no body   as /v1/wake, for the project's function runtime
//	POST /v1/idle         {"refs":[<ref>,…], "fn":[<ref>,…]}, at most 1,024 refs each   204
//
//	POST /v1/code         {"code":…, "verifier":…}   200 {"id_token":…} | 502 refused | 504 no answer
//	POST /v1/logout       {"iss":…, "sub":…, "browser":…, "not_before":…}
//	                      204 recorded | 409 full | 409 not_member | 503 unavailable
//	POST /v1/member       {"actor_iss":…, "actor_sub":…, "ref":…, "iss":…, "sub":…, "role":…[, "email":…]}
//	                      200 {"result":"granted"|"changed"|"removed"|"unchanged"|"invited"|"cancelled", "in_force":…}
//	                      | 403 not_admin | 404 no_project | 404 not_member | 409 busy
//	                      | 503 containment | 503 unavailable
//	POST /v1/seen         {"iss":…, "sub":…, "email":…}, at most 1 KiB   204 | 400 bad_request | 503 unavailable
//
// "refs" are projects whose REST service is idle, "fn" projects whose function
// runtime is. A handler without the functions' calls (FnHandler) answers
// wake-fn 404 and is not told of "fn"; one without the dashboard's code
// exchange (CodeHandler) answers code 404; one without the dashboard's
// log-out record (LogOutHandler) answers logout 404; one without the
// dashboard's member change (MemberHandler) answers member 404; one without
// the sign-in report (SeenHandler) answers seen 404.
//
// The log-out request records that the principal's dashboard sessions made in
// one browser ("" every browser) before not_before (unix seconds) are ended.
//
// The member request is a dashboard admin's change of one project's member:
// the actor is the admin's principal, which the daemon checks against its own
// list at every request. role is owner, developer, read_only, or "" for a
// removal; iss "" names the node's current sign-in issuer. Exactly one of sub
// and email names the person: email, in dashfile.Email form, a person of the
// dashboard issuer (iss "" or that issuer), who may not have signed in yet.
// in_force is false when the change is committed but not yet in force
// everywhere.
//
// The seen request reports a dashboard sign-in: the principal and the e-mail
// its ID token carried (in dashfile.Email form).
//
// The code request is the dashboard sign-in's: the gateway has no route out
// of the node, so the daemon redeems an authorization code at the issuer's
// token endpoint for it. The request names nothing but the code and its PKCE
// verifier; where they are sent is the daemon's own knowledge.
//
// Every other request, and any not of HTTP/1.1, is refused (400, 404, 405,
// 505) without reaching the handler. Bodies are at most 64 KiB of strict JSON.
package wakesock

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/mailaddr"
)

const SocketName = "wake.sock"

// MaxIdleRefs is the most refs one idle report carries; the listener refuses more.
const MaxIdleRefs = 1024

const (
	WakeBound = 10 * time.Second // the gateway's hold and the daemon's bound for one wake
	Backoff   = 60 * time.Second // after a failed wake: none is asked for that project
)

const (
	maxBody    = 64 << 10 // request and answer bodies
	maxHeader  = 8 << 10  // request line and header; answer header
	maxConns   = 16       // open connections to the listener
	peerWindow = 2 * time.Second
	wakePath   = "/v1/wake/"
	wakeFnPath = "/v1/wake-fn/"
	idlePath   = "/v1/idle"
	codePath   = "/v1/code"
	logOutPath = "/v1/logout"
	memberPath = "/v1/member"
	// member2Path is the member change whose answer may carry
	// db_still_valid; memberPath's never does, for a gateway that reads
	// only its members.
	member2Path = "/v1/member/2"
	seenPath    = "/v1/seen"
	maxSeen     = 1 << 10 // a seen request's body
	// maxStillValid bounds a member result's db_still_valid.
	maxStillValid = 1 << 10
)

// MemberBound is the daemon's bound for one member change: a change may
// re-key a project's database and restart its services. The listener answers
// at it, and may write until MemberBound plus 2 s.
const MemberBound = 45 * time.Second

// MemberWait is how long a caller waits for the answer to a member change:
// longer than the daemon works, so a change that ends just inside
// MemberBound is not reported as no answer.
const MemberWait = MemberBound + 5*time.Second

// SeenBound is the daemon's bound for one sign-in report; SeenWait the
// caller's wait for its answer.
const (
	SeenBound = 3 * time.Second
	SeenWait  = SeenBound + time.Second
)

// logOutAhead is how far ahead of now, in seconds, a log-out's not_before may
// be: the longest dashboard session (8 h) and a minute.
const logOutAhead = 8*3600 + 60

// Bounds of a code exchange's members, both sides: an authorization code of
// printable ASCII without a space, a PKCE verifier (RFC 7636: 43 to 128 unreserved
// characters), an ID token of the token alphabet.
const (
	MaxCode    = 4096
	MaxIDToken = 8 << 10
)

var (
	browserRE  = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	verifierRE = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	idTokenRE  = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
)

// ValidCode reports whether s has an authorization code's form: 1 to MaxCode
// bytes of printable ASCII without a space.
func ValidCode(s string) bool {
	return s != "" && len(s) <= MaxCode && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x21 || r > 0x7e })
}

// ErrRefused: the token endpoint answered and gave no ID token for the code.
var ErrRefused = errors.New("wakesock: the code was refused")

var (
	ErrBusy        = errors.New("wakesock: an operation holds the project")
	ErrFailed      = errors.New("wakesock: the wake failed")
	ErrUnavailable = errors.New("wakesock: no answer from the wake socket")
)

var (
	ErrFull      = errors.New("wakesock: no room for the log-out")
	ErrNotMember = errors.New("wakesock: the principal is no member")
)

var (
	ErrNotAdmin    = errors.New("wakesock: the actor is no dashboard admin")
	ErrNoProject   = errors.New("wakesock: no such live project on this node")
	ErrContainment = errors.New("wakesock: containment is not verified; no access is widened")
)

var refRE = regexp.MustCompile(`^[a-z0-9]{20}$`)

// LogOut is a browser log-out: the principal, the browser id ("" every
// browser of the principal) and the second from which its earlier sessions
// are refused.
type LogOut struct {
	Iss       string `json:"iss"`
	Sub       string `json:"sub"`
	Browser   string `json:"browser"`
	NotBefore int64  `json:"not_before"`
}

// LogOutHandler is the daemon's half of the dashboard's log-out record: nil
// once it is committed and the dashboard file written, ErrFull when there is
// no room for it, ErrNotMember when the principal is no member and nothing was
// written; any other error is answered as unavailable.
type LogOutHandler interface {
	LogOut(ctx context.Context, l LogOut) error
}

// MemberChange is a dashboard admin's change of one project's member. Exactly
// one of Sub and Email is set; Email is in dashfile.Email form, and with it Iss
// is the dashboard issuer.
type MemberChange struct {
	ActorIss string `json:"actor_iss"`
	ActorSub string `json:"actor_sub"`
	Ref      string `json:"ref"`
	Iss      string `json:"iss"`
	Sub      string `json:"sub"`
	Role     string `json:"role"`
	Email    string `json:"email,omitempty"`
}

// MemberResult is a committed change: Result is granted, changed, removed,
// unchanged, invited (an invitation written or replaced) or cancelled (an
// invitation removed); InForce is false while a push, rotation or clean-up is
// owed; KeyKept is true when the member could read the project's service_role
// key and it stays valid (a developer removed or lowered), and only then
// present in the answer. DBStillValid is the admin API's sentence when the
// postgres password the member knew is kept and stays valid, and only then
// present, on member2Path alone.
type MemberResult struct {
	Result       string `json:"result"`
	InForce      bool   `json:"in_force"`
	KeyKept      bool   `json:"key_kept,omitempty"`
	DBStillValid string `json:"db_still_valid,omitempty"`
}

// MemberHandler is the daemon's half of the dashboard's member change: the
// result once committed, or ErrNotAdmin, ErrNoProject, ErrNotMember, ErrBusy
// or ErrContainment with nothing written; any other error, or a result outside
// the six, is answered as unavailable. It must return within MemberBound.
type MemberHandler interface {
	ChangeMember(ctx context.Context, c MemberChange) (MemberResult, error)
}

// Seen is a dashboard sign-in: the principal and the e-mail its ID token
// carried, in dashfile.Email form.
type Seen struct {
	Iss   string `json:"iss"`
	Sub   string `json:"sub"`
	Email string `json:"email"`
}

// SeenHandler is the daemon's half of the sign-in report: it records the
// person and returns; work that follows from it runs after it returns. Any
// error is answered as unavailable. It must return within SeenBound.
type SeenHandler interface {
	Seen(ctx context.Context, s Seen) error
}

// Handler is the daemon's half.
type Handler interface {
	Wake(ctx context.Context, ref string) error // nil when the project's route is active again; it must return within WakeBound
	Idle(ctx context.Context, refs []string)
}

// FnHandler is the daemon's half of the function runtimes' wake and idle
// stop, with the same bounds as Handler's.
type FnHandler interface {
	WakeFn(ctx context.Context, ref string) error
	IdleFn(ctx context.Context, refs []string)
}

// CodeHandler is the daemon's half of the dashboard's code exchange: the ID
// token the issuer's token endpoint gives for code and verifier. Any error
// but ErrRefused is answered as no answer; nothing of it reaches the gateway.
type CodeHandler interface {
	Exchange(ctx context.Context, code, verifier string) (idToken string, err error)
}

// Client is the gateway's half.
type Client struct {
	path string
	hc   *http.Client
}

// NewClient returns a client of the socket at path. Each call opens one
// connection and closes it at its end; none is kept idle.
func NewClient(path string) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: maxHeader,
	}
	return &Client{path: path, hc: &http.Client{Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// Wake asks for ref to be woken: nil once its route is active, ErrBusy while
// an operation holds it, ErrFailed when the daemon gave up, ErrUnavailable
// when there is no socket or no answer (joined with the context's error when
// the call ran out of time). It returns within WakeBound whatever ctx allows.
func (c *Client) Wake(ctx context.Context, ref string) error { return c.wake(ctx, wakePath, ref) }

// WakeFn is Wake for ref's function runtime.
func (c *Client) WakeFn(ctx context.Context, ref string) error { return c.wake(ctx, wakeFnPath, ref) }

func (c *Client) wake(ctx context.Context, path, ref string) error {
	if !refRE.MatchString(ref) {
		return ErrUnavailable
	}
	switch code, err := c.post(ctx, path+ref, nil); {
	case err != nil:
		return err
	case code == http.StatusNoContent:
		return nil
	case code == http.StatusConflict:
		return ErrBusy
	case code == http.StatusGatewayTimeout:
		return ErrFailed
	default:
		return ErrUnavailable
	}
}

// Idle reports refs as idle; at most 1,024, each of the ref form.
func (c *Client) Idle(ctx context.Context, refs []string) error {
	return c.idle(ctx, refs, nil)
}

// IdleFn reports refs whose function runtime is idle; at most 1,024.
func (c *Client) IdleFn(ctx context.Context, refs []string) error {
	return c.idle(ctx, []string{}, refs)
}

func (c *Client) idle(ctx context.Context, refs, fns []string) error {
	if len(refs) > MaxIdleRefs || len(fns) > MaxIdleRefs {
		return fmt.Errorf("wakesock: %d and %d refs, at most %d", len(refs), len(fns), MaxIdleRefs)
	}
	b, err := json.Marshal(struct {
		Refs []string `json:"refs"`
		Fn   []string `json:"fn,omitempty"`
	}{refs, fns})
	if err != nil {
		return err
	}
	if code, err := c.post(ctx, idlePath, b); err != nil {
		return err
	} else if code != http.StatusNoContent {
		return ErrUnavailable
	}
	return nil
}

// Exchange asks the daemon to redeem code with verifier at the dashboard
// issuer's token endpoint: the ID token, ErrRefused when the endpoint gave
// none for it, ErrUnavailable for everything else (no socket, a daemon
// without the exchange, no answer in time). A code or verifier outside its
// form is ErrRefused and nothing is sent. It returns within WakeBound.
func (c *Client) Exchange(ctx context.Context, code, verifier string) (string, error) {
	if !ValidCode(code) || !verifierRE.MatchString(verifier) {
		return "", ErrRefused
	}
	b, err := json.Marshal(struct {
		Code     string `json:"code"`
		Verifier string `json:"verifier"`
	}{code, verifier})
	if err != nil {
		return "", ErrUnavailable
	}
	status, answer, err := c.do(ctx, codePath, b, WakeBound)
	switch {
	case err != nil:
		return "", err
	case status == http.StatusBadGateway:
		return "", ErrRefused
	case status != http.StatusOK:
		return "", ErrUnavailable
	}
	var a struct {
		IDToken string `json:"id_token"`
	}
	if json.Unmarshal(answer, &a) != nil || len(a.IDToken) > MaxIDToken || !idTokenRE.MatchString(a.IDToken) {
		return "", ErrUnavailable
	}
	return a.IDToken, nil
}

// LogOut asks the daemon to record l: nil once it is, ErrFull when there is
// no room for it, ErrNotMember when the principal is no member, ErrUnavailable
// for everything else (no socket, a daemon without the record, no answer in
// time). It returns within WakeBound.
func (c *Client) LogOut(ctx context.Context, l LogOut) error {
	b, err := json.Marshal(l)
	if err != nil {
		return ErrUnavailable
	}
	status, answer, err := c.do(ctx, logOutPath, b, WakeBound)
	switch {
	case err != nil:
		return err
	case status == http.StatusNoContent:
		return nil
	case status == http.StatusConflict:
		var a struct {
			Code string `json:"code"`
		}
		if json.Unmarshal(answer, &a) == nil {
			switch a.Code {
			case "full":
				return ErrFull
			case "not_member":
				return ErrNotMember
			}
		}
	}
	return ErrUnavailable
}

// ChangeMember asks the daemon to make m: its result once committed;
// ErrNotAdmin, ErrNoProject, ErrNotMember, ErrBusy or ErrContainment as the
// daemon answered; ErrUnavailable for everything else (no socket, a daemon
// without the change, a refused body, no answer in time). It returns within
// MemberWait.
func (c *Client) ChangeMember(ctx context.Context, m MemberChange) (MemberResult, error) {
	b, err := json.Marshal(m)
	if err != nil {
		return MemberResult{}, ErrUnavailable
	}
	status, answer, err := c.do(ctx, member2Path, b, MemberWait)
	if err == nil && status == http.StatusNotFound && string(answer) == `{"code":"not_found"}` {
		// A daemon older than member2Path: nothing was changed; ask its path.
		status, answer, err = c.do(ctx, memberPath, b, MemberWait)
	}
	if err != nil {
		return MemberResult{}, err
	}
	if status == http.StatusOK {
		var r MemberResult
		var raw map[string]json.RawMessage
		json.Unmarshal(answer, &raw)
		n := 2
		for _, k := range []string{"key_kept", "db_still_valid"} {
			if raw[k] != nil {
				n++
			}
		}
		if raw == nil || len(raw) != n || raw["key_kept"] != nil && string(raw["key_kept"]) != "true" ||
			raw["result"] == nil || raw["in_force"] == nil || json.Unmarshal(answer, &r) != nil || !memberResults[r.Result] ||
			raw["db_still_valid"] != nil && !stillValidOK(r.DBStillValid) {
			return MemberResult{}, ErrUnavailable
		}
		return r, nil
	}
	var a struct {
		Code string `json:"code"`
	}
	if json.Unmarshal(answer, &a) == nil {
		for _, e := range memberErrors {
			if e.status == status && e.code == a.Code {
				return MemberResult{}, e.err
			}
		}
	}
	return MemberResult{}, ErrUnavailable
}

// memberResults are the results of a committed change, both sides.
var memberResults = map[string]bool{"granted": true, "changed": true, "removed": true, "unchanged": true, "invited": true, "cancelled": true}

// Seen reports a dashboard sign-in: nil once the daemon recorded it,
// ErrUnavailable for everything else (no socket, a daemon without the report,
// a refused body, no answer in time). A report whose body would pass 1 KiB (a
// principal of many escaped characters) is refused by the daemon. It returns
// within SeenWait; the caller never shows its error to the person.
func (c *Client) Seen(ctx context.Context, s Seen) error {
	b, err := json.Marshal(s)
	if err != nil {
		return ErrUnavailable
	}
	status, _, err := c.do(ctx, seenPath, b, SeenWait)
	switch {
	case err != nil:
		return err
	case status != http.StatusNoContent:
		return ErrUnavailable
	}
	return nil
}

// memberErrors: each error of a member change, its status and code.
var memberErrors = []struct {
	err    error
	status int
	code   string
}{
	{ErrNotAdmin, http.StatusForbidden, "not_admin"},
	{ErrNoProject, http.StatusNotFound, "no_project"},
	{ErrNotMember, http.StatusNotFound, "not_member"},
	{ErrBusy, http.StatusConflict, "busy"},
	{ErrContainment, http.StatusServiceUnavailable, "containment"},
}

// post sends one request and reads at most maxBody of the answer. Without a
// socket at the path nothing is dialled.
func (c *Client) post(ctx context.Context, target string, body []byte) (int, error) {
	status, _, err := c.do(ctx, target, body, WakeBound)
	return status, err
}

func (c *Client) do(ctx context.Context, target string, body []byte, bound time.Duration) (int, []byte, error) {
	if fi, err := os.Stat(c.path); err != nil || fi.Mode().Type() != fs.ModeSocket {
		return 0, nil, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://wake"+target, bytes.NewReader(body))
	if err != nil {
		return 0, nil, ErrUnavailable
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, nil, errors.Join(ErrUnavailable, ctx.Err())
		}
		return 0, nil, ErrUnavailable
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return 0, nil, ErrUnavailable
	}
	return resp.StatusCode, answer, nil
}

// chown sets the socket's owner; a test that does not run as root cannot.
func chown(path string, gid int) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return os.Chown(path, 0, gid)
}

// Serve listens at path (a stale socket there is replaced; anything else is an
// error, left alone), sets it root:<peerUID> 0660 and answers h until ctx
// ends; it then closes the listener and returns nil. A connection whose peer
// is not of peerUID is closed unanswered. At most 16 connections are open; a
// request header must arrive within 2 s and 8 KiB, a body within 2 s; each
// handler call gets a context that ends at WakeBound (a member change's at
// MemberBound) and is answered then, whether or not it has returned.
func Serve(ctx context.Context, path string, peerUID int, h Handler) error {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode().Type() != fs.ModeSocket {
			return fmt.Errorf("wakesock: %s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return fmt.Errorf("wakesock: stale socket: %w", err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("wakesock: %w", err)
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("wakesock: %w", err)
	}
	if err := chown(path, peerUID); err == nil {
		err = os.Chmod(path, 0o660)
	}
	if err != nil {
		l.Close()
		return fmt.Errorf("wakesock: %w", err)
	}
	hs := &http.Server{
		Handler:           server{h},
		ReadHeaderTimeout: peerWindow,
		ReadTimeout:       peerWindow,
		WriteTimeout:      MemberBound + peerWindow,
		IdleTimeout:       peerWindow,
		MaxHeaderBytes:    maxHeader - 4096, // the server reads 4,096 bytes more
	}
	stop := context.AfterFunc(ctx, func() { hs.Close() })
	defer stop()
	err = hs.Serve(&peerListener{Listener: l, uid: peerUID, sem: make(chan struct{}, maxConns), done: make(chan struct{})})
	if ctx.Err() != nil {
		return nil
	}
	return err
}

type server struct{ h Handler }

func (s server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ref, isWake := strings.CutPrefix(r.RequestURI, wakePath)
	fnRef, isWakeFn := strings.CutPrefix(r.RequestURI, wakeFnPath)
	fh, hasFn := s.h.(FnHandler)
	if isWakeFn && hasFn {
		isWake, ref = true, fnRef
	}
	ch, hasCode := s.h.(CodeHandler)
	isCode := hasCode && r.RequestURI == codePath
	lh, hasLogOut := s.h.(LogOutHandler)
	isLogOut := hasLogOut && r.RequestURI == logOutPath
	mh, hasMember := s.h.(MemberHandler)
	isMember := hasMember && (r.RequestURI == memberPath || r.RequestURI == member2Path)
	sh, hasSeen := s.h.(SeenHandler)
	isSeen := hasSeen && r.RequestURI == seenPath
	switch {
	case r.ProtoMajor != 1 || r.ProtoMinor != 1:
		answer(w, http.StatusHTTPVersionNotSupported, "http_version_not_supported")
		return
	case isWake && !refRE.MatchString(ref), !isWake && !isCode && !isLogOut && !isMember && !isSeen && r.RequestURI != idlePath:
		answer(w, http.StatusNotFound, "not_found")
		return
	case r.Method != http.MethodPost:
		answer(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	if isCode {
		serveCode(w, r, ch)
		return
	}
	if isLogOut {
		serveLogOut(w, r, lh)
		return
	}
	if isMember {
		serveMember(w, r, mh)
		return
	}
	if isSeen {
		serveSeen(w, r, sh)
		return
	}
	if isWake {
		if r.ContentLength != 0 {
			answer(w, http.StatusBadRequest, "bad_request")
			return
		}
		wake := s.h.Wake
		if isWakeFn {
			wake = fh.WakeFn
		}
		switch err := bounded(r.Context(), func(ctx context.Context) error { return wake(ctx, ref) }); {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, ErrBusy):
			answer(w, http.StatusConflict, "busy")
		default:
			answer(w, http.StatusGatewayTimeout, "failed")
		}
		return
	}
	var body struct {
		Refs []string `json:"refs"`
		Fn   []string `json:"fn"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || len(body.Refs) > MaxIdleRefs || len(body.Fn) > MaxIdleRefs {
		answer(w, http.StatusBadRequest, "bad_request")
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		answer(w, http.StatusBadRequest, "bad_request")
		return
	}
	for _, ref := range slices.Concat(body.Refs, body.Fn) {
		if !refRE.MatchString(ref) {
			answer(w, http.StatusBadRequest, "bad_request")
			return
		}
	}
	if err := bounded(r.Context(), func(ctx context.Context) error {
		s.h.Idle(ctx, body.Refs)
		if hasFn && len(body.Fn) > 0 {
			fh.IdleFn(ctx, body.Fn)
		}
		return nil
	}); err != nil {
		answer(w, http.StatusGatewayTimeout, "failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// serveCode answers a code exchange: a body of exactly the two members in
// their forms, then the handler's token (200), its refusal (502) or no
// answer (504). The handler's error is never written.
func serveCode(w http.ResponseWriter, r *http.Request, h CodeHandler) {
	var body struct {
		Code     string `json:"code"`
		Verifier string `json:"verifier"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || !ValidCode(body.Code) || !verifierRE.MatchString(body.Verifier) {
		answer(w, http.StatusBadRequest, "bad_request")
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		answer(w, http.StatusBadRequest, "bad_request")
		return
	}
	var tok string
	err := bounded(r.Context(), func(ctx context.Context) (err error) {
		tok, err = h.Exchange(ctx, body.Code, body.Verifier)
		return err
	})
	switch {
	case errors.Is(err, ErrRefused):
		answer(w, http.StatusBadGateway, "refused")
	case err != nil || len(tok) > MaxIDToken || !idTokenRE.MatchString(tok):
		answer(w, http.StatusGatewayTimeout, "failed")
	default:
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			IDToken string `json:"id_token"`
		}{tok})
	}
}

// serveLogOut answers a log-out: a body of exactly the four members in their
// forms, then the handler's result: 204, 409 full, 409 not_member or 503. The
// handler's error is never written.
func serveLogOut(w http.ResponseWriter, r *http.Request, h LogOutHandler) {
	var body struct {
		LogOut
		Browser *string `json:"browser"` // "" is a value: present it must be
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil || body.Browser == nil || !printable(body.Iss) || !printable(body.Sub) ||
		(*body.Browser != "" && !browserRE.MatchString(*body.Browser)) || body.NotBefore <= 0 ||
		body.NotBefore > time.Now().Unix()+logOutAhead {
		answer(w, http.StatusBadRequest, "bad_request")
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		answer(w, http.StatusBadRequest, "bad_request")
		return
	}
	l := body.LogOut
	l.Browser = *body.Browser
	switch err := bounded(r.Context(), func(ctx context.Context) error { return h.LogOut(ctx, l) }); {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, ErrFull):
		answer(w, http.StatusConflict, "full")
	case errors.Is(err, ErrNotMember):
		answer(w, http.StatusConflict, "not_member")
	default:
		answer(w, http.StatusServiceUnavailable, "unavailable")
	}
}

// serveMember answers a member change: a body of exactly the six members and
// an optional email, each once, in their exact spelling and forms, exactly one
// of sub and email non-empty, then the handler's result (200) or its error's
// status and code. The handler's error is never written.
func serveMember(w http.ResponseWriter, r *http.Request, h MemberHandler) {
	m, ok := readMember(http.MaxBytesReader(w, r.Body, maxBody))
	person := printable(m.Sub) && m.Email == "" || m.Sub == "" && mailForm(m.Email)
	if !ok || !printable(m.ActorIss) || !printable(m.ActorSub) || !refRE.MatchString(m.Ref) ||
		(m.Iss != "" && !printable(m.Iss)) || !person || !memberRoles[m.Role] {
		answer(w, http.StatusBadRequest, "bad_request")
		return
	}
	var res MemberResult
	err := boundedBy(r.Context(), MemberBound, func(ctx context.Context) (err error) {
		res, err = h.ChangeMember(ctx, m)
		return err
	})
	if err == nil && memberResults[res.Result] {
		if r.RequestURI != member2Path || !stillValidOK(res.DBStillValid) {
			res.DBStillValid = "" // a gateway older than member2Path reads only its members
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(res)
		return
	}
	for _, e := range memberErrors {
		if err != nil && errors.Is(err, e.err) {
			answer(w, e.status, e.code)
			return
		}
	}
	answer(w, http.StatusServiceUnavailable, "unavailable")
}

// serveSeen answers a sign-in report: a body of at most 1 KiB of exactly the
// three members, each once, in their exact spelling and forms, then 204 once
// the handler returned nil, else 503. The handler's error is never written.
func serveSeen(w http.ResponseWriter, r *http.Request, h SeenHandler) {
	var s Seen
	ok := readStrings(http.MaxBytesReader(w, r.Body, maxSeen), map[string]*string{"iss": &s.Iss, "sub": &s.Sub, "email": &s.Email}, "")
	if !ok || !printable(s.Iss) || !printable(s.Sub) || !mailForm(s.Email) {
		answer(w, http.StatusBadRequest, "bad_request")
		return
	}
	if err := boundedBy(r.Context(), SeenBound, func(ctx context.Context) error { return h.Seen(ctx, s) }); err != nil {
		answer(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// mailForm: an e-mail address in its kept form (mailaddr.Form, which is
// dashfile.Email).
func mailForm(s string) bool {
	f, ok := mailaddr.Form(s)
	return ok && f == s
}

var memberRoles = map[string]bool{"owner": true, "developer": true, "read_only": true, "": true}

// readMember reads one object of exactly the six string members of a
// MemberChange and its optional email, each once and in its exact spelling,
// and nothing after it.
func readMember(body io.Reader) (MemberChange, bool) {
	var m MemberChange
	fields := map[string]*string{"actor_iss": &m.ActorIss, "actor_sub": &m.ActorSub, "ref": &m.Ref, "iss": &m.Iss, "sub": &m.Sub, "role": &m.Role, "email": &m.Email}
	ok := readStrings(body, fields, "email")
	return m, ok
}

// readStrings reads one object whose members are exactly the string members
// of fields, each once and in its exact spelling (optional may be absent), and
// nothing after it.
func readStrings(body io.Reader, fields map[string]*string, optional string) bool {
	dec := json.NewDecoder(body)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	for dec.More() {
		k, err := dec.Token()
		if err != nil {
			return false
		}
		p := fields[k.(string)] // an object's key is always a string
		v, err := dec.Token()
		s, isStr := v.(string)
		if p == nil || err != nil || !isStr {
			return false
		}
		*p = s
		delete(fields, k.(string))
	}
	delete(fields, optional)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || len(fields) != 0 {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}

// printable: 1 to 255 bytes of printable ASCII, as an issuer and a subject are.
// stillValidOK: a db_still_valid of 1 to maxStillValid printable ASCII bytes.
func stillValidOK(s string) bool {
	return s != "" && len(s) <= maxStillValid && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r > 0x7e })
}

func printable(s string) bool {
	return s != "" && len(s) <= 255 && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r > 0x7e })
}

// bounded runs f with a context that ends at WakeBound and returns its
// result, or the context's error once that has ended: a handler that does
// not return holds its own goroutine, never the answer.
func bounded(parent context.Context, f func(context.Context) error) error {
	return boundedBy(parent, WakeBound, f)
}

func boundedBy(parent context.Context, bound time.Duration, f func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(parent, bound)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- f(ctx) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func answer(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"code":%q}`, code)
}

// peerListener caps open connections and closes, unanswered, every one whose
// peer is not of uid.
type peerListener struct {
	net.Listener
	uid  int
	sem  chan struct{}
	done chan struct{}
	once sync.Once
}

func (l *peerListener) Accept() (net.Conn, error) {
	for {
		select {
		case l.sem <- struct{}{}:
		case <-l.done:
			return nil, net.ErrClosed
		}
		c, err := l.Listener.Accept()
		if err != nil {
			<-l.sem
			return nil, err
		}
		if uid, err := peerUID(c); err != nil || uid != l.uid {
			c.Close()
			<-l.sem
			continue
		}
		return &capConn{Conn: c, release: sync.OnceFunc(func() { <-l.sem })}, nil
	}
}

func (l *peerListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}

type capConn struct {
	net.Conn
	release func()
}

func (c *capConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

// peerUID reads the uid of the process at the other end of a Unix socket.
func peerUID(c net.Conn) (int, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("wakesock: not a Unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var u *syscall.Ucred
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		u, gerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if gerr != nil {
		return 0, gerr
	}
	return int(u.Uid), nil
}
