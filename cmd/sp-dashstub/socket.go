package main

// sp-dashstub socket --listen PATH --public FILE --node ID --table FILE [--mode answer|silent|refuse:CODE]
//
// A stand-in for the control plane's dashboard socket: POST /v1/resolve,
// /v1/keys and /v1/db-password on a Unix socket, the assertion checked with
// the given public key and node id, membership and answers read from the
// table, no peer check and no rate limit. /v1/db-password refuses as the
// daemon does and re-keys nothing: a project's "db_password" in the table is
// the refusal it answers after the role and purpose (unavailable,
// containment, no_pooler, or after the password rule busy or
// unknown_outcome; empty accepts); the password
// In-Use-Password-1-In-Use-Password-1 is refused password_in_use, as another
// login's would be; an accepted password is answered 202 with the next
// operation id. An MCP purpose on it is answered 404 no_mcp.
//
// POST /v1/token answers as the daemon does but for its rate, with the
// table's service_role key as the token.
//
// GET and PATCH /v1/auth-config answer as the daemon does from settings held
// in memory: a project's Auth is on while its resolve.services.auth is;
// "auth_config" (non-secret settings) and "auth_secrets" (secret keys that
// hold a value) are where it starts, "auth_node_mailer" whether the node
// mailer is set. A change passes the daemon's checks, then the rules between
// keys on the settings it would leave in force, and is kept; a secret sent
// empty keeps its state. "auth_refusal" is answered in the place of the
// node's checks (unavailable, containment) or of the store's (busy,
// not_active, unknown_outcome: nothing kept). Every request appends one JSON
// line to PATH.log, never a body.

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashsock"
	"github.com/Amphoze/supapace/internal/dashtok"
)

func init() { subcommands["socket"] = socket }

// refusals are the socket's refusal codes and their statuses.
var refusals = map[string]int{
	"peer": 403, "bad_assertion": 401, "rate_limited": 429,
	"not_here": 404, "not_a_member": 403, "unavailable": 503,
}

// stubProject is one ref's entry of the table.
type stubProject struct {
	Members []struct {
		Iss  string `json:"iss"`
		Sub  string `json:"sub"`
		Role string `json:"role"`
	} `json:"members"`
	Resolve dashsock.ResolveAnswer `json:"resolve"`
	Keys    dashsock.KeysAnswer    `json:"keys"`
	// DBPassword is the refusal /v1/db-password answers in place of the
	// node's checks and the store's; empty accepts.
	DBPassword string `json:"db_password,omitempty"`
	// The Auth settings: where they start, and the refusal answered in place
	// of the node's checks or the store's; empty accepts.
	AuthConfig     authcfg.Config `json:"auth_config,omitempty"`
	AuthSecrets    []string       `json:"auth_secrets,omitempty"`
	AuthNodeMailer bool           `json:"auth_node_mailer,omitempty"`
	AuthRefusal    string         `json:"auth_refusal,omitempty"`
}

// stubAuth is a project's Auth settings as changed since the start.
type stubAuth struct {
	cfg authcfg.Config
	set map[string]bool
}

type socketLogLine struct {
	Path    string `json:"path"`
	Ref     string `json:"ref"`
	Sub     string `json:"sub"`
	Role    string `json:"role"`
	Purpose string `json:"purpose"`
	Status  int    `json:"status"` // 0: received and never answered (silent)
}

type socketStub struct {
	pub   ed25519.PublicKey
	node  string
	table map[string]stubProject
	mode  string // "answer", "silent" or a refusal code
	log   *os.File
	ops   atomic.Int64 // the last operation id answered

	mu   sync.Mutex
	auth map[string]*stubAuth // per ref
}

func socket(args []string, stdout, stderr io.Writer) int {
	s, path, err := newSocketStub(args, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "sp-dashstub socket:", err)
		fmt.Fprintln(stderr, "usage: sp-dashstub socket --listen PATH --public FILE --node ID --table FILE [--mode answer|silent|refuse:CODE]")
		return 2
	}
	l, err := listenUnix(path)
	if err != nil {
		fmt.Fprintln(stderr, "sp-dashstub socket:", err)
		return 1
	}
	srv := socketServer(s)
	fmt.Fprintln(stderr, "sp-dashstub socket: serving", path)
	err = srv.Serve(l)
	fmt.Fprintln(stderr, "sp-dashstub socket:", err)
	return 1
}

// socketServer bounds a request as the daemon's socket does: the header block,
// request line included, at 8 KiB (net/http reads 4 KiB beyond MaxHeaderBytes),
// and reads, writes and idle connections at 2 s each.
func socketServer(h http.Handler) *http.Server {
	return &http.Server{Handler: h, MaxHeaderBytes: 4 << 10, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second, IdleTimeout: 2 * time.Second}
}

// newSocketStub parses the flags, the key and the table, and opens the log.
func newSocketStub(args []string, stderr io.Writer) (*socketStub, string, error) {
	fl := flag.NewFlagSet("socket", flag.ContinueOnError)
	fl.SetOutput(stderr)
	listen := fl.String("listen", "", "Unix socket path")
	public := fl.String("public", "", "assertion public key file")
	node := fl.String("node", "", "node id")
	table := fl.String("table", "", "table file")
	mode := fl.String("mode", "answer", "answer, silent or refuse:CODE")
	if err := fl.Parse(args); err != nil {
		return nil, "", err
	}
	if fl.NArg() > 0 || *listen == "" || *public == "" || *node == "" || *table == "" {
		return nil, "", errors.New("--listen, --public, --node and --table are required, and nothing else")
	}
	s := &socketStub{node: *node, mode: *mode}
	if code, ok := strings.CutPrefix(*mode, "refuse:"); ok {
		if _, known := refusals[code]; !known {
			return nil, "", fmt.Errorf("unknown refusal %q", code)
		}
		s.mode = code
	} else if *mode != "answer" && *mode != "silent" {
		return nil, "", fmt.Errorf("unknown mode %q", *mode)
	}
	b, err := os.ReadFile(*public)
	if err != nil {
		return nil, "", err
	}
	if s.pub, err = dashtok.ParsePublic(b); err != nil {
		return nil, "", fmt.Errorf("%s: %w", *public, err)
	}
	if b, err = os.ReadFile(*table); err != nil {
		return nil, "", err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s.table); err != nil {
		return nil, "", fmt.Errorf("%s: %w", *table, err)
	}
	if dec.More() {
		return nil, "", fmt.Errorf("%s: data after the table", *table)
	}
	s.auth = map[string]*stubAuth{}
	for ref, p := range s.table {
		switch p.DBPassword {
		case "", "unavailable", "containment", "no_pooler", "busy", "unknown_outcome":
		default:
			return nil, "", fmt.Errorf("%s: %s: db_password %q is not unavailable, containment, no_pooler, busy or unknown_outcome", *table, ref, p.DBPassword)
		}
		switch p.AuthRefusal {
		case "", "unavailable", "containment", "busy", "not_active", "unknown_outcome":
		default:
			return nil, "", fmt.Errorf("%s: %s: auth_refusal %q is not unavailable, containment, busy, not_active or unknown_outcome", *table, ref, p.AuthRefusal)
		}
		a := &stubAuth{cfg: authcfg.Config{}, set: map[string]bool{}}
		for k, v := range p.AuthConfig {
			if authcfg.IsSecret(k) {
				return nil, "", fmt.Errorf("%s: %s: auth_config holds the secret %s", *table, ref, k)
			}
			a.cfg[k] = v
		}
		if err := authcfg.Validate(a.cfg); err != nil {
			return nil, "", fmt.Errorf("%s: %s: auth_config: %w", *table, ref, err)
		}
		for _, k := range p.AuthSecrets {
			if !authcfg.IsSecret(k) {
				return nil, "", fmt.Errorf("%s: %s: auth_secrets: %s is not a secret setting", *table, ref, k)
			}
			a.set[k] = true
		}
		s.auth[ref] = a
	}
	if s.log, err = os.OpenFile(*listen+".log", os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644); err != nil {
		return nil, "", err
	}
	return s, *listen, nil
}

// listenUnix listens on path, first removing a socket left there, and lets
// any local user connect: the directory decides who reaches it.
func listenUnix(path string) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil && fi.Mode().Type() == fs.ModeSocket {
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (s *socketStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	line := socketLogLine{Path: r.URL.Path}
	a, aerr := dashtok.Assertion{}, errors.New("not exactly one assertion header")
	if v := r.Header.Values(dashsock.HeaderAssertion); len(v) == 1 {
		a, aerr = dashtok.VerifyAssertion(s.pub, v[0], s.node, time.Now())
	}
	if aerr == nil {
		line.Ref, line.Sub, line.Role, line.Purpose = a.Ref, a.Sub, a.Role, a.Purpose
	}
	if s.mode == "silent" {
		s.write(line)
		<-r.Context().Done()
		return
	}
	status, answer := s.answer(r, a, aerr)
	line.Status = status
	s.write(line)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	b, _ := json.Marshal(answer)
	w.Write(b)
}

// answer applies the peer refusal mode, the transport rules, then checks 2, 4
// and 5; a refusal mode answers in the place of its check. The path is the
// request target exactly as received.
func (s *socketStub) answer(r *http.Request, a dashtok.Assertion, aerr error) (int, any) {
	refuse := func(status int, code string) (int, any) { return status, map[string]string{"code": code} }
	if s.mode == "peer" {
		return refuse(403, "peer")
	}
	words := func(code string) (int, any) {
		w := dashsock.DBPasswordRefusals[code]
		return w.Status, dashsock.PasswordRefusal{Code: code, Error: code, Message: w.Message}
	}
	authWords := func(code string) (int, any) {
		w := dashsock.AuthConfigRefusals[code]
		return w.Status, dashsock.AuthConfigRefusal{Code: code, Error: code, Message: w.Message}
	}
	db := r.RequestURI == "/v1/db-password"
	auth := r.RequestURI == "/v1/auth-config"
	patch := auth && r.Method == http.MethodPatch
	switch {
	case r.RequestURI != "/v1/resolve" && r.RequestURI != "/v1/keys" && r.RequestURI != "/v1/token" && !db && !auth:
		return refuse(404, "not_found")
	case auth && r.Method != http.MethodGet && !patch, !auth && r.Method != http.MethodPost:
		return refuse(405, "method_not_allowed")
	case db && r.ContentLength > dashsock.MaxPasswordBody:
		return words("body_too_large")
	case patch && r.ContentLength > dashsock.MaxAuthConfigBody:
		return authWords("body_too_large")
	case !db && !patch && r.ContentLength != 0:
		return refuse(400, "bad_request")
	}
	// Every refusal mode but peer answers after the assertion is checked.
	if aerr != nil {
		return refuse(401, "bad_assertion")
	}
	if _, _, mcp := dashtok.MCPPurpose(a.Purpose); mcp && (db || auth) {
		return refuse(404, "no_mcp")
	}
	if st, ok := refusals[s.mode]; ok {
		return refuse(st, s.mode)
	}
	p, ok := s.table[a.Ref]
	if !ok {
		return refuse(404, "not_here")
	}
	member := false
	for _, m := range p.Members {
		member = member || (m.Iss == a.Iss && m.Sub == a.Sub && m.Role == a.Role)
	}
	if !member {
		return refuse(403, "not_a_member")
	}
	if db {
		return s.dbPassword(r, a, p, words)
	}
	if auth {
		return s.authConfig(r, a, p, patch, authWords)
	}
	if r.RequestURI == "/v1/token" {
		return stubToken(a, p)
	}
	if r.RequestURI == "/v1/resolve" {
		if dashsock.RoleClass(a.Role) != "rw" {
			p.Resolve.DSNRW = ""
		}
		return 200, p.Resolve
	}
	if a.Role != dashcfg.RoleOwner && a.Role != dashcfg.RoleDeveloper || a.Purpose != "reveal" {
		p.Keys.ServiceRoleKey = ""
	}
	return 200, p.Keys
}

// stubInUse is the password the stand-in refuses as another login's.
const stubInUse = "In-Use-Password-1-In-Use-Password-1"

// dbPassword is the daemon's POST /v1/db-password without the store: its
// refusals in its order, the table's in place of the node's and the store's.
func (s *socketStub) dbPassword(r *http.Request, a dashtok.Assertion, p stubProject, words func(string) (int, any)) (int, any) {
	switch {
	case a.Purpose != "dbpass":
		return 403, map[string]string{"code": "not_allowed"}
	case a.Role != dashcfg.RoleOwner:
		return 403, map[string]string{"code": "not_owner"}
	case p.DBPassword == "unavailable", p.DBPassword == "containment", p.DBPassword == "no_pooler":
		return words(p.DBPassword)
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, dashsock.MaxPasswordBody))
	if mb := (*http.MaxBytesError)(nil); errors.As(err, &mb) {
		return words("body_too_large")
	}
	pw, ok := dashsock.ReadPassword(body)
	switch {
	case err != nil || !ok:
		return words("bad_request")
	case !dashsock.PasswordOK(pw):
		return words("bad_password")
	case pw == stubInUse:
		return words("password_in_use")
	case p.DBPassword == "busy", p.DBPassword == "unknown_outcome":
		return words(p.DBPassword)
	}
	return 202, dashsock.DBPasswordAnswer{OperationID: s.ops.Add(1)}
}

// authConfig is the daemon's /v1/auth-config without the store: its
// refusals in its order, the table's in place of the node's and the store's,
// and the rules between keys the store applies.
func (s *socketStub) authConfig(r *http.Request, a dashtok.Assertion, p stubProject, patch bool, words func(string) (int, any)) (int, any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.auth[a.Ref]
	if !patch {
		switch {
		case p.AuthRefusal == "unavailable":
			return words("unavailable")
		case !p.Resolve.Services.Auth:
			return words("not_enabled")
		}
		return 200, stubAuthAnswer(st, p.AuthNodeMailer)
	}
	switch {
	case a.Purpose != "authcfg":
		return 403, map[string]string{"code": "not_allowed"}
	case a.Role != dashcfg.RoleOwner && a.Role != dashcfg.RoleDeveloper:
		return 403, map[string]string{"code": "owner_or_developer"}
	case p.AuthRefusal == "unavailable", p.AuthRefusal == "containment":
		return words(p.AuthRefusal)
	}
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, dashsock.MaxAuthConfigBody))
	if mb := (*http.MaxBytesError)(nil); errors.As(err, &mb) {
		return words("body_too_large")
	}
	var changes map[string]string
	if err == nil {
		changes, err = authcfg.DecodeChanges(body)
	}
	if err != nil || len(changes) == 0 {
		return words("bad_request")
	}
	var ke *authcfg.KeyError
	if err := authcfg.Validate(changes); errors.As(err, &ke) {
		return 400, dashsock.BadConfigRefusal(ke)
	} else if err != nil {
		return words("bad_request")
	}
	if !p.Resolve.Services.Auth {
		return words("not_enabled")
	}
	if err := authcfg.Retarget(authcfg.Effective(st.cfg, p.AuthNodeMailer), changes, st.set); errors.As(err, &ke) {
		return 400, dashsock.BadConfigRefusal(ke)
	}
	if p.AuthRefusal != "" {
		return words(p.AuthRefusal)
	}
	next := &stubAuth{cfg: authcfg.Config{}, set: map[string]bool{}}
	for k, v := range st.cfg {
		next.cfg[k] = v
	}
	for k := range st.set {
		next.set[k] = true
	}
	for k, v := range changes {
		switch {
		case !authcfg.IsSecret(k):
			next.cfg[k] = v
		case v != "":
			next.set[k] = true
		}
	}
	if err := authcfg.Check(authcfg.Effective(next.cfg, p.AuthNodeMailer), next.set); errors.As(err, &ke) {
		return 400, dashsock.BadConfigRefusal(ke)
	} else if err != nil {
		return words("bad_request")
	}
	s.auth[a.Ref] = next
	return 202, dashsock.AuthConfigPatchAnswer{OperationID: s.ops.Add(1)}
}

// stubToken is the daemon's POST /v1/token without the signing and the
// rate: the purpose, the role, a service that needs one; the token is the
// table's keys.service_role_key.
func stubToken(a dashtok.Assertion, p stubProject) (int, any) {
	sv := p.Resolve.Services
	switch {
	case a.Purpose != "token" && a.Purpose != "test":
		return 403, map[string]string{"code": "not_allowed"}
	case dashsock.RoleClass(a.Role) != "rw":
		return 403, map[string]string{"code": "read_only"}
	case !sv.Functions && (a.Purpose == "test" || !sv.Storage && !sv.Realtime && !sv.Auth):
		return 409, map[string]string{"code": "no_service", "message": "No service of this project that needs a token is enabled."}
	}
	return 200, dashsock.TokenAnswer{Token: p.Keys.ServiceRoleKey,
		ExpiresAt: time.Now().Add(dashsock.TokenTTL).UTC().Format(time.RFC3339)}
}

// stubAuthAnswer is GET's answer: the settings in force, masked.
func stubAuthAnswer(st *stubAuth, nodeMailer bool) dashsock.AuthConfigAnswer {
	set := make([]string, 0, len(st.set))
	for k := range st.set {
		set = append(set, k)
	}
	return dashsock.AuthConfigAnswer{Masked: authcfg.Mask(authcfg.Effective(st.cfg, nodeMailer), set),
		Mailer: authcfg.Mailer(st.cfg, nodeMailer)}
}

func (s *socketStub) write(l socketLogLine) {
	b, _ := json.Marshal(l)
	// One write per line on an O_APPEND file: lines never interleave.
	s.log.Write(append(b, '\n'))
}
