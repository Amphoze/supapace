package gateway

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/dashtok"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// Dashboard sign-in: an OpenID Connect ID token posted by the issuer to the
// sign-in host, relayed once to the host that began the attempt, verified
// there and exchanged for a session cookie of that host alone. An attempt
// lives in its login cookie and its state, a session in its cookie; the
// gateway's own state is a bounded cache of the daemon's records of ended
// sessions (log-outs), which the dashboard file also carries.
//
// Every session names the browser it was made in: a browser id, issued and
// kept by the sign-in host in its cookie __Host-sp-browser, which every
// callback passes on through the relay. A log-out ends the sessions of that
// browser on every host; the id is no secret and is never logged.
//
// An attempt has an id a (8 random bytes, 11 characters), a secret R (32
// random bytes, 43 characters) held only in the cookie __Host-sp-login-<a>,
// and a state v1.<target>.<a>.<n>.<p>: the ref of the host that began it
// ("_" for the sign-in host), 1 for n when it is the one retry, and the
// return path. The nonce sent to the issuer is the SHA-256 of R's 43
// characters. The state is neither signed nor secret; everything it names is
// validated where it is used.
//
// An issuer registered with the authorization-code flow differs in three
// places. Its state begins c1, not v1, so a state of one flow is none of the
// other's, and its nonce is the SHA-256 of "c1." and R. The login sends a
// PKCE challenge (S256) whose verifier is an HMAC of a and R under a key
// only the gateway holds: neither the cookie nor the state yields it. And
// the issuer's answer is a code in the callback's query, relayed as the
// token is; the session endpoint, once the attempt's cookie has bound it,
// has the daemon redeem it at the issuer's token endpoint (the gateway has
// no route out of the node) and verifies the ID token that comes back
// exactly as it verifies a posted one.

func init() { dashAuth = serveSignIn }

const (
	loginPrefix  = "__Host-sp-login-"
	loginSeconds = 600 // an attempt's cookie lives ten minutes
	// reauthCookie marks a host where Log out ran: the next sign-in there asks
	// the issuer to authenticate again. Its value is the log-out's time.
	//
	// Issuer requirement (the dashboard's documentation and the owner's
	// checklist): the issuer honours max_age and returns
	// auth_time in the ID token when max_age is asked. An issuer that does not
	// signs no one in on a host after a log-out there; no setting relaxes it.
	//
	// It lives 30 days, longer than any dashboard session: what it guards is
	// the issuer's own session, which can outlive every dashboard session — a
	// browser left after a log-out must not be signed in again silently by it.
	reauthCookie    = "__Host-sp-reauth"
	reauthSeconds   = 30 * 24 * 3600
	reauthLeeway    = 60   // seconds of clock difference with the issuer
	maxLoginCookies = 16   // a login that is shown this many clears them first
	maxState        = 1404 // characters
	maxReturn       = 1024 // bytes of a return path
	maxIDToken      = 8 << 10
	// browserCookie holds the browser id of the sign-in host's browser.
	// SameSite=None: the issuer's post to the callback is cross-site.
	browserCookie  = "__Host-sp-browser"
	browserSeconds = reauthSeconds
)

var (
	loginNameRE = regexp.MustCompile(`^__Host-sp-login-[A-Za-z0-9_-]{11}$`)
	secretRE    = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	stateRE     = regexp.MustCompile(`^(v1|c1)\.(_|[a-z0-9]{20})\.([A-Za-z0-9_-]{11})\.([01])\.([A-Za-z0-9_-]+)$`)
	idTokenRE   = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// signIn is one request to the sign-in handler.
type signIn struct {
	w   http.ResponseWriter
	r   *http.Request
	d   *Dashboard
	dt  *dashTable
	is  *dashfile.Issuer
	ref string // the host's ref; "_" on the sign-in host
	now time.Time
	// code: the issuer is registered with the authorization-code flow.
	code bool
}

// serveSignIn answers every request of the sign-in host, /-/auth/ on a
// dashboard host, and a dashboard navigation whose session cookie did not
// come back. It holds no slot and reaches no upstream.
func serveSignIn(w http.ResponseWriter, r *http.Request, dr *dashRequest) {
	// The table as it is now, with its index: one reading for the whole
	// request. It may be newer than the one the request was classified
	// against; the two cases that matters for are answered as the class
	// switch answers them.
	s := &signIn{w: w, r: r, d: dr.Dash, dt: dr.Dash.table.cur.Load(), ref: dr.Ref, now: time.Now()}
	switch {
	case s.dt == nil || s.dt.file.Issuer == nil: // no table; no issuer set yet
		s.refuse(http.StatusServiceUnavailable, "unavailable")
		return
	case !s.hosted(s.ref):
		s.refuse(http.StatusNotFound, "not_found")
		return
	}
	s.is = s.dt.file.Issuer
	s.code = s.is.Flow == dashfile.FlowCode
	if dr.Unpresented {
		s.unpresented()
		return
	}
	path, query, _ := strings.Cut(r.RequestURI, "?")
	// The two posts: the issuer's to the sign-in host and the relay's to the
	// attempt's host. Any other method there is refused without a redirect,
	// which would carry a token in a fragment along; and they alone are
	// exempt from the same-origin rule, being cross-site by design.
	// With the code flow the issuer's answer is a navigation by GET, held to
	// the same-origin rule's exception for one, and the callback takes no post.
	posts := path == "/-/auth/session" || path == "/-/auth/callback" && s.ref == "_" && !s.code
	switch {
	case posts && r.Method != http.MethodPost:
		s.refusalOut(http.StatusMethodNotAllowed, textMethod)
		return
	case !posts && crossOrigin(r, dr.Lower):
		s.count(causeCrossOrigin)
		s.refuse(http.StatusForbidden, "cross_origin")
		return
	}
	get := r.Method == http.MethodGet
	switch {
	case path == adminMemberPath && s.ref == "_":
		s.adminMember()
	case posts && path == "/-/auth/callback":
		s.callback()
	case posts:
		s.session()
	case get && s.code && path == "/-/auth/callback" && s.ref == "_":
		s.callbackCode(query)
	case get && path == "/-/auth/login":
		s.login(query)
	case get && path == "/-/auth/unavailable":
		s.unavailable(query)
	case get && path == "/-/auth/logout":
		s.logout(query)
	case get && path == "/-/auth/signed-out" && s.ref == "_":
		s.signedOut(query)
	case get && path == "/" && s.ref == "_":
		s.picker(query, false)
	case get && path == "/team" && s.ref == "_":
		s.picker(query, true)
	case get && s.ref == "_" && strings.HasPrefix(path, fontPath):
		s.font(path[len(fontPath):])
	default:
		s.refuse(http.StatusNotFound, "not_found")
	}
}

// hosted reports whether ref is the sign-in host's or a ref of the table.
func (s *signIn) hosted(ref string) bool {
	_, ok := s.dt.file.Projects[ref]
	return ok || ref == "_"
}

// count counts an answer of this request by its cause, under the host's ref.
func (s *signIn) count(c signInCause) { s.d.countSignIn(s.ref, c) }

// origin is the origin of a ref's host; the sign-in host's for "_". ref is
// "_" or a ref of the table, so nothing of a request names a host.
func (s *signIn) origin(ref string) string {
	if ref == "_" {
		ref = dashcfg.SignInLabel
	}
	return "https://" + ref + "." + s.d.domain
}

func setCookie(w http.ResponseWriter, name, value string, maxAge int, sameSite http.SameSite) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, Secure: true, HttpOnly: true, SameSite: sameSite})
}

// Clearing a cookie is its name and attributes with Max-Age=0.
func (s *signIn) clearLogin(name string) { setCookie(s.w, name, "", -1, http.SameSiteNoneMode) }
func (s *signIn) clearSession()          { setCookie(s.w, sessionCookie, "", -1, http.SameSiteStrictMode) }

// markReauth sets this host's re-authentication marker to now. SameSite=None:
// the session endpoint reads it on the relay's post from the sign-in host.
func (s *signIn) markReauth() {
	setCookie(s.w, reauthCookie, strconv.FormatInt(s.now.Unix(), 10), reauthSeconds, http.SameSiteNoneMode)
}

// reauthSince reports whether the request shows the marker and the latest
// log-out time it names; a value that is not a plain number counts as now:
// the strictest reading of a marker that cannot be read.
func (s *signIn) reauthSince() (since int64, marked bool) {
	for _, c := range s.r.CookiesNamed(reauthCookie) {
		marked = true
		v, err := strconv.ParseInt(c.Value, 10, 64)
		if err != nil {
			v = s.now.Unix()
		}
		since = max(since, v)
	}
	// A time ahead of the clock is not one the gateway wrote: it counts as
	// now, so that it asks for a new authentication and refuses none for ever.
	return min(since, s.now.Unix()), marked
}

// loginCookies are the names of the login cookies r carries, each once, in
// order. A login cookie is a cookie named __Host-sp-login- and exactly 11
// base64url characters; no other name is counted, cleared or read as one.
func loginCookies(r *http.Request) []string {
	var names []string
	seen := map[string]bool{}
	for _, c := range r.Cookies() {
		if loginNameRE.MatchString(c.Name) && !seen[c.Name] {
			seen[c.Name] = true
			names = append(names, c.Name)
		}
	}
	return names
}

func (s *signIn) clearShownLogins() {
	for _, n := range loginCookies(s.r) {
		s.clearLogin(n)
	}
}

// returnPath keeps a path of this origin a sign-in may end on and makes
// anything else "/". It begins with one "/"; holds no "//", no backslash and
// no byte 0x00 to 0x20 or 0x7f; is at most 1,024 bytes; its path — what
// precedes any "?" or "#" — passes the gateway's rule for a request path, so
// that a browser requests it as written; and the first segment of that,
// percent-decoded once and lower-cased, is neither "-" nor "api": never one
// of the gateway's own endpoints, never an API route. It is never a URL. The
// query and the fragment are kept.
func returnPath(p string) string {
	if len(p) > maxReturn || !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || strings.Contains(p, `\`) {
		return "/"
	}
	for i := 0; i < len(p); i++ {
		if p[i] <= 0x20 || p[i] == 0x7f {
			return "/"
		}
	}
	path := p
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		path = p[:i]
	}
	segs, ok := readPath(path)
	if !ok {
		return "/"
	}
	if len(segs) > 0 {
		if first := strings.ToLower(segs[0]); first == "-" || first == "api" {
			return "/"
		}
	}
	return p
}

// nonceOf is the nonce of an attempt's secret: the unpadded base64url of the
// SHA-256 over its characters.
func nonceOf(secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// nonce is the nonce this issuer's flow gives an attempt's secret: a token
// made for one flow never carries the other's.
func (s *signIn) nonce(secret string) string {
	if s.code {
		return nonceOf("c1." + secret)
	}
	return nonceOf(secret)
}

// stateOf is the state of an attempt of this issuer's flow.
func (s *signIn) stateOf(a, n, ret string) string {
	v := "v1."
	if s.code {
		v = "c1."
	}
	return v + s.ref + "." + a + "." + n + "." + base64.RawURLEncoding.EncodeToString([]byte(ret))
}

func random(n int) string {
	b := make([]byte, n)
	rand.Read(b) // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

// attempt is what a state names. ret is validated.
type attempt struct {
	target, a string
	retry     bool
	ret       string
	code      bool // a state of the code flow
}

// parseState reads v1.<target>.<a>.<n>.<p>, or c1 for the code flow. The
// target has the shape of a ref or is "_"; whether it is a host of the table,
// and whether the flow is the issuer's, are the caller's checks.
func parseState(state string) (attempt, bool) {
	if len(state) > maxState {
		return attempt{}, false
	}
	m := stateRE.FindStringSubmatch(state)
	if m == nil {
		return attempt{}, false
	}
	p, err := base64.RawURLEncoding.Strict().DecodeString(m[5])
	if err != nil {
		return attempt{}, false
	}
	return attempt{target: m[2], a: m[3], retry: m[4] == "1", ret: returnPath(string(p)), code: m[1] == "c1"}, true
}

// stated is parseState for this issuer's flow: a state of the other flow is
// no state here.
func (s *signIn) stated(state string) (attempt, bool) {
	at, ok := parseState(state)
	return at, ok && at.code == s.code
}

// queryReturn is the return path of a query: its return parameter, present
// exactly once in a query that parses, kept by returnPath; "/" otherwise.
func queryReturn(query string) string {
	q, err := url.ParseQuery(query)
	if v := q["return"]; err == nil && len(v) == 1 {
		return returnPath(v[0])
	}
	return "/"
}

// unavailable is the page a session post that could not redeem its code
// redirects to: GET /-/auth/unavailable?return=<path>. It sets no cookie,
// reads none and records nothing; its link begins a new attempt.
func (s *signIn) unavailable(query string) {
	s.refusalLink(http.StatusServiceUnavailable, textExchangeUnavailable, "/-/auth/login?return="+url.QueryEscape(queryReturn(query)), "Try again")
}

// login begins an attempt: GET /-/auth/login?return=<path>[&retry=1].
func (s *signIn) login(query string) {
	au, err := url.Parse(s.is.AuthorizeURL)
	if err != nil || au.Scheme != "https" || au.Host == "" || au.Fragment != "" {
		s.refuse(http.StatusServiceUnavailable, "unavailable") // no address to send a browser to
		return
	}
	// A parameter counts when the query parses and holds it exactly once.
	q, err := url.ParseQuery(query)
	if err != nil {
		q = nil
	}
	ret, n := "/", "0"
	if v := q["return"]; len(v) == 1 {
		ret = returnPath(v[0])
	}
	if v := q["retry"]; len(v) == 1 && v[0] == "1" {
		n = "1"
	}
	if shown := loginCookies(s.r); len(shown) >= maxLoginCookies {
		for _, name := range shown {
			s.clearLogin(name)
		}
	}
	a, secret := random(8), random(32)
	setCookie(s.w, loginPrefix+a, secret, loginSeconds, http.SameSiteNoneMode)
	v := au.Query()
	params := map[string]string{
		"response_type": "id_token", "response_mode": "form_post", "scope": "openid", "client_id": s.is.ClientID,
		"redirect_uri": dashcfg.CallbackURL(s.d.domain), "nonce": s.nonce(secret), "state": s.stateOf(a, n, ret),
	}
	if s.code {
		params["response_type"], params["response_mode"] = "code", "query"
		params["code_challenge"], params["code_challenge_method"] = nonceOf(s.d.verifier(a, secret)), "S256"
	}
	for k, val := range params {
		v.Set(k, val)
	}
	// After a log-out the issuer must have authenticated the user since: its
	// session from before the log-out does not do, one from after it does —
	// so one authentication serves every host the log-out ended. The marker
	// holds whole seconds: one more second keeps an authentication made just
	// after the log-out inside max_age.
	if since, marked := s.reauthSince(); marked {
		v.Set("max_age", strconv.FormatInt(min(max(s.now.Unix()-since, 0)+1, reauthSeconds), 10))
	}
	au.RawQuery = v.Encode()
	s.redirect(au.String())
}

// fields reads the form of a sign-in post: at most 16 KiB of
// application/x-www-form-urlencoded with id_token — code, for an issuer of
// the code flow — and state each exactly once. Every other field is ignored,
// the other flow's included; hasError reports the field "error" in any body
// that parses. bid is the field browser when it is there exactly once and a
// browser id, "" otherwise. Nothing is read from the query.
func (s *signIn) fields() (tok, state, bid string, hasError, ok bool) {
	limit := int64(dashcfg.Limits.SignInBodyBytes)
	mt, _, err := mime.ParseMediaType(s.r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" || s.r.ContentLength > limit {
		return "", "", "", false, false
	}
	b, err := io.ReadAll(http.MaxBytesReader(s.w, s.r.Body, limit))
	if err != nil {
		return "", "", "", false, false
	}
	f, err := url.ParseQuery(string(b))
	if err != nil {
		return "", "", "", false, false
	}
	if v := f["browser"]; len(v) == 1 && dashtok.ValidBrowser(v[0]) {
		bid = v[0]
	}
	tok, state, hasError, ok = s.pair(f)
	return tok, state, bid, hasError, ok
}

// credential is the name of the field that carries the issuer's answer.
func (s *signIn) credential() string {
	if s.code {
		return "code"
	}
	return "id_token"
}

// pair takes the flow's credential and the state from parsed fields, each
// exactly once.
func (s *signIn) pair(f url.Values) (cred, state string, hasError, ok bool) {
	_, hasError = f["error"]
	name := s.credential()
	if len(f[name]) != 1 || len(f["state"]) != 1 {
		return "", "", hasError, false
	}
	return f[name][0], f["state"][0], hasError, true
}

// callback is the issuer's post to the sign-in host, the one registered
// redirect address. It verifies nothing, and reads and sets one cookie, the
// browser id's, when it relays: it answers the relay page, which posts the
// two fields unchanged, and the browser id, to the session endpoint of the
// state's target with the gateway's clock.
func (s *signIn) callback() {
	tok, state, _, hasError, ok := s.fields()
	s.relay(tok, state, hasError, ok, len(tok) <= maxIDToken && idTokenRE.MatchString(tok))
}

// callbackCode is the callback of the code flow: the issuer's redirect, a
// GET whose query carries code and state each exactly once (or error). Like
// the post it reads and sets the browser id's cookie alone and verifies
// nothing: the code is relayed, unredeemed, to the host whose cookie alone
// can bind it.
func (s *signIn) callbackCode(query string) {
	q, err := url.ParseQuery(query)
	if err != nil || len(query) > dashcfg.Limits.SignInBodyBytes {
		s.count(causeTokenForm)
		s.refusal(http.StatusBadRequest, textDidNotComplete, "")
		return
	}
	code, state, hasError, ok := s.pair(q)
	s.relay(code, state, hasError, ok, wakesock.ValidCode(code))
}

// relay answers a callback: the relay page for a credential of its form
// under a state of this flow that names a host of the table, with the
// browser id; a refusal otherwise, which sets no cookie.
func (s *signIn) relay(tok, state string, hasError, ok, formed bool) {
	at, valid := s.stated(state)
	if !ok || hasError || !valid || !s.hosted(at.target) || !formed {
		// Counted by the first of: the issuer's error, a body or field the
		// post refuses, the state, the token's size or alphabet.
		c := causeTokenForm
		switch {
		case hasError:
			c = causeIssuerError
		case ok && (!valid || !s.hosted(at.target)):
			c = causeState
		}
		s.count(c)
		s.refusal(http.StatusBadRequest, textDidNotComplete, "")
		return
	}
	origin := s.origin(at.target)
	s.page(http.StatusOK, "relay", struct{ Action, Field, Token, State, Browser string }{
		origin + "/-/auth/session?at=" + strconv.FormatInt(s.now.Unix(), 10), s.credential(), tok, state, s.browser()}, relayHash, origin)
}

// browser returns the request's browser id — its browserCookie when shown
// exactly once and well formed — or a new one, and sets the cookie with it,
// its life renewed. A cookie shown twice or malformed is replaced: the
// callback never takes a value it did not write in this form.
func (s *signIn) browser() string {
	bid := random(16)
	if c := s.r.CookiesNamed(browserCookie); len(c) == 1 && dashtok.ValidBrowser(c[0].Value) {
		bid = c[0].Value
	}
	setCookie(s.w, browserCookie, bid, browserSeconds, http.SameSiteNoneMode)
	return bid
}

// session is the relay's post to the host that began the attempt. In order:
// the state's form and its target, which must be this host; the browser id,
// exactly once; the attempt's cookie, present exactly once; for the code
// flow the code's redemption, once; the token, its nonce last. The cookie is
// cleared on every answer that read it.
func (s *signIn) session() {
	tok, state, bid, _, ok := s.fields()
	at, valid := s.stated(state)
	if !ok || !valid || at.target != s.ref {
		c := causeState
		if !ok {
			c = causeTokenForm
		}
		s.count(c)
		s.refusal(http.StatusBadRequest, textDidNotComplete, "")
		return
	}
	again := "/-/auth/login?return=" + url.QueryEscape(at.ret)
	if bid == "" {
		// A relay page of a build before browser ids, or a forged post:
		// nothing is read or redeemed; the link begins a new attempt.
		s.count(causeTokenForm)
		s.refusal(http.StatusBadRequest, textDidNotComplete, again)
		return
	}
	name := loginPrefix + at.a
	held := s.r.CookiesNamed(name)
	if len(held) > 0 {
		s.clearLogin(name)
	}
	// Without the cookie exactly once, holding a secret, the binding has
	// failed and the token is not verified at all.
	if len(held) == 1 && secretRE.MatchString(held[0].Value) {
		if s.code {
			// The cookie has bound the attempt: only now is the code sent anywhere.
			var cause signInCause
			if tok, cause = s.redeem(tok, at.a, held[0].Value); cause != causeOK {
				s.count(cause)
				if cause == causeExchangeUnavailable {
					// Post/Redirect/Get: a reload of what the browser shows
					// reloads a GET page, never this post.
					s.seeOther("/-/auth/unavailable?return=" + url.QueryEscape(at.ret))
				} else {
					s.refusal(http.StatusUnauthorized, textFailed, again)
				}
				return
			}
		}
		c, err := jwtx.VerifyID(tok, s.dt.keys, jwtx.IDCheck{Issuer: s.is.Iss, ClientID: s.is.ClientID, Nonce: s.nonce(held[0].Value)}, s.now)
		switch {
		case err == nil:
			if cause, ok := s.reauthenticated(c); !ok {
				s.count(cause)
				s.refusalLink(http.StatusUnauthorized, textNotReauthenticated, again, "Try again")
				return
			}
			s.signedIn(c, at.ret, bid)
			return
		case !errors.Is(err, jwtx.ErrNonce): // any failure before the nonce, whatever the nonce and whatever n
			s.count(tokenCause(err))
			s.refusal(http.StatusUnauthorized, textFailed, again)
			return
		}
	}
	// No cookie and a code this gateway already took: the relay's post sent
	// again — a reload of the page it answered, whose first answer cleared
	// the cookie. Not a browser that refuses cookies, and no retry under the
	// old state: the page's link begins a new attempt. Nothing is verified
	// or redeemed.
	if s.code && len(held) == 0 && s.d.taken(tok, s.now) {
		s.count(causeCodeReplayed)
		s.refusal(http.StatusBadRequest, textUsedStep, again)
		return
	}
	s.count(causeBinding) // the retry page and the final page alike
	switch {
	case !at.retry: // the one retry
		s.page(http.StatusOK, "next", again+"&retry=1", nextHash, "'none'")
	case len(loginCookies(s.r)) == 0:
		s.refusal(http.StatusUnauthorized, textNoCookie, again)
	default:
		s.refusal(http.StatusUnauthorized, textFailed, again)
	}
}

// source is the key of the request's source in the redemptions' buckets: the
// address for IPv4, the /64 for IPv6, as the connection caps count one. It is
// never empty, which is the shared bucket's key.
func (s *signIn) source() string {
	ap, _ := netip.ParseAddrPort(s.r.RemoteAddr) // unparsable: one shared source
	return "from " + source(ap.Addr()).String()
}

// redeem has the daemon exchange an authorization code for the ID token of
// the attempt (a, secret). A code is sent once: a second presentation is
// refused here, before anything leaves the gateway. The redemptions are
// paced twice, by the request's source and then for the whole gateway. The
// answer is the token or the cause to count; nothing the issuer said comes
// back but the token.
func (s *signIn) redeem(code, a, secret string) (string, signInCause) {
	d := s.d
	switch {
	case !wakesock.ValidCode(code):
		return "", causeTokenForm
	case d.exchange == nil:
		return "", causeExchangeUnavailable
	case !d.exchanged.allow(s.source(), exchangeSourceRate, s.now): // before the code is remembered: a flood fills no memory
		return "", causeExchangeUnavailable
	case !d.exchanged.allow("", exchangeRate, s.now): // before the code is remembered too: one refused for the pace was never sent
		return "", causeExchangeUnavailable
	case !d.firstUse(code, s.now):
		return "", causeCodeReplayed
	}
	wait := time.NewTimer(exchangeWait)
	defer wait.Stop()
	select {
	case d.exchanges <- struct{}{}:
		defer func() { <-d.exchanges }()
	case <-wait.C:
		return "", causeExchangeUnavailable
	case <-s.r.Context().Done():
		return "", causeExchangeUnavailable
	}
	ctx, cancel := context.WithTimeout(s.r.Context(), exchangeBound)
	defer cancel()
	tok, err := d.exchange.Exchange(ctx, code, d.verifier(a, secret))
	switch {
	case errors.Is(err, wakesock.ErrRefused):
		return "", causeExchangeRefused
	case err != nil:
		return "", causeExchangeUnavailable
	}
	return tok, causeOK
}

// reauthenticated: on a host marked by a log-out, the login asked the issuer
// for an authentication no older than the log-out (max_age), so the token
// must say when it was made — auth_time present — and that it was not before
// the log-out nor ahead of the clock, with the clock leeway of an ID token.
// Unmarked, any token passes as before.
// An issuer that ignores max_age cannot be made to authenticate again. One
// that also leaves auth_time out (OpenID Connect requires it when
// max_age is asked) signs no one in on a marked host until the marker
// expires or the browser drops it. No setting relaxes this.
func (s *signIn) reauthenticated(c jwtx.IDClaims) (signInCause, bool) {
	since, marked := s.reauthSince()
	if !marked {
		return 0, true
	}
	now := s.now.Unix()
	if c.AuthTime == 0 || c.AuthTime < since-reauthLeeway || c.AuthTime > now+reauthLeeway {
		return causeTokenAuthTime, false // an operator sees at once an issuer that does not say it authenticated again
	}
	return 0, true
}

// tokenCause is the cause a token error of jwtx.VerifyID but ErrNonce counts
// under.
func tokenCause(err error) signInCause {
	switch {
	case errors.Is(err, jwtx.ErrNoKID), errors.Is(err, jwtx.ErrUnknownKID), errors.Is(err, jwtx.ErrAlg), errors.Is(err, jwtx.ErrKey):
		return causeTokenKey
	case errors.Is(err, jwtx.ErrSignature):
		return causeTokenSignature
	case errors.Is(err, jwtx.ErrClaim):
		return causeTokenClaim
	case errors.Is(err, jwtx.ErrExpired), errors.Is(err, jwtx.ErrNotYetValid):
		return causeTokenTime
	}
	return causeTokenForm // ErrMalformed, ErrDuplicateMember
}

// signedIn sets this host's session cookie, of browser bid, with the token's
// e-mail, reports the sign-in to the daemon when there is one, and answers the
// page that navigates to ret — a page, not a redirect, so that the request
// which follows is the host's own and carries the cookie. A session made in
// the second of a log-out of this browser is issued at the log-out's
// not-before (one second ahead, inside the token's clock skew), so that the
// log-out does not refuse it.
func (s *signIn) signedIn(c jwtx.IDClaims, ret, bid string) {
	iat := max(s.now.Unix(), s.d.endedNotBefore(s.dt, principal{s.is.Iss, c.Sub}, bid))
	tok, err := dashtok.SignSession(s.d.priv, dashtok.Session{Iss: s.is.Iss, Sub: c.Sub, Name: displayName(c.Name),
		Ref: s.ref, Bid: bid, Iat: iat, Exp: iat + s.is.SessionSeconds, Email: c.Email})
	if err != nil {
		s.refuse(http.StatusServiceUnavailable, "unavailable")
		return
	}
	setCookie(s.w, sessionCookie, tok, int(s.is.SessionSeconds), http.SameSiteStrictMode)
	if _, marked := s.reauthSince(); marked {
		setCookie(s.w, reauthCookie, "", -1, http.SameSiteNoneMode) // authenticated again: the marker has done its work
	}
	if c.Email != "" {
		// The daemon records who signed in with which e-mail, and applies the
		// invitations of that address; the sign-in never waits on it longer
		// than seenWait, nor fails by it.
		s.d.reportSeen(s.r.Context(), s.ref, wakesock.Seen{Iss: s.is.Iss, Sub: c.Sub, Email: c.Email})
	}
	s.count(causeOK)
	s.page(http.StatusOK, "next", ret, nextHash, "'none'")
}

// displayName makes the issuer's name a session's: no control character, no
// U+2028 or U+2029, at most 128 bytes, cut at a rune boundary.
func displayName(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == 0x2028 || r == 0x2029 {
			return -1
		}
		return r
	}, strings.ToValidUTF8(name, ""))
	if len(name) > 128 {
		i := 128
		for !utf8.RuneStart(name[i]) {
			i--
		}
		name = name[:i]
	}
	return name
}

// unpresented answers a navigation without a session that comes from this
// host's own session page: a session cookie was set and did not come back.
// The page's link carries the request's path and query as a return path.
func (s *signIn) unpresented() {
	s.count(causeNotPresented)
	s.refusalLink(http.StatusUnauthorized, textUnpresented, "/-/auth/login?return="+url.QueryEscape(returnPath(s.r.RequestURI)), "Sign in again")
}

// projects are the refs of the projects p is a member of, but for except, in
// order.
func (s *signIn) projects(p principal, except string) []string {
	var refs []string
	for ref, members := range s.dt.roles {
		if _, ok := members[p]; ok && ref != except {
			refs = append(refs, ref)
		}
	}
	slices.Sort(refs)
	return refs
}

// picker is a page of the sign-in host: / — the principal's projects, each
// a link to its origin — or, team set, /team — the node's people and
// invitations, for a dashboard admin only (dashadmin.go); a signed-in
// non-admin is sent to /. Without a session it answers as a dashboard host
// does; the sign-in it begins returns to the page asked for.
func (s *signIn) picker(query string, team bool) {
	sess, ok := s.d.session(s.r, s.dt, "_", s.now)
	switch {
	case ok:
	case !navigation(s.r):
		s.refuse(http.StatusUnauthorized, "login_required")
		return
	case s.d.unpresented(s.r, dashcfg.SignInLabel, s.now):
		s.unpresented()
		return
	case team:
		s.redirect("/-/auth/login?return=" + url.QueryEscape(returnPath("/team")))
		return
	default:
		s.redirect("/-/auth/login")
		return
	}
	data := s.pickerData(sess, query, team)
	if team && !data.Admin {
		s.seeOther("/")
		return
	}
	var b bytes.Buffer
	if err := pickerPage.Execute(&b, data); err != nil {
		s.refuse(http.StatusServiceUnavailable, "unavailable") // never half a page
		return
	}
	action := "'none'"
	if team {
		action = "'self'" // the Team page's forms post to this origin
	}
	s.w.Header().Set("Content-Type", "text/html; charset=utf-8")
	s.policyHeaders(pickerPolicy(action))
	s.w.WriteHeader(http.StatusOK)
	s.w.Write(b.Bytes())
}

// pickerData is the page's data for sess: on /, its projects by name, then
// ref; on /team, the Team page's.
func (s *signIn) pickerData(sess dashtok.Session, query string, team bool) pickerData {
	me := principal{sess.Iss, sess.Sub}
	_, admin := s.dt.admins[me]
	data := pickerData{Who: cmp.Or(sess.Email, sess.Name, sess.Sub), Subject: sess.Sub, Email: sess.Email, Node: s.dt.file.Node, Admin: admin, Team: team}
	if team {
		if admin {
			data.T = s.teamData(me, query)
		}
		return data
	}
	for _, ref := range s.projects(me, "") {
		data.Projects = append(data.Projects, pickerProject{s.origin(ref) + "/", s.dt.file.Projects[ref].Name, ref,
			strings.ReplaceAll(s.dt.roles[ref][me], "_", "-")})
	}
	slices.SortStableFunc(data.Projects, func(a, b pickerProject) int { return strings.Compare(a.Name, b.Name) }) // refs already in order
	return data
}
