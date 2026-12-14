package main

// sp-dashstub issuer: a stand-in for the dashboard's sign-in issuer in tests.
// GET /authorize, the ID-token flow by form_post (response_type id_token,
// response_mode form_post, the client id, a nonce, an https redirect_uri),
// answers a page whose form posts to the redirect URI given: an ID token for
// the subject in the subject file (read at each request: the test sets it
// beforehand), signed RS256 with the key file the test wrote; the state
// unchanged; and one further field, session_state, which a callback must
// ignore. The stand-in keeps one session: it began at the subject file's
// modification time (a test sets it back to model an older session), a
// new time begins a new one, and an authentication renews it. A request
// that asks for a new one — prompt=login, or a max_age its session is
// older than — authenticates: its page has no script and waits for its
// button, and its token's auth_time is now. Otherwise the page submits
// itself and auth_time is the session's. The cookie hold=1 makes any page
// wait for its button and is never an authentication: a held page's token
// keeps the session's time.
//
// The same endpoint serves the authorization-code flow to a request that asks
// for it (response_type code, response_mode query, a PKCE challenge of method
// S256): its page's form is a GET to the redirect URI with a code and the
// state. POST /token redeems a code once — a second presentation is refused
// and so is everything after it — within a minute, for the redirect URI of
// its authorization, for the verifier whose S256 is the challenge, and for
// the client: its id in the form (a public client) or, when the stand-in was
// started with --client-secret-file, the id and the secret as HTTP Basic. The
// ID token it answers is the one the form_post page would have carried: the
// authorization's nonce, subject and auth_time.
//
// The subject file's first line is the subject; a second line, when there is
// one and it is not empty, is the token's name claim, and a third its email
// claim.
//
// A request with login_hint is a test's own client, not the browser: its
// subject is the hint, its name stub_name, its email stub_email, and it is an authentication of its
// own — auth_time now, or stub_auth_time when given (0: no auth_time claim) —
// that neither reads nor renews the stand-in's session.

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/jwtx"
)

func init() { subcommands["issuer"] = issuer }

const idTokenSecs = 300

func issuer(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("issuer", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "", "TLS listen address")
	cert := fs.String("cert", "", "certificate PEM file for the issuer's host")
	key := fs.String("key", "", "key PEM file")
	signing := fs.String("signing-key", "", "the ID tokens' RSA key, PKCS #8 DER")
	iss := fs.String("issuer", "", "the tokens' iss")
	client := fs.String("client-id", "", "the client id: the tokens' aud")
	subject := fs.String("subject-file", "", "file holding the subject of the next token")
	secretFile := fs.String("client-secret-file", "", "file holding the client's secret: the token endpoint then takes HTTP Basic alone")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 || *listen == "" || *cert == "" || *key == "" ||
		*signing == "" || *iss == "" || *client == "" || *subject == "" {
		fmt.Fprintln(stderr, "usage: sp-dashstub issuer --listen ADDR --cert FILE --key FILE --signing-key FILE --issuer ISS --client-id ID --subject-file FILE [--client-secret-file FILE]")
		return 2
	}
	s, err := newIssuerStub(*signing, *iss, *client, *subject)
	if err != nil {
		fmt.Fprintln(stderr, "issuer:", err)
		return 1
	}
	if *secretFile != "" {
		b, err := os.ReadFile(*secretFile)
		if s.secret = strings.TrimSpace(string(b)); err != nil || s.secret == "" {
			fmt.Fprintln(stderr, "issuer: the client secret file holds no secret")
			return 1
		}
	}
	pair, err := tls.LoadX509KeyPair(*cert, *key)
	if err != nil {
		fmt.Fprintln(stderr, "issuer:", err)
		return 1
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(stderr, "issuer:", err)
		return 1
	}
	fmt.Fprintln(stdout, "listening", ln.Addr())
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second,
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12}}
	fmt.Fprintln(stderr, "issuer:", srv.ServeTLS(ln, "", ""))
	return 1
}

type issuerStub struct {
	iss, client, subjectFile string
	priv                     *rsa.PrivateKey
	kid                      string
	now                      func() time.Time
	mu                       sync.Mutex
	authed                   time.Time // the last authentication, to the nanosecond; the subject file's writing counts as one
	seen                     time.Time // the subject file's modification time when last read
	secret                   string    // the client's secret; "": a public client
	grants                   map[string]*grant
}

// grant is an authorization of the code flow, kept until its code is
// presented or a minute has passed.
type grant struct {
	challenge, redirect string
	claims              map[string]any // the ID token's, but iat and exp
	at                  time.Time
	used                bool
}

const (
	codeSecs  = 60
	maxGrants = 1024 // at this many the stand-in forgets them all: a test's flood, never a sign-in's
)

func newIssuerStub(keyFile, iss, client, subjectFile string) (*issuerStub, error) {
	der, err := os.ReadFile(keyFile)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	priv, ok := k.(*rsa.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("the signing key is not a PKCS #8 RSA key")
	}
	return &issuerStub{iss: iss, client: client, subjectFile: subjectFile, priv: priv, kid: jwtx.KID(&priv.PublicKey), now: time.Now,
		grants: map[string]*grant{}}, nil
}

// s256 is a PKCE verifier's challenge of method S256.
func s256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// token is POST /token: one redemption of a code, or invalid_grant (400) —
// invalid_client (401) for a client that does not authenticate as the
// stand-in was started.
func (s *issuerStub) token(w http.ResponseWriter, r *http.Request) {
	refuse := func(status int, code string) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]string{"error": code})
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method_not_allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "authorization_code" {
		refuse(http.StatusBadRequest, "invalid_request")
		return
	}
	f := r.PostForm
	id, secret, basic := r.BasicAuth()
	switch {
	case s.secret != "" && (!basic || id != url.QueryEscape(s.client) || subtle.ConstantTimeCompare([]byte(secret), []byte(url.QueryEscape(s.secret))) != 1 || f.Has("client_secret")),
		s.secret == "" && (basic || f.Get("client_id") != s.client):
		refuse(http.StatusUnauthorized, "invalid_client")
		return
	}
	clock := s.now()
	s.mu.Lock()
	g := s.grants[f.Get("code")]
	ok := g != nil && !g.used && clock.Sub(g.at) <= codeSecs*time.Second && f.Get("redirect_uri") == g.redirect &&
		s256(f.Get("code_verifier")) == g.challenge
	if g != nil {
		g.used = true // presented: never again, whatever came with it
	}
	s.mu.Unlock()
	if !ok {
		refuse(http.StatusBadRequest, "invalid_grant")
		return
	}
	claims := map[string]any{"iat": clock.Unix(), "exp": clock.Unix() + idTokenSecs}
	for k, v := range g.claims {
		claims[k] = v
	}
	tok, err := jwtx.Sign(s.priv, s.kid, claims)
	if err != nil {
		refuse(http.StatusInternalServerError, "server_error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(map[string]any{"access_token": "opaque", "token_type": "Bearer", "expires_in": idTokenSecs, "id_token": tok})
}

// grant keeps an authorization and returns its code.
func (s *issuerStub) grant(g *grant) string {
	b := make([]byte, 24)
	rand.Read(b)
	code := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, o := range s.grants {
		if g.at.Sub(o.at) > codeSecs*time.Second || len(s.grants) >= maxGrants {
			delete(s.grants, k)
		}
	}
	s.grants[code] = g
	return code
}

func (s *issuerStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/token" {
		s.token(w, r)
		return
	}
	if r.URL.Path != "/authorize" {
		http.Error(w, "not_found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method_not_allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	to, err := url.Parse(q.Get("redirect_uri"))
	implicit := q.Get("response_type") == "id_token" && q.Get("response_mode") == "form_post" && !q.Has("code_challenge")
	code := q.Get("response_type") == "code" && q.Get("response_mode") == "query" && q.Get("code_challenge_method") == "S256" &&
		len(q.Get("code_challenge")) == 43 && to != nil && to.RawQuery == ""
	if !implicit && !code || q.Get("client_id") != s.client ||
		q.Get("nonce") == "" || err != nil || to.Scheme != "https" || to.Host == "" {
		http.Error(w, "bad_request", http.StatusBadRequest)
		return
	}
	b, _ := os.ReadFile(s.subjectFile)
	lines := append(strings.Split(strings.TrimSpace(string(b)), "\n"), "", "")
	sub, name, email := lines[0], lines[1], lines[2]
	hinted := q.Get("login_hint") != ""
	if hinted {
		sub, name, email = q.Get("login_hint"), q.Get("stub_name"), q.Get("stub_email")
	}
	if sub == "" {
		http.Error(w, "no subject set", http.StatusConflict)
		return
	}
	clock := s.now()
	now := clock.Unix()
	hold := false
	if c, err := r.Cookie("hold"); err == nil && c.Value == "1" {
		hold = true
	}
	authTime, again := now, false
	if hinted {
		if v, err := strconv.ParseInt(q.Get("stub_auth_time"), 10, 64); err == nil {
			authTime = v
		}
	} else {
		s.mu.Lock()
		if fi, err := os.Stat(s.subjectFile); err == nil && !fi.ModTime().Equal(s.seen) {
			s.seen, s.authed = fi.ModTime(), fi.ModTime() // a new session, begun when the file says
		}
		maxAge, err := strconv.ParseInt(q.Get("max_age"), 10, 64)
		again = q.Get("prompt") == "login" || err == nil && clock.Sub(s.authed) > time.Duration(maxAge)*time.Second
		if again && !hold {
			s.authed = clock
		}
		authTime = s.authed.Unix()
		s.mu.Unlock()
	}
	claims := map[string]any{"iss": s.iss, "aud": s.client, "sub": sub, "nonce": q.Get("nonce")}
	if authTime != 0 {
		claims["auth_time"] = authTime
	}
	if name != "" {
		claims["name"] = name
	}
	if email != "" {
		claims["email"] = email
	}
	script := template.JS(relayScript)
	if hold || again {
		script = ""
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if code {
		c := s.grant(&grant{challenge: q.Get("code_challenge"), redirect: to.String(), claims: claims, at: clock})
		flowPages.ExecuteTemplate(w, "getform", map[string]any{"Title": "issuer", "Script": script, "Action": template.URL(to.String()),
			"Fields": map[string]string{"code": c, "state": q.Get("state"), "session_state": "stub"}})
		return
	}
	claims["iat"], claims["exp"] = now, now+idTokenSecs
	tok, err := jwtx.Sign(s.priv, s.kid, claims)
	if err != nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	flowPages.ExecuteTemplate(w, "form", map[string]any{"Title": "issuer", "Script": script, "Action": template.URL(to.String()),
		"Fields": map[string]string{"id_token": tok, "state": q.Get("state"), "session_state": "stub"}})
}
