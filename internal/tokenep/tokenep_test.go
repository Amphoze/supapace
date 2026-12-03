package tokenep

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testCode     = "c0de-ABC.123"
	testVerifier = "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv" // 43
	testSecret   = "s3cr3t/with+signs"
	testToken    = "aGVhZGVy.cGF5bG9hZA.c2ln"
)

// endpoint is a TLS stand-in for a token endpoint; calls counts its requests.
type endpoint struct {
	*httptest.Server
	calls atomic.Int32
	last  atomic.Pointer[http.Request]
	form  atomic.Pointer[url.Values]
}

func serve(t *testing.T, h http.HandlerFunc) *endpoint {
	t.Helper()
	e := &endpoint{}
	e.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.calls.Add(1)
		r.ParseForm()
		e.last.Store(r)
		e.form.Store(&r.PostForm)
		h(w, r)
	}))
	t.Cleanup(e.Close)
	return e
}

func (e *endpoint) ca() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.Certificate().Raw}))
}

func (e *endpoint) req() Request {
	return Request{URL: e.URL + "/token", ClientID: "dash", RedirectURI: "https://sign-in.studio.example.test/-/auth/callback",
		Code: testCode, Verifier: testVerifier, CAPEM: e.ca()}
}

func jsonAnswer(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json;charset=UTF-8")
		w.Write([]byte(body))
	}
}

// leaks fails when err carries anything of the request or of the answer.
func leaks(t *testing.T, name string, err error, more ...string) {
	t.Helper()
	if err == nil {
		return
	}
	for _, s := range append([]string{testCode, testVerifier, testSecret, "127.0.0.1", "/token"}, more...) {
		if strings.Contains(err.Error(), s) {
			t.Errorf("%s: the error carries %q: %v", name, s, err)
		}
	}
}

// The control: a public client sends the grant, the code, the verifier, the
// redirect address and its client id in the form, no Authorization, and gets
// the answer's ID token. With a secret the client id and the secret travel
// as HTTP Basic, each form-encoded, and the form names no client.
func TestExchange_PublicAndConfidential(t *testing.T) {
	e := serve(t, jsonAnswer(`{"access_token":"a","token_type":"Bearer","id_token":"`+testToken+`"}`))
	r := e.req()
	tok, err := Exchange(context.Background(), r)
	if err != nil || tok != testToken {
		t.Fatalf("public client: %q, %v", tok, err)
	}
	f, got := *e.form.Load(), e.last.Load()
	want := url.Values{"grant_type": {"authorization_code"}, "code": {testCode}, "code_verifier": {testVerifier},
		"redirect_uri": {r.RedirectURI}, "client_id": {"dash"}}
	if f.Encode() != want.Encode() || got.Header.Get("Authorization") != "" || got.Method != http.MethodPost ||
		got.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Errorf("public client sent %v, Authorization %q", f, got.Header.Get("Authorization"))
	}

	r.ClientSecret = testSecret
	if tok, err = Exchange(context.Background(), r); err != nil || tok != testToken {
		t.Fatalf("confidential client: %q, %v", tok, err)
	}
	f, got = *e.form.Load(), e.last.Load()
	id, secret, ok := got.BasicAuth()
	if !ok || id != "dash" || secret != url.QueryEscape(testSecret) || f.Has("client_id") || f.Has("client_secret") {
		t.Errorf("confidential client: basic %q %q %v, form %v", id, secret, ok, f)
	}
}

// Every answer that is not a 200 of JSON holding an ID token of the token
// alphabet is a refusal or no answer, never a token; one request is made,
// and no error carries a byte of the request or of the answer.
func TestExchange_AnswersThatGiveNoToken(t *testing.T) {
	big := strings.Repeat("a", maxIDToken)
	for _, c := range []struct {
		name string
		h    http.HandlerFunc
		want error
	}{
		{"invalid_grant", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			w.Write([]byte(`{"error":"invalid_grant","error_description":"MARKER-pkce"}`))
		}, ErrRefused},
		{"unauthorized client", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "MARKER", 401) }, ErrRefused},
		{"server error", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "MARKER", 500) }, ErrUnavailable},
		{"no id_token", jsonAnswer(`{"access_token":"MARKER"}`), ErrRefused},
		{"null id_token", jsonAnswer(`{"id_token":null}`), ErrRefused},
		{"empty id_token", jsonAnswer(`{"id_token":""}`), ErrRefused},
		{"id_token of another type", jsonAnswer(`{"id_token":["MARKER"]}`), ErrUnavailable},
		{"id_token outside the alphabet", jsonAnswer(`{"id_token":"a.b.c MARKER"}`), ErrRefused},
		{"id_token of two parts", jsonAnswer(`{"id_token":"a.b"}`), ErrRefused},
		{"id_token over 8 KiB", jsonAnswer(`{"id_token":"` + big + `.b.c"}`), ErrRefused},
		{"not JSON", jsonAnswer(`MARKER`), ErrUnavailable},
		{"not application/json", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte(`{"id_token":"` + testToken + `"}`))
		}, ErrUnavailable},
		{"over 64 KiB", jsonAnswer(`{"id_token":"` + testToken + `","pad":"` + strings.Repeat("MARKER", maxBody/6+1) + `"}`), ErrUnavailable},
	} {
		e := serve(t, c.h)
		tok, err := Exchange(context.Background(), e.req())
		if tok != "" || !errors.Is(err, c.want) {
			t.Errorf("%s: %q, %v; want %v", c.name, tok, err, c.want)
		}
		if n := e.calls.Load(); n != 1 {
			t.Errorf("%s: %d requests, want exactly one (no retry)", c.name, n)
		}
		leaks(t, c.name, err, "MARKER", "invalid_grant")
	}
}

// A redirect is not followed: the endpoint it names, which would give a
// token, is never asked.
func TestExchange_RedirectNotFollowed(t *testing.T) {
	other := serve(t, jsonAnswer(`{"id_token":"`+testToken+`"}`))
	for _, status := range []int{301, 302, 303, 307, 308} {
		e := serve(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+"/token", status) })
		r := e.req()
		r.CAPEM += other.ca()
		if tok, err := Exchange(context.Background(), r); tok != "" || !errors.Is(err, ErrUnavailable) {
			t.Errorf("%d: %q, %v", status, tok, err)
		}
	}
	if n := other.calls.Load(); n != 0 {
		t.Errorf("the redirect's target was asked %d times", n)
	}
}

// Only https, with a host, without user information or fragment: anything
// else is refused before a connection is made.
func TestExchange_OnlyHTTPS(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("a plain-http endpoint was asked")
	}))
	defer plain.Close()
	e := serve(t, func(http.ResponseWriter, *http.Request) { t.Error("the endpoint was asked") })
	host := strings.TrimPrefix(e.URL, "https://")
	for _, u := range []string{plain.URL + "/token", "", "/token", "https://", "https://user:pw@" + host + "/token",
		e.URL + "/token#frag", "ftp://" + host + "/token", "https:" + host} {
		r := e.req()
		r.URL = u
		if tok, err := Exchange(context.Background(), r); tok != "" || !errors.Is(err, ErrUnavailable) {
			t.Errorf("%q: %q, %v", u, tok, err)
		}
	}
}

// A code or a verifier outside its form is never sent.
func TestExchange_CodeAndVerifierForms(t *testing.T) {
	e := serve(t, func(http.ResponseWriter, *http.Request) { t.Error("the endpoint was asked") })
	for _, c := range []struct{ code, verifier string }{
		{"", testVerifier}, {"a b", testVerifier}, {"a\nb", testVerifier}, {strings.Repeat("a", 4097), testVerifier},
		{testCode, ""}, {testCode, testVerifier[1:]}, {testCode, strings.Repeat("v", 129)}, {testCode, testVerifier[1:] + "+"},
	} {
		r := e.req()
		r.Code, r.Verifier = c.code, c.verifier
		if tok, err := Exchange(context.Background(), r); tok != "" || !errors.Is(err, ErrRefused) {
			t.Errorf("%q %q: %q, %v", c.code, c.verifier, tok, err)
		}
	}
}

// An endpoint that does not answer, or that stalls inside its body, costs at
// most the bound; a context that ends first ends the call.
func TestExchange_SlowEndpointBounded(t *testing.T) {
	old := timeout
	timeout = 300 * time.Millisecond
	defer func() { timeout = old }()
	release := make(chan struct{})
	defer close(release)
	for name, h := range map[string]http.HandlerFunc{
		"no answer": func(http.ResponseWriter, *http.Request) { <-release },
		"a stalled body": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"id_token":"`))
			w.(http.Flusher).Flush()
			<-release
		},
	} {
		e := serve(t, h)
		start := time.Now()
		tok, err := Exchange(context.Background(), e.req())
		if d := time.Since(start); tok != "" || !errors.Is(err, ErrUnavailable) || d > 3*time.Second {
			t.Errorf("%s: %q, %v after %v", name, tok, err, d)
		}
		e.CloseClientConnections()
	}
	e := serve(t, func(http.ResponseWriter, *http.Request) { <-release })
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if tok, err := Exchange(ctx, e.req()); tok != "" || !errors.Is(err, ErrUnavailable) {
		t.Errorf("cancelled: %q, %v", tok, err)
	}
	e.CloseClientConnections()
}

// The endpoint's certificate must chain to the authority given, or to the
// system's when none is: a self-signed endpoint is trusted in neither case
// but its own. An authority file without a certificate trusts nothing.
func TestExchange_CertificateMustBeTrusted(t *testing.T) {
	e := serve(t, jsonAnswer(`{"id_token":"`+testToken+`"}`))
	// Another authority: httptest's servers all show one certificate.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "another"}, IsCA: true, BasicConstraintsValid: true,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	another := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	for name, ca := range map[string]string{"the system's authorities": "", "another authority": another, "no certificate": "not PEM"} {
		r := e.req()
		r.CAPEM = ca
		if tok, err := Exchange(context.Background(), r); tok != "" || !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %q, %v", name, tok, err)
		}
	}
	if tok, err := Exchange(context.Background(), e.req()); err != nil || tok != testToken {
		t.Errorf("control, its own authority: %q, %v", tok, err)
	}
}
