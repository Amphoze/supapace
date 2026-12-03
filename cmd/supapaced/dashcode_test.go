package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/tokenep"
	"github.com/Amphoze/supapace/internal/wakesock"
)

const (
	codeT     = "the-code.123"
	verifierT = "vvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvvv"
	secretT   = "client-s3cret-value"
	tokenT    = "aGVhZGVy.cGF5bG9hZA.c2ln"
)

// fakeIssuerRow is the stored registration.
type fakeIssuerRow struct {
	mu  sync.Mutex
	row store.DashboardIssuer
	err error
}

func (f *fakeIssuerRow) GetDashboardIssuer(context.Context) (store.DashboardIssuer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.row, f.err
}

// tokenEndpoint is a TLS stand-in that records what it was sent.
type tokenEndpoint struct {
	*httptest.Server
	calls atomic.Int32
	mu    sync.Mutex
	form  url.Values
	basic string
	h     http.HandlerFunc
}

func newTokenEndpoint(t *testing.T) *tokenEndpoint {
	e := &tokenEndpoint{}
	e.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.calls.Add(1)
		r.ParseForm()
		e.mu.Lock()
		e.form, e.basic = r.PostForm, r.Header.Get("Authorization")
		h := e.h
		e.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"id_token":"` + tokenT + `"}`))
	}))
	t.Cleanup(e.Close)
	return e
}

func (e *tokenEndpoint) row() store.DashboardIssuer {
	return store.DashboardIssuer{Issuer: "https://issuer.example.test", ClientID: "dash", Flow: store.FlowCode, TokenURL: e.URL + "/token",
		TokenCA: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.Certificate().Raw}))}
}

func logTo(t *testing.T) *bytes.Buffer {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

// The whole of the daemon's side, from the wake socket to the token
// endpoint: the gateway's request names a code and a verifier; the endpoint,
// the client and the redirect address are the registration's and the
// node's. A public client sends its id in the form; with a stored secret
// the pair travels as HTTP Basic and the secret is in no log line.
func TestCodeExchange_ThroughTheWakeSocket(t *testing.T) {
	logs := logTo(t)
	ep := newTokenEndpoint(t)
	var kek secrets.KEK
	kek[0] = 7
	src := &fakeIssuerRow{row: ep.row()}
	x := newCodeExchange(src, kek, "studio.example.test")
	path := filepath.Join(t.TempDir(), wakesock.SocketName)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- wakesock.Serve(ctx, path, os.Getuid(), &fnWaker{waker: &waker{d: &daemon{be: &backend{code: x}}}})
	}()
	defer func() { cancel(); <-done }()
	c := wakesock.NewClient(path)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil || time.Now().After(deadline) {
			break
		}
	}
	tok, err := c.Exchange(context.Background(), codeT, verifierT)
	if err != nil || tok != tokenT {
		t.Fatalf("public client: %q, %v", tok, err)
	}
	want := url.Values{"grant_type": {"authorization_code"}, "code": {codeT}, "code_verifier": {verifierT}, "client_id": {"dash"},
		"redirect_uri": {"https://sign-in.studio.example.test/-/auth/callback"}}
	if want.Get("redirect_uri") != dashcfg.CallbackURL("studio.example.test") {
		t.Fatalf("the redirect address is no longer %s", want.Get("redirect_uri"))
	}
	if ep.form.Encode() != want.Encode() || ep.basic != "" {
		t.Errorf("the endpoint was sent %v, Authorization %q", ep.form, ep.basic)
	}

	sealed, err := secrets.SealNode(kek, adminapi.ClientSecretName, []byte(secretT))
	if err != nil {
		t.Fatal(err)
	}
	src.mu.Lock()
	src.row.ClientSecret = sealed
	src.mu.Unlock()
	if tok, err = c.Exchange(context.Background(), codeT, verifierT); err != nil || tok != tokenT {
		t.Fatalf("confidential client: %q, %v", tok, err)
	}
	r, _ := http.NewRequest("POST", "/", nil)
	r.Header.Set("Authorization", ep.basic)
	if id, pw, ok := r.BasicAuth(); !ok || id != "dash" || pw != secretT || ep.form.Has("client_id") || ep.form.Has("client_secret") {
		t.Errorf("confidential client: basic %v, form %v", ok, ep.form)
	}

	// The endpoint refuses, then fails: the gateway learns which, and no more.
	ep.mu.Lock()
	ep.h = func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"invalid_grant","error_description":"MARKER"}`, 400)
	}
	ep.mu.Unlock()
	if tok, err = c.Exchange(context.Background(), codeT, verifierT); tok != "" || !errors.Is(err, wakesock.ErrRefused) {
		t.Errorf("refused: %q, %v", tok, err)
	}
	ep.mu.Lock()
	ep.h = func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "MARKER", 500) }
	ep.mu.Unlock()
	if tok, err = c.Exchange(context.Background(), codeT, verifierT); tok != "" || !errors.Is(err, wakesock.ErrUnavailable) {
		t.Errorf("failed: %q, %v", tok, err)
	}
	for _, s := range []string{secretT, codeT, verifierT, "MARKER", "invalid_grant", tokenT, string(sealed)} {
		if strings.Contains(logs.String(), s) {
			t.Errorf("the log carries %q: %s", s, logs)
		}
	}
	if !strings.Contains(logs.String(), "HTTP 400") || !strings.Contains(logs.String(), "HTTP 500") {
		t.Errorf("the reasons are not logged: %s", logs)
	}
}

// Nothing is asked of any endpoint without a stored registration of the code
// flow, or with a secret this node's key does not open.
func TestCodeExchange_NothingToAsk(t *testing.T) {
	logTo(t)
	ep := newTokenEndpoint(t)
	var kek, other secrets.KEK
	other[0] = 1
	sealedElsewhere, err := secrets.SealNode(other, adminapi.ClientSecretName, []byte(secretT))
	if err != nil {
		t.Fatal(err)
	}
	implicit, withSecret := ep.row(), ep.row()
	implicit.Flow = store.FlowImplicit
	withSecret.ClientSecret = sealedElsewhere
	for name, src := range map[string]*fakeIssuerRow{
		"no issuer":                       {err: store.ErrNotFound},
		"the store does not answer":       {row: ep.row(), err: errors.New("down")},
		"an implicit registration":        {row: implicit},
		"a secret sealed by another node": {row: withSecret},
	} {
		tok, err := newCodeExchange(src, kek, "studio.example.test").Exchange(context.Background(), codeT, verifierT)
		if tok != "" || !errors.Is(err, wakesock.ErrUnavailable) {
			t.Errorf("%s: %q, %v", name, tok, err)
		}
	}
	if n := ep.calls.Load(); n != 0 {
		t.Errorf("the endpoint was asked %d times", n)
	}
	// A daemon without the exchange (no studio domain, or not wired yet).
	for _, w := range []*fnWaker{{waker: &waker{}}, {waker: &waker{d: &daemon{}}}, {waker: &waker{d: &daemon{be: &backend{}}}}} {
		if tok, err := w.Exchange(context.Background(), codeT, verifierT); tok != "" || !errors.Is(err, wakesock.ErrUnavailable) {
			t.Errorf("no exchange: %q, %v", tok, err)
		}
	}
}

// At most codeSlots exchanges are in flight: one more is answered at once,
// without a call; and a reason is logged once a minute however often it occurs.
func TestCodeExchange_SlotsAndLogRate(t *testing.T) {
	logs := logTo(t)
	release, entered := make(chan struct{}), make(chan struct{}, codeSlots)
	var calls atomic.Int32
	x := newCodeExchange(&fakeIssuerRow{row: store.DashboardIssuer{Flow: store.FlowCode, TokenURL: "https://issuer.example.test/token"}}, secrets.KEK{}, "studio.example.test")
	x.call = func(context.Context, tokenep.Request) (string, error) {
		calls.Add(1)
		entered <- struct{}{}
		<-release
		return "", tokenep.ErrUnavailable
	}
	var wg sync.WaitGroup
	for i := 0; i < codeSlots; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); x.Exchange(context.Background(), codeT, verifierT) }()
	}
	for i := 0; i < codeSlots; i++ {
		<-entered
	}
	if tok, err := x.Exchange(context.Background(), codeT, verifierT); tok != "" || !errors.Is(err, wakesock.ErrUnavailable) || calls.Load() != codeSlots {
		t.Errorf("one more than the slots: %q, %v, %d calls", tok, err, calls.Load())
	}
	close(release)
	wg.Wait()
	if n := strings.Count(logs.String(), "a code was not redeemed"); n != 1 {
		t.Errorf("%d log lines for one reason in one minute: %s", n, logs)
	}
}
