package gateway

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/tokenep"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// socketHandler is the daemon's half of the wake socket for this test: its
// code request goes to a token endpoint over TLS, as the daemon's does.
type socketHandler struct{ req tokenep.Request }

func (socketHandler) Wake(context.Context, string) error { return nil }
func (socketHandler) Idle(context.Context, []string)     {}
func (h socketHandler) Exchange(ctx context.Context, code, verifier string) (string, error) {
	r := h.req
	r.Code, r.Verifier = code, verifier
	tok, err := tokenep.Exchange(ctx, r)
	if err != nil {
		return "", wakesock.ErrRefused
	}
	return tok, nil
}

// One sign-in over every hop but the browser: the gateway's handler, the
// wake socket's client and listener, the token endpoint's client and a token
// endpoint behind TLS that redeems a code once, for the verifier whose S256
// the authorization carried. The gateway's verifier is that verifier; a
// second use of the code at the endpoint itself is refused there.
func TestCode_SignIn_ThroughTheSocketAndTheTokenEndpoint(t *testing.T) {
	e := newCodeEnv(t)
	var n atomic.Int32
	ep := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		r.ParseForm()
		f := r.PostForm
		if r.Method != http.MethodPost || r.URL.Path != "/token" || f.Get("grant_type") != "authorization_code" ||
			f.Get("client_id") != clientID || f.Get("redirect_uri") != signInO+"/-/auth/callback" {
			http.Error(w, `{"error":"invalid_request"}`, 400)
			return
		}
		tok, err := e.iss.Exchange(r.Context(), f.Get("code"), f.Get("code_verifier"))
		if err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"access_token": "opaque", "token_type": "Bearer", "expires_in": 300, "id_token": tok})
	}))
	defer ep.Close()
	path := filepath.Join(t.TempDir(), wakesock.SocketName)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- wakesock.Serve(ctx, path, os.Getuid(), socketHandler{tokenep.Request{URL: ep.URL + "/token", ClientID: clientID,
			RedirectURI: signInO + "/-/auth/callback", CAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ep.Certificate().Raw}))}})
	}()
	defer func() { cancel(); <-done }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if fi, err := os.Stat(path); err == nil && fi.Mode().Perm() == 0o660 || time.Now().After(deadline) {
			break
		}
	}
	e.d.SetCodeExchange(wakesock.NewClient(path))

	at := e.login(t, dhostA, "?return=%2Fp")
	code := e.iss.authorize(at.loc, subOwnerA)
	_, fields := relayOf(t, e.callback(t, "code="+code+"&state="+at.state))
	_, next := e.signedIn(t, "over the socket", e.codePost(t, dhostA, fields.Get("code"), fields.Get("state"), at.cookie), at, refA, subOwnerA)
	if next != "/p" || n.Load() != 1 {
		t.Errorf("next %q after %d posts to the token endpoint", next, n.Load())
	}
	// The stolen code under the thief's own attempt: the endpoint is asked
	// nothing (the gateway has sent this code), and a fresh code of the
	// victim's under the thief's attempt is refused by the endpoint's PKCE check.
	thief := e.login(t, dhostA, "")
	if w := e.codePost(t, dhostA, code, thief.state, thief.cookie); w.Code != 401 || sessionSet(w) || n.Load() != 1 {
		t.Errorf("a used code: %d, %d posts", w.Code, n.Load())
	}
	victim := e.login(t, dhostA, "")
	if w := e.codePost(t, dhostA, e.iss.authorize(victim.loc, subOwnerA), thief.state, thief.cookie); w.Code != 401 || sessionSet(w) || n.Load() != 2 {
		t.Errorf("another attempt's code: %d, %d posts", w.Code, n.Load())
	}
	// Without the daemon — its socket gone — the answer is the fixed 503.
	cancel()
	<-done
	done <- nil
	os.Remove(path)
	at = e.login(t, dhostA, "")
	if w := e.codePost(t, dhostA, e.iss.authorize(at.loc, subOwnerA), at.state, at.cookie); w.Code != 503 || sessionSet(w) {
		t.Errorf("no socket: %d", w.Code)
	}
}
