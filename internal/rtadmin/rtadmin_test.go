package rtadmin

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

const ref = "abcdefghij0123456789"

var secret = []byte("api-secret-of-the-test")

// server answers with h and records each request (method, path, token, body).
type server struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []recorded
}

type recorded struct {
	method, path, auth string
	body               []byte
}

func serve(t *testing.T, h func(w http.ResponseWriter, r *http.Request)) (*server, *Client) {
	s := &server{}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.reqs = append(s.reqs, recorded{r.Method, r.URL.Path, r.Header.Get("Authorization"), b})
		s.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(s.srv.Close)
	addr := s.srv.Listener.Addr().String()
	return s, New(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}, secret)
}

func tenant() Tenant {
	return Tenant{Ref: ref, JWKS: json.RawMessage(`{"keys":[{"kty":"RSA","kid":"k1","n":"AQAB","e":"AQAB"}]}`),
		MaxSockets: 200, DBHost: netip.MustParseAddr("10.212.0.6"), DBPort: 28193, DBPassword: "login-password-xyz"}
}

func TestRtadmin_TokenCarriesExp(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	tok := token(secret, now)
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("token %q", tok)
	}
	enc := base64.RawURLEncoding
	h, _ := enc.DecodeString(parts[0])
	p, _ := enc.DecodeString(parts[1])
	if string(h) != `{"alg":"HS256","typ":"JWT"}` {
		t.Fatalf("header %s", h)
	}
	var claims map[string]any
	if err := json.Unmarshal(p, &claims); err != nil || len(claims) != 1 || claims["exp"] != float64(now.Unix()+60) {
		t.Fatalf("claims %s: want exp only, 60 s ahead", p)
	}
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(parts[0] + "." + parts[1]))
	if enc.EncodeToString(m.Sum(nil)) != parts[2] {
		t.Fatal("the signature does not verify on the secret")
	}
	// Each call carries a fresh one.
	s, c := serve(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	if err := c.Health(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := s.reqs[0].auth; !strings.HasPrefix(got, "Bearer ") || strings.Count(got, ".") != 2 {
		t.Fatalf("authorization %q", got)
	}
}

// TestPut_KeySetOnlyAndTheProxysAddress: the row names the key set and no
// shared secret, the wire proxy's address and the project's port, Realtime's
// login, and the fixed limits.
func TestPut_KeySetOnlyAndTheProxysAddress(t *testing.T) {
	s, c := serve(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	if err := c.Put(context.Background(), tenant()); err != nil {
		t.Fatal(err)
	}
	r := s.reqs[0]
	if r.method != "PUT" || r.path != "/api/tenants/"+ref {
		t.Fatalf("%s %s", r.method, r.path)
	}
	var doc struct {
		Tenant map[string]json.RawMessage `json:"tenant"`
	}
	if err := json.Unmarshal(r.body, &doc); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"jwt_secret", "postgres_cdc_default", "suspend"} {
		if _, ok := doc.Tenant[k]; ok {
			t.Errorf("the row carries %s", k)
		}
	}
	want := map[string]string{"external_id": `"` + ref + `"`, "max_concurrent_users": "200",
		"max_channels_per_client": "100", "max_payload_size_in_kb": "3000"}
	for k, v := range want {
		if string(doc.Tenant[k]) != v {
			t.Errorf("%s = %s, want %s", k, doc.Tenant[k], v)
		}
	}
	if !strings.Contains(string(doc.Tenant["jwt_jwks"]), `"kid":"k1"`) {
		t.Errorf("key set %s", doc.Tenant["jwt_jwks"])
	}
	ext := string(doc.Tenant["extensions"])
	for _, w := range []string{`"db_host":"10.212.0.6"`, `"db_port":"28193"`, `"db_user":"supapace_realtime"`, `"db_name":"postgres"`, `"type":"postgres_cdc_rls"`} {
		if !strings.Contains(ext, w) {
			t.Errorf("extensions %s lack %s", ext, w)
		}
	}
}

func TestPut_RefusesAMalformedTenant(t *testing.T) {
	s, c := serve(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	for name, edit := range map[string]func(*Tenant){
		"ref":      func(x *Tenant) { x.Ref = "../" + ref },
		"keys":     func(x *Tenant) { x.JWKS = json.RawMessage(`"secret"`) },
		"no key":   func(x *Tenant) { x.JWKS = json.RawMessage(`{"keys":[]}`) },
		"sockets":  func(x *Tenant) { x.MaxSockets = 0 },
		"host":     func(x *Tenant) { x.DBHost = netip.Addr{} },
		"port":     func(x *Tenant) { x.DBPort = 70000 },
		"password": func(x *Tenant) { x.DBPassword = "" },
	} {
		x := tenant()
		edit(&x)
		if err := c.Put(context.Background(), x); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(s.reqs) != 0 {
		t.Fatalf("%d requests sent for refused tenants", len(s.reqs))
	}
	// Control.
	if err := c.Put(context.Background(), tenant()); err != nil {
		t.Fatal(err)
	}
}

// TestCall_StatusesAndNothingQuoted: a 4xx is ErrRefused with its status, a
// 5xx ErrUnavailable; no error quotes the answer, the password or the secret.
func TestCall_StatusesAndNothingQuoted(t *testing.T) {
	code := 401
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		fmt.Fprint(w, "login-password-xyz api-secret-of-the-test hostile answer")
	})
	err := c.Put(context.Background(), tenant())
	if !errors.Is(err, ErrRefused) || Status(err) != 401 {
		t.Fatalf("401: %v", err)
	}
	code = 503
	err = c.Delete(context.Background(), ref)
	if !errors.Is(err, ErrUnavailable) || Status(err) != 503 {
		t.Fatalf("503: %v", err)
	}
	for _, e := range []error{err, c.Put(context.Background(), tenant())} {
		for _, w := range []string{"login-password-xyz", "api-secret", "hostile", "Bearer"} {
			if strings.Contains(e.Error(), w) {
				t.Fatalf("error %q quotes %q", e, w)
			}
		}
	}
	if s := tenant().String() + fmt.Sprintf("%v %+v %#v", tenant(), tenant(), tenant()); strings.Contains(s, "login-password") {
		t.Fatalf("a tenant prints its password: %s", s)
	}
}

func TestGet_RowAbsentAndPresent(t *testing.T) {
	answer := 404
	body := ""
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(answer); fmt.Fprint(w, body) })
	if _, ok, err := c.Get(context.Background(), ref); ok || err != nil {
		t.Fatalf("absent: %v %v", ok, err)
	}
	answer, body = 200, `{"data":{"external_id":"`+ref+`","max_concurrent_users":7,"max_channels_per_client":100}}`
	r, ok, err := c.Get(context.Background(), ref)
	if !ok || err != nil || r != (Registered{7, 100}) {
		t.Fatalf("present: %+v %v %v", r, ok, err)
	}
	// Another tenant's row, or no document, is not this one's.
	for _, b := range []string{`{"data":{"external_id":"zzzzzzzzzzzzzzzzzzzz"}}`, `not json`, `{}`} {
		body = b
		if _, ok, err := c.Get(context.Background(), ref); ok || !errors.Is(err, ErrUnavailable) {
			t.Fatalf("%s: %v %v", b, ok, err)
		}
	}
	// Delete of an absent row is nil.
	answer = 404
	if err := c.Delete(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
}

// TestCall_AnswerCapAndDeadline: an answer over the read cap is not taken; a
// silent server is left at the call's bound.
func TestCall_AnswerCapAndDeadline(t *testing.T) {
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte(`{"data":{"external_id":"` + ref + `","x":"` + strings.Repeat("a", maxAnswer) + `"}}`))
	})
	if _, ok, err := c.Get(context.Background(), ref); ok || err == nil {
		t.Fatalf("an answer over the cap was read: %v %v", ok, err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	silent := New(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	}, secret)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := silent.Health(ctx); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("silent server: %v", err)
	}
	if time.Since(start) > 4*time.Second {
		t.Fatalf("held %v past the caller's deadline", time.Since(start))
	}
	// Without a deadline of the caller's, the call's own bound ends it.
	start = time.Now()
	if err := silent.Health(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("silent server, no caller deadline: %v", err)
	}
	if d := time.Since(start); d < healthBound || d > healthBound+5*time.Second {
		t.Fatalf("held %v, the bound is %v", d, healthBound)
	}
}

// TestCall_AnswerCapIs64KiB: the cap is 64 KiB of answer, status line and
// headers included, whatever the body says of itself; control: an answer
// under it is read.
func TestCall_AnswerCapIs64KiB(t *testing.T) {
	if maxAnswer != 64<<10 {
		t.Fatalf("the cap is %d bytes", maxAnswer)
	}
	pad := 0
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data":{"external_id":"` + ref + `","max_concurrent_users":7,"x":"` + strings.Repeat("a", pad) + `"}}`))
	})
	pad = 60 << 10
	if got, ok, err := c.Get(context.Background(), ref); err != nil || !ok || got.MaxSockets != 7 {
		t.Fatalf("control: an answer under the cap: %+v %v %v", got, ok, err)
	}
	pad = 64 << 10
	if _, ok, err := c.Get(context.Background(), ref); ok || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("an answer over the cap: %v %v", ok, err)
	}
	// Headers without an end are cut at the same cap, within the call's bound.
	_, c = serve(t, func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 200 OK\r\n")
		for i := 0; i < 4<<10 && err == nil; i++ {
			_, err = brw.WriteString("X-Pad: " + strings.Repeat("h", 64) + "\r\n")
		}
		brw.Flush()
	})
	start := time.Now()
	if _, ok, err := c.Get(context.Background(), ref); ok || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("headers without an end: %v %v", ok, err)
	}
	if d := time.Since(start); d > readBound {
		t.Fatalf("headers without an end held the call %v", d)
	}
}

// TestCall_NoRedirectIsFollowedAndNoRefLeavesThePath: an answer that points
// elsewhere is a failure and no second request is made; a ref that is not
// one never reaches the path of a read or a deletion; without an API secret
// nothing is sent at all.
func TestCall_NoRedirectIsFollowedAndNoRefLeavesThePath(t *testing.T) {
	s, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://"+r.Host+"/api/tenants/"+ref+"x")
		w.WriteHeader(http.StatusTemporaryRedirect)
	})
	if err := c.Put(context.Background(), tenant()); !errors.Is(err, ErrUnavailable) || Status(err) != http.StatusTemporaryRedirect {
		t.Fatalf("a redirect: %v", err)
	}
	if len(s.reqs) != 1 {
		t.Fatalf("%d requests after a redirect", len(s.reqs))
	}
	for _, bad := range []string{"", "x/../" + ref, ref + "?a=1", ref + "/reload", strings.ToUpper(ref), ref[:19]} {
		if _, _, err := c.Get(context.Background(), bad); err == nil {
			t.Errorf("Get(%q) was sent", bad)
		}
		if err := c.Delete(context.Background(), bad); err == nil {
			t.Errorf("Delete(%q) was sent", bad)
		}
	}
	if len(s.reqs) != 1 {
		t.Fatalf("a malformed ref reached Realtime: %+v", s.reqs[1:])
	}
	for _, empty := range [][]byte{nil, {}} {
		none := New(c.dial, empty)
		if err := none.Health(context.Background()); err == nil || errors.Is(err, ErrUnavailable) {
			t.Fatalf("a call without an API secret: %v", err)
		}
	}
	if len(s.reqs) != 1 {
		t.Fatal("a call without an API secret was sent")
	}
}

// TestPut_PlainSessionAndNoOtherKeySet: the row asks for no TLS toward the
// wire proxy (it speaks none), and a key set that is not an object with a
// key is refused whatever its JSON kind.
func TestPut_PlainSessionAndNoOtherKeySet(t *testing.T) {
	b, err := tenant().Body()
	if err != nil || !strings.Contains(string(b), `"ssl_enforced":false`) {
		t.Fatalf("body %s, %v", b, err)
	}
	for _, ks := range []string{`null`, `[]`, `[{"keys":[{}]}]`, `"keys"`, `{"keys":null}`, ` `, `{"keys":[{}]} x`} {
		x := tenant()
		x.JWKS = json.RawMessage(ks)
		if _, err := x.Body(); err == nil {
			t.Errorf("the key set %s was taken", ks)
		}
	}
}

// TestPutKeys_TheKeySetAloneAndNothingElse: the body carries the key set and
// no other member (no limit, no database setting, no password); a ref that is
// not one or a key set without a key is not sent; an error answer (a ref
// without a row) is the caller's error.
func TestPutKeys_TheKeySetAloneAndNothingElse(t *testing.T) {
	code := 200
	s, c := serve(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) })
	ks := json.RawMessage(`{"keys":[{"kty":"RSA","kid":"k2","n":"AQAB","e":"AQAB"}]}`)
	if err := c.PutKeys(context.Background(), ref, ks); err != nil {
		t.Fatal(err)
	}
	r := s.reqs[0]
	if r.method != "PUT" || r.path != "/api/tenants/"+ref || !strings.HasPrefix(r.auth, "Bearer ") {
		t.Fatalf("%s %s %q", r.method, r.path, r.auth)
	}
	var doc map[string]map[string]json.RawMessage
	if err := json.Unmarshal(r.body, &doc); err != nil || len(doc) != 1 || len(doc["tenant"]) != 1 ||
		!strings.Contains(string(doc["tenant"]["jwt_jwks"]), `"kid":"k2"`) {
		t.Fatalf("body %s: %v", r.body, err)
	}
	for _, bad := range []string{"", ref + "/x", ref + "?a", strings.ToUpper(ref)} {
		if err := c.PutKeys(context.Background(), bad, ks); err == nil {
			t.Errorf("PutKeys(%q) was sent", bad)
		}
	}
	for _, bad := range []string{`null`, `{}`, `{"keys":[]}`, `[]`, ``} {
		if err := c.PutKeys(context.Background(), ref, json.RawMessage(bad)); err == nil {
			t.Errorf("the key set %q was sent", bad)
		}
	}
	if len(s.reqs) != 1 {
		t.Fatalf("%d requests", len(s.reqs))
	}
	code = 500
	if err := c.PutKeys(context.Background(), ref, ks); !errors.Is(err, ErrUnavailable) || Status(err) != 500 {
		t.Fatalf("an error answer: %v", err)
	}
}

// TestReload_PostsTheTenantsReload: POST /api/tenants/<ref>/reload with no
// body; an absent row is nil, a refusal is an error; a bad ref is not sent.
func TestReload_PostsTheTenantsReload(t *testing.T) {
	answer := 204
	var got []string
	_, c := serve(t, func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path+" "+r.Header.Get("Content-Type"))
		w.WriteHeader(answer)
	})
	if err := c.Reload(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	answer = 404
	if err := c.Reload(context.Background(), ref); err != nil {
		t.Fatalf("absent row: %v", err)
	}
	answer = 403
	if err := c.Reload(context.Background(), ref); Status(err) != 403 {
		t.Fatalf("refused: %v", err)
	}
	if err := c.Reload(context.Background(), "../x"); err == nil {
		t.Fatal("a bad ref was sent")
	}
	want := "POST /api/tenants/" + ref + "/reload "
	if len(got) != 3 || got[0] != want || got[2] != want {
		t.Fatalf("requests %q", got)
	}
}
