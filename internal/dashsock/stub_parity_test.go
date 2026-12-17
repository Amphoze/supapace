package dashsock

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// stubBinary builds the stand-in socket into a directory the test removes.
func stubBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "sp-dashstub")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "go", "build", "-o", bin, "github.com/Amphoze/supapace/cmd/sp-dashstub").CombinedOutput(); err != nil {
		t.Fatalf("building the stand-in socket: %v %s", err, out)
	}
	return bin
}

type stubSock struct {
	priv ed25519.PrivateKey
	cl   *http.Client
}

// startStub serves the stand-in on a fresh socket: refA with owner-1, dev-1
// and ro-1, and refusal as its db_password.
func startStub(t *testing.T, bin, refusal string) *stubSock {
	t.Helper()
	return startStubWith(t, bin, map[string]any{"db_password": refusal})
}

// startStubWith is startStub with extra members of refA's entry.
func startStubWith(t *testing.T, bin string, extra map[string]any) *stubSock {
	t.Helper()
	privFile, pubFile, err := dashtok.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	priv, err := dashtok.ParsePrivate(privFile)
	if err != nil {
		t.Fatal(err)
	}
	dir := shortDir(t)
	sock := filepath.Join(dir, "s.sock")
	if err := os.WriteFile(filepath.Join(dir, "pub"), pubFile, 0o600); err != nil {
		t.Fatal(err)
	}
	entry := map[string]any{
		"members": []map[string]string{
			{"iss": iss, "sub": "owner-1", "role": "owner"}, {"iss": iss, "sub": "dev-1", "role": "developer"},
			{"iss": iss, "sub": "ro-1", "role": "read_only"}},
		"resolve": map[string]any{"ref": refA}, "keys": map[string]any{"anon_key": "a", "service_role_key": "s"},
	}
	for k, v := range extra {
		entry[k] = v
	}
	table, _ := json.Marshal(map[string]any{refA: entry})
	if err := os.WriteFile(filepath.Join(dir, "table.json"), table, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "socket", "--listen", sock, "--public", filepath.Join(dir, "pub"),
		"--node", node, "--table", filepath.Join(dir, "table.json"))
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); cmd.Wait() })
	for i := 0; ; i++ {
		if c, err := net.Dial("unix", sock); err == nil {
			c.Close()
			break
		}
		if i == 500 {
			t.Fatal("the stand-in socket never listened")
		}
		time.Sleep(10 * time.Millisecond)
	}
	s := &stubSock{priv: priv, cl: &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}}
	t.Cleanup(s.cl.CloseIdleConnections)
	return s
}

func (s *stubSock) post(t *testing.T, path, tok, body string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "http://dash"+path, strings.NewReader(body))
	req.Header.Set(HeaderAssertion, tok)
	resp, err := s.cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func signNow(t *testing.T, priv ed25519.PrivateKey, sub, role, purpose string) string {
	t.Helper()
	now := time.Now().Unix()
	tok, err := dashtok.SignAssertion(priv, dashtok.Assertion{Node: node, Iss: iss, Sub: sub, Name: "N",
		Ref: refA, Role: role, Purpose: purpose, Iat: now, Exp: now + 30})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func outcome(st int, b []byte) string {
	var m map[string]any
	json.Unmarshal(b, &m)
	c, _ := m["code"].(string)
	return http.StatusText(st) + " " + c
}

// The stand-in and the daemon's socket answer every request of the database
// password route alike (status and code), with each of the node's states
// the stand-in can play, and release the service key alike.
func TestParity_StubAnswersAsTheDaemon(t *testing.T) {
	type req struct{ sub, role, purpose, body string }
	var reqs []req
	for _, m := range [][2]string{{"owner-1", "owner"}, {"dev-1", "developer"}, {"ro-1", "read_only"}, {"dev-1", "owner"}, {"nobody", "owner"}} {
		for _, p := range []string{"", "reveal", "token", "test", "dbpass"} {
			reqs = append(reqs, req{m[0], m[1], p, pwBody(goodPW)})
		}
	}
	for _, body := range []string{"", "null", "[]", `{}`, `{"password":1}`, pwBody(goodPW) + "x", pwBody("short"),
		pwBody(strings.Repeat("a", 11)), pwBody(strings.Repeat("a", 129)), pwBody("abcdef ghijklm"), pwBody("abcdéfghijklm"),
		`{"password":"` + goodPW + `","password":"` + goodPW + `"}`, `{"password":"` + strings.Repeat("a", 1012) + `"}`,
		`{"password":"` + strings.Repeat("a", 1010) + `"}`} {
		reqs = append(reqs, req{"owner-1", "owner", "dbpass", body})
	}
	bin := stubBinary(t)
	for _, state := range []string{"", "unavailable", "containment", "no_pooler", "busy", "unknown_outcome"} {
		t.Run("state "+state, func(t *testing.T) {
			stub := startStub(t, bin, state)
			d := newDBRig(t)
			switch state {
			case "unavailable":
				d.s.DBPassword = nil
			case "containment":
				d.contained = false
			case "no_pooler":
				d.s.PoolerLabel = ""
			case "busy":
				d.db.err = ErrBusy
			case "unknown_outcome":
				d.db.err = ErrUnknownOutcome
			}
			for _, r := range reqs {
				name := r.sub + " " + r.role + " " + r.purpose + " " + r.body
				if len(name) > 80 {
					name = name[:80]
				}
				st1, b1 := d.post(d.assertion(refA, r.sub, r.role, r.purpose), r.body)
				st2, b2 := stub.post(t, "/v1/db-password", signNow(t, stub.priv, r.sub, r.role, r.purpose), r.body)
				if o1, o2 := outcome(st1, b1), outcome(st2, b2); o1 != o2 {
					t.Errorf("%s: daemon %s (%s), stand-in %s (%s)", name, o1, b1, o2, b2)
				}
				if st1 != 202 && st2 != 202 && string(b1) != string(b2) {
					t.Errorf("%s: daemon %s, stand-in %s", name, b1, b2)
				}
				if r.body == pwBody(goodPW) {
					_, k1 := d.call("/v1/keys", d.assertion(refA, r.sub, r.role, r.purpose))
					_, k2 := stub.post(t, "/v1/keys", signNow(t, stub.priv, r.sub, r.role, r.purpose), "")
					if s1, s2 := strings.Contains(string(k1), "service_role_key"), strings.Contains(string(k2), "service_role_key"); s1 != s2 {
						t.Errorf("%s keys: daemon releases %v, stand-in %v", name, s1, s2)
					}
				}
				d.advance(time.Minute) // the rate limit refills
			}
		})
	}
}

// An MCP purpose on the database password route: the daemon answers it as an
// MCP call (404 no_mcp); the stand-in plays no MCP endpoint.
func TestParity_StubMCPPurposeOnDBPassword(t *testing.T) {
	stub := startStub(t, stubBinary(t), "")
	d := newDBRig(t)
	p := dashtok.MCPPurposePrefix + "0123456789abcdef"
	st1, b1 := d.post(d.assertion(refA, "owner-1", dashcfg.RoleOwner, p), pwBody(goodPW))
	st2, b2 := stub.post(t, "/v1/db-password", signNow(t, stub.priv, "owner-1", dashcfg.RoleOwner, p), pwBody(goodPW))
	if outcome(st1, b1) != outcome(st2, b2) {
		t.Fatalf("daemon %d %s, stand-in %d %s", st1, b1, st2, b2)
	}
}

func (s *stubSock) do(t *testing.T, method, path, tok, body string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, "http://dash"+path, strings.NewReader(body))
	req.Header.Set(HeaderAssertion, tok)
	resp, err := s.cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// The stand-in and the daemon's socket answer every request of the Auth
// settings alike (status and code, and the whole body of a refusal), with
// each state the stand-in can play: Auth off, and each refusal of the node
// or the store.
func TestParity_StubAuthConfig(t *testing.T) {
	type req struct{ method, sub, role, purpose, body string }
	var reqs []req
	ok := `{"SITE_URL":"https://x.example.test","SMTP_PASS":"","DISABLE_SIGNUP":true}`
	for _, m := range [][2]string{{"owner-1", "owner"}, {"dev-1", "developer"}, {"ro-1", "read_only"}, {"dev-1", "owner"}, {"nobody", "owner"}} {
		for _, p := range []string{"", "reveal", "token", "dbpass", "authcfg", dashtok.MCPPurposePrefix + "0123456789abcdef"} {
			reqs = append(reqs, req{"PATCH", m[0], m[1], p, ok}, req{"GET", m[0], m[1], p, ""})
		}
	}
	for _, body := range []string{"", "null", "[]", "{}", `{"SITE_URL":null}`, `{"JWT_EXP":1.5}`, `{"JWT_EXP":1,"JWT_EXP":1}`,
		ok + "x", `{"SMTP_PORT":25}`, `{"JWT_EXP":"1"}`, `{"bad name":1}`, `{"HOOK_X":"y"}`, `{"SMTP_PASS":"a\nb"}`,
		`{"EXTERNAL_AZURE_URL":"http://a.example.test"}`, `{"SMTP_SENDER_NAME":"` + strings.Repeat("x", MaxAuthConfigBody) + `"}`,
		`{"SMTP_HOST":"smtp.evil.example","SMTP_ADMIN_EMAIL":"a@evil.example"}`} {
		reqs = append(reqs, req{"PATCH", "owner-1", "owner", "authcfg", body})
	}
	reqs = append(reqs, req{"POST", "owner-1", "owner", "authcfg", ok}, req{"GET", "owner-1", "owner", "", "{}"})
	bin := stubBinary(t)
	for _, state := range []string{"", "off", "unavailable", "containment", "busy", "not_active", "unknown_outcome"} {
		t.Run("state "+state, func(t *testing.T) {
			extra := map[string]any{"resolve": map[string]any{"ref": refA, "services": map[string]bool{"auth": state != "off"}},
				"auth_secrets": []string{"EXTERNAL_GOOGLE_SECRET", "SMTP_PASS"}}
			if state != "" && state != "off" {
				extra["auth_refusal"] = state
			}
			stub := startStubWith(t, bin, extra)
			d := newAuthRig(t)
			switch state {
			case "off":
				d.ops.getErr, d.ops.setErr = ErrAuthOff, ErrAuthOff
			case "unavailable":
				d.s.AuthConfig = nil
			case "containment":
				d.contained = false
			case "busy":
				d.ops.setErr = ErrBusy
			case "not_active":
				d.ops.setErr = ErrNotActive
			case "unknown_outcome":
				d.ops.setErr = ErrUnknownOutcome
			}
			for _, r := range reqs {
				name := r.method + " " + r.sub + " " + r.role + " " + r.purpose + " " + r.body
				if len(name) > 80 {
					name = name[:80]
				}
				st1, b1 := d.authDo(r.method, d.assertion(refA, r.sub, r.role, r.purpose), r.body, int64(len(r.body)))
				st2, b2 := stub.do(t, r.method, "/v1/auth-config", signNow(t, stub.priv, r.sub, r.role, r.purpose), r.body)
				if o1, o2 := outcome(st1, b1), outcome(st2, b2); o1 != o2 {
					t.Errorf("%s: daemon %s (%s), stand-in %s (%s)", name, o1, b1, o2, b2)
				}
				if st1 >= 400 && string(b1) != string(b2) {
					t.Errorf("%s: daemon %s, stand-in %s", name, b1, b2)
				}
			}
		})
	}
}
