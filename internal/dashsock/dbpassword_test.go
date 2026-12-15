package dashsock

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
)

// A password of the rule that no log line or refusal may hold.
const goodPW = "Chosen-Pw!0123456-Chosen-Pw!0123456"

// fakeDBPassword records what reached the capability.
type fakeDBPassword struct {
	mu    sync.Mutex
	calls []string // ref iss sub password
	err   error
	id    int64
}

func (f *fakeDBPassword) SetDBPassword(_ context.Context, ref, iss, sub, pw string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, ref+" "+iss+" "+sub+" "+pw)
	if f.err != nil {
		return 0, f.err
	}
	f.id++
	return f.id, nil
}

type dbRig struct {
	*rig
	db        *fakeDBPassword
	contained bool
}

func newDBRig(t *testing.T) *dbRig {
	d := &dbRig{db: &fakeDBPassword{}, contained: true}
	d.rig = newRig(t, func(s *Server) {
		s.PoolerLabel = "pool"
		s.DBPassword = d.db
		s.Contained = func() bool { return d.contained }
	})
	return d
}

// post sends body to /v1/db-password with the assertion.
func (r *rig) post(tok, body string) (int, []byte) {
	r.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "http://dash/v1/db-password", strings.NewReader(body))
	req.Header.Set(HeaderAssertion, tok)
	resp, err := r.cl.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func pwBody(p string) string {
	b, _ := json.Marshal(map[string]string{"password": p})
	return string(b)
}

func wantWords(t *testing.T, name string, st int, b []byte, status int, code string) {
	t.Helper()
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil || st != status || m["code"] != code || m["error"] != code || m["message"] == "" || len(m) != 3 {
		t.Fatalf("%s: got %d %s, want %d %s with a message", name, st, b, status, code)
	}
}

// Role x purpose: only an owner under the dbpass purpose reaches the store;
// any other pair is refused 403 and nothing is written.
func TestDBPassword_RoleAndPurpose(t *testing.T) {
	d := newDBRig(t)
	for _, tc := range []struct{ sub, role string }{
		{"owner-1", dashcfg.RoleOwner}, {"dev-1", dashcfg.RoleDeveloper}, {"ro-1", dashcfg.RoleReadOnly},
	} {
		for _, purpose := range []string{"", "reveal", "token", "test", "dbpass"} {
			st, b := d.post(d.assertion(refA, tc.sub, tc.role, purpose), pwBody(goodPW))
			switch {
			case tc.role == dashcfg.RoleOwner && purpose == "dbpass":
				if st != 202 || string(b) != `{"operation_id":`+strconv.Itoa(int(d.db.id))+`}` {
					t.Fatalf("owner dbpass: %d %s", st, b)
				}
			case purpose != "dbpass":
				wantRefusal(t, st, b, 403, "not_allowed")
			default:
				wantRefusal(t, st, b, 403, "not_owner")
			}
		}
	}
	if len(d.db.calls) != 1 || d.db.calls[0] != refA+" "+iss+" owner-1 "+goodPW {
		t.Fatalf("calls %q", d.db.calls)
	}
	// A claimed owner the table holds as a developer: refused before the route.
	st, b := d.post(d.assertion(refA, "dev-1", dashcfg.RoleOwner, "dbpass"), pwBody(goodPW))
	wantRefusal(t, st, b, 403, "not_a_member")
	// The store's own read of the role (a change between the two reads).
	d.db.err = ErrNotMember
	st, b = d.post(d.assertion(refA, "owner-1", dashcfg.RoleOwner, "dbpass"), pwBody(goodPW))
	wantRefusal(t, st, b, 403, "not_a_member")
	// An MCP purpose never reaches it.
	st, b = d.post(d.assertion(refA, "owner-1", dashcfg.RoleOwner, "mcp:0123456789abcdef"), pwBody(goodPW))
	wantRefusal(t, st, b, 404, "no_mcp")
	if len(d.db.calls) != 2 {
		t.Fatalf("calls %d", len(d.db.calls))
	}
}

// The password rule, at its edges; nothing that breaks it reaches the store,
// and no refusal holds the password.
func TestDBPassword_Rule(t *testing.T) {
	d := newDBRig(t)
	tok := d.assertion(refA, "owner-1", dashcfg.RoleOwner, "dbpass")
	for _, tc := range []struct {
		name, pw string
		ok       bool
	}{
		{"11", "abcdefghijk", false},
		{"31", "abcdefgh" + strings.Repeat("a", 23), false},
		{"32", "abcdefgh" + strings.Repeat("a", 24), true},
		{"128", strings.Repeat("abcdefgh", 16), true},
		{"129", strings.Repeat("abcdefgh", 16) + "c", false},
		{"7 different", strings.Repeat("abcdefg", 5), false},
		{"8 different", strings.Repeat("abcdefgh", 4), true},
		{"one character", strings.Repeat("a", 64), false},
		{"7 different at 128", strings.Repeat("abcdefg", 18) + "ab", false},
		{"empty", "", false},
		{"a space", "abcdef ghijklm", false},
		{"a leading space", " abcdefghijklm", false},
		{"a tab", "abcdef\tghijklm", false},
		{"DEL", "abcdef\x7fghijklm", false},
		{"non-ASCII", "abcdéfghijklm", false},
		{"twelve bytes of non-ASCII", "éééééé", false},
		{"NUL", "abcdef\x00ghijklm", false},
		{"every allowed byte", func() string {
			var b strings.Builder
			for c := byte(0x21); c <= 0x7e; c++ {
				b.WriteByte(c)
			}
			return b.String()
		}(), true},
	} {
		n := len(d.db.calls)
		st, b := d.post(tok, pwBody(tc.pw))
		if tc.ok {
			if st != 202 || len(d.db.calls) != n+1 {
				t.Fatalf("%s: %d %s", tc.name, st, b)
			}
			continue
		}
		wantWords(t, tc.name, st, b, 400, "bad_password")
		if !strings.Contains(string(b), PasswordRule) || tc.pw != "" && strings.Contains(string(b), tc.pw) {
			t.Fatalf("%s: %s", tc.name, b)
		}
		if len(d.db.calls) != n {
			t.Fatalf("%s: reached the store", tc.name)
		}
	}
	// Invalid UTF-8 in the JSON string is read as U+FFFD: refused by the rule.
	st, b := d.post(tok, "{\"password\":\"abcdefghijkl\xff\"}")
	wantWords(t, "invalid UTF-8", st, b, 400, "bad_password")
}

// The body: one object, one member "password", a string, at most 1 KiB.
func TestDBPassword_Body(t *testing.T) {
	d := newDBRig(t)
	tok := d.assertion(refA, "owner-1", dashcfg.RoleOwner, "dbpass")
	for name, body := range map[string]string{
		"empty":              "",
		"not JSON":           "password=" + goodPW,
		"an array":           `["` + goodPW + `"]`,
		"no member":          `{}`,
		"an extra member":    `{"password":"` + goodPW + `","x":1}`,
		"an extra first":     `{"x":"y","password":"` + goodPW + `"}`,
		"twice":              `{"password":"` + goodPW + `","password":"` + goodPW + `"}`,
		"another spelling":   `{"Password":"` + goodPW + `"}`,
		"a number":           `{"password":123456789012345}`,
		"null":               `{"password":null}`,
		"an object":          `{"password":{"v":"` + goodPW + `"}}`,
		"data after it":      pwBody(goodPW) + `{}`,
		"two objects":        pwBody(goodPW) + pwBody(goodPW),
		"unclosed":           `{"password":"` + goodPW + `"`,
		"a string":           `"` + goodPW + `"`,
		"the member's value": goodPW,
	} {
		st, b := d.post(tok, body)
		wantWords(t, name, st, b, 400, "bad_request")
		if strings.Contains(string(b), goodPW) {
			t.Fatalf("%s: the refusal holds the password: %s", name, b)
		}
	}
	if len(d.db.calls) != 0 {
		t.Fatalf("calls %q", d.db.calls)
	}
	// White space around it is JSON.
	if st, b := d.post(tok, " \n"+pwBody(goodPW)+"\n"); st != 202 {
		t.Fatalf("white space: %d %s", st, b)
	}
	// 1 KiB passes the bound (and fails the rule); 1025 bytes do not, declared or not.
	at := `{"password":"` + strings.Repeat("a", MaxPasswordBody-len(`{"password":""}`)) + `"}`
	if len(at) != MaxPasswordBody {
		t.Fatal(len(at))
	}
	st, b := d.post(tok, at)
	wantWords(t, "1 KiB", st, b, 400, "bad_password")
	st, b = d.post(tok, at+" ")
	wantWords(t, "1025 bytes declared", st, b, 413, "body_too_large")
	raw := func(req string) (int, string) {
		t.Helper()
		c, err := net.Dial("unix", d.sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, req)
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(out)
	}
	hdr := "POST /v1/db-password HTTP/1.1\r\nHost: dash\r\n" + HeaderAssertion + ": " + tok + "\r\n"
	big := at + " "
	if st, b := raw(hdr + "Transfer-Encoding: chunked\r\n\r\n" + strconv.FormatInt(int64(len(big)), 16) + "\r\n" + big + "\r\n0\r\n\r\n"); st != 413 || !strings.Contains(b, `"body_too_large"`) {
		t.Fatalf("1025 bytes chunked: %d %s", st, b)
	}
	if st, b := raw(hdr + "Transfer-Encoding: chunked\r\n\r\n" + strconv.FormatInt(int64(len(pwBody(goodPW))), 16) + "\r\n" + pwBody(goodPW) + "\r\n0\r\n\r\n"); st != 202 {
		t.Fatalf("chunked: %d %s", st, b)
	}
	if st, b := raw(hdr + "Content-Length: 0\r\n\r\n"); st != 400 || !strings.Contains(b, `"bad_request"`) {
		t.Fatalf("no body: %d %s", st, b)
	}
	// The other routes still take no body; this one no query, no other method.
	if st, b := raw("POST /v1/keys HTTP/1.1\r\nHost: dash\r\n" + HeaderAssertion + ": " + tok + "\r\nContent-Length: 2\r\n\r\n{}"); st != 400 || b != `{"code":"bad_request"}` {
		t.Fatalf("keys with a body: %d %s", st, b)
	}
	if st, _ := raw("POST /v1/db-password?x=1 HTTP/1.1\r\nHost: dash\r\nContent-Length: 0\r\n\r\n"); st != 404 {
		t.Fatalf("query: %d", st)
	}
	if st, _ := raw("PUT /v1/db-password HTTP/1.1\r\nHost: dash\r\nContent-Length: 0\r\n\r\n"); st != 405 {
		t.Fatalf("PUT: %d", st)
	}
}

// The node's refusals, in order: the capability, containment, the pooler
// label; then the store's busy. None reaches the store but the last.
func TestDBPassword_NodeRefusals(t *testing.T) {
	d := newDBRig(t)
	tok := d.assertion(refA, "owner-1", dashcfg.RoleOwner, "dbpass")
	d.s.PoolerLabel = ""
	d.contained = false
	st, b := d.post(tok, pwBody(goodPW))
	wantWords(t, "not contained", st, b, 503, "containment")
	d.contained = true
	st, b = d.post(tok, pwBody(goodPW))
	wantWords(t, "no pooler", st, b, 409, "no_pooler")
	// The label is read before the body: no pooler wins over a bad password.
	st, b = d.post(tok, pwBody("short"))
	wantWords(t, "no pooler, short", st, b, 409, "no_pooler")
	if len(d.db.calls) != 0 {
		t.Fatalf("calls %q", d.db.calls)
	}
	d.s.PoolerLabel = "pool"
	d.db.err = ErrBusy
	st, b = d.post(tok, pwBody(goodPW))
	wantWords(t, "busy", st, b, 409, "busy")
	d.db.err = ErrPasswordInUse
	st, b = d.post(tok, pwBody(goodPW))
	wantWords(t, "in use", st, b, 400, "password_in_use")
	d.db.err = errors.New("broken: " + goodPW)
	st, b = d.post(tok, pwBody(goodPW))
	wantRefusal(t, st, b, 503, "unavailable")

	for name, tune := range map[string]func(*Server){
		"no capability": func(s *Server) { s.PoolerLabel = "pool"; s.Contained = func() bool { return true } },
		"no containment flag": func(s *Server) {
			s.PoolerLabel = "pool"
			s.DBPassword = &fakeDBPassword{}
		},
	} {
		r := newRig(t, tune)
		st, b := r.post(r.assertion(refA, "owner-1", dashcfg.RoleOwner, "dbpass"), pwBody(goodPW))
		wantWords(t, name, st, b, 503, "unavailable")
	}
}

// One line per password set, with the member and the operation; the password
// is in no log line and no answer, whatever the outcome.
func TestDBPassword_NeverLogged(t *testing.T) {
	d := newDBRig(t)
	tok := d.assertion(refA, "owner-1", dashcfg.RoleOwner, "dbpass")
	var answers string
	for _, step := range []func(){
		func() {},
		func() { d.db.err = ErrBusy },
		func() { d.db.err = errors.New("broken: " + goodPW) },
		func() { d.db.err = nil; d.contained = false },
		func() { d.contained = true; d.s.PoolerLabel = "" },
	} {
		step()
		_, b := d.post(tok, pwBody(goodPW))
		answers += string(b)
	}
	d.s.PoolerLabel = "pool"
	_, b := d.post(tok, `{"password":"`+goodPW+`","x":1}`)
	answers += string(b)
	_, b = d.post(tok, pwBody(goodPW+" "))
	answers += string(b)
	logs := d.logs.String()
	if strings.Contains(logs, goodPW) || strings.Contains(answers, goodPW) || strings.Contains(logs, "Chosen-Pw") {
		t.Fatalf("the password is in a log line or an answer:\n%s\n%s", logs, answers)
	}
	var set []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		if m["msg"] == "dashboard database password set" {
			set = append(set, m)
		}
	}
	if len(set) != 1 || set[0]["ref"] != refA || set[0]["sub"] != "owner-1" || set[0]["iss"] != iss ||
		set[0]["role"] != dashcfg.RoleOwner || set[0]["operation"] != float64(1) {
		t.Fatalf("lines %v\n%s", set, logs)
	}
}

// The dbpass purpose on the other routes: a resolve and the keys without the
// service key; no token.
func TestDBPassword_PurposeOnOtherRoutes(t *testing.T) {
	d := newDBRig(t)
	tok := d.assertion(refA, "owner-1", dashcfg.RoleOwner, "dbpass")
	if st, b := d.call("/v1/resolve", tok); st != 200 {
		t.Fatalf("resolve: %d %s", st, b)
	}
	st, b := d.call("/v1/keys", tok)
	if st != 200 || strings.Contains(string(b), "service_role_key") {
		t.Fatalf("keys: %d %s", st, b)
	}
	st, b = d.call("/v1/token", tok)
	wantRefusal(t, st, b, 403, "not_allowed")
}

// messageOK is the rule the dashboard passes a message through by: printable
// ASCII, 1 to 512 bytes.
func messageOK(m string) bool {
	return len(m) >= 1 && len(m) <= 512 && !strings.ContainsFunc(m, func(r rune) bool { return r < 0x20 || r > 0x7e })
}

// Every refusal the route can answer with words, produced on the socket: each
// code of DBPasswordRefusals and each cause of busy, its message printable
// ASCII of at most 512 bytes; busy names its cause, the settle time in
// minutes.
func TestDBPassword_EveryRefusalsMessage(t *testing.T) {
	d := newDBRig(t)
	tok := d.assertion(refA, "owner-1", dashcfg.RoleOwner, "dbpass")
	seen := map[string]bool{}
	check := func(name string, st int, b []byte, status int, code, want string) {
		t.Helper()
		wantWords(t, name, st, b, status, code)
		var m PasswordRefusal
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		if !messageOK(m.Message) || want != "" && m.Message != want {
			t.Fatalf("%s: message %q", name, m.Message)
		}
		seen[code] = true
	}
	words := func(code string) string { return DBPasswordRefusals[code].Message }
	post := func(body string) (int, []byte) { return d.post(tok, body) }

	d.contained = false
	st, b := post(pwBody(goodPW))
	check("containment", st, b, 503, "containment", words("containment"))
	d.contained = true
	d.s.PoolerLabel = ""
	st, b = post(pwBody(goodPW))
	check("no pooler", st, b, 409, "no_pooler", words("no_pooler"))
	d.s.PoolerLabel = "pool"
	st, b = post(`{"password":"` + strings.Repeat("a", MaxPasswordBody) + `"}`)
	check("too large", st, b, 413, "body_too_large", words("body_too_large"))
	st, b = post(`{}`)
	check("bad request", st, b, 400, "bad_request", words("bad_request"))
	st, b = post(pwBody("abcdefgh" + strings.Repeat("a", 23)))
	check("bad password", st, b, 400, "bad_password",
		"The password must be 32 to 128 characters long, each a printable ASCII character other than a space, with at least 8 different characters.")
	for _, c := range []struct {
		name   string
		err    error
		status int
		code   string
		want   string
	}{
		{"in use", ErrPasswordInUse, 400, "password_in_use", words("password_in_use")},
		{"unknown", ErrUnknownOutcome, 503, "unknown_outcome", words("unknown_outcome")},
		{"another operation", ErrBusy, 409, "busy", "Another operation of this project is running. Nothing was changed; try again when it has ended."},
		{"settling", PasswordBusy{Settle: 615 * time.Second}, 409, "busy",
			"A password change of this project is still settling: a new password is accepted about 11 minutes after the previous one began. Nothing was changed; try again then."},
		{"queued", PasswordBusy{Queued: true, Settle: 615 * time.Second}, 409, "busy",
			"A password change that a member change asked for is waiting to run: a new password is accepted about 11 minutes after it has run. Nothing was changed; try again then."},
		{"a short settle", PasswordBusy{Settle: 20 * time.Millisecond}, 409, "busy",
			"A password change of this project is still settling: a new password is accepted about 1 minute after the previous one began. Nothing was changed; try again then."},
		{"not active", ErrNotActive, 409, "busy", textNotActive},
	} {
		d.db.err = c.err
		st, b := post(pwBody(goodPW))
		check(c.name, st, b, c.status, c.code, c.want)
	}
	r := newRig(t, func(s *Server) { s.PoolerLabel = "pool"; s.Contained = func() bool { return true } })
	st, b = r.post(r.assertion(refA, "owner-1", dashcfg.RoleOwner, "dbpass"), pwBody(goodPW))
	check("no capability", st, b, 503, "unavailable", words("unavailable"))
	for code, w := range DBPasswordRefusals {
		if !seen[code] || !messageOK(w.Message) {
			t.Errorf("%s: not produced, or its message breaks the rule", code)
		}
	}
	// The unknown outcome is logged, without the password.
	if !strings.Contains(d.logs.String(), "may have been set") {
		t.Fatal("the unknown outcome is not logged")
	}
}
