package wakesock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// memberJSON is okChange as a JSON object with one member's value replaced by
// raw JSON text (or the member dropped when raw is "-").
func memberJSON(field, raw string) string {
	vals := map[string]string{}
	for k, v := range map[string]string{"actor_iss": okChange.ActorIss, "actor_sub": okChange.ActorSub, "ref": okChange.Ref,
		"iss": okChange.Iss, "sub": okChange.Sub, "role": okChange.Role} {
		b, _ := json.Marshal(v)
		vals[k] = string(b)
	}
	if raw != "" {
		vals[field] = raw
	}
	var parts []string
	for _, k := range []string{"actor_iss", "actor_sub", "ref", "iss", "sub", "role"} {
		if k == field && raw == "-" {
			continue
		}
		parts = append(parts, `"`+k+`":`+vals[k])
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func jstr(s string) string { b, _ := json.Marshal(s); return string(b) }

// Every member is refused when it is any JSON type but a string, for each of
// the six members; none of it reaches the handler.
func TestMemberHostile_WrongTypesAndMissingPerMember(t *testing.T) {
	h := &memberHandler{}
	h.set(MemberResult{Result: "granted", InForce: true}, nil)
	hc := rawClient(serve(t, os.Getuid(), h))
	if status, got := post(t, hc, "/v1/member", memberJSON("", "")); status != http.StatusOK {
		t.Fatalf("control: %d %s", status, got)
	}
	h.mmu.Lock()
	h.told = nil
	h.mmu.Unlock()
	for _, f := range []string{"actor_iss", "actor_sub", "ref", "iss", "sub", "role"} {
		for name, raw := range map[string]string{"number": "1", "null": "null", "array": `["x"]`, "empty array": `[]`,
			"object": `{}`, "true": "true", "missing": "-", "float": "1.5"} {
			if status, got := post(t, hc, "/v1/member", memberJSON(f, raw)); status != http.StatusBadRequest || got != `{"code":"bad_request"}` {
				t.Errorf("%s as %s: %d %s", f, name, status, got)
			}
		}
		// the member twice, same value and different value
		b := memberJSON("", "")
		dup := b[:len(b)-1] + `,"` + f + `":` + jstr(okChange.Role) + `}`
		if status, _ := post(t, hc, "/v1/member", dup); status != http.StatusBadRequest {
			t.Errorf("%s twice: %d", f, status)
		}
		// case variants of the name, and a lookalike
		for _, alt := range []string{strings.ToUpper(f), strings.ToUpper(f[:1]) + f[1:], f + " ", " " + f} {
			body := strings.Replace(memberJSON("", ""), `"`+f+`"`, `"`+alt+`"`, 1)
			if status, _ := post(t, hc, "/v1/member", body); status != http.StatusBadRequest {
				t.Errorf("name %q: %d", alt, status)
			}
		}
	}
	// a seventh member, of any type, and a nested structure
	for name, extra := range map[string]string{"string": `"x":"y"`, "null": `"x":null`, "object": `"x":{}`, "known name nested": `"role_extra":["owner"]`} {
		b := memberJSON("", "")
		if status, _ := post(t, hc, "/v1/member", b[:len(b)-1]+","+extra+"}"); status != http.StatusBadRequest {
			t.Errorf("seventh (%s): %d", name, status)
		}
	}
	// trailing data
	b := memberJSON("", "")
	for name, tail := range map[string]string{"comma": ",", "brace": "}", "object": "{}", "null": " null", "garbage": " x", "newline then object": "\n" + b} {
		if status, _ := post(t, hc, "/v1/member", b+tail); status != http.StatusBadRequest {
			t.Errorf("trailing %s: %d", name, status)
		}
	}
	// whitespace around a valid object is not trailing data
	if status, got := post(t, hc, "/v1/member", " \n"+b+"\n "); status != http.StatusOK {
		t.Errorf("padded body: %d %s", status, got)
	}
	if got := h.calls(); len(got) != 1 {
		t.Errorf("the handler was told %d changes, want only the padded one", len(got))
	}
}

// Each principal member: 0, 1, 255 and 256 bytes; the printable range's ends
// and the bytes either side of it.
func TestMemberHostile_PrincipalBounds(t *testing.T) {
	h := &memberHandler{}
	h.set(MemberResult{Result: "granted", InForce: true}, nil)
	hc := rawClient(serve(t, os.Getuid(), h))
	good := map[string]bool{"": false, "a": true, strings.Repeat("a", 255): true, strings.Repeat("a", 256): false,
		" ": true, "~": true, "a b~": true, "\x7f": false, "a\x7fb": false, "\x1f": false, "\x00": false, "a\tb": false,
		"a\nb": false, "é": false, "a b": false, " ": false, strings.Repeat("é", 100): false}
	for _, f := range []string{"actor_iss", "actor_sub", "iss", "sub"} {
		for s, ok := range good {
			want := http.StatusBadRequest
			if ok || (f == "iss" && s == "") {
				want = http.StatusOK
			}
			if status, got := post(t, hc, "/v1/member", memberJSON(f, jstr(s))); status != want {
				t.Errorf("%s=%q (%d bytes): %d %s, want %d", f, s, len(s), status, got, want)
			}
		}
		// raw bytes the JSON decoder would coerce: invalid UTF-8 and an escaped control
		for name, raw := range map[string]string{"invalid utf-8": "\"a\xffb\"", "escaped nul": `"a\u0000b"`, "escaped del": `"a\u007fb"`, "lone surrogate": `"\ud800"`} {
			if status, _ := post(t, hc, "/v1/member", memberJSON(f, raw)); status != http.StatusBadRequest {
				t.Errorf("%s as %s: %d", f, name, status)
			}
		}
	}
	// the actor's issuer is never defaulted: empty is refused, the target's may be empty
	if status, _ := post(t, hc, "/v1/member", memberJSON("actor_iss", `""`)); status != http.StatusBadRequest {
		t.Errorf("empty actor_iss: %d", status)
	}
	for _, c := range h.calls() {
		if c.ActorIss == "" || c.ActorSub == "" || c.Sub == "" || len(c.Sub) > 255 || strings.ContainsAny(c.Sub, "\x7f\x00") {
			t.Errorf("handler told %+v", c)
		}
	}
}

// ref: only 20 of a-z0-9.
func TestMemberHostile_RefForms(t *testing.T) {
	h := &memberHandler{}
	h.set(MemberResult{Result: "granted", InForce: true}, nil)
	hc := rawClient(serve(t, os.Getuid(), h))
	for _, r := range []string{"", ref1 + "a", ref1[:19], strings.ToUpper(ref1), ref1[:19] + "-", ref1[:19] + "_", " " + ref1[1:], ref1[:19] + "\n",
		ref1[:10] + "é" + ref1[11:], "../../etc/passwd", ref1 + "\x00", strings.Repeat("a", 21), strings.Repeat("a", 19)} {
		if status, _ := post(t, hc, "/v1/member", memberJSON("ref", jstr(r))); status != http.StatusBadRequest {
			t.Errorf("ref %q: %d", r, status)
		}
	}
	if status, _ := post(t, hc, "/v1/member", memberJSON("ref", jstr(strings.Repeat("a", 20)))); status != http.StatusOK {
		t.Errorf("a ref of 20 letters: %d", status)
	}
	if status, _ := post(t, hc, "/v1/member", memberJSON("ref", jstr("01234567890123456789"))); status != http.StatusOK {
		t.Errorf("a ref of 20 digits: %d", status)
	}
}

// role: exactly the three names and "", nothing near them.
func TestMemberHostile_RoleValues(t *testing.T) {
	h := &memberHandler{}
	h.set(MemberResult{Result: "granted", InForce: true}, nil)
	hc := rawClient(serve(t, os.Getuid(), h))
	for _, r := range []string{"none", "Owner", "OWNER", "read-only", "readonly", "read_only ", " owner", "owner\n", "Developer", "admin", "service_role",
		"read_only\x00", "ownеr", "null", "0", "[]", "dev", "READ_ONLY", "\t"} {
		if status, got := post(t, hc, "/v1/member", memberJSON("role", jstr(r))); status != http.StatusBadRequest {
			t.Errorf("role %q: %d %s", r, status, got)
		}
	}
	for _, r := range []string{"owner", "developer", "read_only", ""} {
		if status, got := post(t, hc, "/v1/member", memberJSON("role", jstr(r))); status != http.StatusOK {
			t.Errorf("role %q: %d %s", r, status, got)
		}
	}
	if n := len(h.calls()); n != 4 {
		t.Errorf("the handler was told %d changes, want the 4 valid ones", n)
	}
}

// Body size: an oversized body is refused, whether it is padding, one long
// string or many members; the handler is not told.
func TestMemberHostile_OversizeBody(t *testing.T) {
	h := &memberHandler{}
	h.set(MemberResult{Result: "granted", InForce: true}, nil)
	hc := rawClient(serve(t, os.Getuid(), h))
	for name, body := range map[string]string{
		"long sub":    memberJSON("sub", jstr(strings.Repeat("a", maxBody))),
		"long unused": memberJSON("", "")[:len(memberJSON("", ""))-1] + `,"x":"` + strings.Repeat("a", maxBody) + `"}`,
		"padding":     memberJSON("", "") + strings.Repeat(" ", 2*maxBody),
		"leading pad": strings.Repeat(" ", 2*maxBody) + memberJSON("", ""),
	} {
		resp, err := hc.Post("http://wake/v1/member", "application/json", strings.NewReader(body))
		if err != nil {
			continue // the listener may close on a body it will not read
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Errorf("%s: served", name)
		}
	}
	if n := len(h.calls()); n != 0 {
		t.Errorf("the handler was told %d oversize changes", n)
	}
}

// Other methods, spellings of the target and HTTP/1.0 never reach the handler.
func TestMemberHostile_MethodTargetAndVersion(t *testing.T) {
	h := &memberHandler{}
	h.set(MemberResult{Result: "granted", InForce: true}, nil)
	path := serve(t, os.Getuid(), h)
	body := memberJSON("", "")
	req := func(method, target, proto string) string {
		return fmt.Sprintf("%s %s %s\r\nHost: wake\r\nContent-Length: %d\r\n\r\n%s", method, target, proto, len(body), body)
	}
	for _, m := range []string{"GET", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "post"} {
		line := statusLine(t, path, req(m, "/v1/member", "HTTP/1.1"))
		if strings.Contains(line, " 200 ") || (m != "post" && !strings.Contains(line, " 405 ")) {
			t.Errorf("%s: %q", m, line)
		}
	}
	for _, target := range []string{"/v1/member/", "/v1/Member", "/v1/member?x=1", "/v1/member#f", "//v1/member", "/v1/./member", "/v1/member%00", "/v1/membe", "/v1/members", "/v1/member/x"} {
		if line := statusLine(t, path, req("POST", target, "HTTP/1.1")); strings.Contains(line, " 200 ") {
			t.Errorf("%s: %q", target, line)
		}
	}
	if line := statusLine(t, path, req("POST", "/v1/member", "HTTP/1.0")); !strings.Contains(line, " 505 ") {
		t.Errorf("HTTP/1.0: %q", line)
	}
	// chunked framing hiding a second body, and a lying Content-Length
	if line := statusLine(t, path, "POST /v1/member HTTP/1.1\r\nHost: wake\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n"); strings.Contains(line, " 200 ") {
		t.Errorf("TE and CL: %q", line)
	}
	if line := statusLine(t, path, req("POST", "/v1/member", "HTTP/1.1")); !strings.Contains(line, " 200 ") { // control
		t.Errorf("control: %q", line)
	}
	if n := len(h.calls()); n != 1 {
		t.Errorf("the handler was told %d changes, want the control's", n)
	}
}

// A handler with every other half but the member change answers 404 on it and
// the others still work; a handler with only the member change still serves wake.
func TestMemberHostile_HalvesAreIndependent(t *testing.T) {
	h := &memberHandler{}
	h.set(MemberResult{Result: "removed", InForce: true}, nil)
	path := serve(t, os.Getuid(), h)
	hc := rawClient(path)
	if resp, err := hc.Post("http://wake/v1/wake/"+ref1, "application/json", nil); err != nil || resp.StatusCode != http.StatusNoContent {
		t.Errorf("wake beside member: %v %v", resp, err)
	}
	// logout and code are not offered by memberHandler: 404, not the member's answers
	for _, target := range []string{"/v1/logout", "/v1/code"} {
		if status, got := post(t, hc, target, memberJSON("", "")); status != http.StatusNotFound {
			t.Errorf("%s: %d %s", target, status, got)
		}
	}
	lo := &logOutHandler{}
	if status, got := post(t, rawClient(serve(t, os.Getuid(), lo)), "/v1/member", memberJSON("", "")); status != http.StatusNotFound || got != `{"code":"not_found"}` {
		t.Errorf("logout-only handler on member: %d %s", status, got)
	}
}

// Each error, joined or wrapped, maps to exactly its status and code and back
// to the same error at the client; a result with the right error also set does
// not leak the result.
func TestMemberHostile_ErrorBeatsResultAndWrapping(t *testing.T) {
	h := &memberHandler{}
	path := serve(t, os.Getuid(), h)
	hc := rawClient(path)
	c := NewClient(path)
	for _, e := range memberErrors {
		for name, err := range map[string]error{"direct": e.err, "fmt": fmt.Errorf("x: %w", e.err), "joined": errors.Join(errors.New("m"), e.err)} {
			h.set(MemberResult{Result: "granted", InForce: true}, err)
			status, got := post(t, hc, "/v1/member", memberJSON("", ""))
			if status != e.status || got != `{"code":"`+e.code+`"}` {
				t.Errorf("%v %s: %d %s", e.err, name, status, got)
			}
			res, cerr := c.ChangeMember(context.Background(), okChange)
			if !errors.Is(cerr, e.err) || res != (MemberResult{}) {
				t.Errorf("%v %s: client %+v %v", e.err, name, res, cerr)
			}
		}
	}
	// a result outside the four, each variant, is unavailable
	for _, r := range []string{"", "Granted", "granted ", "add", "deleted", "ok"} {
		h.set(MemberResult{Result: r, InForce: true}, nil)
		if status, got := post(t, hc, "/v1/member", memberJSON("", "")); status != 503 || got != `{"code":"unavailable"}` {
			t.Errorf("result %q: %d %s", r, status, got)
		}
	}
}

// A handler that never returns and ignores its context is answered unavailable
// at MemberBound, not held longer; nothing is written for the stuck call.
func TestMemberHostile_StuckHandlerAnsweredAtTheBound(t *testing.T) {
	if testing.Short() {
		t.Skip("waits MemberBound")
	}
	t.Parallel()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	h := &stuckMember{release: release}
	path := serve(t, os.Getuid(), h)
	start := time.Now()
	status, got := post(t, rawClient(path), "/v1/member", memberJSON("", ""))
	took := time.Since(start)
	if status != http.StatusServiceUnavailable || got != `{"code":"unavailable"}` {
		t.Errorf("%d %s", status, got)
	}
	if took < MemberBound-time.Second || took > MemberBound+5*time.Second {
		t.Errorf("answered after %v, want about %v", took, MemberBound)
	}
	// the client's own bound, against the same stuck handler
	start = time.Now()
	if _, err := NewClient(path).ChangeMember(context.Background(), okChange); !errors.Is(err, ErrUnavailable) {
		t.Errorf("client: %v", err)
	}
	if took := time.Since(start); took > MemberBound+5*time.Second {
		t.Errorf("client waited %v", took)
	}
}

type stuckMember struct {
	handler
	release chan struct{}
}

func (s *stuckMember) ChangeMember(context.Context, MemberChange) (MemberResult, error) {
	<-s.release
	return MemberResult{Result: "granted", InForce: true}, nil
}

// The wake bound still holds for the other requests after the listener's
// write timeout was raised: a stuck wake is answered at WakeBound.
func TestMemberHostile_WakeStillBoundedByWakeBound(t *testing.T) {
	if testing.Short() {
		t.Skip("waits WakeBound")
	}
	t.Parallel()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	h := &stuckWake{release: release}
	path := serve(t, os.Getuid(), h)
	start := time.Now()
	resp, err := rawClient(path).Post("http://wake/v1/wake/"+ref1, "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if took := time.Since(start); took > WakeBound+3*time.Second || resp.StatusCode == http.StatusNoContent {
		t.Errorf("wake: %d after %v", resp.StatusCode, took)
	}
}

type stuckWake struct{ release chan struct{} }

func (s *stuckWake) Wake(context.Context, string) error { <-s.release; return nil }
func (s *stuckWake) Idle(context.Context, []string)     {}
