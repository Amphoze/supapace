package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// hostileEnv is the admin env with the admin's session cookie and its token.
func hostileEnv(t *testing.T) (e *authEnv, fc *fakeChanger, cookie, tok string) {
	t.Helper()
	e, fc = adminEnv(t)
	cookie = e.sessionOf(t, "_", subOwnerA)
	return e, fc, cookie, tokenOf(cookie)
}

// notReached asserts that w is a refusal that sent nothing to the daemon and
// redirected nowhere.
func notReached(t *testing.T, name string, w *httptest.ResponseRecorder, fc *fakeChanger, want ...int) {
	t.Helper()
	ok := false
	for _, c := range want {
		ok = ok || w.Code == c
	}
	if !ok {
		t.Errorf("%s: status %d %.200s, want one of %v", name, w.Code, w.Body, want)
	}
	if w.Header().Get("Location") != "" {
		t.Errorf("%s: redirect %q", name, w.Header().Get("Location"))
	}
	if n := fc.n(); n != 0 {
		t.Errorf("%s: the daemon was asked %d times", name, n)
	}
}

func sess(cookie string) string { return strings.SplitN(cookie, "=", 2)[1] }

// TestHostile_Origin: only the exact origin of the sign-in host, once, is the
// page's own post; Sec-Fetch-Site, when it is there, must say same-origin.
func TestHostile_Origin(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	host := signInH
	for _, c := range []struct {
		name string
		set  func(r *http.Request)
	}{
		{"no Origin", func(r *http.Request) { r.Header.Del("Origin") }},
		{"empty Origin", func(r *http.Request) { r.Header.Set("Origin", "") }},
		{"Origin null", func(r *http.Request) { r.Header.Set("Origin", "null") }},
		{"Origin twice, the same", func(r *http.Request) { r.Header.Add("Origin", signInO) }},
		{"Origin twice, a stranger second", func(r *http.Request) { r.Header.Add("Origin", "https://evil.test") }},
		{"Origin twice, a stranger first", func(r *http.Request) { r.Header["Origin"] = []string{"https://evil.test", signInO} }},
		{"scheme http", func(r *http.Request) { r.Header.Set("Origin", "http://"+host) }},
		{"port 443", func(r *http.Request) { r.Header.Set("Origin", signInO+":443") }},
		{"port 8443", func(r *http.Request) { r.Header.Set("Origin", signInO+":8443") }},
		{"upper-case host", func(r *http.Request) { r.Header.Set("Origin", "https://"+strings.ToUpper(host)) }},
		{"upper-case scheme", func(r *http.Request) { r.Header.Set("Origin", "HTTPS://"+host) }},
		{"trailing dot", func(r *http.Request) { r.Header.Set("Origin", signInO+".") }},
		{"trailing slash", func(r *http.Request) { r.Header.Set("Origin", signInO+"/") }},
		{"trailing space", func(r *http.Request) { r.Header.Set("Origin", signInO+" ") }},
		{"path", func(r *http.Request) { r.Header.Set("Origin", signInO+"/x") }},
		{"userinfo", func(r *http.Request) { r.Header.Set("Origin", "https://x@"+host) }},
		{"prefix look-alike", func(r *http.Request) { r.Header.Set("Origin", signInO+".evil.test") }},
		{"suffix look-alike", func(r *http.Request) { r.Header.Set("Origin", "https://evil."+host) }},
		{"suffix look-alike, no dot", func(r *http.Request) { r.Header.Set("Origin", "https://evil"+host) }},
		{"the parent domain", func(r *http.Request) { r.Header.Set("Origin", "https://"+studioDom) }},
		{"a project host", func(r *http.Request) { r.Header.Set("Origin", "https://"+dhostB) }},
		{"Sec-Fetch-Site empty", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "") }},
		{"Sec-Fetch-Site same-site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }},
		{"Sec-Fetch-Site cross-site", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }},
		{"Sec-Fetch-Site none", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "none") }},
		{"Sec-Fetch-Site cased", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "Same-Origin") }},
		{"Sec-Fetch-Site padded", func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin ") }},
		{"Sec-Fetch-Site twice, both same-origin", func(r *http.Request) { r.Header.Add("Sec-Fetch-Site", "same-origin") }},
		{"Sec-Fetch-Site twice, a stranger", func(r *http.Request) { r.Header.Add("Sec-Fetch-Site", "cross-site") }},
	} {
		r := post(signInH, adminMemberPath, grantForm(tok), sameOrigin(cookie)...)
		c.set(r)
		w := e.ask(t, r)
		notReached(t, c.name, w, fc, 403)
		if strings.Contains(w.Body.String(), "new-person") {
			t.Errorf("%s: the body echoed", c.name)
		}
	}
	// A cookie alone is not enough, and neither is a token alone.
	w := e.ask(t, post(signInH, adminMemberPath, grantForm(tok), "Cookie", cookie))
	notReached(t, "no Origin and no fetch metadata", w, fc, 403)
}

// TestHostile_Token: the token is of this session cookie's value, in the body,
// once, whole.
func TestHostile_Token(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	sum := sha256.Sum256([]byte("supapace admin form\n" + sess(cookie)))
	std := base64.StdEncoding.EncodeToString(sum[:])
	padded := base64.URLEncoding.EncodeToString(sum[:])
	hexTok := fmt.Sprintf("%x", sum)
	stale := sessionCookie + "=" + e.session(t, "_", issuer, subOwnerA, time.Now().Unix()-40000, 3600)
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA}}
		f.Revoked = []dashfile.Revocation{{Iss: issuer, Sub: subOwnerB, NotBefore: time.Now().Unix() + 1000}}
	})
	body := func(tk string) string { return grantForm(tk) }
	swapped := string(rune('A'+('B'-tok[0]%26)%26)) + tok[1:]
	if swapped == tok {
		swapped = "Z" + tok[1:]
	}
	for _, c := range []struct {
		name, body string
		status     int
		target     string
	}{
		{"padding", body(padded), 403, ""},
		{"standard alphabet", body(std), 403, ""},
		{"hex", body(hexTok), 403, ""},
		{"truncated by one", body(tok[:len(tok)-1]), 403, ""},
		{"truncated by half", body(tok[:len(tok)/2]), 403, ""},
		{"one byte too many", body(tok + "A"), 403, ""},
		{"a trailing space", body(tok + " "), 403, ""},
		{"a leading space", body(" " + tok), 403, ""},
		{"a trailing newline", body(tok + "\n"), 403, ""},
		{"a NUL after it", body(tok + "\x00"), 403, ""},
		{"first character changed", body(swapped), 403, ""},
		{"upper-cased", body(strings.ToUpper(tok)), 403, ""},
		{"the empty token", "token=&" + adminForm("", "ref", refB, "subject", "new-person", "role", "developer"), 403, ""},
		{"the token's name in upper case", strings.Replace(grantForm(tok), "token=", "Token=", 1), 403, ""},
		{"the token only in the query", grantForm(""), 403, "?token=" + tok},
		{"a wrong token in the body, the right one in the query", body("x"), 403, "?token=" + tok},
		{"the right token in the body, twice", body(tok) + "&token=" + tok, 403, ""},
		{"the right token and an empty one", body(tok) + "&token=", 403, ""},
	} {
		w := e.ask(t, post(signInH, adminMemberPath+c.target, c.body, sameOrigin(cookie)...))
		notReached(t, c.name, w, fc, c.status)
	}
	// The token of an expired session's cookie, with that cookie.
	w := e.ask(t, post(signInH, adminMemberPath, body(tokenOf(stale)), sameOrigin(stale)...))
	notReached(t, "an expired session with its own token", w, fc, 401)
	// The token of a session that is gone, with a live session.
	w = e.ask(t, post(signInH, adminMemberPath, body(tokenOf(stale)), sameOrigin(cookie)...))
	notReached(t, "an expired session's token", w, fc, 403)
	// Control.
	if w := e.ask(t, post(signInH, adminMemberPath, body(tok), sameOrigin(cookie)...)); w.Code != 303 || fc.n() != 1 {
		t.Errorf("control: %d %d", w.Code, fc.n())
	}
}

// TestHostile_QueryDoesNotCount: whatever the query of the post says, the
// change is the body's.
func TestHostile_QueryDoesNotCount(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	q := "?ref=" + refA + "&subject=victim&role=owner&issuer=https://evil.test&token=x&done=removed&actor_sub=" + subOwnerB
	w := e.ask(t, post(signInH, adminMemberPath+q, grantForm(tok), sameOrigin(cookie)...))
	if w.Code != 303 || w.Header().Get("Location") != "/team?done=granted" || fc.n() != 1 {
		t.Fatalf("%d %q %d", w.Code, w.Header().Get("Location"), fc.n())
	}
	want := wakesock.MemberChange{ActorIss: issuer, ActorSub: subOwnerA, Ref: refB, Sub: "new-person", Role: "developer"}
	if fc.calls[0] != want {
		t.Errorf("the change %+v, want %+v", fc.calls[0], want)
	}
	// A body without the fields is invalid whatever the query holds.
	w = e.ask(t, post(signInH, adminMemberPath+q, "token="+tok, sameOrigin(cookie)...))
	if w.Header().Get("Location") != "/team?done=invalid" || fc.n() != 1 {
		t.Errorf("a query for a body: %q %d", w.Header().Get("Location"), fc.n())
	}
}

// TestHostile_Fields: what is a valid change, and what is not, field by field.
func TestHostile_Fields(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	raw := func(kv string) string { return "token=" + tok + "&" + kv } // kv is wire-encoded
	base := "ref=" + refA + "&subject=s&role=developer"
	rep := func(old, new string) string { return raw(strings.Replace(base, old, new, 1)) }
	long := func(n int) string { return strings.Repeat("s", n) }
	for _, c := range []struct {
		name, body string
		want       string // "" = refused as invalid
		sub, iss   string
	}{
		{"ref upper case", rep(refA, strings.ToUpper(refA)), "", "", ""},
		{"ref of 19", rep(refA, refA[:19]), "", "", ""},
		{"ref of 21", rep(refA, refA+"a"), "", "", ""},
		{"ref empty", rep(refA, ""), "", "", ""},
		{"ref with a slash", rep(refA, "../"+refA[3:]), "", "", ""},
		{"ref with a dot", rep(refA, refA[:19]+"."), "", "", ""},
		{"ref with a space", rep(refA, refA[:19]+"+"), "", "", ""},
		{"ref with a newline", rep(refA, refA+"%0a"), "", "", ""},
		{"ref with a NUL", rep(refA, refA[:19]+"%00"), "", "", ""},
		{"ref not of the table", rep(refA, refD), "granted", "s", ""},
		{"subject empty", rep("subject=s", "subject="), "", "", ""},
		{"subject with LF", rep("subject=s", "subject=a%0ab"), "", "", ""},
		{"subject with CR", rep("subject=s", "subject=a%0db"), "", "", ""},
		{"subject with CRLF", rep("subject=s", "subject=a%0d%0aSet-Cookie:x"), "", "", ""},
		{"subject with NUL", rep("subject=s", "subject=a%00b"), "", "", ""},
		{"subject with tab", rep("subject=s", "subject=a%09b"), "", "", ""},
		{"subject with DEL", rep("subject=s", "subject=a%7fb"), "", "", ""},
		{"subject with ESC", rep("subject=s", "subject=a%1bb"), "", "", ""},
		{"subject non-ASCII", rep("subject=s", "subject=%C3%A9"), "", "", ""},
		{"subject with a NEL", rep("subject=s", "subject=a%C2%85b"), "", "", ""},
		{"subject with invalid UTF-8", rep("subject=s", "subject=%ff"), "", "", ""},
		{"subject 255", rep("subject=s", "subject="+long(255)), "granted", long(255), ""},
		{"subject 256", rep("subject=s", "subject="+long(256)), "", "", ""},
		{"subject with quotes", rep("subject=s", "subject=%22%27%60"), "granted", "\"'`", ""},
		{"subject with markup", rep("subject=s", "subject=%3Cscript%3E%26"), "granted", "<script>&", ""},
		{"subject plus is a space", rep("subject=s", "subject=a+b"), "granted", "a b", ""},
		{"subject percent-plus is a plus", rep("subject=s", "subject=a%2Bb"), "granted", "a+b", ""},
		{"subject twice", raw(base + "&subject=t"), "", "", ""},
		{"subject twice, the same", raw(base + "&subject=s"), "", "", ""},
		{"subject absent", raw("ref=" + refA + "&role=developer"), "", "", ""},
		{"issuer 255", rep("subject=s", "issuer="+long(255)+"&subject=s"), "granted", "s", long(255)},
		{"issuer 256", rep("subject=s", "issuer="+long(256)+"&subject=s"), "", "", ""},
		{"issuer empty", rep("subject=s", "issuer=&subject=s"), "granted", "s", ""},
		{"issuer with LF", rep("subject=s", "issuer=a%0a&subject=s"), "", "", ""},
		{"issuer with DEL", rep("subject=s", "issuer=a%7f&subject=s"), "", "", ""},
		{"issuer non-ASCII", rep("subject=s", "issuer=%C3%A9&subject=s"), "", "", ""},
		{"issuer twice, one empty", rep("subject=s", "issuer=&issuer=x&subject=s"), "", "", ""},
		{"role Owner", rep("developer", "Owner"), "", "", ""},
		{"role DEVELOPER", rep("developer", "DEVELOPER"), "", "", ""},
		{"role read-only", rep("developer", "read-only"), "", "", ""},
		{"role read_only", rep("developer", "read_only"), "granted", "s", ""},
		{"role with a space", rep("developer", "developer+"), "", "", ""},
		{"role admin", rep("developer", "admin"), "", "", ""},
		{"role empty", rep("developer", ""), "", "", ""},
		{"role NONE", rep("developer", "NONE"), "", "", ""},
		{"role twice", raw(base + "&role=owner"), "", "", ""},
		{"role absent", raw("ref=" + refA + "&subject=s"), "", "", ""},
		{"unknown field", raw(base + "&x=1"), "", "", ""},
		{"unknown empty field", raw(base + "&x="), "", "", ""},
		{"a field with no value", raw(base + "&x"), "", "", ""},
		{"field names upper case", raw("Ref=" + refA + "&Subject=s&Role=developer"), "", "", ""},
		{"actor named by the form", raw(base + "&actor_iss=x&actor_sub=y"), "", "", ""},
		{"a name that decodes to a field", raw("%72ef=" + refA + "&subject=s&role=developer"), "granted", "s", ""},
		{"empty pairs around", raw("&&" + base + "&&"), "granted", "s", ""},
		{"semicolon separator", raw("ref=" + refA + ";subject=s;role=developer"), "", "", ""},
		{"semicolon in a value", raw(strings.Replace(base, "subject=s", "subject=a;b", 1)), "", "", ""},
		{"a bad escape", raw(base + "&x=%zz"), "", "", ""},
		{"a truncated escape", raw(base + "%"), "", "", ""},
	} {
		before := fc.n()
		w := e.ask(t, post(signInH, adminMemberPath, c.body, sameOrigin(cookie)...))
		loc := w.Header().Get("Location")
		switch {
		case w.Code == 400 && c.want == "" && fc.n() == before: // a body that does not parse
		case w.Code != 303:
			t.Errorf("%s: %d %.120s", c.name, w.Code, w.Body)
		case c.want == "" && (loc != "/team?done=invalid" || fc.n() != before):
			t.Errorf("%s: %q, %d changes sent", c.name, loc, fc.n()-before)
		case c.want != "":
			if loc != "/team?done="+c.want || fc.n() != before+1 {
				t.Errorf("%s: %q, %d changes sent", c.name, loc, fc.n()-before)
			} else if m := fc.calls[before]; m.Sub != c.sub || m.Iss != c.iss || m.ActorSub != subOwnerA {
				t.Errorf("%s: sent %+v", c.name, m)
			}
		}
	}
}

// TestHostile_RemovalIsNotARole: "none" is a removal only as the whole word,
// and reaches the daemon as an empty role.
func TestHostile_RemovalIsNotARole(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	for _, role := range []string{"none", "None", "none ", "null", "remove", "removed", "nobody"} {
		e.ask(t, post(signInH, adminMemberPath, adminForm(tok, "ref", refA, "subject", "s", "role", role), sameOrigin(cookie)...))
	}
	if fc.n() != 1 || fc.calls[0].Role != "" || fc.calls[0].Sub != "s" {
		t.Errorf("calls %+v", fc.calls)
	}
}

// TestHostile_Body: the size, the framing and the type of the post.
func TestHostile_Body(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	good := grantForm(tok)
	padTo := func(n int) string { return good + strings.Repeat("&", n-len(good)) }
	loc := func(w *httptest.ResponseRecorder) string { return w.Header().Get("Location") }
	if w := e.ask(t, post(signInH, adminMemberPath, padTo(4096), sameOrigin(cookie)...)); w.Code != 303 || loc(w) != "/team?done=granted" {
		t.Errorf("4096 bytes: %d %q", w.Code, loc(w))
	}
	n := fc.n()
	if w := e.ask(t, post(signInH, adminMemberPath, padTo(4097), sameOrigin(cookie)...)); w.Code != 413 || loc(w) != "" || fc.n() != n {
		t.Errorf("4097 bytes: %d %q", w.Code, loc(w))
	}
	if w := e.ask(t, post(signInH, adminMemberPath, padTo(1<<20), sameOrigin(cookie)...)); w.Code != 413 || fc.n() != n {
		t.Errorf("1 MiB: %d", w.Code)
	}
	// No Content-Length: a chunked body is read up to the limit, not past it.
	chunked := func(body string) *http.Request {
		r := post(signInH, adminMemberPath, body, sameOrigin(cookie)...)
		r.ContentLength, r.TransferEncoding = -1, []string{"chunked"}
		return r
	}
	if w := e.ask(t, chunked(padTo(4096))); w.Code != 303 || loc(w) != "/team?done=granted" {
		t.Errorf("chunked 4096: %d %q", w.Code, loc(w))
	}
	n = fc.n()
	if w := e.ask(t, chunked(padTo(4097))); w.Code != 413 || fc.n() != n {
		t.Errorf("chunked 4097: %d", w.Code)
	}
	if w := e.ask(t, chunked(padTo(10<<20))); w.Code != 413 || fc.n() != n {
		t.Errorf("chunked 10 MiB: %d", w.Code)
	}
	// A Content-Length that understates the body does not let it through.
	r := post(signInH, adminMemberPath, padTo(9000), sameOrigin(cookie)...)
	r.ContentLength = 100
	if w := e.ask(t, r); w.Code != 413 || fc.n() != n {
		t.Errorf("understated length: %d", w.Code)
	}
	// An overstated one over the limit is refused before the body is read.
	r = post(signInH, adminMemberPath, good, sameOrigin(cookie)...)
	r.ContentLength = 4097
	if w := e.ask(t, r); w.Code != 413 || fc.n() != n {
		t.Errorf("declared 4097: %d", w.Code)
	}
	// An empty body.
	if w := e.ask(t, post(signInH, adminMemberPath, "", sameOrigin(cookie)...)); w.Code != 403 || fc.n() != n {
		t.Errorf("empty body: %d", w.Code)
	}
	// A body that cannot be read.
	r = post(signInH, adminMemberPath, good, sameOrigin(cookie)...)
	r.Body = errBody{}
	if w := e.ask(t, r); w.Code != 400 || fc.n() != n {
		t.Errorf("a body that fails: %d", w.Code)
	}
}

type errBody struct{}

func (errBody) Read([]byte) (int, error) { return 0, errors.New("reset") }
func (errBody) Close() error             { return nil }

// TestHostile_ContentType: the form type is the only one, with or without
// parameters, in any case; anything else is refused before the body counts.
func TestHostile_ContentType(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	for _, c := range []struct {
		ct     string
		status int
	}{
		{"application/x-www-form-urlencoded", 303},
		{"application/x-www-form-urlencoded; charset=utf-8", 303},
		{"application/x-www-form-urlencoded;charset=UTF-8", 303},
		{"Application/X-WWW-Form-Urlencoded", 303},
		{"application/x-www-form-urlencoded; charset", 400},
		{"application/x-www-form-urlencoded; a=\"", 400},
		{"application/x-www-form-urlencoded, text/plain", 400},
		{"application/x-www-form-urlencoded text/plain", 400},
		{"x-application/x-www-form-urlencoded", 400},
		{"application/x-www-form-urlencoded+json", 400},
		{"application/json", 400},
		{"text/plain", 400},
		{"text/plain; application/x-www-form-urlencoded", 400},
		{"multipart/form-data; boundary=x", 400},
		{"multipart/form-data; boundary=x; application/x-www-form-urlencoded", 400},
		{"", 400},
		{"*/*", 400},
	} {
		r := post(signInH, adminMemberPath, grantForm(tok), sameOrigin(cookie)...)
		r.Header.Set("Content-Type", c.ct)
		before := fc.n()
		w := e.ask(t, r)
		if w.Code != c.status || (c.status == 400) != (fc.n() == before) {
			t.Errorf("%q: %d, %d sent", c.ct, w.Code, fc.n()-before)
		}
	}
	// A multipart body carrying the right fields under the form type's name.
	mp := "--x\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\n" + tok + "\r\n--x--\r\n"
	r := post(signInH, adminMemberPath, mp, sameOrigin(cookie)...)
	r.Header.Set("Content-Type", "multipart/form-data; boundary=x")
	n := fc.n()
	if w := e.ask(t, r); w.Code != 400 || fc.n() != n {
		t.Errorf("multipart: %d", w.Code)
	}
	// Two Content-Type headers: the first is the one read.
	r = post(signInH, adminMemberPath, grantForm(tok), sameOrigin(cookie)...)
	r.Header["Content-Type"] = []string{"text/plain", "application/x-www-form-urlencoded"}
	if w := e.ask(t, r); w.Code != 400 || fc.n() != n {
		t.Errorf("two types: %d", w.Code)
	}
}

// TestHostile_Methods: any method but POST on the path is 405 with Allow, with
// or without a session, and none reaches the daemon.
func TestHostile_Methods(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	for _, m := range []string{"GET", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE", "PROPFIND", "post", "Post"} {
		for _, withSession := range []bool{true, false} {
			r := hdr(rawReq(m, signInH, adminMemberPath+"?"+grantForm(tok)), "Content-Type", "application/x-www-form-urlencoded")
			if withSession {
				hdr(r, sameOrigin(cookie)...)
			}
			w := e.ask(t, r)
			notReached(t, fmt.Sprintf("%s session=%v", m, withSession), w, fc, 405)
			if a := w.Header().Values("Allow"); len(a) != 1 || a[0] != "POST" {
				t.Errorf("%s: Allow %q", m, a)
			}
			if strings.Contains(w.Body.String(), "new-person") {
				t.Errorf("%s: the query echoed", m)
			}
		}
	}
}

// TestHostile_Path: only the exact path of the sign-in host takes the post.
func TestHostile_Path(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	for _, p := range []string{
		adminMemberPath + "/", adminMemberPath + "//", "/" + adminMemberPath, "/-/admin//member",
		"/-/Admin/member", "/-/admin/Member", "/-/ADMIN/MEMBER", adminMemberPath + "/.", "/-/admin/./member",
		"/-/x/../admin/member", "/-/admin/member%2f", "/-/admin%2fmember", "/-/admin/%6dember", "/-/admin/member%00",
		"/-/admin/member;x", "/-/admin/member%20", "/-/admin/", "/-/admin", "/admin/member", "/-/auth/member",
	} {
		w := e.ask(t, post(signInH, p, grantForm(tok), sameOrigin(cookie)...))
		if w.Code == 303 || w.Code == 200 || w.Header().Get("Location") != "" || fc.n() != 0 {
			t.Errorf("%s: %d %q, %d sent", p, w.Code, w.Header().Get("Location"), fc.n())
		}
	}
	// The path with a query is still the path.
	w := e.ask(t, post(signInH, adminMemberPath+"?x=1", grantForm(tok), sameOrigin(cookie)...))
	if w.Code != 303 {
		t.Errorf("with a query: %d", w.Code)
	}
	// Another host name of the gateway: a project's host, and the sign-in host
	// by another spelling, do not take the post.
	for _, host := range []string{dhostA, dhostB, strings.ToUpper(signInH), signInH + ".", "x." + signInH, studioDom} {
		n := fc.n()
		w := e.do(post(host, adminMemberPath, grantForm(tok), "Origin", "https://"+host, "Sec-Fetch-Site", "same-origin", "Cookie", cookie))
		if fc.n() != n || w.Header().Get("Location") == "/team?done=granted" {
			t.Errorf("host %q: %d %q", host, w.Code, w.Header().Get("Location"))
		}
	}
}

// TestHostile_Session: no session, a session that has ended, or two sessions
// are no session; the refusal carries nothing of the form and leads nowhere.
func TestHostile_Session(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	now := time.Now().Unix()
	expired := sessionCookie + "=" + e.session(t, "_", issuer, subOwnerA, now-40000, 3600)
	other := e.sessionOf(t, "_", subOwnerA)
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA}}
		f.Revoked = []dashfile.Revocation{{Iss: issuer, Sub: subDevA, NotBefore: now + 1000}}
	})
	revoked := sessionCookie + "=" + e.session(t, "_", issuer, subDevA, now-10, 3600)
	for _, c := range []struct {
		name, cookie, tok string
	}{
		{"no cookie", "", tok},
		{"an empty cookie", sessionCookie + "=", tokenOf(sessionCookie + "=")},
		{"garbage", sessionCookie + "=x", tokenOf(sessionCookie + "=x")},
		{"expired", expired, tokenOf(expired)},
		{"revoked", revoked, tokenOf(revoked)},
		{"a project's session", e.sessionOf(t, refA, subOwnerA), tokenOf(e.sessionOf(t, refA, subOwnerA))},
		{"two cookies, both good", cookie + "; " + other, tok},
		{"two cookies, the first good", cookie + "; " + sessionCookie + "=x", tok},
		{"two cookies, the second good", sessionCookie + "=x; " + cookie, tok},
		{"the other cookie name", strings.Replace(cookie, sessionCookie, "other", 1), tok},
	} {
		pairs := []string{"Origin", signInO, "Sec-Fetch-Site", "same-origin"}
		if c.cookie != "" {
			pairs = append(pairs, "Cookie", c.cookie)
		}
		w := e.ask(t, post(signInH, adminMemberPath, grantForm(c.tok), pairs...))
		notReached(t, c.name, w, fc, 401)
		if b := w.Body.String(); strings.Contains(b, "new-person") || strings.Contains(b, c.tok) || strings.Contains(b, refB) {
			t.Errorf("%s: the form is in the answer: %s", c.name, b)
		}
		if v := w.Header().Values("Refresh"); len(v) != 0 {
			t.Errorf("%s: Refresh %q", c.name, v)
		}
		if !strings.Contains(w.Body.String(), `href="/-/auth/login"`) {
			t.Errorf("%s: no way back: %s", c.name, w.Body)
		}
	}
}

// TestHostile_NoLongerAdmin: a table that drops the admin, or the principal's
// issuer, after the page was rendered refuses the post with a valid token.
func TestHostile_NoLongerAdmin(t *testing.T) {
	for _, c := range []struct {
		name string
		mod  func(*dashfile.File)
	}{
		{"no admins", func(f *dashfile.File) { f.Admins = nil }},
		{"another admin", func(f *dashfile.File) { f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerB}} }},
		{"the same subject, another issuer", func(f *dashfile.File) {
			f.Admins = []dashfile.Admin{{Iss: "https://other.test", Sub: subOwnerA}}
		}},
		{"a longer subject", func(f *dashfile.File) { f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA + "x"}} }},
	} {
		e, fc, cookie, tok := hostileEnv(t)
		page := e.askAction(t, get(signInH, "/team", append(navTo("none"), "Cookie", cookie)...), "'self'")
		if !strings.Contains(page.Body.String(), tok) {
			t.Fatalf("%s: no module to start from", c.name)
		}
		e.setTable(t, c.mod)
		w := e.ask(t, post(signInH, adminMemberPath, grantForm(tok), sameOrigin(cookie)...))
		notReached(t, c.name, w, fc, 403)
		if strings.Contains(w.Body.String(), tok) {
			t.Errorf("%s: the token is in the refusal", c.name)
		}
		if w := e.ask(t, get(signInH, "/team", append(navTo("none"), "Cookie", cookie)...)); w.Code != 303 || w.Header().Get("Location") != "/" || strings.Contains(w.Body.String(), tok) {
			t.Errorf("%s: the Team page is still shown: %d", c.name, w.Code)
		}
		if body := e.ask(t, get(signInH, "/", append(navTo("none"), "Cookie", cookie)...)).Body.String(); strings.Contains(body, tok) || strings.Contains(body, `href="/team"`) {
			t.Errorf("%s: the Team page is still offered", c.name)
		}
	}
}

// TestHostile_LocationIsFixed: whatever the form holds, and whatever the
// daemon answers, the redirect is one of the fixed ones and sets no header.
func TestHostile_LocationIsFixed(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	fixed := regexp.MustCompile(`^/team\?done=(granted|changed|removed|unchanged|invited|cancelled|pending|not_admin|no_project|not_member|containment|busy|invalid|unavailable)$`)
	hostile := []string{"x&done=removed#", "/../", "a#b", "a?b", "%0d%0aLocation:+/x", "\\", "//evil.test", "a%0d", "https://evil.test", "'\"<>"}
	for _, s := range hostile {
		for _, role := range []string{"developer", "none", "x"} {
			w := e.ask(t, post(signInH, adminMemberPath, "token="+tok+"&ref="+refA+"&role="+role+"&subject="+s+"&issuer="+s, sameOrigin(cookie)...))
			if l := w.Header().Values("Location"); w.Code != 303 || len(l) != 1 || !fixed.MatchString(l[0]) {
				t.Errorf("%q %s: %d %q", s, role, w.Code, l)
			}
			for _, h := range []string{"Set-Cookie", "Refresh", "Link", "Content-Location"} {
				if v := w.Header().Values(h); len(v) != 0 {
					t.Errorf("%q: %s %q", s, h, v)
				}
			}
			if w.Body.Len() != 0 {
				t.Errorf("%q: a body %q", s, w.Body)
			}
		}
	}
	// The daemon's words are never the redirect's.
	for _, c := range []struct {
		res  wakesock.MemberResult
		err  error
		done string
	}{
		{wakesock.MemberResult{Result: "granted\r\nSet-Cookie: x=1", InForce: true}, nil, "unavailable"},
		{wakesock.MemberResult{Result: "granted#x", InForce: true}, nil, "unavailable"},
		{wakesock.MemberResult{Result: "Granted", InForce: true}, nil, "unavailable"},
		{wakesock.MemberResult{Result: "pending", InForce: true}, nil, "unavailable"},
		{wakesock.MemberResult{Result: "invalid", InForce: true}, nil, "unavailable"},
		{wakesock.MemberResult{Result: "busy", InForce: false}, nil, "unavailable"},
		{wakesock.MemberResult{Result: "", InForce: true}, nil, "unavailable"},
		{wakesock.MemberResult{Result: "granted", InForce: true}, errors.New("not_admin"), "unavailable"},
		{wakesock.MemberResult{Result: "granted", InForce: true}, wakesock.ErrNotAdmin, "not_admin"},
		{wakesock.MemberResult{}, fmt.Errorf("daemon: %w", wakesock.ErrNoProject), "no_project"},
		{wakesock.MemberResult{}, fmt.Errorf("a\r\nb: %w", wakesock.ErrNotMember), "not_member"},
		{wakesock.MemberResult{}, errors.Join(errors.New("x"), wakesock.ErrContainment), "containment"},
		{wakesock.MemberResult{}, errors.New("granted"), "unavailable"},
		{wakesock.MemberResult{}, errors.New("/?done=granted#access\r\nX: y"), "unavailable"},
		{wakesock.MemberResult{}, &url.Error{Op: "x", URL: "y", Err: context.Canceled}, "unavailable"},
	} {
		fc.res, fc.err = c.res, c.err
		w := e.ask(t, post(signInH, adminMemberPath, grantForm(tok), sameOrigin(cookie)...))
		if l := w.Header().Values("Location"); w.Code != 303 || len(l) != 1 || l[0] != "/team?done="+c.done || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Errorf("%+v %v: %d %q", c.res, c.err, w.Code, l)
		}
	}
}

// ctxChanger records the context the daemon's call got.
type ctxChanger struct {
	mu       sync.Mutex
	deadline time.Time
	has      bool
	errAtEnd error
	started  chan struct{}
	release  chan struct{}
}

func (c *ctxChanger) ChangeMember(ctx context.Context, m wakesock.MemberChange) (wakesock.MemberResult, error) {
	c.mu.Lock()
	c.deadline, c.has = ctx.Deadline()
	c.mu.Unlock()
	if c.started != nil {
		c.started <- struct{}{}
	}
	if c.release != nil {
		<-c.release
	}
	c.mu.Lock()
	c.errAtEnd = ctx.Err()
	c.mu.Unlock()
	return wakesock.MemberResult{Result: "granted", InForce: true}, nil
}

// TestHostile_ChangeOutlivesTheBrowser: the daemon's call is bounded and is
// not cancelled by the browser leaving.
func TestHostile_ChangeOutlivesTheBrowser(t *testing.T) {
	e, _, cookie, tok := hostileEnv(t)
	cc := &ctxChanger{started: make(chan struct{}), release: make(chan struct{})}
	e.d.SetMemberChange(cc)
	ctx, cancel := context.WithCancel(context.Background())
	r := post(signInH, adminMemberPath, grantForm(tok), sameOrigin(cookie)...).WithContext(ctx)
	done := make(chan *httptest.ResponseRecorder)
	go func() { done <- e.do(r) }()
	<-cc.started
	cancel()
	close(cc.release)
	w := <-done
	cc.mu.Lock()
	defer cc.mu.Unlock()
	if cc.errAtEnd != nil || w.Header().Get("Location") != "/team?done=granted" {
		t.Errorf("the change was cut short: %v %q", cc.errAtEnd, w.Header().Get("Location"))
	}
	if !cc.has || time.Until(cc.deadline) > wakesock.MemberWait || time.Until(cc.deadline) < wakesock.MemberWait-time.Second {
		t.Errorf("the bound: %v %v", cc.has, time.Until(cc.deadline))
	}
}

// TestHostile_OneInFlight_Many: of many simultaneous posts exactly one reaches
// the daemon and the rest are busy; the lock is let go after a success and
// after an error.
func TestHostile_OneInFlight_Many(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	fc.block, fc.entered = make(chan struct{}), make(chan struct{}, 64)
	const n = 12
	res := make(chan *httptest.ResponseRecorder, n)
	for range n {
		go func() { res <- e.do(post(signInH, adminMemberPath, grantForm(tok), sameOrigin(cookie)...)) }()
	}
	<-fc.entered
	busy := 0
	t.Cleanup(func() {
		if fc.block != nil {
			select {
			case <-fc.block:
			default:
				close(fc.block)
			}
		}
	})
	for range n - 1 {
		var w *httptest.ResponseRecorder
		select {
		case w = <-res:
		case <-time.After(20 * time.Second):
			t.Fatal("a post waits for the one in flight")
		}
		if w.Header().Get("Location") != "/team?done=busy" {
			t.Errorf("a waiting post: %d %q", w.Code, w.Header().Get("Location"))
		}
		busy++
	}
	close(fc.block)
	if w := <-res; w.Header().Get("Location") != "/team?done=granted" {
		t.Errorf("the one: %q", w.Header().Get("Location"))
	}
	if fc.n() != 1 || busy != n-1 {
		t.Errorf("%d reached the daemon, %d busy", fc.n(), busy)
	}
	// After an error, and after a daemon that answers busy, the next goes on.
	fc.block = nil
	for _, err := range []error{errors.New("down"), context.DeadlineExceeded, wakesock.ErrBusy, nil} {
		fc.err = err
		before := fc.n()
		e.ask(t, post(signInH, adminMemberPath, grantForm(tok), sameOrigin(cookie)...))
		if fc.n() != before+1 {
			t.Errorf("after %v the lock was not let go", err)
		}
	}
	// A refused post never takes the lock.
	fc.block, fc.entered = make(chan struct{}), make(chan struct{}, 4)
	go e.do(post(signInH, adminMemberPath, grantForm(tok), sameOrigin(cookie)...))
	<-fc.entered
	for _, body := range []string{"token=x", adminForm(tok, "ref", "x", "subject", "s", "role", "owner")} {
		w := e.ask(t, post(signInH, adminMemberPath, body, sameOrigin(cookie)...))
		if l := w.Header().Get("Location"); l == "/team?done=busy" {
			t.Errorf("a refusal answered busy: %d", w.Code)
		}
	}
	close(fc.block)
}

// TestHostile_ActorIsTheSession: the actor is the principal of the session,
// whoever the form names, under whichever issuer the member is in.
func TestHostile_ActorIsTheSession(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	e.ask(t, post(signInH, adminMemberPath, adminForm(tok, "ref", refA, "issuer", "https://other.test", "subject", subOwnerB, "role", "owner"), sameOrigin(cookie)...))
	if fc.n() != 1 {
		t.Fatal("not sent")
	}
	if m := fc.calls[0]; m.ActorIss != issuer || m.ActorSub != subOwnerA || m.Iss != "https://other.test" || m.Sub != subOwnerB {
		t.Errorf("sent %+v", m)
	}
}

// TestHostile_Counts: refusals are counted under their own cause and a refused
// post is not a change.
func TestHostile_Counts(t *testing.T) {
	e, _, cookie, tok := hostileEnv(t)
	e.signInLines(t)
	e.ask(t, post(signInH, adminMemberPath, grantForm(tok), "Origin", "https://evil.test", "Cookie", cookie))
	e.ask(t, post(signInH, adminMemberPath, grantForm("x"), sameOrigin(cookie)...))
	e.ask(t, post(signInH, adminMemberPath, adminForm(tok, "ref", "x", "subject", "s", "role", "owner"), sameOrigin(cookie)...))
	got := e.signInLines(t)["_"]
	if !strings.Contains(got, " admin_token 1 ") || !strings.Contains(got, " admin_change 1") || !strings.Contains(got, " cross_origin 1 ") {
		t.Errorf("counts %q", got)
	}
}

// hostilePage is the page of the admin and of a developer of the same table,
// with hostile names in it.
func hostilePage(t *testing.T, names ...string) (e *authEnv, admin, dev *httptest.ResponseRecorder) {
	t.Helper()
	e, _ = adminEnv(t)
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA}}
		p := f.Projects[refB]
		p.Name = names[0]
		p.Members = append(p.Members, dashfile.Member{Iss: issuer, Sub: names[1], Role: "read_only"})
		f.Projects[refB] = p
		q := f.Projects[refA]
		q.Name = names[2]
		q.Members = append(q.Members, dashfile.Member{Iss: issuer, Sub: names[3], Role: "developer"})
		f.Projects[refA] = q
	})
	admin = e.askAction(t, get(signInH, "/team", append(navTo("none"), "Cookie", e.sessionNamed2(t, subOwnerA, names[4]))...), "'self'")
	dev = e.ask(t, get(signInH, "/", append(navTo("none"), "Cookie", e.sessionNamed2(t, subDevA, names[4]))...))
	return
}

func (e *authEnv) sessionNamed2(t *testing.T, sub, name string) string {
	return sessionCookie + "=" + e.sessionNamed(t, sub, name)
}

// TestHostile_PageEscaping: names and subjects with markup are text and whole
// attribute values wherever they appear, and the page holds one script and
// one style, which the policy names by hash.
func TestHostile_PageEscaping(t *testing.T) {
	names := []string{
		`</script><script>alert(1)</script>`, `"><img src=x onerror=alert(2)>'&amp;`,
		`'><svg/onload=alert(3)>`, `</style><b onclick="x">&#60;`, `</title><script>alert(5)</script>`,
	}
	_, admin, dev := hostilePage(t, names...)
	for who, w := range map[string]*httptest.ResponseRecorder{"admin": admin, "developer": dev} {
		body := w.Body.String()
		if w.Code != 200 {
			t.Fatalf("%s: %d", who, w.Code)
		}
		for _, bad := range []string{"<img", "<svg/", "<b onclick", "alert(1)</script>", "alert(5)</script>", `onerror=alert(2)>`, `onload=alert(3)>`, "</title><script", "</style><b"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s: %q is in the page", who, bad)
			}
		}
		if strings.Count(body, "<script") != 1 || strings.Count(body, "</script>") != 1 || strings.Count(body, "<style") != 1 || strings.Count(body, "</style>") != 1 {
			t.Errorf("%s: scripts or styles besides the page's own", who)
		}
		// Every attribute value of the projects page decodes to a whole name.
		for _, m := range regexp.MustCompile(`data-find="([^"]*)"`).FindAllStringSubmatch(body, -1) {
			if who == "admin" { // the Team page: e-mail, subject, project names
				break
			}
			v := html.UnescapeString(m[1])
			if i := strings.LastIndex(v, " "); i < 0 || (v[i+1:] != refA && v[i+1:] != refB) {
				t.Errorf("%s: data-find %q", who, v)
			}
		}
	}
	// The names are there, as text, for the admin.
	for _, n := range names[:4] {
		if !strings.Contains(admin.Body.String(), html.EscapeString(n)) {
			t.Errorf("the admin does not see %q as text", n)
		}
	}
	// Names in attribute values come back whole.
	var subs []string
	for _, m := range hiddenRE.FindAllStringSubmatch(admin.Body.String(), -1) {
		if m[1] == "subject" {
			subs = append(subs, html.UnescapeString(m[2]))
		}
	}
	found := false
	for _, s := range subs {
		found = found || s == names[1]
	}
	if !found {
		t.Errorf("the subject is not a whole hidden value: %q", subs)
	}
}

// TestHostile_PageForANonAdmin: a member who is no admin sees nothing of the
// module, of the other projects or of their members, and nothing of the
// query.
func TestHostile_PageForANonAdmin(t *testing.T) {
	e, _ := adminEnv(t)
	const secretName, secretSub, secretMember = "Zq-secret-name", "zq-secret-subject", "zq-secret-member"
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA}}
		p := f.Projects[refB]
		p.Name = secretName
		p.Members = append(p.Members, dashfile.Member{Iss: issuer, Sub: secretMember, Role: "owner"}, dashfile.Member{Iss: "https://other.test", Sub: secretSub, Role: "developer"})
		f.Projects[refB] = p
		member(f, subOwnerA, refB)
	})
	dev := e.sessionOf(t, "_", subDevA)
	tok := tokenOf(dev)
	queries := []string{"", "?done=granted", "?done=not_admin", "?done=<script>alert(1)</script>", "?done=granted&done=granted", "?q=MARKER-Q&done=MARKER-D", "?token=" + tok, "?ref=" + refB}
	for code := range doneText {
		queries = append(queries, "?done="+code)
	}
	for _, q := range queries {
		w := e.ask(t, get(signInH, "/"+q, append(navTo("none"), "Cookie", dev)...))
		body := w.Body.String()
		for _, bad := range []string{refB, secretName, secretSub, secretMember, "<form", "<select", `type="hidden"`, `name="token"`, tok, "supapace admin form", "id=\"access\"", "MARKER-", "alert(1)", "<option", "other.test"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s: %q is on the page", q, bad)
			}
		}
		for _, text := range doneText {
			if strings.Contains(body, html.EscapeString(text)) {
				t.Errorf("%s: a notice %q", q, text)
			}
		}
		if noteRE.MatchString(body) || !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'none'") {
			t.Errorf("%s: note or policy", q)
		}
	}
	// A non-admin's page names no admin, and no one else's subject.
	if body := e.ask(t, get(signInH, "/", append(navTo("none"), "Cookie", dev)...)).Body.String(); strings.Contains(body, subOwnerA) || strings.Contains(body, subOwnerB) {
		t.Errorf("a member's subject on a non-admin's page")
	}
}

// TestHostile_PagePolicyMatchesBody: the hashes of the policy are the hashes
// of the bytes the body holds, for an admin and for a non-admin, with and
// without a notice and with hostile names; and the page has no inline handler
// or style attribute.
func TestHostile_PagePolicyMatchesBody(t *testing.T) {
	_, admin, dev := hostilePage(t, `</script>`, `"><`, `<style>`, `'`, `<b>`)
	e, _ := adminEnv(t)
	adm := e.sessionOf(t, "_", subOwnerA)
	more := e.askAction(t, get(signInH, "/team?done=granted", append(navTo("none"), "Cookie", adm)...), "'self'")
	attr := regexp.MustCompile(`(?i)<[a-z][^>]*\s(on[a-z]+|style)\s*=`)
	for name, w := range map[string]*httptest.ResponseRecorder{"admin": admin, "developer": dev, "admin with notice": more} {
		body := w.Body.String()
		sc, st := scriptRE.FindAllStringSubmatch(body, -1), styleRE.FindAllStringSubmatch(body, -1)
		if len(sc) != 1 || len(st) != 1 {
			t.Fatalf("%s: %d scripts, %d styles", name, len(sc), len(st))
		}
		if sc[0][1] != pickerScript || st[0][1] != pickerStyle {
			t.Errorf("%s: the inline bytes are not the constants", name)
		}
		csp := w.Header().Get("Content-Security-Policy")
		for _, want := range []string{"script-src " + hashOf(sc[0][1]) + ";", "style-src " + hashOf(st[0][1]) + ";"} {
			if !strings.Contains(csp, want) {
				t.Errorf("%s: policy %q lacks %q", name, csp, want)
			}
		}
		if attr.MatchString(body) || strings.Contains(strings.ToLower(body), "javascript:") {
			t.Errorf("%s: an inline handler or style attribute", name)
		}
		if strings.Contains(csp, "unsafe") || strings.Contains(csp, "*") || strings.Contains(csp, "data:") {
			t.Errorf("%s: loose policy %q", name, csp)
		}
		if strings.Contains(csp, "form-action 'self'") != (name != "developer") {
			t.Errorf("%s: form-action in %q", name, csp)
		}
	}
}

// TestHostile_PageWithoutProjects: the page of an admin that is not a project
// member, and of one whose table has no project, still renders the module
// whole with a token and no error.
func TestHostile_PageWithoutProjects(t *testing.T) {
	e, _ := adminEnv(t)
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: "nobody-here"}}
		f.Projects = map[string]dashfile.Project{}
	})
	c := e.sessionOf(t, "_", "nobody-here")
	w := e.askAction(t, get(signInH, "/team", append(navTo("none"), "Cookie", c)...), "'self'")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "no project yet") || strings.Contains(w.Body.String(), "<form") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

// TestHostile_OnlyTheSignInHost: handed to the sign-in handler for a project's
// host, the path is not the access post, whatever the headers and the session.
func TestHostile_OnlyTheSignInHost(t *testing.T) {
	e, fc, cookie, tok := hostileEnv(t)
	r := post(signInH, adminMemberPath, grantForm(tok), sameOrigin(cookie)...)
	w := httptest.NewRecorder()
	serveSignIn(w, r, &dashRequest{Dash: e.d, Ref: refA, Lower: []string{"-", "admin", "member"}})
	if w.Code == 303 || w.Header().Get("Location") != "" || fc.n() != 0 {
		t.Errorf("a project host took the post: %d %q, %d sent", w.Code, w.Header().Get("Location"), fc.n())
	}
}
