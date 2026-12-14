package gateway

import (
	"context"
	"errors"
	"html"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashtok"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// fakeSeen is the daemon's half of the sign-in report: it records every
// report and answers err; with hold set it waits for the context first.
type fakeSeen struct {
	mu    sync.Mutex
	calls []wakesock.Seen
	err   error
	hold  bool
}

func (f *fakeSeen) Seen(ctx context.Context, s wakesock.Seen) error {
	f.mu.Lock()
	f.calls = append(f.calls, s)
	hold, err := f.hold, f.err
	f.mu.Unlock()
	if hold {
		<-ctx.Done()
		return ctx.Err()
	}
	return err
}

func (f *fakeSeen) got() []wakesock.Seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// signInWith signs sub in on host with the extra claims of mod and returns
// the answer and the attempt.
func (e *authEnv) signInWith(t *testing.T, host, sub string, mod func(map[string]any)) (*attemptT, string) {
	t.Helper()
	at := e.login(t, host, "")
	c := idClaims(sub, at.nonce)
	if mod != nil {
		mod(c)
	}
	return &at, idToken(t, issuerSigner, c)
}

// TestSignIn_EmailInTheSession_SeenReported: a token's e-mail, in its form,
// is the session's, and the sign-in is reported to the daemon once; a token
// without one, or with email_verified false, reports nothing.
func TestSignIn_EmailInTheSession_SeenReported(t *testing.T) {
	e := newAuthEnv(t)
	fs := &fakeSeen{}
	e.d.SetSeen(fs)
	for _, c := range []struct {
		name, host, ref string
		mod             func(map[string]any)
		email           string
	}{
		{"an e-mail", signInH, "_", func(c map[string]any) { c["email"] = "Ada@Example.TEST" }, "ada@example.test"},
		{"an e-mail on a project host", dhostA, refA, func(c map[string]any) { c["email"] = "ada@example.test" }, "ada@example.test"},
		{"none", signInH, "_", nil, ""},
		{"not verified", signInH, "_", func(c map[string]any) { c["email"], c["email_verified"] = "ada@example.test", false }, ""},
		{"not an address", signInH, "_", func(c map[string]any) { c["email"] = "ada" }, ""},
	} {
		before := len(fs.got())
		at, tok := e.signInWith(t, c.host, subOwnerA, c.mod)
		w := e.sessionPost(t, c.host, tok, at.state, at.cookie)
		s, _ := e.signedIn(t, c.name, w, *at, c.ref, subOwnerA)
		if s.Email != c.email {
			t.Errorf("%s: session e-mail %q, want %q", c.name, s.Email, c.email)
		}
		got := fs.got()[before:]
		want := []wakesock.Seen{{Iss: issuer, Sub: subOwnerA, Email: c.email}}
		if c.email == "" {
			want = nil
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: reports %+v, want %+v", c.name, got, want)
		}
	}
	// The page that follows names the e-mail, not the subject.
	at, tok := e.signInWith(t, signInH, "nobody", func(c map[string]any) { c["email"] = "who@example.test" })
	w := e.sessionPost(t, signInH, tok, at.state, at.cookie)
	line := sessionLineRE.FindStringSubmatch(cookies(w)[1])[1]
	body := e.ask(t, get(signInH, "/", append(navTo("none"), "Cookie", sessionCookie+"="+line)...)).Body.String()
	if !strings.Contains(body, "Signed in as <bdi>who@example.test</bdi>") || strings.Contains(body, "nobody") {
		t.Errorf("the page after the sign-in: %s", body)
	}
}

// TestSignIn_SeenNeverFailsOrStalls: a daemon that refuses the report, or
// does not answer, neither fails the sign-in nor holds it past the wait; the
// failure is counted.
func TestSignIn_SeenNeverFailsOrStalls(t *testing.T) {
	e := newAuthEnv(t)
	old := seenWait
	seenWait = 200 * time.Millisecond
	t.Cleanup(func() { seenWait = old })
	email := func(c map[string]any) { c["email"] = "ada@example.test" }
	e.signInLines(t)
	for _, fs := range []*fakeSeen{{err: wakesock.ErrUnavailable}, {err: errors.New("x")}, {hold: true}} {
		e.d.SetSeen(fs)
		at, tok := e.signInWith(t, signInH, subOwnerA, email)
		start := time.Now()
		w := e.sessionPost(t, signInH, tok, at.state, at.cookie)
		if took := time.Since(start); took > seenWait+time.Second {
			t.Errorf("the sign-in took %v", took)
		}
		if s, next := e.signedIn(t, "a failing report", w, *at, "_", subOwnerA); next != "/" || s.Email != "ada@example.test" {
			t.Errorf("session %+v, next %q", s, next)
		}
		if len(fs.got()) != 1 {
			t.Errorf("%d reports", len(fs.got()))
		}
	}
	if got := e.signInLines(t)["_"]; !strings.Contains(got, " ok 3 ") || !strings.HasSuffix(got, " seen_unavailable 3 seen_skipped 0") {
		t.Errorf("counts %q", got)
	}
	// Nobody to report to: the sign-in as before.
	e.d.SetSeen(nil)
	at, tok := e.signInWith(t, signInH, subOwnerA, email)
	e.signedIn(t, "no reporter", e.sessionPost(t, signInH, tok, at.state, at.cookie), *at, "_", subOwnerA)
}

// TestAdminMember_ByEmail: the post names a person by e-mail or by subject,
// exactly one; the e-mail is sent in its form, with the issuer never read;
// invited and cancelled are outcomes in force.
func TestAdminMember_ByEmail(t *testing.T) {
	e, fc := adminEnv(t)
	admin := e.sessionOf(t, "_", subOwnerA)
	tok := tokenOf(admin)
	for _, c := range []struct {
		name string
		kv   []string
	}{
		{"both", []string{"ref", refA, "subject", "s", "email", "a@x.test", "role", "owner"}},
		{"both, the subject empty", []string{"ref", refA, "subject", "", "email", "a@x.test", "role", "owner"}},
		{"neither", []string{"ref", refA, "role", "owner"}},
		{"an empty e-mail", []string{"ref", refA, "email", "", "role", "owner"}},
		{"no @", []string{"ref", refA, "email", "ax.test", "role", "owner"}},
		{"two @", []string{"ref", refA, "email", "a@b@x.test", "role", "owner"}},
		{"a space", []string{"ref", refA, "email", "a b@x.test", "role", "owner"}},
		{"a space at an end", []string{"ref", refA, "email", "a@x.test ", "role", "owner"}},
		{"not ASCII", []string{"ref", refA, "email", "é@x.test", "role", "owner"}},
		{"too long", []string{"ref", refA, "email", strings.Repeat("a", 250) + "@x.test", "role", "owner"}},
		{"two e-mails", []string{"ref", refA, "email", "a@x.test", "email", "b@x.test", "role", "owner"}},
		{"a bad role", []string{"ref", refA, "email", "a@x.test", "role", "admin"}},
		{"a bad ref", []string{"ref", "x", "email", "a@x.test", "role", "owner"}},
	} {
		w := e.adminPost(t, adminForm(tok, c.kv...), sameOrigin(admin)...)
		if w.Code != 303 || w.Header().Get("Location") != "/team?done=invalid" {
			t.Errorf("%s: %d %q", c.name, w.Code, w.Header().Get("Location"))
		}
	}
	if fc.n() != 0 {
		t.Fatalf("the daemon was asked %d times", fc.n())
	}
	for _, c := range []struct {
		result, done string
		kv           []string
		want         wakesock.MemberChange
	}{
		{"invited", "invited", []string{"ref", refB, "email", "New.Person@Example.TEST", "role", "developer", "issuer", "https://evil.test"},
			wakesock.MemberChange{ActorIss: issuer, ActorSub: subOwnerA, Ref: refB, Role: "developer", Email: "new.person@example.test"}},
		{"granted", "granted", []string{"ref", refA, "email", "known@example.test", "role", "owner"},
			wakesock.MemberChange{ActorIss: issuer, ActorSub: subOwnerA, Ref: refA, Role: "owner", Email: "known@example.test"}},
		{"cancelled", "cancelled", []string{"ref", refB, "email", "new.person@example.test", "role", "none"},
			wakesock.MemberChange{ActorIss: issuer, ActorSub: subOwnerA, Ref: refB, Role: "", Email: "new.person@example.test"}},
	} {
		fc.res = wakesock.MemberResult{Result: c.result, InForce: true}
		w := e.adminPost(t, adminForm(tok, c.kv...), sameOrigin(admin)...)
		if w.Code != 303 || w.Header().Get("Location") != "/team?done="+c.done {
			t.Errorf("%s: %d %q", c.result, w.Code, w.Header().Get("Location"))
		}
		if got := fc.calls[len(fc.calls)-1]; got != c.want || (got.Sub == "") == (got.Email == "") {
			t.Errorf("%s: sent %+v, want %+v", c.result, got, c.want)
		}
	}
	fc.res = wakesock.MemberResult{Result: "invited"}
	if w := e.adminPost(t, adminForm(tok, "ref", refB, "email", "a@x.test", "role", "owner"), sameOrigin(admin)...); w.Header().Get("Location") != "/team?done=pending" {
		t.Errorf("an invitation not in force: %q", w.Header().Get("Location"))
	}
}

// TestAdminMember_ByEmail_RefusedInOrder: the post by e-mail meets every
// check of the post by subject, in the same order, before the daemon.
func TestAdminMember_ByEmail_RefusedInOrder(t *testing.T) {
	e, fc := adminEnv(t)
	admin := e.sessionOf(t, "_", subOwnerA)
	dev := e.sessionOf(t, "_", subOwnerB)
	body := func(tok string) string {
		return adminForm(tok, "ref", refA, "email", "a@x.test", "role", "owner")
	}
	set := func(pairs []string, k, v string) []string {
		out := slices.Clone(pairs)
		for i := 0; i < len(out); i += 2 {
			if out[i] == k {
				out[i+1] = v
			}
		}
		return out
	}
	for _, c := range []struct {
		name   string
		body   string
		pairs  []string
		status int
	}{
		// Each fails its own check and would fail every later one too.
		{"another origin", body("x"), set(sameOrigin(dev), "Origin", "https://evil.test"), 403},
		{"same-site", body("x"), set(sameOrigin(dev), "Sec-Fetch-Site", "same-site"), 403},
		{"no session", body("x"), set(sameOrigin(dev), "Cookie", "x=y"), 401},
		{"a wrong token", body("x"), sameOrigin(dev), 403},
		{"no admin", body(tokenOf(dev)), sameOrigin(dev), 403},
	} {
		w := e.adminPost(t, c.body, c.pairs...)
		if w.Code != c.status || w.Header().Get("Location") != "" {
			t.Errorf("%s: %d %q", c.name, w.Code, w.Header().Get("Location"))
		}
	}
	if w := e.adminPost(t, body(tokenOf(dev)), sameOrigin(dev)...); !strings.Contains(w.Body.String(), "not an admin") {
		t.Errorf("the non-admin's refusal: %s", w.Body)
	}
	if w := e.adminPost(t, body("x"), sameOrigin(admin)...); !strings.Contains(w.Body.String(), "not one of this session") {
		t.Errorf("the token's refusal: %s", w.Body)
	}
	if fc.n() != 0 {
		t.Errorf("the daemon was asked %d times", fc.n())
	}
}

// TestMemberChange_Email: the form's e-mail, in its form, is the change's;
// the subject form keeps its rules.
func TestMemberChange_Email(t *testing.T) {
	for _, c := range []struct {
		f    url.Values
		ok   bool
		want wakesock.MemberChange
	}{
		{url.Values{"ref": {refA}, "email": {"A@B.test"}, "role": {"owner"}}, true, wakesock.MemberChange{Ref: refA, Role: "owner", Email: "a@b.test"}},
		{url.Values{"ref": {refA}, "email": {"a@b.test"}, "issuer": {"x"}, "role": {"none"}}, true, wakesock.MemberChange{Ref: refA, Email: "a@b.test"}},
		{url.Values{"ref": {refA}, "email": {"a@b.test"}, "subject": {"s"}, "role": {"owner"}}, false, wakesock.MemberChange{}},
		{url.Values{"ref": {refA}, "role": {"owner"}}, false, wakesock.MemberChange{}},
		{url.Values{"ref": {refA}, "subject": {"s"}, "role": {"owner"}}, true, wakesock.MemberChange{Ref: refA, Sub: "s", Role: "owner"}},
	} {
		m, ok := memberChange(c.f)
		if ok != c.ok || ok && m != c.want {
			t.Errorf("%v: %+v %v, want %+v %v", c.f, m, ok, c.want, c.ok)
		}
	}
}

// TestNotAMember_EmailHidesTheSubject: the refusal of a project's page to a
// signed-in person who is not its member shows the subject only when the
// session has no e-mail; with one, an admin invites the address instead.
func TestNotAMember_EmailHidesTheSubject(t *testing.T) {
	e := newAuthEnv(t)
	for _, c := range []struct {
		email string
		shown bool
	}{{"", true}, {"ro@x.test", false}} {
		now := time.Now().Unix()
		tok, err := dashtok.SignSession(e.priv, dashtok.Session{Iss: issuer, Sub: subROA, Email: c.email, Ref: refB, Bid: testBid, Iat: now - 10, Exp: now + 3590})
		if err != nil {
			t.Fatal(err)
		}
		w := e.ask(t, get(dhostB, "/project/x", append(navTo("same-origin"), "Accept", "text/html", "Cookie", sessionCookie+"="+tok)...))
		body := w.Body.String()
		if w.Code != 403 || !strings.Contains(body, html.EscapeString(refusedText["not_a_member"])) {
			t.Fatalf("%q: %d %s", c.email, w.Code, body)
		}
		if got := strings.Contains(body, "<code>"+subROA+"</code>") || strings.Contains(body, textSubject); got != c.shown {
			t.Errorf("e-mail %q: subject shown %v, want %v: %s", c.email, got, c.shown, body)
		}
	}
}

// blockingSeen holds every report until release is closed or its context
// ends.
type blockingSeen struct {
	fakeSeen
	release chan struct{}
}

func (b *blockingSeen) Seen(ctx context.Context, s wakesock.Seen) error {
	b.fakeSeen.Seen(ctx, s)
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return ctx.Err()
}

// TestSignIn_SeenInFlightCapped: with maxSeenSends reports held by the
// daemon, the next sign-in sends none, completes at once and counts the skip.
func TestSignIn_SeenInFlightCapped(t *testing.T) {
	e := newAuthEnv(t)
	old := seenWait
	seenWait = 3 * time.Second
	t.Cleanup(func() { seenWait = old })
	bs := &blockingSeen{release: make(chan struct{})}
	e.d.SetSeen(bs)
	email := func(c map[string]any) { c["email"] = "ada@example.test" }
	e.signInLines(t)
	var wg sync.WaitGroup
	for range maxSeenSends {
		at, tok := e.signInWith(t, signInH, subOwnerA, email)
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.sessionPost(t, signInH, tok, at.state, at.cookie)
		}()
	}
	for deadline := time.Now().Add(2 * time.Second); len(bs.got()) < maxSeenSends; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%d reports in flight", len(bs.got()))
		}
	}
	at, tok := e.signInWith(t, signInH, subOwnerA, email)
	start := time.Now()
	w := e.sessionPost(t, signInH, tok, at.state, at.cookie)
	if took := time.Since(start); took > time.Second {
		t.Errorf("the sign-in over the cap took %v", took)
	}
	if s, next := e.signedIn(t, "over the cap", w, *at, "_", subOwnerA); next != "/" || s.Email != "ada@example.test" {
		t.Errorf("session %+v, next %q", s, next)
	}
	close(bs.release)
	wg.Wait()
	if n := len(bs.got()); n != maxSeenSends {
		t.Errorf("%d reports, want %d", n, maxSeenSends)
	}
	if got := e.signInLines(t)["_"]; !strings.Contains(got, " ok 5 ") || !strings.HasSuffix(got, " seen_skipped 1") {
		t.Errorf("counts %q", got)
	}
}
