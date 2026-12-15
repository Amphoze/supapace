package adminapi

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/wakesock"
)

type adminDocT struct {
	Issuer     string `json:"issuer"`
	Subject    string `json:"subject"`
	Generation *int64 `json:"dashboard_generation"`
}

// The operator adds, lists and removes dashboard admins; each change is
// pushed. An add widens access and is refused while containment is
// unverified; a removal never is.
func TestAdmins_AddListRemove(t *testing.T) {
	e := newEnv(t)
	d := e.withDash(t, "dprj")
	log := logs(t)
	if b := e.wantOK(t, "GET", "/v1/dashboard/admins", "", 200); strings.TrimSpace(string(b)) != `{"admins":[]}` {
		t.Fatalf("empty: %s", b)
	}
	e.wantCode(t, "POST", "/v1/dashboard/admins", `{"subject":"alice"}`, 409, "conflict") // no issuer to default to
	e.setIssuer(t)
	var a adminDocT
	strict(t, e.wantOK(t, "POST", "/v1/dashboard/admins", `{"subject":"alice"}`, 200), &a)
	if a.Issuer != dashIss || a.Subject != "alice" || a.Generation == nil || *a.Generation <= 0 {
		t.Fatalf("add: %+v", a)
	}
	e.wantOK(t, "POST", "/v1/dashboard/admins", `{"issuer":"https://other.example.test","subject":"bob"}`, 200)
	e.wantCode(t, "POST", "/v1/dashboard/admins", `{"subject":"alice"}`, 409, "conflict")
	var l struct {
		Admins []struct {
			Issuer  string `json:"issuer"`
			Subject string `json:"subject"`
			AddedAt string `json:"added_at"`
		} `json:"admins"`
	}
	strict(t, e.wantOK(t, "GET", "/v1/dashboard/admins", "", 200), &l)
	if len(l.Admins) != 2 || l.Admins[0].Subject != "alice" || l.Admins[1].Issuer != "https://other.example.test" || !strings.HasSuffix(l.Admins[0].AddedAt, "Z") {
		t.Fatalf("list: %+v", l)
	}
	if !strings.Contains(log.String(), "dashboard admin changed") || !strings.Contains(log.String(), "by=operator") {
		t.Fatalf("log: %s", log)
	}
	e.ops.failed = true
	e.wantCode(t, "POST", "/v1/dashboard/admins", `{"subject":"carol"}`, 503, "containment_failed")
	strict(t, e.wantOK(t, "POST", "/v1/dashboard/admins/remove", `{"subject":"alice"}`, 200), &a)
	e.ops.failed = false
	e.wantCode(t, "POST", "/v1/dashboard/admins/remove", `{"subject":"alice"}`, 404, "not_found")
	for _, b := range []string{`{}`, `{"subject":""}`, `{"subject":"x","role":"owner"}`, `{"subject":"x","issuer":""}`, `{"subject":"a\u0007"}`} {
		e.wantCode(t, "POST", "/v1/dashboard/admins", b, 400, "bad_request")
	}
	pushes := 0
	for _, c := range d.Calls() {
		if c == "push" {
			pushes++
		}
	}
	if pushes != 4 { // the issuer, two adds, one removal
		t.Fatalf("calls %q", d.Calls())
	}
	d.pushErr = errors.New("disk full")
	n := e.notInForce(t, "POST", "/v1/dashboard/admins", `{"subject":"dave"}`)
	if n.Subject != "dave" {
		t.Fatalf("not in force: %+v", n)
	}
}

// changer is the dashboard admins' member change on the env's store, with
// every dashboard capability.
func (e *env) changer(t *testing.T) (*MemberChanger, *dash) {
	t.Helper()
	d := e.withDash(t, "dprj")
	ops := struct {
		*fakeOps
		domainCap
		pushCap
		rotCap
		jobsCap
	}{e.ops, domainCap{d}, pushCap{d}, rotCap{d}, jobsCap{d}}
	return NewMemberChanger(e.st, e.kek, ops, "sp.test", e.p, nodecfg.Default("sp.test").NodeID), d
}

func TestMemberChanger(t *testing.T) {
	e := newEnv(t)
	c, d := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	log := logs(t)
	ctx := context.Background()
	ch := func(sub, role string) wakesock.MemberChange {
		return wakesock.MemberChange{ActorIss: dashIss, ActorSub: "boss", Ref: demoRef, Sub: sub, Role: role}
	}
	// Not an admin: refused before anything is read.
	if _, err := c.ChangeMember(ctx, ch("alice", "developer")); !errors.Is(err, wakesock.ErrNotAdmin) {
		t.Fatalf("not an admin: %v", err)
	}
	if e.role(t, dashIss, "alice") != "" || len(d.Calls()) != 1 { // the issuer's push alone
		t.Fatalf("a refused change wrote: %q", d.Calls())
	}
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	want := func(m wakesock.MemberChange, result string) {
		t.Helper()
		r, err := c.ChangeMember(ctx, m)
		if err != nil || r != (wakesock.MemberResult{Result: result, InForce: true}) {
			t.Fatalf("%+v: %+v %v, want %s", m, r, err, result)
		}
	}
	want(ch("alice", "developer"), "granted")
	want(ch("alice", "developer"), "unchanged")
	want(ch("alice", "owner"), "changed")
	if e.role(t, dashIss, "alice") != "owner" {
		t.Fatal("not raised")
	}
	if !strings.Contains(log.String(), `by="\"`+dashIss+`\" \"boss\""`) || !strings.Contains(log.String(), "member added") {
		t.Fatalf("log: %s", log)
	}
	// An owner removed: the service key is rotated, as the CLI's default.
	calls := len(d.Calls())
	want(ch("alice", ""), "removed")
	if got := d.Calls()[calls:]; len(got) < 1 || got[0] != "rotate-member owner>" {
		t.Fatalf("removal calls %q", got)
	}
	if _, err := c.ChangeMember(ctx, ch("alice", "")); !errors.Is(err, wakesock.ErrNotMember) {
		t.Fatalf("removal of none: %v", err)
	}
	// A named issuer is taken as given.
	other := ch("bob", "read_only")
	other.Iss = "https://other.example.test"
	want(other, "granted")
	if e.role(t, "https://other.example.test", "bob") != "read_only" {
		t.Fatal("bob not added under his issuer")
	}
	// Containment unverified: a widening is refused, a narrowing served.
	want(ch("carol", "developer"), "granted")
	e.ops.failed = true
	for _, m := range []wakesock.MemberChange{ch("dave", "read_only"), ch("carol", "owner")} {
		if _, err := c.ChangeMember(ctx, m); !errors.Is(err, wakesock.ErrContainment) {
			t.Fatalf("%+v without containment: %v", m, err)
		}
	}
	// A developer lowered: the key it could read stays valid, and the result says so.
	if r, err := c.ChangeMember(ctx, ch("carol", "read_only")); err != nil || r != (wakesock.MemberResult{Result: "changed", InForce: true, KeyKept: true}) {
		t.Fatalf("developer lowered: %+v %v", r, err)
	}
	e.ops.failed = false
	// Committed, not in force: the admin API's not_in_force.
	d.pushErr = errors.New("disk full")
	if r, err := c.ChangeMember(ctx, ch("carol", "")); err != nil || r != (wakesock.MemberResult{Result: "removed", InForce: false}) {
		t.Fatalf("not in force: %+v %v", r, err)
	}
	if e.role(t, dashIss, "carol") != "" {
		t.Fatal("carol is still a member")
	}
	d.pushErr = nil
	// One line for it, naming actor, ref, target and what is owed; none for
	// a change in force or a defined refusal.
	lines := func(msg string) []string {
		var out []string
		for _, l := range strings.Split(log.String(), "\n") {
			if strings.Contains(l, msg) {
				out = append(out, l)
			}
		}
		return out
	}
	nl := lines("not yet in force\"")
	if len(nl) != 1 || !strings.Contains(nl[0], "level=WARN") || !strings.Contains(nl[0], `actor="\"`+dashIss+`\" \"boss\""`) ||
		!strings.Contains(nl[0], "ref="+demoRef) || !strings.Contains(nl[0], `target="\"\" \"carol\""`) || !strings.Contains(nl[0], "disk full") {
		t.Fatalf("not-in-force line: %q", nl)
	}
	if fl := lines("dashboard member change failed"); len(fl) != 0 {
		t.Fatalf("a refusal or success was logged as failed: %q", fl)
	}
	// A failure that is no defined refusal: one line with its cause.
	d.domain = ""
	if _, err := c.ChangeMember(ctx, ch("erin", "developer")); err == nil || refusal(err) {
		t.Fatalf("no studio domain: %v", err)
	}
	d.domain = "studio.example.test"
	// A developer removed while the push fails: not in force, and the key kept said.
	want(ch("frank", "developer"), "granted")
	d.pushErr = errors.New("disk full")
	if r, err := c.ChangeMember(ctx, ch("frank", "")); err != nil || r != (wakesock.MemberResult{Result: "removed", InForce: false, KeyKept: true}) {
		t.Fatalf("developer removed, not in force: %+v %v", r, err)
	}
	d.pushErr = nil
	fl := lines("dashboard member change failed")
	if len(fl) != 1 || !strings.Contains(fl[0], `target="\"\" \"erin\""`) || !strings.Contains(fl[0], "studio domain") {
		t.Fatalf("failure line: %q", fl)
	}
	// A project that is not here, not live or unknown.
	for _, m := range []wakesock.MemberChange{{ActorIss: dashIss, ActorSub: "boss", Ref: "zzzz0000000000000000", Sub: "x", Role: "owner"}} {
		if _, err := c.ChangeMember(ctx, m); !errors.Is(err, wakesock.ErrNoProject) {
			t.Fatalf("unknown project: %v", err)
		}
	}
	elsewhere := NewMemberChanger(e.st, e.kek, c.a.ops, "sp.test", e.p, "another-node")
	if _, err := elsewhere.ChangeMember(ctx, ch("x", "owner")); !errors.Is(err, wakesock.ErrNoProject) {
		t.Fatalf("a project of another node: %v", err)
	}
	// A removed admin is refused at once, by the store, not the file.
	must(t, e.st.RemoveAdmin(ctx, dashIss, "boss"))
	if _, err := c.ChangeMember(ctx, ch("bob", "")); !errors.Is(err, wakesock.ErrNotAdmin) {
		t.Fatalf("a removed admin: %v", err)
	}
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	e.deleted(t, demoRef)
	if _, err := c.ChangeMember(ctx, ch("x", "owner")); !errors.Is(err, wakesock.ErrNoProject) {
		t.Fatalf("a deleted project: %v", err)
	}
}
