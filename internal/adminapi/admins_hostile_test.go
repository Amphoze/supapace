package adminapi

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/wakesock"
)

// snapshot is what a refused change must leave alone: the member rows, the
// admin rows, the dashboard's and the node's recorded calls, and the log.
type snapshot struct {
	members, admins string
	dash, ops       []string
}

func (e *env) snap(t *testing.T, d *dash) snapshot {
	t.Helper()
	ctx := context.Background()
	var s snapshot
	ms, err := e.st.ListMembers(ctx, demoRef)
	must(t, err)
	for _, m := range ms {
		s.members += fmt.Sprintf("%s|%s|%s;", m.Issuer, m.Subject, m.Role)
	}
	as, err := e.st.ListAdmins(ctx)
	must(t, err)
	for _, a := range as {
		s.admins += a.Issuer + "|" + a.Subject + ";"
	}
	s.dash, s.ops = d.Calls(), e.ops.Calls()
	return s
}

func (s snapshot) same(o snapshot) bool {
	return s.members == o.members && s.admins == o.admins && slices.Equal(s.dash, o.dash) && slices.Equal(s.ops, o.ops)
}

func mc(actorIss, actorSub, iss, sub, role string) wakesock.MemberChange {
	return wakesock.MemberChange{ActorIss: actorIss, ActorSub: actorSub, Ref: demoRef, Iss: iss, Sub: sub, Role: role}
}

// Not an admin: ErrNotAdmin whatever else is wrong with the request (an
// unknown project, a removal of a non-member, no sign-in issuer on the node),
// so nothing but the admin list is consulted, and nothing is written. A
// near-miss of an admin's principal is not an admin.
func TestMemberChangerHostile_NotAdminReadsAndWritesNothing(t *testing.T) {
	e := newEnv(t)
	c, d := e.changer(t)
	e.active(t, demoRef)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	before := e.snap(t, d)
	for name, m := range map[string]wakesock.MemberChange{
		"unknown project, no issuer on the node": {ActorIss: dashIss, ActorSub: "nobody", Ref: "zzzz0000000000000000", Sub: "x", Role: "owner"},
		"removal of a non-member":                mc(dashIss, "nobody", "", "ghost", ""),
		"an add":                                 mc(dashIss, "nobody", "", "alice", "owner"),
		"another issuer, same subject":           mc("https://other.example.test", "boss", "", "alice", "owner"),
		"subject in another case":                mc(dashIss, "Boss", "", "alice", "owner"),
		"subject with a space":                   mc(dashIss, "boss ", "", "alice", "owner"),
		"empty actor issuer":                     mc("", "boss", "", "alice", "owner"),
		"empty actor subject":                    mc(dashIss, "", "", "alice", "owner"),
		"both empty":                             mc("", "", "", "alice", "owner"),
		"the issuer swapped with the subject":    mc("boss", dashIss, "", "alice", "owner"),
		"a member that is no admin":              mc(dashIss, "alice", "", "bob", "owner"),
	} {
		if r, err := c.ChangeMember(ctx, m); !errors.Is(err, wakesock.ErrNotAdmin) || r != (wakesock.MemberResult{}) {
			t.Errorf("%s: %+v %v", name, r, err)
		}
	}
	if after := e.snap(t, d); !before.same(after) {
		t.Errorf("a refused change touched state:\nbefore %+v\nafter  %+v", before, after)
	}
}

// The actor's issuer is never defaulted: with the node's issuer set and an
// admin row under it, an actor named without an issuer is no admin; and the
// admin row of a bare subject under another issuer does not admit it.
func TestMemberChangerHostile_ActorIssuerNeverDefaulted(t *testing.T) {
	e := newEnv(t)
	c, d := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	before := e.snap(t, d)
	if _, err := c.ChangeMember(ctx, mc("", "boss", "", "alice", "owner")); !errors.Is(err, wakesock.ErrNotAdmin) {
		t.Fatalf("empty actor issuer: %v", err)
	}
	if !before.same(e.snap(t, d)) {
		t.Fatal("wrote")
	}
	// the target's issuer "" is the node's issuer: alice lands under it
	if r, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "alice", "developer")); err != nil || r.Result != "granted" {
		t.Fatalf("%+v %v", r, err)
	}
	if e.role(t, dashIss, "alice") != "developer" || e.role(t, "", "alice") != "" {
		t.Fatal("alice not under the node's issuer")
	}
	// an explicit issuer, the same as the node's, is the same member
	if r, err := c.ChangeMember(ctx, mc(dashIss, "boss", dashIss, "alice", "developer")); err != nil || r.Result != "unchanged" {
		t.Fatalf("explicit issuer: %+v %v", r, err)
	}
	// and one that differs is another member
	if r, err := c.ChangeMember(ctx, mc(dashIss, "boss", "https://other.example.test", "alice", "developer")); err != nil || r.Result != "granted" {
		t.Fatalf("other issuer: %+v %v", r, err)
	}
	// the admin is checked on her own issuer, not the target's
	must(t, e.st.AddAdmin(ctx, "https://other.example.test", "ops"))
	if _, err := c.ChangeMember(ctx, mc(dashIss, "ops", "", "carol", "owner")); !errors.Is(err, wakesock.ErrNotAdmin) {
		t.Fatalf("admin under another issuer, claimed under the node's: %v", err)
	}
	if r, err := c.ChangeMember(ctx, mc("https://other.example.test", "ops", "", "carol", "owner")); err != nil || r.Result != "granted" {
		t.Fatalf("admin under another issuer: %+v %v", r, err)
	}
}

// With no sign-in issuer on the node, a target issuer "" cannot be resolved:
// nothing is written and the answer is no admin-check error; a named issuer
// still works.
func TestMemberChangerHostile_NoNodeIssuer(t *testing.T) {
	e := newEnv(t)
	c, d := e.changer(t)
	e.active(t, demoRef)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	before := e.snap(t, d)
	_, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "alice", "owner"))
	if err == nil || errors.Is(err, wakesock.ErrNotAdmin) || errors.Is(err, wakesock.ErrNoProject) || errors.Is(err, wakesock.ErrContainment) {
		t.Errorf("no issuer: %v", err)
	}
	if !before.same(e.snap(t, d)) {
		t.Error("wrote without an issuer")
	}
	if r, err := c.ChangeMember(ctx, mc(dashIss, "boss", "https://other.example.test", "alice", "owner")); err != nil || r.Result != "granted" {
		t.Errorf("named issuer: %+v %v", r, err)
	}
}

// An admin removed between two calls is refused at once; the removal of her
// admin row does not remove the members she added, and a re-add makes her an
// admin again.
func TestMemberChangerHostile_ActorRemovedBetweenCalls(t *testing.T) {
	e := newEnv(t)
	c, d := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	if r, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "alice", "owner")); err != nil || r.Result != "granted" {
		t.Fatalf("%+v %v", r, err)
	}
	must(t, e.st.RemoveAdmin(ctx, dashIss, "boss"))
	before := e.snap(t, d)
	for _, m := range []wakesock.MemberChange{mc(dashIss, "boss", "", "alice", ""), mc(dashIss, "boss", "", "alice", "read_only"),
		mc(dashIss, "boss", "", "alice", "owner"), mc(dashIss, "boss", "", "bob", "owner")} {
		if _, err := c.ChangeMember(ctx, m); !errors.Is(err, wakesock.ErrNotAdmin) {
			t.Errorf("%+v: %v", m, err)
		}
	}
	if !before.same(e.snap(t, d)) || e.role(t, dashIss, "alice") != "owner" {
		t.Error("a removed admin changed something")
	}
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	if r, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "alice", "")); err != nil || r.Result != "removed" {
		t.Errorf("re-added: %+v %v", r, err)
	}
}

// Actor equals target: an admin changes her own membership like anyone's, and
// it never touches her admin row.
func TestMemberChangerHostile_ActorIsTarget(t *testing.T) {
	e := newEnv(t)
	c, _ := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	steps := []struct{ role, want string }{{"developer", "granted"}, {"developer", "unchanged"}, {"owner", "changed"}, {"read_only", "changed"}, {"", "removed"}}
	for _, s := range steps {
		r, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "boss", s.role))
		if err != nil || r.Result != s.want || !r.InForce {
			t.Fatalf("self %q: %+v %v, want %s", s.role, r, err, s.want)
		}
		if is, _ := e.st.IsAdmin(ctx, dashIss, "boss"); !is {
			t.Fatalf("self %q: no longer an admin", s.role)
		}
	}
	if _, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "boss", "")); !errors.Is(err, wakesock.ErrNotMember) {
		t.Fatalf("self removal of a non-member: %v", err)
	}
	// an admin is not a member by being an admin
	if e.role(t, dashIss, "boss") != "" {
		t.Fatal("an admin became a member")
	}
}

// Each result, and the in_force flag, on every transition of roles; "unchanged"
// writes nothing at all, not even a push, and answers in force even when a push
// would fail.
func TestMemberChangerHostile_EveryTransition(t *testing.T) {
	e := newEnv(t)
	c, d := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	roles := []string{"owner", "developer", "read_only"}
	n := 0
	for _, from := range roles {
		for _, to := range append(slices.Clone(roles), "") {
			n++
			sub := fmt.Sprintf("u%d", n)
			if r, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", sub, from)); err != nil || r != (wakesock.MemberResult{Result: "granted", InForce: true}) {
				t.Fatalf("grant %s: %+v %v", from, r, err)
			}
			before := e.snap(t, d)
			want := "changed"
			switch {
			case to == "":
				want = "removed"
			case to == from:
				want = "unchanged"
			}
			// A developer removed or lowered leaves valid the key it could
			// read (an owner's is rotated by default): the result says so.
			kept := from == "developer" && (to == "" || to == "read_only")
			r, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", sub, to))
			if err != nil || r != (wakesock.MemberResult{Result: want, InForce: true, KeyKept: kept}) {
				t.Errorf("%s -> %q: %+v %v, want %s", from, to, r, err, want)
			}
			if to != "" && e.role(t, dashIss, sub) != to || to == "" && e.role(t, dashIss, sub) != "" {
				t.Errorf("%s -> %q: stored %q", from, to, e.role(t, dashIss, sub))
			}
			if want == "unchanged" && !before.same(e.snap(t, d)) {
				t.Errorf("%s -> %q: unchanged wrote", from, to)
			}
			if want != "unchanged" && before.same(e.snap(t, d)) {
				t.Errorf("%s -> %q: %s wrote nothing", from, to, want)
			}
		}
	}
	// A push that fails after the commit: the result stands, not in force; the
	// repeat is unchanged and in force without consulting the file.
	d.pushErr = errors.New("disk full")
	if r, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "late", "developer")); err != nil || r != (wakesock.MemberResult{Result: "granted", InForce: false}) {
		t.Fatalf("grant, not in force: %+v %v", r, err)
	}
	if r, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "late", "developer")); err != nil || r != (wakesock.MemberResult{Result: "unchanged", InForce: true}) {
		t.Fatalf("repeat: %+v %v", r, err)
	}
	if r, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "late", "owner")); err != nil || r != (wakesock.MemberResult{Result: "changed", InForce: false}) {
		t.Fatalf("change, not in force: %+v %v", r, err)
	}
	d.pushErr = nil
}

// Not a member, on a removal: ErrNotMember and no write; also for an issuer
// the person is a member under elsewhere.
func TestMemberChangerHostile_RemoveNonMember(t *testing.T) {
	e := newEnv(t)
	c, d := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	if _, err := c.ChangeMember(ctx, mc(dashIss, "boss", "https://other.example.test", "alice", "owner")); err != nil {
		t.Fatal(err)
	}
	before := e.snap(t, d)
	for _, m := range []wakesock.MemberChange{mc(dashIss, "boss", "", "alice", ""), mc(dashIss, "boss", "", "Alice", ""), mc(dashIss, "boss", dashIss, "alice", "")} {
		if r, err := c.ChangeMember(ctx, m); !errors.Is(err, wakesock.ErrNotMember) || r != (wakesock.MemberResult{}) {
			t.Errorf("%+v: %+v %v", m, r, err)
		}
	}
	if !before.same(e.snap(t, d)) {
		t.Error("a removal of a non-member wrote")
	}
}

// Containment unverified: every widening is refused with nothing written (an
// add of any role, a raise to any higher role), every narrowing is served (a
// removal, a lowered role), and "unchanged" is served.
func TestMemberChangerHostile_ContainmentWidensRefusedNarrowsServed(t *testing.T) {
	e := newEnv(t)
	c, d := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	for _, s := range []struct{ sub, role string }{{"own", "owner"}, {"own2", "owner"}, {"dev", "developer"}, {"dev2", "developer"}, {"ro", "read_only"}, {"ro2", "read_only"}, {"ro3", "read_only"}} {
		if _, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", s.sub, s.role)); err != nil {
			t.Fatal(err)
		}
	}
	e.ops.failed = true
	before := e.snap(t, d)
	for _, m := range []wakesock.MemberChange{
		mc(dashIss, "boss", "", "new1", "owner"), mc(dashIss, "boss", "", "new2", "developer"), mc(dashIss, "boss", "", "new3", "read_only"),
		mc(dashIss, "boss", "", "ro", "developer"), mc(dashIss, "boss", "", "ro", "owner"), mc(dashIss, "boss", "", "dev", "owner"),
	} {
		if r, err := c.ChangeMember(ctx, m); !errors.Is(err, wakesock.ErrContainment) || r != (wakesock.MemberResult{}) {
			t.Errorf("widening %+v: %+v %v", m, r, err)
		}
	}
	if !before.same(e.snap(t, d)) {
		t.Errorf("a refused widening wrote:\n%+v\n%+v", before, e.snap(t, d))
	}
	for _, s := range []struct {
		m    wakesock.MemberChange
		want string
	}{
		{mc(dashIss, "boss", "", "own", "developer"), "changed"}, {mc(dashIss, "boss", "", "own2", "read_only"), "changed"},
		{mc(dashIss, "boss", "", "dev", "read_only"), "changed"}, {mc(dashIss, "boss", "", "ro", "read_only"), "unchanged"},
		{mc(dashIss, "boss", "", "dev2", ""), "removed"}, {mc(dashIss, "boss", "", "ro2", ""), "removed"}, {mc(dashIss, "boss", "", "own", ""), "removed"},
	} {
		if r, err := c.ChangeMember(ctx, s.m); err != nil || r.Result != s.want {
			t.Errorf("narrowing %+v: %+v %v, want %s", s.m, r, err, s.want)
		}
	}
	// Not an admin beats containment; an unknown project beats a widening's refusal.
	if _, err := c.ChangeMember(ctx, mc(dashIss, "nobody", "", "x", "owner")); !errors.Is(err, wakesock.ErrNotAdmin) {
		t.Errorf("not admin under no containment: %v", err)
	}
	e.ops.failed = false
	if r, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "ro", "developer")); err != nil || r.Result != "changed" {
		t.Errorf("after containment returns: %+v %v", r, err)
	}
}

// A project that is unknown, on another node or not live is ErrNoProject,
// for an add, a change and a removal alike, and nothing is written; a restarting
// or restoring one is live.
func TestMemberChangerHostile_ProjectLiveness(t *testing.T) {
	e := newEnv(t)
	c, d := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	if _, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "alice", "developer")); err != nil {
		t.Fatal(err)
	}
	other := NewMemberChanger(e.st, e.kek, c.a.ops, "sp.test", e.p, "no-such-node")
	for _, role := range []string{"owner", "developer", ""} {
		if _, err := other.ChangeMember(ctx, mc(dashIss, "boss", "", "alice", role)); !errors.Is(err, wakesock.ErrNoProject) {
			t.Errorf("another node, role %q: %v", role, err)
		}
		for _, ref := range []string{"zzzz0000000000000000", "", demoRef + "x", strings.ToUpper(demoRef)} {
			m := mc(dashIss, "boss", "", "alice", role)
			m.Ref = ref
			if _, err := c.ChangeMember(ctx, m); !errors.Is(err, wakesock.ErrNoProject) {
				t.Errorf("ref %q, role %q: %v", ref, role, err)
			}
		}
	}
	before := e.snap(t, d)
	for _, state := range []string{"provisioning", "deleting", "failed", "stopped"} {
		if err := e.st.SetProjectState(ctx, demoRef, state); err != nil {
			t.Logf("state %s not settable: %v", state, err)
			continue
		}
		for _, role := range []string{"owner", "read_only", ""} {
			if _, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "alice", role)); !errors.Is(err, wakesock.ErrNoProject) {
				t.Errorf("state %s, role %q: %v", state, role, err)
			}
		}
		if !before.same(e.snap(t, d)) {
			t.Errorf("state %s: wrote", state)
		}
	}
	must(t, e.st.SetProjectState(ctx, demoRef, "active"))
	for _, state := range []string{"restarting", "restoring"} {
		if err := e.st.SetProjectState(ctx, demoRef, state); err != nil {
			t.Logf("state %s not settable: %v", state, err)
			continue
		}
		if r, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "alice", "owner")); err != nil || r.Result != "changed" {
			t.Errorf("state %s: %+v %v", state, r, err)
		}
		must(t, e.st.SetProjectState(ctx, demoRef, "active"))
		if r, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "alice", "developer")); err != nil || r.Result != "changed" {
			t.Errorf("state %s then: %+v %v", state, r, err)
		}
	}
	e.deleted(t, demoRef)
	for _, role := range []string{"owner", ""} {
		if _, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "alice", role)); !errors.Is(err, wakesock.ErrNoProject) {
			t.Errorf("deleted, role %q: %v", role, err)
		}
	}
}

// A project created but never activated is not live.
func TestMemberChangerHostile_ProjectStillBeingCreated(t *testing.T) {
	e := newEnv(t)
	c, d := e.changer(t)
	e.create(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	before := e.snap(t, d)
	if _, err := c.ChangeMember(ctx, mc(dashIss, "boss", "", "alice", "owner")); !errors.Is(err, wakesock.ErrNoProject) {
		t.Fatalf("a project being created: %v", err)
	}
	if !before.same(e.snap(t, d)) {
		t.Error("wrote")
	}
}

// The admin API's member routes answer, byte for byte, what they answered
// before the member change was lifted out of them (timestamps masked); the expected text was recorded from the code before the change.
func TestMemberChangerHostile_HTTPRoutesUnchanged(t *testing.T) {
	e := newEnv(t)
	d := e.withDash(t, "dprj")
	e.active(t, demoRef)
	e.setIssuer(t)
	stamps := regexp.MustCompile(`"added_at":"[^"]*"`)
	var got []string
	do := func(method, path, body string) {
		t.Helper()
		status, b := e.do(t, method, "/v1/projects/"+demoRef+path, body)
		got = append(got, fmt.Sprintf("%s %s %s -> %d %s", method, path, body, status, stamps.ReplaceAllString(strings.TrimSpace(string(b)), `"added_at":"T"`)))
	}
	do("POST", "/members", `{"subject":"alice","role":"developer"}`)
	do("POST", "/members", `{"subject":"alice","role":"developer"}`)
	do("POST", "/members", `{"subject":"bob","role":"admin"}`)
	do("POST", "/members", `{"subject":"","role":"owner"}`)
	do("POST", "/members", `{"issuer":"https://other.example.test","subject":"carol","role":"owner"}`)
	do("POST", "/members", `{"subject":"dan","role":"read_only","x":1}`)
	do("POST", "/members", `{"subject":"erin","role":"read_only"}`)
	do("GET", "/members", ``)
	do("POST", "/members/role", `{"subject":"alice","role":"developer"}`)
	do("POST", "/members/role", `{"subject":"alice","role":"owner"}`)
	do("POST", "/members/role", `{"subject":"alice","role":"read_only"}`)
	do("POST", "/members/role", `{"subject":"ghost","role":"owner"}`)
	do("POST", "/members/role", `{"subject":"alice","role":""}`)
	do("POST", "/members/role", `{"subject":"alice","role":"owner","service_key":"nope"}`)
	do("POST", "/members/role", `{"subject":"erin","role":"developer","service_key":"rotate"}`)
	do("POST", "/members/remove", `{"subject":"carol","issuer":"https://other.example.test"}`)
	do("POST", "/members/remove", `{"subject":"carol","issuer":"https://other.example.test"}`)
	do("POST", "/members/remove", `{"subject":"erin","service_key":"keep"}`)
	do("POST", "/members/remove", `{"subject":"alice"}`)
	do("POST", "/members/remove", `{}`)
	d.pushErr = errors.New("disk full")
	do("POST", "/members", `{"subject":"frank","role":"developer"}`)
	do("POST", "/members/role", `{"subject":"frank","role":"owner"}`)
	do("POST", "/members/remove", `{"subject":"frank"}`)
	d.pushErr = nil
	e.ops.failed = true
	do("POST", "/members", `{"subject":"gina","role":"developer"}`)
	do("POST", "/members/role", `{"subject":"alice","role":"owner"}`)
	e.ops.failed = false
	do("GET", "/members", ``)
	if got, want := strings.Join(got, "\n"), strings.TrimSpace(wantHTTPTranscript); got != want {
		t.Errorf("transcript differs:\n%s\n--- want\n%s", got, want)
	}
}

// Taken from the code before the change.
const wantHTTPTranscript = `
POST /members {"subject":"alice","role":"developer"} -> 200 {"ref":"abcdefghij0123456789","issuer":"https://id.example.test","subject":"alice","role":"developer","previous_role":null,"service_key":"unchanged","rotation":null,"still_valid":null,"jobs":null,"dashboard_generation":2}
POST /members {"subject":"alice","role":"developer"} -> 409 {"code":"conflict","message":"the principal is already a member"}
POST /members {"subject":"bob","role":"admin"} -> 400 {"code":"bad_request","message":"role must be owner, developer or read_only"}
POST /members {"subject":"","role":"owner"} -> 400 {"code":"bad_request","message":"subject must be 1 to 255 bytes of printable ASCII: the principal's sub claim at its issuer"}
POST /members {"issuer":"https://other.example.test","subject":"carol","role":"owner"} -> 200 {"ref":"abcdefghij0123456789","issuer":"https://other.example.test","subject":"carol","role":"owner","previous_role":null,"service_key":"unchanged","rotation":null,"still_valid":null,"jobs":null,"dashboard_generation":3}
POST /members {"subject":"dan","role":"read_only","x":1} -> 400 {"code":"bad_request","message":"request body: json: unknown field \"x\""}
POST /members {"subject":"erin","role":"read_only"} -> 200 {"ref":"abcdefghij0123456789","issuer":"https://id.example.test","subject":"erin","role":"read_only","previous_role":null,"service_key":"unchanged","rotation":null,"still_valid":null,"jobs":null,"dashboard_generation":4}
GET /members  -> 200 {"ref":"abcdefghij0123456789","members":[{"issuer":"https://id.example.test","subject":"alice","role":"developer","added_at":"T"},{"issuer":"https://id.example.test","subject":"erin","role":"read_only","added_at":"T"},{"issuer":"https://other.example.test","subject":"carol","role":"owner","added_at":"T"}]}
POST /members/role {"subject":"alice","role":"developer"} -> 200 {"ref":"abcdefghij0123456789","issuer":"https://id.example.test","subject":"alice","role":"developer","previous_role":"developer","service_key":"unchanged","rotation":null,"still_valid":null,"jobs":null,"dashboard_generation":5}
POST /members/role {"subject":"alice","role":"owner"} -> 200 {"ref":"abcdefghij0123456789","issuer":"https://id.example.test","subject":"alice","role":"owner","previous_role":"developer","service_key":"unchanged","rotation":null,"still_valid":null,"jobs":null,"dashboard_generation":6}
POST /members/role {"subject":"alice","role":"read_only"} -> 200 {"ref":"abcdefghij0123456789","issuer":"https://id.example.test","subject":"alice","role":"read_only","previous_role":"owner","service_key":"rotated","rotation":{"gateway":"done","rest":"done"},"still_valid":null,"jobs":null,"dashboard_generation":7}
POST /members/role {"subject":"ghost","role":"owner"} -> 404 {"code":"not_found","message":"the principal is not a member of project abcdefghij0123456789; see 'supapace member list abcdefghij0123456789'"}
POST /members/role {"subject":"alice","role":""} -> 400 {"code":"bad_request","message":"role must be owner, developer or read_only"}
POST /members/role {"subject":"alice","role":"owner","service_key":"nope"} -> 400 {"code":"bad_request","message":"service_key must be default, keep or rotate"}
POST /members/role {"subject":"erin","role":"developer","service_key":"rotate"} -> 200 {"ref":"abcdefghij0123456789","issuer":"https://id.example.test","subject":"erin","role":"developer","previous_role":"read_only","service_key":"rotated","rotation":{"gateway":"done","rest":"done"},"still_valid":null,"jobs":"ran","dashboard_generation":8}
POST /members/remove {"subject":"carol","issuer":"https://other.example.test"} -> 200 {"ref":"abcdefghij0123456789","issuer":"https://other.example.test","subject":"carol","role":null,"previous_role":"owner","service_key":"rotated","rotation":{"gateway":"done","rest":"done"},"still_valid":null,"jobs":null,"dashboard_generation":9}
POST /members/remove {"subject":"carol","issuer":"https://other.example.test"} -> 404 {"code":"not_found","message":"the principal is not a member of project abcdefghij0123456789; see 'supapace member list abcdefghij0123456789'"}
POST /members/remove {"subject":"erin","service_key":"keep"} -> 200 {"ref":"abcdefghij0123456789","issuer":"https://id.example.test","subject":"erin","role":null,"previous_role":"developer","service_key":"unchanged","rotation":null,"still_valid":"the service_role key of project abcdefghij0123456789, which this developer could read, stays valid: it passes the gateway and bypasses row-level security until it is rotated ('supapace project rotate-key abcdefghij0123456789 --service')","jobs":null,"dashboard_generation":10}
POST /members/remove {"subject":"alice"} -> 200 {"ref":"abcdefghij0123456789","issuer":"https://id.example.test","subject":"alice","role":null,"previous_role":"read_only","service_key":"unchanged","rotation":null,"still_valid":null,"jobs":"ran","dashboard_generation":11}
POST /members/remove {} -> 400 {"code":"bad_request","message":"subject must be 1 to 255 bytes of printable ASCII: the principal's sub claim at its issuer"}
POST /members {"subject":"frank","role":"developer"} -> 503 {"code":"not_in_force","message":"committed; not yet in force: dashboard file: disk full","ref":"abcdefghij0123456789","issuer":"https://id.example.test","subject":"frank","role":"developer","previous_role":null,"service_key":"unchanged","rotation":null,"still_valid":null,"jobs":null,"dashboard_generation":null}
POST /members/role {"subject":"frank","role":"owner"} -> 503 {"code":"not_in_force","message":"committed; not yet in force: dashboard file: disk full","ref":"abcdefghij0123456789","issuer":"https://id.example.test","subject":"frank","role":"owner","previous_role":"developer","service_key":"unchanged","rotation":null,"still_valid":null,"jobs":null,"dashboard_generation":null}
POST /members/remove {"subject":"frank"} -> 503 {"code":"not_in_force","message":"committed; not yet in force: dashboard file: disk full","ref":"abcdefghij0123456789","issuer":"https://id.example.test","subject":"frank","role":null,"previous_role":"owner","service_key":"rotated","rotation":{"gateway":"done","rest":"done"},"still_valid":null,"jobs":null,"dashboard_generation":null}
POST /members {"subject":"gina","role":"developer"} -> 503 {"code":"containment_failed","message":"the node's containment is not verified; adding a member or raising a role is refused until it is (see 'supapace node check'); removals, lowered roles, revocations, the issuer and rotations are served"}
POST /members/role {"subject":"alice","role":"owner"} -> 404 {"code":"not_found","message":"the principal is not a member of project abcdefghij0123456789; see 'supapace member list abcdefghij0123456789'"}
GET /members  -> 200 {"ref":"abcdefghij0123456789","members":[]}
`
