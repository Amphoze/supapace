package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/wakesock"
)

const (
	anaMail = "ana@example.test"
	benMail = "ben@example.test"
)

func byMail(actor, email, role string) wakesock.MemberChange {
	return wakesock.MemberChange{ActorIss: dashIss, ActorSub: actor, Ref: demoRef, Email: email, Role: role}
}

func (e *env) invites(t *testing.T, ref string) []store.Invite {
	t.Helper()
	ins, err := e.st.ListInvites(context.Background(), ref)
	must(t, err)
	return ins
}

func (e *env) signIn(t *testing.T, sub, email string) {
	t.Helper()
	if _, _, err := e.st.RecordPerson(context.Background(), dashIss, sub, email); err != nil {
		t.Fatal(err)
	}
}

// A non-admin's change by e-mail is refused before anything is read or
// written, whatever the address or role.
func TestMemberChanger_ByEmail_NotAdmin(t *testing.T) {
	e := newEnv(t)
	c, d := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	e.signIn(t, "ana", anaMail)
	ctx := context.Background()
	before := e.snap(t, d)
	for _, m := range []wakesock.MemberChange{byMail("nobody", anaMail, "owner"), byMail("nobody", benMail, "owner"), byMail("nobody", benMail, ""),
		byMail("ana", anaMail, "owner"), {ActorIss: dashIss, ActorSub: "nobody", Ref: "zzzz0000000000000000", Email: benMail, Role: "owner"}} {
		if r, err := c.ChangeMember(ctx, m); !errors.Is(err, wakesock.ErrNotAdmin) || r != (wakesock.MemberResult{}) {
			t.Errorf("%+v: %+v %v", m, r, err)
		}
	}
	if !before.same(e.snap(t, d)) || len(e.invites(t, demoRef)) != 0 {
		t.Error("a refused change wrote")
	}
}

// By e-mail: a known person is changed as by subject; an unknown one is
// invited (written, replaced), and the invitation is cancelled; a
// cancellation of none is not_member. The invitation names its author.
func TestMemberChanger_ByEmail(t *testing.T) {
	e := newEnv(t)
	c, d := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	e.signIn(t, "ana-sub", anaMail)
	want := func(m wakesock.MemberChange, result string) {
		t.Helper()
		r, err := c.ChangeMember(ctx, m)
		if err != nil || r != (wakesock.MemberResult{Result: result, InForce: true}) {
			t.Fatalf("%+v: %+v %v, want %s", m, r, err, result)
		}
	}
	want(byMail("boss", anaMail, "developer"), "granted")
	want(byMail("boss", anaMail, "developer"), "unchanged")
	if r, err := c.ChangeMember(ctx, byMail("boss", anaMail, "read_only")); err != nil ||
		r != (wakesock.MemberResult{Result: "changed", InForce: true, KeyKept: true}) { // a developer lowered
		t.Fatalf("lowered: %+v %v", r, err)
	}
	if e.role(t, dashIss, "ana-sub") != "read_only" || len(e.invites(t, demoRef)) != 0 {
		t.Fatal("a known person was not changed in place")
	}
	// An issuer named is the dashboard's, or the change is refused.
	m := byMail("boss", anaMail, "owner")
	m.Iss = dashIss
	want(m, "changed")
	m.Iss = "https://other.example.test"
	if _, err := c.ChangeMember(ctx, m); err == nil || refusal(err) {
		t.Fatalf("another issuer: %v", err)
	}
	// Unknown: invited, then replaced.
	pushes := len(d.Calls())
	want(byMail("boss", benMail, "developer"), "invited")
	if len(d.Calls()) != pushes+1 {
		t.Fatalf("no push: %q", d.Calls()[pushes:])
	}
	want(byMail("boss", benMail, "owner"), "invited")
	ins := e.invites(t, demoRef)
	if len(ins) != 1 || ins[0].Email != benMail || ins[0].Role != "owner" || ins[0].Issuer != dashIss || ins[0].ByIssuer != dashIss || ins[0].BySubject != "boss" {
		t.Fatalf("invites %+v", ins)
	}
	if e.role(t, dashIss, benMail) != "" {
		t.Fatal("the address became a subject")
	}
	want(byMail("boss", benMail, ""), "cancelled")
	if _, err := c.ChangeMember(ctx, byMail("boss", benMail, "")); !errors.Is(err, wakesock.ErrNotMember) {
		t.Fatalf("a cancellation of none: %v", err)
	}
	// role none by e-mail cancels only: a member named by its address stays.
	if _, err := c.ChangeMember(ctx, byMail("boss", anaMail, "")); !errors.Is(err, wakesock.ErrNotMember) || e.role(t, dashIss, "ana-sub") != "owner" {
		t.Fatalf("a removal by e-mail: %v", err)
	}
	// Containment unverified: no invitation is written; a cancellation is served.
	want(byMail("boss", benMail, "read_only"), "invited")
	e.ops.failed = true
	if _, err := c.ChangeMember(ctx, byMail("boss", "carl@example.test", "read_only")); !errors.Is(err, wakesock.ErrContainment) {
		t.Fatalf("without containment: %v", err)
	}
	want(byMail("boss", benMail, ""), "cancelled")
	e.ops.failed = false
	if len(e.invites(t, demoRef)) != 0 {
		t.Fatal("an invitation was written without containment")
	}
	// Not in force: committed, the reason owed.
	d.pushErr = errors.New("disk full")
	if r, err := c.ChangeMember(ctx, byMail("boss", benMail, "developer")); err != nil || r != (wakesock.MemberResult{Result: "invited", InForce: false}) {
		t.Fatalf("not in force: %+v %v", r, err)
	}
	d.pushErr = nil
	// Not live: no project.
	e.deleted(t, demoRef)
	if _, err := c.ChangeMember(ctx, byMail("boss", "dora@example.test", "owner")); !errors.Is(err, wakesock.ErrNoProject) {
		t.Fatalf("a deleted project: %v", err)
	}
}

// The project's cap of invitations is the busy error; a replacement at the
// cap is served.
func TestMemberChanger_ByEmail_Cap(t *testing.T) {
	e := newEnv(t)
	c, _ := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	for i := range dashfile.MaxInvites {
		if _, err := e.st.PutInvite(ctx, store.Invite{Ref: demoRef, Issuer: dashIss, Email: fmt.Sprintf("p%d@example.test", i), Role: "owner"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.ChangeMember(ctx, byMail("boss", benMail, "owner")); !errors.Is(err, wakesock.ErrBusy) {
		t.Fatalf("over the cap: %v", err)
	}
	if r, err := c.ChangeMember(ctx, byMail("boss", "p0@example.test", "developer")); err != nil || r.Result != "invited" {
		t.Fatalf("a replacement at the cap: %+v %v", r, err)
	}
}

// An invitation is applied as the person's role (granted, changed or, held
// already, unchanged) and then deleted; for a project gone it is deleted;
// without containment it is kept. A removed admin's invitation still
// applies: it was valid when written.
func TestApplyInvite(t *testing.T) {
	e := newEnv(t)
	c, _ := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	put := func(ref, email, role, by string) store.Invite {
		t.Helper()
		in := store.Invite{Ref: ref, Issuer: dashIss, Email: email, Role: role}
		if by != "" {
			in.ByIssuer, in.BySubject = dashIss, by
		}
		if _, err := e.st.PutInvite(ctx, in); err != nil {
			t.Fatal(err)
		}
		return in
	}
	apply := func(in store.Invite, sub, want string) {
		t.Helper()
		if r, err := c.ApplyInvite(ctx, in, sub); err != nil || r != want {
			t.Fatalf("%+v as %s: %q %v, want %s", in, sub, r, err, want)
		}
		if ins, _ := e.st.PersonInvites(ctx, in.Issuer, in.Email); len(ins) != 0 {
			t.Fatalf("kept: %+v", ins)
		}
	}
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	in := put(demoRef, anaMail, "developer", "boss")
	must(t, e.st.RemoveAdmin(ctx, dashIss, "boss"))
	apply(in, "ana-sub", "granted")
	if e.role(t, dashIss, "ana-sub") != "developer" {
		t.Fatal("not granted")
	}
	apply(put(demoRef, anaMail, "developer", ""), "ana-sub", "unchanged")
	apply(put(demoRef, anaMail, "owner", ""), "ana-sub", "changed")
	if e.role(t, dashIss, "ana-sub") != "owner" {
		t.Fatal("not changed")
	}
	// Without containment: a grant is refused and the invitation kept.
	e.ops.failed = true
	in = put(demoRef, benMail, "read_only", "")
	if _, err := c.ApplyInvite(ctx, in, "ben-sub"); err == nil {
		t.Fatal("applied without containment")
	}
	if len(e.invites(t, demoRef)) != 1 || e.role(t, dashIss, "ben-sub") != "" {
		t.Fatal("not kept")
	}
	e.ops.failed = false
	// A replaced invitation is applied with its current role, not the role
	// the caller read before.
	put(demoRef, benMail, "developer", "")
	apply(in, "ben-sub", "granted")
	if r := e.role(t, dashIss, "ben-sub"); r != "developer" {
		t.Fatalf("a replaced invitation applied as %q, want developer", r)
	}
	// A cancelled invitation is not applied by a run that read it before.
	in = put(demoRef, "dora@example.test", "owner", "")
	must(t, e.st.DeleteInvite(ctx, demoRef, dashIss, "dora@example.test", ""))
	if r, err := c.ApplyInvite(ctx, in, "dora-sub"); err != nil || r != "none" {
		t.Fatalf("a cancelled invitation: %q %v, want none", r, err)
	}
	if r := e.role(t, dashIss, "dora-sub"); r != "" {
		t.Fatalf("a cancelled invitation applied: %q", r)
	}
	// The project gone: deleted, nobody added.
	in = put(demoRef, "carl@example.test", "owner", "")
	e.deleted(t, demoRef)
	apply(in, "carl-sub", "gone")
	if e.role(t, dashIss, "carl-sub") != "" {
		t.Fatal("added to a deleted project")
	}
}

// The root socket: member add by e-mail (a known person in place, an unknown
// one invited), the invitations' list and their removal, member and admin
// lists with labels, admin add by e-mail of a known person only.
func TestRoutes_ByEmail(t *testing.T) {
	e := newEnv(t)
	d := e.withDash(t, "dprj")
	e.active(t, demoRef)
	e.wantCode(t, "POST", "/v1/projects/"+demoRef+"/members", `{"email":"ana@example.test","role":"owner"}`, 409, "conflict") // no issuer
	e.setIssuer(t)
	e.signIn(t, "ana-sub", anaMail)
	p := "/v1/projects/" + demoRef
	var doc struct {
		Result  string `json:"result"`
		Email   string `json:"email"`
		Subject string `json:"subject"`
		Role    string `json:"role"`
	}
	loose(t, e.wantOK(t, "POST", p+"/members", `{"email":"Ana@Example.test","role":"developer"}`, 200), &doc)
	if doc.Result != "granted" || doc.Email != anaMail || doc.Subject != "ana-sub" {
		t.Fatalf("known: %+v", doc)
	}
	loose(t, e.wantOK(t, "POST", p+"/members", `{"email":"ana@example.test","role":"developer"}`, 200), &doc)
	if doc.Result != "unchanged" {
		t.Fatalf("again: %+v", doc)
	}
	doc.Subject = ""
	loose(t, e.wantOK(t, "POST", p+"/members", `{"email":"ben@example.test","role":"read_only"}`, 200), &doc)
	if doc.Result != "invited" || doc.Email != benMail || doc.Role != "read_only" || doc.Subject != "" {
		t.Fatalf("unknown: %+v", doc)
	}
	for _, b := range []string{`{"email":"ben","role":"owner"}`, `{"email":"a@b","subject":"x","role":"owner"}`,
		`{"email":"ben@example.test","role":"admin"}`, `{"email":"ben@example.test","role":"owner","issuer":"https://other.example.test"}`} {
		e.wantCode(t, "POST", p+"/members", b, 400, "bad_request")
	}
	var l struct {
		Members []struct {
			Subject string `json:"subject"`
			Email   string `json:"email"`
		} `json:"members"`
	}
	must(t, e.st.AddMember(context.Background(), store.Member{Ref: demoRef, Issuer: dashIss, Subject: "zed", Role: "owner"}))
	b := e.wantOK(t, "GET", p+"/members", "", 200)
	loose(t, b, &l)
	if len(l.Members) != 2 || l.Members[0].Email != anaMail || l.Members[1].Email != "" || strings.Count(string(b), `"email"`) != 1 {
		t.Fatalf("members %s", b)
	}
	var il struct {
		Ref     string `json:"ref"`
		Invites []struct {
			Issuer    string `json:"issuer"`
			Email     string `json:"email"`
			Role      string `json:"role"`
			By        string `json:"by"`
			CreatedAt string `json:"created_at"`
			ExpiresAt string `json:"expires_at"`
		} `json:"invites"`
	}
	loose(t, e.wantOK(t, "GET", p+"/invites", "", 200), &il)
	if len(il.Invites) != 1 || il.Invites[0].Email != benMail || il.Invites[0].By != "operator" || il.Invites[0].ExpiresAt == "" {
		t.Fatalf("invites %+v", il)
	}
	e.wantCode(t, "GET", "/v1/projects/zzzz0000000000000000/invites", "", 404, "not_found")
	e.wantCode(t, "POST", p+"/invites/remove", `{"email":"carl@example.test"}`, 404, "not_found")
	e.wantCode(t, "POST", p+"/invites/remove", `{"email":"carl"}`, 400, "bad_request")
	loose(t, e.wantOK(t, "POST", p+"/invites/remove", `{"email":"BEN@example.test"}`, 200), &doc)
	if doc.Result != "cancelled" || len(e.invites(t, demoRef)) != 0 {
		t.Fatalf("remove: %+v", doc)
	}
	// Admins by e-mail: a known person only.
	e.wantCode(t, "POST", "/v1/dashboard/admins", `{"email":"ben@example.test"}`, 404, "not_found")
	e.wantCode(t, "POST", "/v1/dashboard/admins", `{"email":"ana@example.test","subject":"x"}`, 400, "bad_request")
	e.wantCode(t, "POST", "/v1/dashboard/admins/remove", `{"email":"ana@example.test"}`, 400, "bad_request")
	var a adminDocT
	loose(t, e.wantOK(t, "POST", "/v1/dashboard/admins", `{"email":"ana@example.test"}`, 200), &a)
	if a.Subject != "ana-sub" || a.Issuer != dashIss {
		t.Fatalf("admin add: %+v", a)
	}
	var al struct {
		Admins []struct {
			Subject string `json:"subject"`
			Email   string `json:"email"`
		} `json:"admins"`
	}
	loose(t, e.wantOK(t, "GET", "/v1/dashboard/admins", "", 200), &al)
	if len(al.Admins) != 1 || al.Admins[0].Email != anaMail {
		t.Fatalf("admins %+v", al)
	}
	// Without containment no invitation is written.
	e.ops.failed = true
	e.wantCode(t, "POST", p+"/members", `{"email":"carl@example.test","role":"read_only"}`, 503, "containment_failed")
	e.ops.failed = false
	_ = d
}

// loose decodes the members it names, others ignored.
func loose(t *testing.T, b []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("decode %T: %v: %s", v, err, b)
	}
}

// A change by e-mail of a person the directory knows replaces the project's
// invitation of the address: it does not come back at the next sign-in.
func TestMemberChanger_ByEmail_KnownDropsInvitation(t *testing.T) {
	e := newEnv(t)
	c, _ := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	// Invited as owner; the sign-in's application failed and kept it.
	if _, err := e.st.PutInvite(ctx, store.Invite{Ref: demoRef, Issuer: dashIss, Email: anaMail, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	e.signIn(t, "ana-sub", anaMail)
	if r, err := c.ChangeMember(ctx, byMail("boss", anaMail, "read_only")); err != nil || r.Result != "granted" {
		t.Fatalf("%+v %v", r, err)
	}
	if ins := e.invites(t, demoRef); len(ins) != 0 {
		t.Fatalf("the replaced invitation is kept: %+v", ins)
	}
}

// The root socket's member add by e-mail alike.
func TestRoutes_ByEmail_KnownDropsInvitation(t *testing.T) {
	e := newEnv(t)
	e.withDash(t, "dprj")
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	if _, err := e.st.PutInvite(ctx, store.Invite{Ref: demoRef, Issuer: dashIss, Email: anaMail, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	e.signIn(t, "ana-sub", anaMail)
	if got, b := e.do(t, "POST", "/v1/projects/"+demoRef+"/members", `{"email":"`+anaMail+`","role":"developer"}`); got != 200 {
		t.Fatalf("%d %s", got, b)
	}
	if ins := e.invites(t, demoRef); len(ins) != 0 {
		t.Fatalf("the replaced invitation is kept: %+v", ins)
	}
}

// A committed change by subject of a person the directory knows drops the
// project's invitation of their address, as one by e-mail does: on the
// dashboard (grant) and on the root socket (add, role change, removal).
func TestBySubject_DropsInvitation(t *testing.T) {
	e := newEnv(t)
	c, _ := e.changer(t)
	e.withDash(t, "dprj")
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	e.signIn(t, "ana-sub", anaMail)
	invite := func() {
		t.Helper()
		if _, err := e.st.PutInvite(ctx, store.Invite{Ref: demoRef, Issuer: dashIss, Email: anaMail, Role: "owner"}); err != nil {
			t.Fatal(err)
		}
	}
	dropped := func(what string) {
		t.Helper()
		if ins := e.invites(t, demoRef); len(ins) != 0 {
			t.Fatalf("%s: the invitation is kept: %+v", what, ins)
		}
	}
	invite()
	m := wakesock.MemberChange{ActorIss: dashIss, ActorSub: "boss", Ref: demoRef, Sub: "ana-sub", Role: "read_only"}
	if r, err := c.ChangeMember(ctx, m); err != nil || r.Result != "granted" {
		t.Fatalf("%+v %v", r, err)
	}
	dropped("dashboard grant")
	p := "/v1/projects/" + demoRef + "/members"
	for _, step := range []struct{ path, body string }{
		{"/role", `{"subject":"ana-sub","role":"developer","service_key":"keep"}`},
		{"/remove", `{"subject":"ana-sub","service_key":"keep"}`},
		{"", `{"subject":"ana-sub","role":"developer"}`},
	} {
		invite()
		if got, b := e.do(t, "POST", p+step.path, step.body); got != 200 {
			t.Fatalf("%s: %d %s", step.path, got, b)
		}
		dropped("root socket " + step.path)
	}
}

// An invitation cancelled, or its issuer replaced, while it is being applied
// (between its read and the membership's write) waits for the application:
// never a cancellation done first and the member added all the same.
func TestApplyInvite_CancelledMeanwhile(t *testing.T) {
	for _, issuerChange := range []bool{false, true} {
		e := newEnv(t)
		c, _ := e.changer(t)
		e.active(t, demoRef)
		e.setIssuer(t)
		ctx := context.Background()
		in := store.Invite{Ref: demoRef, Issuer: dashIss, Email: anaMail, Role: "owner"}
		if _, err := e.st.PutInvite(ctx, in); err != nil {
			t.Fatal(err)
		}
		cancel := func() error { return e.st.DeleteInvite(ctx, demoRef, dashIss, anaMail, "") }
		if issuerChange {
			d, err := e.st.GetDashboardIssuer(ctx)
			must(t, err)
			d.Issuer = "https://other.example.test"
			cancel = func() error { return e.st.SetDashboardIssuer(ctx, d) }
		}
		cancelled := make(chan error, 1)
		first := false             // the cancellation was done before the membership's write
		e.ops.onContain = func() { // inside the grant check, before the member is written
			go func() { cancelled <- cancel() }()
			select {
			case err := <-cancelled:
				first = true
				cancelled <- err
			case <-time.After(500 * time.Millisecond): // it waits for the application
			}
		}
		r, err := c.ApplyInvite(ctx, in, "ana-sub")
		if err != nil {
			t.Fatal(err)
		}
		cerr := <-cancelled
		if role := e.role(t, dashIss, "ana-sub"); first && role != "" {
			t.Fatalf("issuer change %v: done first, and the member added all the same as %s (%q)", issuerChange, role, r)
		}
		if cerr != nil && !(errors.Is(cerr, store.ErrNotFound) && !issuerChange) {
			t.Fatal(cerr)
		}
		if ls := e.invites(t, demoRef); len(ls) != 0 {
			t.Fatalf("issuer change %v: kept %+v", issuerChange, ls)
		}
	}
}

// The address handed to another subject while an invitation is applied to
// the one who held it: the hand-over waits for the application (the member is
// the holder at the membership's write), or comes first and nothing is
// applied (ErrHandedOver). Never the old holder made a member after the
// directory gave the address to another.
func TestApplyInvite_HandOverMeanwhile(t *testing.T) {
	e := newEnv(t)
	c, _ := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	e.signIn(t, "old-sub", anaMail)
	in := store.Invite{Ref: demoRef, Issuer: dashIss, Email: anaMail, Role: "owner"}
	if _, err := e.st.PutInvite(ctx, in); err != nil {
		t.Fatal(err)
	}
	handed := make(chan error, 1)
	first, ran := false, false // the hand-over was done before the membership's write; the hook ran
	e.ops.onContain = func() { // inside the grant check, before the member is written
		ran = true
		go func() {
			_, _, err := e.st.RecordPerson(ctx, dashIss, "new-sub", anaMail)
			handed <- err
		}()
		select {
		case err := <-handed:
			first = true
			handed <- err
		case <-time.After(500 * time.Millisecond): // it waits for the application
		}
	}
	_, err := c.ApplyInvite(ctx, in, "old-sub")
	if !ran {
		t.Fatalf("not applied: %v", err)
	}
	must(t, <-handed)
	if role := e.role(t, dashIss, "old-sub"); first && role != "" {
		t.Fatalf("handed over first, and the old holder made %s all the same (%v)", role, err)
	}
	if !first && err != nil {
		t.Fatal(err)
	}
	if sub, _ := e.st.PersonByEmail(ctx, dashIss, anaMail); sub != "new-sub" {
		t.Fatalf("holder %q", sub)
	}
	// Named for another subject: nothing applied, the invitation kept.
	if _, err := e.st.PutInvite(ctx, in); err != nil {
		t.Fatal(err)
	}
	if _, err := c.ApplyInvite(ctx, in, "old-sub"); !errors.Is(err, store.ErrHandedOver) {
		t.Fatalf("applied to a subject the directory no longer names: %v", err)
	}
	if len(e.invites(t, demoRef)) != 1 {
		t.Fatal("the invitation went")
	}
}
