package adminapi

import (
	"context"
	"errors"
	"testing"

	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// An invitation read by a run, then cancelled before the run applies it,
// gives no membership.
func TestApplyInvite_CancelledBeforeApplication(t *testing.T) {
	e := newEnv(t)
	c, _ := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	if r, err := c.ChangeMember(ctx, byMail("boss", anaMail, "owner")); err != nil || r.Result != "invited" {
		t.Fatalf("%+v %v", r, err)
	}
	read, err := e.st.PersonInvites(ctx, dashIss, anaMail) // the run's read
	if err != nil || len(read) != 1 {
		t.Fatalf("%+v %v", read, err)
	}
	if r, err := c.ChangeMember(ctx, byMail("boss", anaMail, "")); err != nil || r.Result != "cancelled" {
		t.Fatalf("cancel: %+v %v", r, err)
	}
	r, err := c.ApplyInvite(ctx, read[0], "ana-sub")
	if role := e.role(t, dashIss, "ana-sub"); err != nil || r != "none" || role != "" {
		t.Fatalf("a cancelled invitation: %q %v, role %q", r, err, role)
	}
}

// An invitation read by a run, then replaced with another role before the run
// applies it, gives the new role, and the replacement is gone.
func TestApplyInvite_ReplacedBeforeApplication(t *testing.T) {
	e := newEnv(t)
	c, _ := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	if _, err := c.ChangeMember(ctx, byMail("boss", anaMail, "owner")); err != nil {
		t.Fatal(err)
	}
	read, _ := e.st.PersonInvites(ctx, dashIss, anaMail)
	if r, err := c.ChangeMember(ctx, byMail("boss", anaMail, "read_only")); err != nil || r.Result != "invited" {
		t.Fatalf("replace: %+v %v", r, err)
	}
	r, err := c.ApplyInvite(ctx, read[0], "ana-sub")
	if role, left := e.role(t, dashIss, "ana-sub"), e.invites(t, demoRef); err != nil || r != "granted" || role != "read_only" || len(left) != 0 {
		t.Fatalf("a replaced invitation: %q %v, role %q, left %+v", r, err, role, left)
	}
}

// An owner invitation where containment fails is an error, gives nothing and
// is kept.
func TestApplyInvite_OwnerWithoutContainment(t *testing.T) {
	e := newEnv(t)
	c, _ := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	in := store.Invite{Ref: demoRef, Issuer: dashIss, Email: anaMail, Role: "owner"}
	if _, err := e.st.PutInvite(ctx, in); err != nil {
		t.Fatal(err)
	}
	e.ops.failed = true
	if _, err := c.ApplyInvite(ctx, in, "ana-sub"); err == nil {
		t.Fatal("applied without containment")
	}
	if e.role(t, dashIss, "ana-sub") != "" || len(e.invites(t, demoRef)) != 1 {
		t.Fatal("not kept, or given")
	}
}

// A change by e-mail naming another issuer than the dashboard's is refused
// and writes nothing; an admin of another issuer is no admin.
func TestMemberChanger_ByEmail_IssuerAndActor(t *testing.T) {
	e := newEnv(t)
	c, _ := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	m := byMail("boss", anaMail, "owner")
	m.Iss = "https://other.example.test"
	if r, err := c.ChangeMember(ctx, m); err == nil || r.Result != "" {
		t.Fatalf("another issuer: %+v %v", r, err)
	}
	m = byMail("boss", anaMail, "owner")
	m.ActorIss = "https://other.example.test"
	if _, err := c.ChangeMember(ctx, m); !errors.Is(err, wakesock.ErrNotAdmin) {
		t.Fatalf("an admin's subject from another issuer: %v", err)
	}
	if len(e.invites(t, demoRef)) != 0 {
		t.Fatal("written")
	}
	m = byMail("boss", anaMail, "owner")
	m.Iss = dashIss
	if r, err := c.ChangeMember(ctx, m); err != nil || r.Result != "invited" {
		t.Fatalf("the dashboard issuer named: %+v %v", r, err)
	}
}

// A change by e-mail with an address not in its kept form is a malformed
// change, not a busy one, and neither finds the person who signed in with the
// kept form nor writes an invitation.
func TestMemberChanger_ByEmail_NotKeptForm(t *testing.T) {
	e := newEnv(t)
	c, _ := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	e.signIn(t, "ana-sub", anaMail)
	for _, mail := range []string{"Ana@example.test", "BEN@example.test"} {
		for _, role := range []string{"owner", ""} {
			r, err := c.ChangeMember(ctx, byMail("boss", mail, role))
			if err == nil || errors.Is(err, wakesock.ErrBusy) || errors.Is(err, wakesock.ErrNotMember) || r.Result != "" {
				t.Errorf("%s %q: %+v %v", mail, role, r, err)
			}
		}
	}
	if e.role(t, dashIss, "ana-sub") != "" || len(e.invites(t, demoRef)) != 0 {
		t.Fatal("written")
	}
}

// An invitation of a project still being created is kept and gives nothing;
// once the project is live it applies.
func TestApplyInvite_ProjectNotYetLive(t *testing.T) {
	e := newEnv(t)
	c, _ := e.changer(t)
	e.setIssuer(t)
	ctx := context.Background()
	op := e.create(t, demoRef).OperationID
	in := store.Invite{Ref: demoRef, Issuer: dashIss, Email: anaMail, Role: "developer"}
	if _, err := e.st.PutInvite(ctx, in); err != nil {
		t.Fatal(err)
	}
	if r, err := c.ApplyInvite(ctx, in, "ana-sub"); err == nil {
		t.Fatalf("applied to a project being created: %q", r)
	}
	if e.role(t, dashIss, "ana-sub") != "" || len(e.invites(t, demoRef)) != 1 {
		t.Fatal("not kept, or given")
	}
	e.activate(t, demoRef, op)
	if r, err := c.ApplyInvite(ctx, in, "ana-sub"); err != nil || r != "granted" || e.role(t, dashIss, "ana-sub") != "developer" {
		t.Fatalf("once live: %q %v", r, err)
	}
}

// A change that leaves a known person's role as it is still drops the
// project's invitation of their address: it does not come back at the next
// sign-in.
func TestMemberChanger_UnchangedDropsInvitation(t *testing.T) {
	e := newEnv(t)
	c, _ := e.changer(t)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	for _, m := range []wakesock.MemberChange{
		{ActorIss: dashIss, ActorSub: "boss", Ref: demoRef, Sub: "ana-sub", Role: "developer"},
		byMail("boss", anaMail, "developer"),
	} {
		if _, err := e.st.PutInvite(ctx, store.Invite{Ref: demoRef, Issuer: dashIss, Email: anaMail, Role: "owner"}); err != nil {
			t.Fatal(err)
		}
		e.signIn(t, "ana-sub", anaMail)
		if e.role(t, dashIss, "ana-sub") == "" {
			must(t, e.st.AddMember(ctx, store.Member{Ref: demoRef, Issuer: dashIss, Subject: "ana-sub", Role: "developer"}))
		}
		if r, err := c.ChangeMember(ctx, m); err != nil || r.Result != "unchanged" {
			t.Fatalf("%+v: %+v %v", m, r, err)
		}
		if left := e.invites(t, demoRef); len(left) != 0 {
			t.Fatalf("%+v: the invitation stays: %+v", m, left)
		}
	}
}
