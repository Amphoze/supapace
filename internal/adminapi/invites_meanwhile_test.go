package adminapi

import (
	"context"
	"testing"

	"github.com/Amphoze/supapace/internal/wakesock"
)

// A person whose first sign-in is recorded while their invitation is being
// written (here at the containment check, between the directory's miss and
// the write) is given the role at once, by the dashboard's change and the
// root socket's alike, and no invitation stays: their sign-in may have read
// the invitations before this one was there, and nothing would apply it
// before their next sign-in.
func TestByEmail_SignedInWhileInvited(t *testing.T) {
	ctx := context.Background()
	t.Run("dashboard", func(t *testing.T) {
		e := newEnv(t)
		c, _ := e.changer(t)
		e.active(t, demoRef)
		e.setIssuer(t)
		must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
		e.ops.onContain = func() { e.signIn(t, "ben-sub", benMail) }
		r, err := c.ChangeMember(ctx, byMail("boss", benMail, "developer"))
		if err != nil || r != (wakesock.MemberResult{Result: "granted", InForce: true}) {
			t.Fatalf("%+v %v, want granted", r, err)
		}
		if role, ins := e.role(t, dashIss, "ben-sub"), e.invites(t, demoRef); role != "developer" || len(ins) != 0 {
			t.Fatalf("role %q, invitations %+v; want developer and none", role, ins)
		}
	})
	t.Run("root socket", func(t *testing.T) {
		e := newEnv(t)
		e.withDash(t, "dprj")
		e.active(t, demoRef)
		e.setIssuer(t)
		e.ops.onContain = func() { e.signIn(t, "ben-sub", benMail) }
		var doc struct {
			Result  string `json:"result"`
			Subject string `json:"subject"`
		}
		loose(t, e.wantOK(t, "POST", "/v1/projects/"+demoRef+"/members", `{"email":"ben@example.test","role":"read_only"}`, 200), &doc)
		if doc.Result != "granted" || doc.Subject != "ben-sub" {
			t.Fatalf("%+v, want granted to ben-sub", doc)
		}
		if role, ins := e.role(t, dashIss, "ben-sub"), e.invites(t, demoRef); role != "read_only" || len(ins) != 0 {
			t.Fatalf("role %q, invitations %+v; want read_only and none", role, ins)
		}
	})
}
