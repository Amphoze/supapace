package adminapi

import (
	"context"
	"errors"
	"testing"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/wakesock"
)

// A change from the Team page that committed and is not yet in force still
// says that the postgres password the member knew stays valid: the page's
// pending outcome carries it as the outcome in force does.
func TestMemberChanger_DBStillValidWhenNotInForce(t *testing.T) {
	e := newEnv(t)
	d := e.withDash(t, "dprj")
	c := NewMemberChanger(e.st, e.kek, struct {
		*fakeOps
		domainCap
		pushCap
		rotCap
		jobsCap
		credCap
	}{e.ops, domainCap{d}, pushCap{d}, rotCap{d}, jobsCap{d}, credCap{new(error), new(int)}}, "sp.test", e.p, nodecfg.Default("sp.test").NodeID)
	e.active(t, demoRef)
	e.setIssuer(t)
	ctx := context.Background()
	must(t, e.st.AddAdmin(ctx, dashIss, "boss"))
	e.memberOf(t, "dev", "developer")
	d.pushErr = errors.New("disk full")
	want := wakesock.MemberResult{Result: "removed", InForce: false, KeyKept: true, DBStillValid: dbStillValid("developer")}
	r, err := c.ChangeMember(ctx, wakesock.MemberChange{ActorIss: dashIss, ActorSub: "boss", Ref: demoRef, Sub: "dev"})
	if err != nil || r != want || len(rekeyOps(t, e, demoRef)) != 0 {
		t.Fatalf("developer removed, not in force: %+v %v, %d re-keys", r, err, len(rekeyOps(t, e, demoRef)))
	}
}
