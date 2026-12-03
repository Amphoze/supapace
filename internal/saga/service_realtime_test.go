package saga

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/store"
)

// A Realtime enable is given the project's anon key; a refusal of the agent
// (the same at every retry) ends the operation at once as conflict, with no
// route member and the settings unchanged. Control: without the refusal the
// same enable goes on past its cluster side.
func TestService_RealtimeRefusalIsConflictAndTheAnonKeyIsGiven(t *testing.T) {
	for _, refuse := range []bool{true, false} {
		t.Run(fmt.Sprint("refused=", refuse), func(t *testing.T) { realtimeRefusal(t, refuse) })
	}
}

func realtimeRefusal(t *testing.T, refuse bool) {
	{
		e := newSvcEnv(t)
		a := e.active()
		var token string
		e.ag.setErr(func(c call) error {
			if c.Method == "EnableRealtime" {
				token = c.Token
				if refuse {
					return fmt.Errorf("%w: the cluster's extension file does not reserve the login", agent.ErrRealtimeRefused)
				}
			}
			return nil
		})
		e.start(e.runner())
		ctx := context.Background()
		base, err := e.st.GetSettings(ctx, a)
		must(t, err)
		target := base
		target.Services.Realtime = &store.RealtimeSettings{}
		id, err := e.st.SubmitService(ctx, a, "realtime", base, target)
		must(t, err)
		if !refuse {
			op := e.waitState(id, "done")
			if token == "" {
				t.Fatalf("control: no anon key was given: %+v", op)
			}
			return
		}
		op := e.waitState(id, "failed")
		if !strings.HasPrefix(op.LastError, "conflict: ") || op.Attempts != 1 {
			t.Errorf("op %+v", op)
		}
		if token == "" {
			t.Error("the enable was given no anon key")
		}
		e.ag.locked(func() {
			if r, ok := e.ag.route[a]; ok && r.Realtime != nil {
				t.Error("a route member after a refused enable")
			}
		})
		if set, _ := e.st.GetSettings(ctx, a); set.Services.Realtime != nil {
			t.Error("settings show realtime on")
		}
	}
}

// The enable that takes service_role back from a Realtime enabled with it is
// told so from the operation's base (stored with the operation, so a retry
// after a restart is told again); the first enable and a repeated enable that
// keeps the opt-in off are not.
func TestService_RealtimeTakeBackFromTheBase(t *testing.T) {
	e := newSvcEnv(t)
	a := e.active()
	var got []bool
	e.ag.setErr(func(c call) error {
		if c.Method == "EnableRealtime" {
			got = append(got, c.TakeBack)
		}
		return nil
	})
	e.start(e.runner())
	ctx := context.Background()
	for _, sr := range []bool{true, false, false} {
		base, err := e.st.GetSettings(ctx, a)
		must(t, err)
		target := base
		target.Services.Realtime = &store.RealtimeSettings{ServiceRole: sr}
		id, err := e.st.SubmitService(ctx, a, "realtime", base, target)
		must(t, err)
		e.waitState(id, "done")
	}
	e.ag.locked(func() {
		if fmt.Sprint(got) != "[false true false]" {
			t.Errorf("TakeBack per enable: %v", got)
		}
	})
}
