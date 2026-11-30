package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// dashRemover is an agent that can remove the dashboard's containers, as the
// node's agent can.
type dashRemover struct {
	*fakeAgent
	err error
}

func (r dashRemover) RemoveDashboard(context.Context) error {
	r.c.add("RemoveDashboard")
	return r.err
}

// TestBoot_RemovesAnUnconfiguredDashboardBeforeTheNodeCheck: the dashboard's
// containers on a node whose dashboard is not configured are members the node
// check refuses, and a refusing row at a start stops every project. The
// agent's removal runs first; a removal that fails is logged and the check
// still decides.
func TestBoot_RemovesAnUnconfiguredDashboardBeforeTheNodeCheck(t *testing.T) {
	w := newWorld(t)
	w.d.ag = dashRemover{fakeAgent: w.ag}
	w.d.boot(context.Background())
	i, j := w.c.index("RemoveDashboard"), w.c.index("NodeCheck")
	if i < 0 || j < 0 || i > j || w.c.count("RemoveDashboard") != 1 {
		t.Fatalf("the removal is not made once before the node check: %q", w.c.all())
	}
	if w.ag.ContainmentFailed() {
		t.Fatal("a passing node check after the removal marked the node")
	}

	w = newWorld(t)
	w.d.ag = dashRemover{fakeAgent: w.ag, err: errors.New("docker: daemon busy")}
	w.ag.nodeCheck = func() []nodecfg.CheckResult {
		return []nodecfg.CheckResult{{Name: "platform-members", Detail: "foreign member sp-pgcap"}}
	}
	w.d.boot(context.Background())
	if i, j := w.c.index("RemoveDashboard"), w.c.index("NodeCheck"); i < 0 || i > j || !w.ag.ContainmentFailed() {
		t.Fatalf("after a failed removal the node check did not decide: %q, marked %v", w.c.all(), w.ag.ContainmentFailed())
	}
}

// proxyRows are node-check readings: the first failing as given, every
// later one passing — as after the proxy's removal.
func proxyRows(first ...nodecfg.CheckResult) func() []nodecfg.CheckResult {
	n := 0
	return func() []nodecfg.CheckResult {
		n++
		if n == 1 {
			return append([]nodecfg.CheckResult{{Name: "nft", OK: true}}, first...)
		}
		return []nodecfg.CheckResult{{Name: "nft", OK: true}}
	}
}

// TestBoot_ANetworkRowFailing_ProxyRemovedAndRowsReadAgainBeforeAnyStop: a
// blocking row failing on the wire proxy's account at a start removes the
// proxy and reads the rows again before any tenant is stopped — for
// proxy-networks alone, and for each of the three other rows with a finding
// whose subject is the proxy; a finding that only lists the proxy, a
// PostgREST's forwarding or another blocking row removes nothing; a row
// still failing on the second reading stops the tenants; one removal a
// start; the first reading's failing rows and the second's verdict are
// logged at error level.
func TestBoot_ANetworkRowFailing_ProxyRemovedAndRowsReadAgainBeforeAnyStop(t *testing.T) {
	gate := `proj-aaaaaaaaaaaaaaaaaaaa: member rule: `
	for _, c := range []struct {
		name   string
		row    nodecfg.CheckResult
		remove bool
	}{
		{"proxy-networks", nodecfg.CheckResult{Name: "proxy-networks", Detail: "sp-pgcap is attached to lab, which is neither platform nor a project network of this node"}, true},
		{"forwarding of the proxy", nodecfg.CheckResult{Name: "forwarding", Detail: "sp-pgcap was not created with net.ipv4.ip_forward=0"}, true},
		{"the proxy misplaced on platform", nodecfg.CheckResult{Name: "platform-members", Detail: "sp-pgcap at 10.212.0.9: not at 10.212.0.4 with the role label pgcap"}, true},
		{"the proxy a foreign member", nodecfg.CheckResult{Name: "platform-members", Detail: "foreign member sp-pgcap"}, true},
		{"the proxy refused on a project network", nodecfg.CheckResult{Name: "project-addresses",
			Detail: gate + `sp-pgcap is on it at "10.212.16.9"; it may hold only pg-a at 10.212.16.2, postgrest-a at 10.212.16.3, sp-pgcap at 10.212.16.4`}, true},
		{"a stranger on a project network", nodecfg.CheckResult{Name: "project-addresses",
			Detail: gate + `stranger is on it at "10.212.16.9"; it may hold only pg-a at 10.212.16.2, postgrest-a at 10.212.16.3, sp-pgcap at 10.212.16.4`}, false},
		{"a PostgREST's forwarding", nodecfg.CheckResult{Name: "forwarding", Detail: "postgrest-aaaaaaaaaaaaaaaaaaaa was not created with net.ipv4.ip_forward=0"}, false},
		{"another blocking row", nodecfg.CheckResult{Name: "kek", Detail: "absent"}, false},
	} {
		logs := captureLogs(t)
		x := newDashWorld(t)
		x.ag.nodeCheck = proxyRows(c.row)
		x.d.boot(context.Background())
		removed := x.c.count("RemoveProxy")
		switch {
		case c.remove:
			want := []string{"RemoveDashboard", "EnsureDashboardFiles", "NodeCheck", "RemoveProxy", "NodeCheck"}
			var got []string
			for _, s := range x.c.all() {
				if slices.Contains(want, s) || s == "StopAllTenants" {
					got = append(got, s)
				}
			}
			if !slices.Equal(got, want) || x.ag.ContainmentFailed() {
				t.Errorf("%s: calls %q, marked %v", c.name, got, x.ag.ContainmentFailed())
			}
			l := logs.String()
			if !strings.Contains(l, "level=ERROR") || !strings.Contains(l, "boot: removing sp-pgcap for a containment finding: "+c.row.Name+": ") ||
				!strings.Contains(l, "boot: after removing sp-pgcap: cleared") {
				t.Errorf("%s: the log:\n%s", c.name, l)
			}
		case removed != 0 || x.c.count("NodeCheck") != 1:
			t.Errorf("%s: %d removals, %d readings", c.name, removed, x.c.count("NodeCheck"))
		case !x.ag.ContainmentFailed() || x.c.index("StopAllTenants") < 0:
			t.Errorf("%s: the failing row did not stop the tenants", c.name)
		}
	}

	// Still failing after the removal (a container of the name without the
	// label, which the removal leaves): the tenants are stopped, once removed.
	logs := captureLogs(t)
	x := newDashWorld(t)
	x.dag.removeErr = errors.New("sp-pgcap is not the platform's: left as it is")
	row := nodecfg.CheckResult{Name: "forwarding", Detail: "sp-pgcap was not created with net.ipv4.ip_forward=0"}
	x.ag.nodeCheck = func() []nodecfg.CheckResult { return []nodecfg.CheckResult{row} }
	x.d.boot(context.Background())
	if x.c.count("RemoveProxy") != 1 || x.c.count("NodeCheck") != 2 || !x.ag.ContainmentFailed() ||
		x.c.index("StopAllTenants") < x.c.index("RemoveProxy") {
		t.Errorf("still failing: %q", x.c.all())
	}
	if !strings.Contains(logs.String(), "boot: after removing sp-pgcap: still failing: forwarding") {
		t.Errorf("still failing: the log:\n%s", logs.String())
	}
}

// TestBoot_DashboardFilesBeforeTheNodeCheck: the dashboard's files are made
// after the removal of an unconfigured dashboard and before the node check;
// a failing call is logged and the start goes on — the rows decide.
func TestBoot_DashboardFilesBeforeTheNodeCheck(t *testing.T) {
	x := newDashWorld(t)
	x.d.boot(context.Background())
	before(t, x.c, "RemoveDashboard", "EnsureDashboardFiles", "NodeCheck", "connect")
	if x.c.count("EnsureDashboardFiles") != 1 || x.ag.ContainmentFailed() {
		t.Fatalf("%q", x.c.all())
	}
	logs := captureLogs(t)
	x = newDashWorld(t)
	x.dag.filesErr = errors.New("agent: the studio pair: absent")
	if _, ok := x.d.boot(context.Background()); !ok || x.c.index("connect") < 0 || x.ag.ContainmentFailed() {
		t.Fatalf("a failed call stopped the start: %q", x.c.all())
	}
	if !strings.Contains(logs.String(), "boot: the dashboard's files") || !strings.Contains(logs.String(), "the studio pair") {
		t.Fatalf("the log:\n%s", logs.String())
	}
}
