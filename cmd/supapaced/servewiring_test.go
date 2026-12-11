package main

import (
	"os"
	"strings"
	"testing"
)

// The daemon's start asks for the rules step with load: written, loaded and
// checked in one call. No test runs serveCmd, so the line that wires the step
// is read as text: wired without load, a start would write the files, load
// and check nothing, and call the tables good.
func TestServe_WiresTheRulesStepWithLoad(t *testing.T) {
	b, err := os.ReadFile("serve.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	const wired = "d.nftEnsure = func(ctx context.Context, held func() bool) (bool, error) {\n\t\treturn nft.EnsureRulesUnless(ctx, paths, cfg, held)\n\t}"
	if strings.Count(src, wired) != 1 {
		t.Errorf("serve.go does not wire the rules step once as %q", wired)
	}
	if n := strings.Count(src, "d.nftEnsure ="); n != 1 {
		t.Errorf("serve.go assigns the rules step %d times, want once", n)
	}
	if strings.Contains(src, "nft.EnsureRules(ctx, paths, cfg, false)") {
		t.Error("serve.go asks for the rules step without load")
	}
}

// A node set up without the flow limits says so at every start of the daemon,
// in the words the node check's row uses. No test runs serveCmd: the lines are
// read as text.
func TestServe_SaysAtEveryStartThatTheFlowLimitsAreOff(t *testing.T) {
	b, err := os.ReadFile("serve.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\tif cfg.NoFlowLimits {") || strings.Count(string(b), "\t\tslog.Warn(nodecfg.NoFlowLimitsWarning)\n") != 1 {
		t.Error("serve.go does not warn once, at its start, that the node has no flow limits")
	}
}
