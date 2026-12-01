package agent

import (
	"strings"
	"testing"
)

// TestBuilders_EveryRefLabelIsAProjectsOrAJobs holds, over every builder's
// row, what the reconciler's reaper relies on: a container the inventory
// lists (it carries the ref label) is a project's — its ref is the
// project's — or a job's, whatever the job's subject. A container without
// the ref label (the gateway, the control plane and its recovery start,
// Studio, both postgres-meta, the wire proxy, the platform database, the
// pooler) is never listed, so never an orphan.
func TestBuilders_EveryRefLabelIsAProjectsOrAJobs(t *testing.T) {
	listed := 0
	for name, args := range builderOutputs(t) {
		var ref, role string
		var hasRef bool
		for i := 0; i+1 < len(args) && args[i] != "--"; i++ {
			if args[i] != "--label" {
				continue
			}
			if v, ok := strings.CutPrefix(args[i+1], labelRef+"="); ok {
				ref, hasRef = v, true
			}
			if v, ok := strings.CutPrefix(args[i+1], labelRole+"="); ok {
				role = v
			}
		}
		if !hasRef {
			continue
		}
		listed++
		if role != "job" && ref != testRef {
			t.Errorf("%s: ref label %q, role %q: neither the project's nor a job's", name, ref, role)
		}
	}
	if listed < 5 {
		t.Fatalf("only %d builder rows carry the ref label: the table no longer reaches them", listed)
	}
}
