package main

import (
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
)

// Records are listed for the projects whose owner is not the wildcard's node
// (the first enrolled, or --wildcard): the host under the owner's domain, one
// row per enrolled address, TTL 60. A deleted project has none; one whose
// owner cannot be read is listed as unread (exit 1).
func TestDNSList(t *testing.T) {
	const r1, r2, r3, r4 = "aaaaaaaaaa0000000001", "aaaaaaaaaa0000000002", "aaaaaaaaaa0000000003", "aaaaaaaaaa0000000004"
	w := newWorld(t)
	l := w.l
	l.enrol("node-c", time.Unix(50, 0)) // first by time, but not valid: not the wildcard
	l.v[fleet.EnrolKey("node-c")] = fleet.Verdict{State: fleet.Invalid}
	l.claim(r1, 1, nodeA)
	l.claim(r2, 1, nodeA)
	l.claim(r2, 2, nodeB)
	l.claim(r3, 1, nodeB)
	l.v[fleet.ProjectKey(fleet.TypeTomb, r3, 1)] = fleet.Verdict{State: fleet.Valid}
	l.unknown[fleet.ProjectKey(fleet.TypeClaim, r4, 1)] = true
	dns := func(extra ...string) (string, int) {
		out, errOut, code := runCLI(append([]string{"fleet", "dns", "list", "--dir", w.dir}, extra...)...)
		if errOut != "" {
			t.Log(errOut)
		}
		return out, code
	}
	out, code := dns()
	for _, s := range []string{`"wildcard":"node-a"`, `{"name":"` + r2 + `.sp.test","type":"A","value":"192.0.2.20","ttl":60,"node":"node-b"}`,
		`{"name":"` + r2 + `.sp.test","type":"AAAA","value":"2001:db8::20","ttl":60,"node":"node-b"}`, `"unread":["` + r4 + `"]`} {
		if !strings.Contains(out, s) {
			t.Errorf("missing %s in %s", s, out)
		}
	}
	if code != 1 || strings.Contains(out, r1+".") || strings.Contains(out, r3+".") || strings.Contains(out, mvRef+".") {
		t.Errorf("%d %s", code, out)
	}
	delete(l.unknown, fleet.ProjectKey(fleet.TypeClaim, r4, 1))
	out, code = dns("--wildcard", nodeB)
	if code != 0 || !strings.Contains(out, `{"name":"`+r1+`.sp.test","type":"A","value":"192.0.2.10","ttl":60,"node":"node-a"}`) ||
		!strings.Contains(out, mvRef+".sp.test") || strings.Contains(out, r2+".") || !strings.Contains(out, `"unread":[]`) {
		t.Errorf("--wildcard: %d %s", code, out)
	}
	if out, code := dns("--wildcard", "node-c"); code != 1 || out != "" {
		t.Errorf("a wildcard without a valid enrolment: %d %s", code, out)
	}
}
