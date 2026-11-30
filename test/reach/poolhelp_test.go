package reach

// Helpers of the pooler's tests: the node's pooler label and outside lab, a
// pooled login on the node, the outside helper's probes, the pooler's memory,
// and the refusal that needs its control first.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/poolcfg"
	oh "github.com/Amphoze/supapace/test/harness/outside"
)

const (
	poolerEnv  = "SUPAPACE_POOLER"  // set by `make reach` on a node with a pooler label
	outsideEnv = "SUPAPACE_OUTSIDE" // set by `make reach` on a node with the outside lab
)

var (
	// outsideFile holds the outside client's lab address, outsideTokenFile the lab's token.
	outsideFile      = "/var/lib/sp/outside"
	outsideTokenFile = "/var/lib/sp/outside.token"
	// poolerLabel is the node's pooler label (a variable for the self-tests).
	poolerLabel = func(t testing.TB) string { return nodeConf(t).PoolerLabel }
)

// needPooler skips on a node without a pooler label — or fails, when
// SUPAPACE_POOLER=1 says the node has one.
func needPooler(t testing.TB) {
	t.Helper()
	if poolerLabel(t) == "" {
		need(t, poolerEnv, "the node has no pooler label")
	}
}

// needOutside skips where the node has no outside lab — or fails, when
// SUPAPACE_OUTSIDE=1 says it has one.
func needOutside(t testing.TB) {
	t.Helper()
	for _, f := range []string{outsideFile, outsideTokenFile} {
		if _, err := os.Stat(f); err != nil {
			need(t, outsideEnv, "the node has no outside lab ("+f+" absent)")
			return
		}
	}
}

func need(t testing.TB, env, msg string) {
	t.Helper()
	if os.Getenv(env) == "1" {
		t.Fatalf("%s, and %s=1 is set", msg, env)
	}
	t.Skip(msg)
}

// outsideLab is the client's address, the node's lab address (one below it)
// and the token.
func outsideLab(t testing.TB) (client, node netip.Addr, token string) {
	t.Helper()
	b, err := os.ReadFile(outsideFile)
	if err != nil {
		t.Fatal(err)
	}
	client, err = netip.ParseAddr(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatalf("%s: %v", outsideFile, err)
	}
	tok, err := os.ReadFile(outsideTokenFile)
	if err != nil {
		t.Fatal(err)
	}
	return client, client.Prev(), strings.TrimSpace(string(tok))
}

// outside sends one probe to the outside helper; the target is the node's
// lab address and the source the first unless the probe says otherwise.
func outside(t testing.TB, q oh.Request) oh.Answer {
	t.Helper()
	client, node, token := outsideLab(t)
	if q.Target == "" {
		q.Target = node.String()
	}
	if q.Source == 0 && q.Probe != "reset" && q.Probe != "arrivals" {
		q.Source = 1
	}
	a, err := oh.Ask(context.Background(), client, token, q)
	if err != nil {
		t.Fatalf("outside %s: %v", q.Probe, err)
	}
	return a
}

// poolArgv is the psql run of a pooled login on the node: the project's
// pooler name, verified against the node's CA, at the pooler's ingress
// address.
func poolArgv(c nodecfg.Config, p nodecfg.Paths, ref, login string, port int, sql string) []string {
	conn := fmt.Sprintf("host=%s hostaddr=%s port=%d user=%s.%s dbname=postgres sslmode=verify-full sslrootcert=/ca.pem connect_timeout=15",
		poolcfg.Host(c.Domain, c.PoolerLabel, ref), poolcfg.Static(c).PoolerIngress, port, login, ref)
	return []string{"docker", "run", "--rm", "--label", testLabel, "--network", "host", "-e", "PGPASSWORD",
		"-v", filepath.Join(p.CADir(), "ca.pem") + ":/ca.pem:ro", "--entrypoint", "psql", c.Images.ControlPlane,
		conn, "-X", "-At", "-c", sql}
}

// pool runs sql as login through the pooler's port (5432 session, 6543
// transaction) and returns its output.
func pool(t testing.TB, ref, login, password string, port int, sql string) (string, error) {
	t.Helper()
	r, err := run(cmdTimeout, []string{"PGPASSWORD=" + password}, poolArgv(nodeConf(t), paths, ref, login, port, sql)...)
	if err == nil && r.code != 0 {
		err = errors.New(brief(r.stderr))
	}
	return strings.TrimSpace(r.stdout), err
}

// poolerMem is sp-pooler's memory use now, in bytes (its cgroup).
func poolerMem(t testing.TB) int64 {
	t.Helper()
	id := strings.TrimSpace(docker(t, "inspect", "-f", "{{.Id}}", poolcfg.PoolerName))
	matches, _ := filepath.Glob("/sys/fs/cgroup/*/docker-" + id + ".scope/memory.current")
	more, _ := filepath.Glob("/sys/fs/cgroup/docker/" + id + "/memory.current")
	for _, f := range append(matches, more...) {
		if b, err := os.ReadFile(f); err == nil {
			n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
			if err == nil {
				return n
			}
		}
	}
	t.Fatalf("no memory reading of %s", poolcfg.PoolerName)
	return 0
}

// refusedAfterControl first runs control, the permitted form on the same
// path, and fails the test when it does not reach its target: only then is
// attempt's refusal a finding. attempt must fail; its error is returned.
func refusedAfterControl(t testing.TB, what string, control, attempt func() error) error {
	t.Helper()
	if err := control(); err != nil {
		t.Fatalf("%s: the control did not reach its target, so the refusal proves nothing: %v", what, err)
	}
	err := attempt()
	if err == nil {
		t.Errorf("%s: not refused", what)
	}
	return err
}

// waitUntil polls cond every half second for at most d.
func waitUntil(d time.Duration, cond func() bool) bool {
	for end := time.Now().Add(d); ; time.Sleep(500 * time.Millisecond) {
		if cond() {
			return true
		}
		if time.Now().After(end) {
			return false
		}
	}
}
