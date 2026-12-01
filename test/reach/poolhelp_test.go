package reach

// Helpers of the pooler's tests: the node's pooler label and outside lab, a
// pooled login on the node, the outside helper's probes, the pooler's memory,
// and the refusal that needs its control first.

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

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
	// Named, and removed whatever happened: a client cut at its timeout leaves
	// its container running otherwise, and the node's containment check then
	// fails every test after it.
	argv := poolArgv(nodeConf(t), paths, ref, login, port, sql)
	name := "sp-test-pool-" + newUUID()[:8]
	argv = slices.Concat(argv[:3], []string{"--name", name}, argv[3:])
	defer run(cmdTimeout, nil, "docker", "rm", "-f", name)
	r, err := run(cmdTimeout, []string{"PGPASSWORD=" + password}, argv...)
	if err == nil && r.code != 0 {
		err = errors.New(brief(r.stderr))
	}
	return strings.TrimSpace(r.stdout), err
}

// poolerMem is sp-pooler's memory use now, in bytes (its cgroup).
func poolerMem(t testing.TB) int64 { return memOf(t, poolcfg.PoolerName) }

// memOf is a container's memory use now, in bytes (its cgroup).
func memOf(t testing.TB, name string) int64 {
	t.Helper()
	id := strings.TrimSpace(docker(t, "inspect", "-f", "{{.Id}}", name))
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
	t.Fatalf("no memory reading of %s", name)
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

// poolConfigFor is a pooled login of ref as login through port: the pooler's
// ingress address, TLS verified against roots under the project's pooler
// name, no fallback without TLS, the simple protocol (a transaction-mode
// session keeps no prepared statement of its own).
func poolConfigFor(c nodecfg.Config, roots *x509.CertPool, ref, login, password string, port int) *pgx.ConnConfig {
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		panic("reach: an empty pgx configuration does not parse: " + err.Error())
	}
	cfg.Host, cfg.Port, cfg.Database = poolcfg.Static(c).PoolerIngress.String(), uint16(port), "postgres"
	cfg.User, cfg.Password = login+"."+ref, password
	cfg.TLSConfig = &tls.Config{ServerName: poolcfg.Host(c.Domain, c.PoolerLabel, ref), RootCAs: roots, MinVersion: tls.VersionTLS12}
	cfg.Fallbacks, cfg.ConnectTimeout = nil, 15*time.Second
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	return cfg
}

// poolConfig is poolConfigFor on this node, verified against its CA.
func poolConfig(t testing.TB, ref, login, password string, port int) *pgx.ConnConfig {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(nodeCA(t))) {
		t.Fatal("the node's CA certificate does not parse")
	}
	return poolConfigFor(nodeConf(t), roots, ref, login, password, port)
}

// poolDial opens a pooled session; the test's cleanup closes it.
func poolDial(t testing.TB, cfg *pgx.ConnConfig) (*pgx.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err == nil {
		t.Cleanup(func() { c.Close(context.Background()) })
	}
	return c, err
}

// query1 runs sql on c in one simple query and returns the first column of
// its first row as text (the session parameters are not consulted: a pooled
// session does not always report standard_conforming_strings).
func query1(c *pgx.Conn, sql string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rs, err := c.PgConn().Exec(ctx, sql).ReadAll()
	if err != nil {
		return "", err
	}
	for _, r := range rs {
		if len(r.Rows) > 0 && len(r.Rows[0]) > 0 {
			return string(r.Rows[0][0]), nil
		}
	}
	return "", nil
}

// connJSON is the admin API's pooled connection string.
type connJSON struct {
	Host     string  `json:"host"`
	Port     int     `json:"port"`
	Database string  `json:"database"`
	User     string  `json:"user"`
	Password string  `json:"password"`
	URI      string  `json:"uri"`
	CACert   *string `json:"ca_cert"`
}

// connection is `project connection REF --role ROLE --mode MODE`.
func connection(t testing.TB, ref, role, mode string) connJSON {
	t.Helper()
	out, code := cli(t, "project", "connection", ref, "--role", role, "--mode", mode)
	if code != 0 {
		t.Fatalf("project connection %s --role %s: exit %d: %s", ref, role, code, brief(out))
	}
	var c connJSON
	if err := json.Unmarshal([]byte(out), &c); err != nil || c.Password == "" {
		t.Fatalf("project connection %s: not a connection string", ref)
	}
	return c
}

// cpExec runs one statement in the control-plane database the way the daemon
// reaches it — a test's direct write of a project's stored settings.
func cpExec(t testing.TB, sql string, args ...any) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig("")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Host, cfg.Port, cfg.Database, cfg.User = filepath.Join(paths.CPDir(), "sock"), 5432, "supapaced", "supapaced"
	cfg.TLSConfig, cfg.Fallbacks = nil, nil
	c, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	if _, err := c.Exec(ctx, sql, args...); err != nil {
		t.Fatalf("control plane: %v", err)
	}
}

// nodeCA is the node CA's certificate, in PEM.
func nodeCA(t testing.TB) string {
	t.Helper()
	b, err := os.ReadFile(paths.CADir() + "/ca.pem")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// distFlags are the distribution capabilities a current runtime requires of a
// peer (the handshake of version 6).
const distFlags = 0x4 | 0x10 | 0x80 | 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x20000 | 0x40000 | 0x1000000 | 0x2000000 | 1<<34 | 1<<36

// distAccepted runs the client half of the runtime's distribution handshake
// on c as name with cookie, and reports whether the far end accepted the
// cookie (its acknowledgement arrived). A far end that closes or refuses is
// false, with the reason.
func distAccepted(c net.Conn, name, cookie string) (bool, error) {
	c.SetDeadline(time.Now().Add(15 * time.Second))
	send := func(b []byte) error {
		_, err := c.Write(binary.BigEndian.AppendUint16(nil, uint16(len(b))))
		if err == nil {
			_, err = c.Write(b)
		}
		return err
	}
	recv := func() ([]byte, error) {
		var n [2]byte
		if _, err := io.ReadFull(c, n[:]); err != nil {
			return nil, err
		}
		b := make([]byte, binary.BigEndian.Uint16(n[:]))
		_, err := io.ReadFull(c, b)
		return b, err
	}
	msg := []byte{'N'}
	msg = binary.BigEndian.AppendUint64(msg, distFlags)
	msg = binary.BigEndian.AppendUint32(msg, 1)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(name)))
	if err := send(append(msg, name...)); err != nil {
		return false, err
	}
	st, err := recv()
	if err != nil {
		return false, fmt.Errorf("no status: %w", err)
	}
	if len(st) < 3 || st[0] != 's' || !bytes.HasPrefix(st[1:], []byte("ok")) {
		return false, fmt.Errorf("status %q", st)
	}
	ch, err := recv()
	if err != nil || len(ch) < 13 || ch[0] != 'N' {
		return false, fmt.Errorf("no challenge: %v", err)
	}
	challenge := binary.BigEndian.Uint32(ch[9:13])
	digest := md5.Sum([]byte(cookie + strconv.FormatUint(uint64(challenge), 10)))
	reply := binary.BigEndian.AppendUint32([]byte{'r'}, 0x5eac)
	if err := send(append(reply, digest[:]...)); err != nil {
		return false, err
	}
	ack, err := recv()
	if err != nil {
		return false, fmt.Errorf("no acknowledgement: %w", err)
	}
	return len(ack) == 17 && ack[0] == 'a', nil
}

// epmdPort asks the port mapper at addr for the first node's distribution
// port.
func epmdPort(addr string) (int, error) {
	c, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte{0, 1, 'n'}); err != nil {
		return 0, err
	}
	b, err := io.ReadAll(io.LimitReader(c, 4096))
	if err != nil || len(b) < 4 {
		return 0, fmt.Errorf("port mapper: %v", err)
	}
	for _, line := range strings.Split(string(b[4:]), "\n") {
		if _, p, ok := strings.Cut(line, " at port "); ok {
			return strconv.Atoi(strings.TrimSpace(p))
		}
	}
	return 0, errors.New("port mapper names no node")
}
