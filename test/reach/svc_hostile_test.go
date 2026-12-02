//go:build reach

package reach

// Hostile clusters behind the wire proxy, against the node's shared
// Realtime: projects whose cluster is a fake server misbehaving in one way
// each, all at once, while another project uses Realtime. Realtime reaches
// each cluster only through the proxy's realtime class, as it always does.

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// hostileAttackers is the number of projects that attack at once: the stated
// number of simultaneous attackers of the wire proxy's realtime class (its
// connection allowance and windows against Realtime's memory limit; see
// docs/measurements.md).
const hostileAttackers = 3

// Each mode runs hostileFor, while B's round trips are timed.
const hostileFor = 60 * time.Second

// rtLatencyFactor and rtLatencyFloor bound B's round trips under attack: the
// 95th percentile at most the factor times B's own at rest, measured in the
// same run, and never below the floor (at rest the p95 is under 1 ms and under
// attack about 1.3 ms on a workstation: the floor leaves a slower runner
// two orders of magnitude, and the factor scales with its baseline).
const (
	rtLatencyFactor = 5
	rtLatencyFloor  = 500 * time.Millisecond
	rtRoundTripMax  = 10 * time.Second // any single round trip
)

// rtAttackerMem bounds what one attacker may add to sp-realtime's memory at
// rest: one process at Realtime's heap cap (64 MiB) and half as much again.
const rtAttackerMem = 96 << 20

// hostileRow is one way a cluster misbehaves: the fake's mode and what the
// row stands for.
type hostileRow struct {
	mode, what string
	postAuth   bool // the fake first accepts Realtime's SCRAM login
	// cut is part of the reason the wire proxy logs when it ends such a
	// connection itself. Empty where the realtime class lets the fake's bytes
	// through (a flood that stays under the caps of one response, a server
	// silent after login), where the proxy's part depends on how long
	// Realtime itself waits, or where the runs showed no cut: for the endless
	// answer of rows the connection ends before the byte window is reached
	// (the cause is not traced; this row does not show the window).
	cut string
}

var hostileRows = []hostileRow{
	{"huge", "an oversized message (an authentication message announcing 1 GiB)", false, "bytes over the cap"},
	{"row-huge", "an oversized message after login (a 64 MiB row)", true, "bytes over the cap"},
	{"rows-endless", "many rows under the message cap, an oversized result", true, ""},
	{"copy-both", "an endless stream (a both-ways copy)", true, ""},
	{"flood", "a notice flood before login", false, "before authentication-ok"},
	{"param-flood", "a parameter-status flood after login", true, ""},
	{"stall", "a server that never answers", false, ""},
	{"stall-auth", "a server that never answers after login", true, ""},
	{"sasl-iter", "a very high SCRAM iteration count", false, "SCRAM iteration count"},
}

// rtProbe is B's timed socket: one broadcast round trip at a time on a
// channel B joined with self-broadcast.
type rtProbe struct {
	ws *wsConn
	n  int
}

func newRTProbe(t *testing.T, p Project) *rtProbe {
	t.Helper()
	resp, ws := wsDial(t, p, "/realtime/v1/websocket?apikey="+url.QueryEscape(p.AnonKey)+"&vsn=1.0.0", nil)
	if ws == nil {
		t.Fatalf("B's socket: %s", describe(resp))
	}
	pr := &rtProbe{ws: ws}
	if err := ws.Send(rtJoin("probe", "1", false, "", "")); err != nil {
		t.Fatal(err)
	}
	if !pr.until(t, joinOK("1"), 30*time.Second) {
		t.Fatal("B's join was not answered")
	}
	return pr
}

// until reads frames until one contains sub, within d.
func (pr *rtProbe) until(t *testing.T, sub string, d time.Duration) bool {
	t.Helper()
	end := time.Now().Add(d)
	for {
		left := time.Until(end)
		if left <= 0 {
			return false
		}
		_, b, err := pr.ws.Recv(left)
		if err != nil {
			return false
		}
		if strings.Contains(string(b), sub) {
			return true
		}
	}
}

// roundTrip sends one broadcast and waits for its echo; -1 if it did not come
// within rtRoundTripMax (the socket is then gone).
func (pr *rtProbe) roundTrip(t *testing.T) time.Duration {
	t.Helper()
	pr.n++
	mark := fmt.Sprintf("rt-%d-%s", pr.n, rtMark())
	start := time.Now()
	if err := pr.ws.Send(`{"topic":"realtime:probe","event":"broadcast","payload":{"type":"broadcast","event":"ev","payload":{"m":"` +
		mark + `"}},"ref":"` + strconv.Itoa(pr.n+1) + `"}`); err != nil {
		return -1
	}
	if !pr.until(t, mark, rtRoundTripMax) {
		return -1
	}
	return time.Since(start)
}

func p95(ds []time.Duration) time.Duration {
	s := slices.Clone(ds)
	slices.Sort(s)
	return s[(len(s)*95+99)/100-1]
}

// realtimeIdentity is sp-realtime's container id, start time and restart count.
func realtimeIdentity(t *testing.T) string {
	t.Helper()
	return strings.TrimSpace(docker(t, "inspect", "-f", "{{.Id}} {{.State.StartedAt}} {{.RestartCount}}", svccfg.RealtimeName))
}

// realtimeLogBytes is the size of what sp-realtime logged since since.
func realtimeLogBytes(t *testing.T, since time.Time) int {
	t.Helper()
	r, err := run(cmdTimeout, nil, "sh", "-c", "docker logs --since "+since.UTC().Format(time.RFC3339Nano)+" "+svccfg.RealtimeName+" 2>&1 | wc -c")
	if err != nil || r.code != 0 {
		t.Fatalf("realtime's log size: %v %s", err, brief(r.stderr))
	}
	n, _ := strconv.Atoi(strings.TrimSpace(r.stdout))
	return n
}

// registryWrites is the rows Realtime's registry database has inserted,
// updated and deleted since the platform database's statistics began.
func registryWrites(t *testing.T) int64 {
	t.Helper()
	out := pdbSQL(t, "select tup_inserted + tup_updated + tup_deleted from pg_stat_database where datname = '"+
		svccfg.RegistryRealtime+"'")
	n, err := strconv.ParseInt(out, 10, 64)
	if err != nil {
		t.Fatalf("the registry's write count: %q", out)
	}
	return n
}

// proxyCuts is how many lines the wire proxy logged since since for its
// realtime class with a reason containing reason: connections it ended
// itself.
func proxyCuts(t *testing.T, since time.Time, reason string) int {
	t.Helper()
	r, err := run(cmdTimeout, nil, "docker", "logs", "--since", since.UTC().Format(time.RFC3339Nano), dashcfg.PgcapName)
	if err != nil || r.code != 0 {
		t.Fatalf("the wire proxy's log: %v %s", err, brief(r.stderr))
	}
	n := 0
	for _, l := range strings.Split(r.stdout+r.stderr, "\n") {
		if strings.Contains(l, `"class":"realtime"`) && strings.Contains(l, reason) {
			n++
		}
	}
	return n
}

// fakeSaw reads what a fake received from Realtime: connections whose startup
// names Realtime's login (the project's own PostgREST reaches the fake too,
// directly on the project network, and is not counted). It tells whether one
// reached the fake, whether one was asked something after a completed login
// exchange (the fake's behaviour after login ran), and whether one sent a
// client-final message at all.
func fakeSaw(t *testing.T, container string) (reached, asked, final bool) {
	t.Helper()
	for _, s := range fakeConns(t, container, fakeLogIn) {
		msgs, _ := frontendMessages(s)
		if startupUser(msgs) != svccfg.RealtimeLogin {
			continue
		}
		reached = true
		p := 0
		for _, m := range msgs {
			switch {
			case m.typ == 'p':
				p++
			case m.typ != 0 && p >= 2:
				asked = true
			}
		}
		final = final || p >= 2
	}
	return reached, asked, final
}

// startupUser is the user a connection's startup packet names: the first
// untyped message that is not an encryption request.
func startupUser(msgs []frontendMsg) string {
	for _, m := range msgs {
		if m.typ != 0 || len(m.body) < 4 {
			continue
		}
		if code := binary.BigEndian.Uint32(m.body); code == sslRequestCode || code == gssEncRequestCode {
			continue
		}
		kv := strings.Split(string(m.body[4:]), "\x00")
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i] == "user" {
				return kv[i+1]
			}
		}
		return ""
	}
	return ""
}

// hostileProject creates a project for an attacker and removes it when the
// test ends.
func hostileProject(t *testing.T, i int) Project {
	t.Helper()
	priv, kid, jwks := newIssuer(t)
	out, code := cliWithin(t, 15*time.Minute, withLayout(t, []string{"project", "create", "--name", fmt.Sprintf("reach-hostile-%d", i), "--issuer-jwks", jwks})...)
	var m mutationJSON
	if json.Unmarshal([]byte(out), &m) != nil || m.Ref == "" || code != 0 {
		t.Fatalf("hostile project %d: exit %d: %s", i, code, brief(out))
	}
	t.Cleanup(func() { removeProject(t, m.Ref) })
	return loadProject(t, m.Ref, priv, kid)
}

// hostileCluster is what a project's stand-in cluster is built from.
type hostileCluster struct {
	p      Project
	image  string
	flags  runFlags
	labels map[string]string
	salt   string
}

// newHostileCluster stops and removes p's cluster, keeping its image, flags,
// mounts and labels, and places the password Realtime logs in with where the
// fake reads it (post-login modes accept Realtime's SCRAM login). Cleanup
// removes the stand-in and the file; the project is removed by its own.
func newHostileCluster(t *testing.T, p Project) *hostileCluster {
	t.Helper()
	name := pgName(p)
	h := &hostileCluster{p: p, image: imageOf(t, name), flags: containerFlags(t, name)}
	if err := json.Unmarshal([]byte(docker(t, "inspect", "-f", "{{json .Config.Labels}}", name)), &h.labels); err != nil {
		t.Fatal(err)
	}
	salt := make([]byte, 16)
	rand.Read(salt)
	h.salt = hex.EncodeToString(salt)
	tools := filepath.Join(paths.RenderDir(p.Ref), "tools")
	placeProbe(t, tools)
	pw := filepath.Join(tools, "pw")
	t.Cleanup(func() { os.Remove(pw) })
	if err := os.WriteFile(pw, platformSecret(t, p, "pg."+svccfg.RealtimeLogin+".password"), 0o400); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(pw, p.UID, p.UID); err != nil {
		t.Fatal(err)
	}
	docker(t, "stop", "-t", "30", name)
	docker(t, "rm", "-v", name)
	t.Cleanup(func() { rmIgnoringAbsent(t, "rm", "-f", "-v", name) })
	return h
}

// start runs the fake in row's mode as p's cluster: at the cluster's own
// address on p's network, where the wire proxy reaches it.
func (h *hostileCluster) start(t *testing.T, row hostileRow) {
	t.Helper()
	conf := nodeConf(t)
	name := pgName(h.p)
	rmIgnoringAbsent(t, "rm", "-f", "-v", name)
	args := []string{"run", "-d", "--name", name, "--label", testLabel,
		"--network", "proj-" + h.p.Ref, "--ip", conf.ClusterAddr(h.p.SubnetIndex).String()}
	for _, k := range slices.Sorted(maps.Keys(h.labels)) {
		args = append(args, "--label", k+"="+h.labels[k])
	}
	args = append(append(args, h.flags.args()...), "--entrypoint", toolsInPG, h.image,
		"fakepg", "--mode", row.mode, "--listen", "0.0.0.0:5432", "--log", fakeLogIn)
	switch {
	case row.postAuth:
		args = append(args, "--password-file", "/opt/supapace/tools/pw", "--salt", h.salt)
	case row.mode == "sasl-iter": // only the iteration count is wrong
		args = append(args, "--salt", h.salt)
	}
	docker(t, args...)
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if strings.HasPrefix(docker(t, "logs", name), "listening ") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the fake %s of %s did not listen: %s", row.mode, h.p.Ref, brief(docker(t, "logs", name)))
		}
	}
}

// TestReach87_HostileClusterBehindTheProxy: hostileAttackers projects with
// Realtime on, their clusters replaced by a fake server misbehaving one way
// at a time (hostileRows), each attacked from a socket that subscribes to
// Postgres Changes (Realtime opens its tenant connections and its stream):
// sp-realtime is never re-created or restarted, B's socket stays open, and
// B's broadcast round trips stay within their bound. Recorded per row: the
// peak of sp-realtime's memory, its log volume and the registry's writes
// during the attack — what an attacker's own tenant ending costs others.
func TestReach87_HostileClusterBehindTheProxy(t *testing.T) {
	needSvcNode(t)
	_, B := fixtureAB(t)
	realtimeOn(t, B)
	driftHold(t) // the clusters become stand-ins: no repair while the test runs
	var attackers []*hostileCluster
	for i := range hostileAttackers {
		p := hostileProject(t, i+1)
		realtimeOn(t, p)
		driftHold(t) // refreshed: three projects can take longer than a hold lasts
		attackers = append(attackers, newHostileCluster(t, p))
	}

	// At rest, at the pace of the loop under attack: a memory reading and a
	// pause after each round trip.
	probe := newRTProbe(t, B)
	var rest []time.Duration
	var restMem int64
	for range 40 {
		d := probe.roundTrip(t)
		if d < 0 {
			t.Fatal("control: B's round trip at rest failed")
		}
		rest = append(rest, d)
		restMem = max(restMem, memOf(t, svccfg.RealtimeName))
		time.Sleep(200 * time.Millisecond)
	}
	bound := max(rtLatencyFactor*p95(rest), rtLatencyFloor)
	t.Logf("B at rest: p95 %v over %d round trips, realtime %d MiB; bound under attack %v (factor %d, floor %v)",
		p95(rest).Round(time.Microsecond), len(rest), restMem>>20, bound, rtLatencyFactor, rtLatencyFloor)
	limit := int64(svccfg.RealtimeMemMB) << 20

	lost := false // a row replaced B's socket; that socket ends with the row
	for _, row := range hostileRows {
		if lost {
			probe, lost = newRTProbe(t, B), false
		}
		t.Run(row.mode, func(t *testing.T) {
			driftHold(t) // refreshed: a row takes minutes
			id := realtimeIdentity(t)
			for _, h := range attackers {
				h.start(t, row)
			}
			t0 := time.Now()
			w0 := registryWrites(t)
			var socks []*rtSocket
			for _, h := range attackers {
				s, resp := rtOpen(t, h.p, h.p.AnonKey)
				if s == nil {
					t.Fatalf("an attacker's socket: %s", describe(resp))
				}
				s.send(t, rtJoin("feed", "1", false, "", `,"postgres_changes":[{"event":"*","schema":"public","table":"feed"}]`))
				socks = append(socks, s)
			}
			var under []time.Duration
			var failed int
			var peak int64
			for time.Since(t0) < hostileFor {
				d := probe.roundTrip(t)
				if d < 0 {
					failed++
					probe, lost = newRTProbe(t, B), true // a socket that lost its echo is replaced; the failure counts
					continue
				}
				under = append(under, d)
				peak = max(peak, memOf(t, svccfg.RealtimeName))
				time.Sleep(200 * time.Millisecond)
			}
			reached, asked, finals := 0, 0, 0
			for _, h := range attackers {
				r, a, f := fakeSaw(t, pgName(h.p))
				if r {
					reached++
				}
				if a {
					asked++
				}
				if f {
					finals++
				}
			}
			if reached == 0 {
				t.Error("control: no attacker's fake was reached by Realtime; the row proves nothing")
			}
			if row.postAuth && asked == 0 {
				t.Error("control: no attacker's fake was asked anything after Realtime's login; the row proves nothing")
			}
			if row.mode == "sasl-iter" && finals > 0 {
				t.Errorf("%d fakes got a client-final message: the key derivation at the fake's iteration count ran", finals)
			}
			cuts := 0
			if row.cut != "" {
				if cuts = proxyCuts(t, t0, row.cut); cuts == 0 {
					t.Errorf("the wire proxy logged no connection of its realtime class ended for %q", row.cut)
				}
			}
			if len(under) == 0 {
				t.Fatalf("none of B's round trips was echoed (%d failed); sp-realtime is %s, was %s", failed, realtimeIdentity(t), id)
			}
			logs, writes := realtimeLogBytes(t, t0), registryWrites(t)-w0
			ended := 0
			for _, s := range socks {
				if s.closed(time.Second) {
					ended++
				}
				s.ws.rw.Close()
			}
			t.Logf("%s: B p95 %v max %v over %d round trips, %d failed; realtime peak %d MiB of %d (%d at rest); "+
				"logged %d KiB, registry writes %d; attackers' sockets ended %d of %d; "+
				"fakes reached %d, asked after login %d, of %d; the proxy's cuts logged %d",
				row.what, p95(under).Round(time.Microsecond), slices.Max(under).Round(time.Microsecond), len(under), failed,
				peak>>20, limit>>20, restMem>>20, logs>>10, writes, ended, len(socks), reached, asked, len(attackers), cuts)
			if got := realtimeIdentity(t); got != id {
				t.Errorf("sp-realtime was re-created or restarted: %s, was %s", got, id)
			}
			if failed > 0 {
				t.Errorf("%d of B's round trips got no echo within %v", failed, rtRoundTripMax)
			}
			if got := p95(under); got > bound {
				t.Errorf("B's p95 under attack %v, over the bound %v", got, bound)
			}
			if peak >= limit*8/10 {
				t.Errorf("sp-realtime reached %d MiB, over 80 %% of its %d MiB limit", peak>>20, limit>>20)
			}
			if over := peak - restMem; over > hostileAttackers*rtAttackerMem {
				t.Errorf("sp-realtime grew by %d MiB over its %d MiB at rest; %d attackers may cost %d MiB",
					over>>20, restMem>>20, hostileAttackers, hostileAttackers*rtAttackerMem>>20)
			}
		})
	}
	if lost {
		probe = newRTProbe(t, B)
	}
	// After every row: B is served as before.
	if d := probe.roundTrip(t); d < 0 || d > bound {
		t.Errorf("B after the attacks: %v", d)
	}
}
