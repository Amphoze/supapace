//go:build reach

package reach

// Edge Functions through the daemon on a development node: the idle stop
// and the wake (the node file's fn_idle_stop_s, honoured only beside the
// dev-mode marker), a service-key rotation reaching the functions, and what
// else only a full node shows of them that TestReach81 does not cover.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/svccfg"
)

// fnCreates counts the runtime containers of ref created since t0.
func fnCreates(t *testing.T, ref string, t0 time.Time) int {
	t.Helper()
	out := strings.TrimSpace(docker(t, "events", "--since", t0.Format(time.RFC3339Nano), "--until", time.Now().Format(time.RFC3339Nano),
		"--filter", "type=container", "--filter", "event=create", "--filter", "label=supapace.role=fn",
		"--filter", "label=supapace.ref="+ref, "--format", "{{.Actor.ID}}"))
	if out == "" {
		return 0
	}
	return len(strings.Fields(out))
}

// fnState is the functions member's state in the route file ("" without one).
func fnState(t *testing.T, ref string) string {
	t.Helper()
	if f := routeFile(t).Projects[ref].Functions; f != nil {
		return f.State
	}
	return ""
}

// waitFnAsleep waits until ref's runtime is stopped for idleness: its member
// asleep and no runtime container.
func waitFnAsleep(t *testing.T, ref string, within time.Duration) {
	t.Helper()
	for end := time.Now().Add(within); ; time.Sleep(time.Second) {
		if fnState(t, ref) == "asleep" && len(runtimesOf(t, ref)) == 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%s: not asleep within %v: member %q, runtimes %v", ref, within, fnState(t, ref), runtimesOf(t, ref))
		}
	}
}

// withNodeFile sets the node file's members kv for the rest of the test (the
// daemon is restarted, and again at the end with the original file).
func withNodeFile(t *testing.T, kv map[string]any) {
	t.Helper()
	orig, err := os.ReadFile(paths.NodeJSON())
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	dec := json.NewDecoder(bytes.NewReader(orig))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		t.Fatal(err)
	}
	for k, v := range kv {
		doc[k] = v
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { writeNodeFile(t, orig) })
	writeNodeFile(t, append(b, '\n'))
}

// fnSocket opens a function's WebSocket through the gateway; nil on any
// answer but 101 (its status then).
type fnWS struct {
	c  io.ReadWriteCloser
	br *bufio.Reader
}

func fnSocket(t *testing.T, p Project, domain, target string) (*fnWS, int) {
	t.Helper()
	c := gatewayConn(t, p, netip.Addr{})
	c.SetDeadline(time.Now().Add(60 * time.Second))
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s.%s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", target, p.Ref, domain)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if resp.StatusCode != 101 {
		return nil, resp.StatusCode
	}
	return &fnWS{c, br}, 101
}

// echo sends msg and returns the next frame: its opcode and payload.
func (w *fnWS) echo(t *testing.T, msg string) (byte, string) {
	t.Helper()
	frame := []byte{0x81, 0x80 | byte(len(msg)), 1, 2, 3, 4}
	for i, b := range []byte(msg) {
		frame = append(frame, b^byte(i%4+1))
	}
	if _, err := w.c.Write(frame); err != nil {
		return 0, err.Error()
	}
	return w.read(t)
}

func (w *fnWS) read(t *testing.T) (byte, string) {
	t.Helper()
	var h [2]byte
	if _, err := io.ReadFull(w.br, h[:]); err != nil {
		return 0, err.Error()
	}
	p := make([]byte, h[1]&0x7f)
	io.ReadFull(w.br, p)
	return h[0] & 0x0f, string(p)
}

func TestReach82_FunctionsIdleWakeRotation(t *testing.T) {
	needSvcNode(t)
	if _, err := os.Stat(filepath.Join(filepath.Dir(paths.NodeJSON()), "dev-mode")); err != nil {
		t.Fatalf("a development node is needed (the dev-mode marker): %v", err)
	}
	conf := nodeConf(t)
	S := fixtureScratch(t)
	serviceOp(t, S.Ref, "enable")
	first, second := fnBuildMarked(t, "first"), fnBuildMarked(t, "second")
	cliOK(t, "functions", "deploy", S.Ref, "open", "--bundle", first, "--no-verify-jwt")
	cliOK(t, "functions", "deploy", S.Ref, "locked", "--bundle", first)
	key := map[string]string{"apikey": S.AnonKey}
	served := func(t *testing.T, path string, h map[string]string) string {
		t.Helper()
		var code int
		var body string
		for i := 0; i < 30; i++ {
			if code, body = fnCall(t, S, path, h); code == 200 {
				return body
			}
			time.Sleep(time.Second)
		}
		t.Fatalf("%s: %d %s", path, code, brief(body))
		return ""
	}
	served(t, "/functions/v1/open?t=mark", nil)

	t.Run("files", func(t *testing.T) { // items 10 and 12
		check := func(path string, mode os.FileMode, uid int) {
			fi, err := os.Lstat(path)
			if err != nil {
				t.Errorf("%s: %v", path, err)
				return
			}
			st := fi.Sys().(*syscall.Stat_t)
			if fi.Mode().Perm() != mode || int(st.Uid) != uid {
				t.Errorf("%s: %o at %d, want %o at %d", path, fi.Mode().Perm(), st.Uid, mode, uid)
			}
		}
		check(filepath.Join(paths.GatewayDir(), "fn", "key"), 0o400, 65531)
		dir := filepath.Join(paths.ProjectDir(S.Ref), "functions")
		check(dir, 0o700, S.UID)
		check(filepath.Join(dir, "open"), 0o700, S.UID)
		ents, _ := os.ReadDir(filepath.Join(dir, "open"))
		for _, e := range ents {
			check(filepath.Join(dir, "open", e.Name(), "bundle.eszip"), 0o400, S.UID)
		}
	})

	t.Run("rotation", func(t *testing.T) {
		oldService := S.ServiceKey
		if body := served(t, "/functions/v1/open?t=svc", nil); !strings.Contains(body, `"200"`) {
			t.Fatalf("the service token before the rotation: %s", body)
		}
		out := cliOK(t, "project", "rotate-key", S.Ref, "--service")
		var r struct {
			Rotation struct{ Functions string } `json:"rotation"`
		}
		decode(t, "rotate-key", out, &r)
		if r.Rotation.Functions != "done" {
			t.Errorf("rotation.functions %q", r.Rotation.Functions)
		}
		var k keysJSON
		decode(t, "project keys", cliOK(t, "project", "keys", S.Ref), &k)
		if k.ServiceRoleKey == oldService {
			t.Fatal("the service key did not change")
		}
		if body := served(t, "/functions/v1/open?t=svc", nil); !strings.Contains(body, `"200"`) {
			t.Errorf("the function's service token after the rotation: %s", body)
		}
		if code, _ := fnCall(t, S, "/functions/v1/locked?t=mark", map[string]string{"apikey": k.ServiceRoleKey}); code != 200 {
			t.Errorf("verify_jwt, the new key: %d", code)
		}
		if code, _ := fnCall(t, S, "/functions/v1/locked?t=mark", map[string]string{"apikey": oldService}); code != 401 {
			t.Errorf("verify_jwt, the old key: %d", code)
		}
		S.ServiceKey = k.ServiceRoleKey
	})

	// Both the REST service and the runtime stop for idleness from here on.
	withNodeFile(t, map[string]any{"fn_idle_stop_s": 20, "rest_idle_stop_s": 1})

	t.Run("idle_stop", func(t *testing.T) { // item 1
		waitFnAsleep(t, S.Ref, 4*time.Minute)
		// The gateway reports an idle REST service and an idle runtime in the
		// same round; the two sleepers take the project's lock in either order,
		// and the REST sleep writes its route asleep before it removes the
		// container. The check is read without the lock: it waits for the
		// REST sleep to end (sleepBound, 60 s).
		waitSleeping(t, time.Minute, S)
		if c, _ := checkProject(t, S.Ref); !c.OK {
			t.Errorf("project check while asleep: %+v", c)
		}
		var nc struct {
			OK bool `json:"ok"`
		}
		out, _ := cli(t, "node", "check")
		decode(t, "node check", out, &nc)
		if !nc.OK {
			t.Errorf("node check while asleep: %s", brief(out))
		}
	})

	t.Run("wake", func(t *testing.T) { // item 2
		t0 := time.Now()
		if code, _ := fnCall(t, S, "/functions/v1/locked?t=mark", nil); code != 401 {
			t.Errorf("keyless: %d", code)
		}
		if code, _ := fnCall(t, S, "/functions/v1/nope", key); code != 404 {
			t.Errorf("unknown function: %d", code)
		}
		if n := fnCreates(t, S.Ref, t0); n != 0 || fnState(t, S.Ref) != "asleep" {
			t.Fatalf("a keyless or unknown request: %d starts, member %q", n, fnState(t, S.Ref))
		}
		var wg sync.WaitGroup
		codes := make([]int, 6)
		for i := range codes {
			wg.Add(1)
			go func() { defer wg.Done(); codes[i], _ = fnCall(t, S, "/functions/v1/locked?t=mark", key) }()
		}
		wg.Wait()
		t.Logf("six first requests: %v in %v", codes, time.Since(t0).Round(time.Millisecond))
		for _, c := range codes {
			if c != 200 {
				t.Errorf("a first request answered %d", c)
			}
		}
		if n := fnCreates(t, S.Ref, t0); n != 1 {
			t.Errorf("%d runtime starts for six first requests, want 1", n)
		}
	})

	t.Run("asleep_rest_socket_deploy_env", func(t *testing.T) { // items 3 and 7
		waitFnAsleep(t, S.Ref, 4*time.Minute)
		waitSleeping(t, 3*time.Minute, S)
		cliOK(t, "functions", "env", "set", S.Ref, "MY_VAR=while-asleep")
		cliOK(t, "functions", "deploy", S.Ref, "open", "--bundle", second, "--no-verify-jwt")
		if fnState(t, S.Ref) != "asleep" || len(runtimesOf(t, S.Ref)) != 0 || sleeping(t, S.Ref) != nil {
			t.Fatalf("a deploy and an env change woke something: member %q", fnState(t, S.Ref))
		}
		if body := served(t, "/functions/v1/open?t=env", nil); !strings.Contains(body, `"my":"while-asleep"`) {
			t.Errorf("the env change at the next request: %s", body)
		}
		if body := served(t, "/functions/v1/open?t=mark", nil); !strings.Contains(body, `"second"`) {
			t.Errorf("the deploy at the next request: %s", body)
		}
		ws, code := fnSocket(t, S, conf.Domain, "/functions/v1/locked?apikey="+S.AnonKey)
		if ws == nil {
			t.Fatalf("upgrade while REST sleeps: %d", code)
		}
		for i := 0; i < 2; i++ {
			if op, got := ws.echo(t, "still here"); op != 1 || got != "still here" {
				t.Fatalf("echo %d while REST sleeps: op %d %q", i, op, got)
			}
			time.Sleep(2 * time.Second)
		}
		if sleeping(t, S.Ref) != nil {
			t.Error("a function socket woke REST")
		}
		cliOK(t, "functions", "delete", S.Ref, "locked")
		for {
			op, p := ws.read(t)
			if op == 8 {
				if len(p) < 2 || binary.BigEndian.Uint16([]byte(p)) != 1012 {
					t.Errorf("close after the delete: %q", p)
				}
				break
			}
			if op == 0 {
				t.Fatalf("the socket ended without a close frame: %s", p)
			}
		}
		cliOK(t, "functions", "deploy", S.Ref, "locked", "--bundle", first)
	})

	t.Run("delete_redeploy", func(t *testing.T) { // item 5
		served(t, "/functions/v1/open?t=mark", nil)
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					fnCall(t, S, "/functions/v1/open?t=mark", nil)
				}
			}()
		}
		cliOK(t, "functions", "delete", S.Ref, "open")
		cliOK(t, "functions", "deploy", S.Ref, "open", "--bundle", first, "--no-verify-jwt")
		close(stop)
		wg.Wait()
		for i := 0; i < 20; i++ {
			if body := served(t, "/functions/v1/open?t=mark", nil); !strings.Contains(body, `"first"`) {
				t.Fatalf("answer %d after the redeploy: %s", i, body)
			}
		}
	})

	t.Run("stop_start_asleep", func(t *testing.T) { // item 13
		waitFnAsleep(t, S.Ref, 4*time.Minute)
		t0 := time.Now()
		cliOK(t, "project", "stop", S.Ref)
		cliOK(t, "project", "start", S.Ref)
		if n := fnCreates(t, S.Ref, t0); n != 0 || fnState(t, S.Ref) != "asleep" {
			t.Errorf("stop and start of an asleep runtime: %d starts, member %q", n, fnState(t, S.Ref))
		}
	})

	t.Run("from_a_runtime", func(t *testing.T) { // item 8, cheap part
		for _, u := range []string{"http://%s:8080/", "https://%s:8443/"} {
			edge := svccfg.Static(conf).GatewayEdge
			_, body := fnCall(t, S, "/functions/v1/open?t=fetch&url="+fmt.Sprintf(u, edge), nil)
			if strings.Contains(body, `"ok":true`) {
				t.Errorf("%s answered a function: %s", fmt.Sprintf(u, edge), body)
			}
		}
	})

	t.Run("wake_cycles", func(t *testing.T) { // item 2, S1: 30 stops and wakes with the round running
		fails := 0
		for i := 0; i < 30; i++ {
			waitFnAsleep(t, S.Ref, 4*time.Minute)
			t0 := time.Now()
			code, body := fnCall(t, S, "/functions/v1/locked?t=mark", key)
			if code != 200 {
				fails++
				t.Errorf("cycle %d: %d %s", i, code, brief(body))
			}
			if n := fnCreates(t, S.Ref, t0); n != 1 {
				t.Errorf("cycle %d: %d starts", i, n)
			}
		}
		t.Logf("30 idle stops and wakes: %d failed", fails)
	})
}
