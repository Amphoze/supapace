//go:build reach

package reach

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/routes"
)

// restStarts counts the starts of postgrest-<ref> Docker recorded since t.
func restStarts(t testing.TB, ref string, since time.Time) int {
	t.Helper()
	out := docker(t, "events", "--since", fmt.Sprint(since.Unix()), "--until", fmt.Sprint(time.Now().Unix()+1),
		"--filter", "type=container", "--filter", "event=start", "--filter", "container=postgrest-"+ref, "--format", "{{.Actor.ID}}")
	return len(strings.Fields(out))
}

// sleeping is nil when ref's route is asleep and its REST container gone.
func sleeping(t testing.TB, ref string) error {
	b, err := os.ReadFile(filepath.Join(paths.GatewayDir(), "routes.json"))
	if err != nil {
		return err
	}
	f, err := routes.Parse(b)
	if err != nil {
		return err
	}
	if s := f.Projects[ref].State; s != "asleep" {
		return fmt.Errorf("route %q", s)
	}
	if r, err := run(cmdTimeout, nil, "docker", "container", "inspect", "postgrest-"+ref); err == nil && r.code == 0 {
		return fmt.Errorf("postgrest-%s exists", ref)
	}
	return nil
}

func waitSleeping(t testing.TB, within time.Duration, ps ...Project) {
	t.Helper()
	for end := time.Now().Add(within); ; time.Sleep(time.Second) {
		var errs []string
		for _, p := range ps {
			if err := sleeping(t, p.Ref); err != nil {
				errs = append(errs, p.Ref+": "+err.Error())
			}
		}
		if len(errs) == 0 {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("not asleep within %v: %s", within, strings.Join(errs, "; "))
		}
	}
}

// TestReach47_LazyWake: with rest_idle_stop_s set, idle REST containers are
// stopped and their routes asleep; a request without a valid key starts
// nothing; 50 keyed requests at once start the container once and are all
// served; a wake that cannot pass fails within the hold, leaves the project
// asleep and backs off, while another project wakes.
func TestReach47_LazyWake(t *testing.T) {
	if os.Getenv("SUPAPACE_HOST") == "1" {
		t.Skip("test node only: it rewrites the node file and restarts the daemon")
	}
	A, B := fixtureAB(t)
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
	doc["rest_idle_stop_s"] = 1
	idle, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		writeNodeFile(t, orig) // the restart wakes every project
		waitServed(t, A)
		waitServed(t, B)
	})
	writeNodeFile(t, append(idle, '\n'))
	// The gateway reports every 30 s: idle from the second report on.
	waitSleeping(t, 3*time.Minute, A, B)

	t0 := time.Now()
	wantGatewayRefusal(t, "keyless", gatewayDo(t, A, "GET", whoamiPath, nil, nil), 401, "no_apikey")
	wantGatewayRefusal(t, "B's key on A", gatewayDo(t, A, "GET", whoamiPath, hdr("apikey", B.AnonKey), nil), 401, "invalid_apikey")
	if c, _ := checkProject(t, A.Ref); !c.OK {
		t.Fatalf("project check while asleep: %+v", c)
	}
	if n := restStarts(t, A.Ref, t0); n != 0 || sleeping(t, A.Ref) != nil {
		t.Fatalf("requests without a valid key: %d starts, %v", n, sleeping(t, A.Ref))
	}

	t1 := time.Now()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var bad []string
	var slowest time.Duration
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			resp, err := gatewayRoundTrip(t, A, "GET", whoamiPath, hdr("apikey", A.AnonKey), nil, netip.Addr{})
			el := time.Since(start)
			mu.Lock()
			defer mu.Unlock()
			slowest = max(slowest, el)
			if err != nil || resp.StatusCode != 200 || strings.TrimSpace(string(bodyOf(resp))) != `"anon"` {
				bad = append(bad, outcome(resp, err))
			}
		}()
	}
	wg.Wait()
	t.Logf("50 keyed requests to a sleeping project: slowest answered in %v", slowest.Round(time.Millisecond))
	if len(bad) != 0 {
		t.Fatalf("%d of 50 not served: %q", len(bad), bad)
	}
	if n := restStarts(t, A.Ref, t1); n != 1 {
		t.Fatalf("postgrest-%s started %d times, want once", A.Ref, n)
	}

	t.Run("failed_wake_backs_off", func(t *testing.T) {
		waitSleeping(t, 3*time.Minute, A)
		docker(t, "pause", "pg-"+A.Ref)
		unpause := sync.OnceFunc(func() { run(cmdTimeout, nil, "docker", "unpause", "pg-"+A.Ref) })
		t.Cleanup(unpause)
		t2 := time.Now()
		resp := gatewayDo(t, A, "GET", whoamiPath, hdr("apikey", A.AnonKey), nil)
		failed := time.Now()
		wantGatewayRefusal(t, "a wake that cannot pass", resp, 503, "project_restarting")
		if el := failed.Sub(t2); el > 15*time.Second {
			t.Fatalf("answered after %v, beyond the hold", el)
		}
		waitSleeping(t, 45*time.Second, A) // stopped again
		if n := restStarts(t, A.Ref, t2); n != 1 {
			t.Fatalf("the failed wake started postgrest-%s %d times, want once", A.Ref, n)
		}
		// Inside the back-off: answered at once, nothing started.
		for range 3 {
			start := time.Now()
			wantGatewayRefusal(t, "inside the back-off", gatewayDo(t, A, "GET", whoamiPath, hdr("apikey", A.AnonKey), nil), 503, "project_restarting")
			if el := time.Since(start); el > 3*time.Second {
				t.Fatalf("inside the back-off answered after %v", el)
			}
		}
		// B sleeps, and wakes meanwhile.
		if err := sleeping(t, B.Ref); err != nil {
			t.Fatalf("B: %v", err)
		}
		wantRole(t, "B woken meanwhile", gatewayDo(t, B, "GET", whoamiPath, hdr("apikey", B.AnonKey), nil), "anon")
		if time.Since(failed) >= 60*time.Second {
			t.Fatalf("the back-off's checks took %v: not inside it", time.Since(failed))
		}
		if n := restStarts(t, A.Ref, t2); n != 1 || sleeping(t, A.Ref) != nil {
			t.Fatalf("inside the back-off: %d starts, %v", n, sleeping(t, A.Ref))
		}
		unpause()
	})
}
