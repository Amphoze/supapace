//go:build reach

package reach

// The services' switch on a node started with SVC=1, before any service is
// built: the three pinned images are in the node's store; an enable of one
// project fails and leaves it unrouted, its settings off, and every
// project's REST served; a disable leaves the route as clean.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/routes"
)

// svcEnv is set by `make reach` on a node started with SVC=1: the services'
// tests then fail instead of skipping.
const svcEnv = "SUPAPACE_SVC"

func needSvcNode(t *testing.T) {
	t.Helper()
	if os.Getenv(svcEnv) != "1" {
		t.Skip("not a node started with SVC=1 (make node-up SVC=1)")
	}
}

// routeFile is the gateway's route file as it is now.
func routeFile(t *testing.T) routes.File {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(paths.GatewayDir(), "routes.json"))
	if err != nil {
		t.Fatalf("route file: %v", err)
	}
	f, err := routes.Parse(b)
	if err != nil {
		t.Fatalf("route file: %v", err)
	}
	return f
}

// TestReach70_ServiceSwitchWithStubs fails if a service image is missing, if
// an enable with the services unbuilt ends done or leaves a member in the
// route, the node's upstream, or the service on in the settings, or if any
// project's REST stops being served (control: each project's REST, before
// and after).
func TestReach70_ServiceSwitchWithStubs(t *testing.T) {
	needSvcNode(t)
	for name, get := range map[string]func() (string, error){
		"realtime": nodecfg.RealtimeImage, "storage": nodecfg.StorageImage, "edge_runtime": nodecfg.EdgeRuntimeImage} {
		ref, err := get()
		if err != nil {
			t.Fatal(err)
		}
		if out := strings.TrimSpace(docker(t, "image", "inspect", "-f", "{{.Id}}", ref)); !strings.HasPrefix(out, "sha256:") {
			t.Fatalf("%s: image %s not in the node's store: %q", name, ref, out)
		}
	}
	A, B := fixtureAB(t)
	S := fixtureScratch(t)
	served := func(when string) {
		t.Helper()
		for _, p := range []Project{A, B, S} {
			if resp := gatewayDo(t, p, "GET", "/rest/v1/", hdr("apikey", p.AnonKey), nil); resp.StatusCode != 200 {
				t.Fatalf("%s: %s's REST: %s", when, p.Ref, describe(resp))
			}
		}
	}
	served("before")

	clean := func(when string) {
		t.Helper()
		f := routeFile(t)
		p, ok := f.Projects[S.Ref]
		if !ok || p.State != "active" || p.Storage != nil || p.Realtime != nil || p.Functions != nil || f.Storage != "" {
			t.Fatalf("%s: route of %s %+v (present %v), storage upstream %q", when, S.Ref, p, ok, f.Storage)
		}
		out, code := cli(t, "service", "show", S.Ref)
		var svc struct {
			Storage, Realtime, Functions json.RawMessage
		}
		decode(t, "service show", out, &svc)
		if code != 0 || string(svc.Storage) != "null" || string(svc.Realtime) != "null" || string(svc.Functions) != "null" {
			t.Fatalf("%s: service show exit %d: %s", when, code, out)
		}
		out, _ = cli(t, "project", "show", S.Ref)
		var show struct {
			Services []string `json:"services"`
		}
		decode(t, "project show", out, &show)
		if show.Services == nil || len(show.Services) != 0 {
			t.Fatalf("%s: project show services %v", when, show.Services)
		}
	}

	for _, verb := range []string{"enable", "disable"} {
		out, code := cli(t, "service", verb, S.Ref, "storage", "--no-wait")
		var m mutationJSON
		decode(t, "service "+verb, out, &m)
		if code != 0 || m.OperationID == 0 {
			t.Fatalf("service %s: exit %d", verb, code)
		}
		op := waitOp(t, m.OperationID)
		if op.State != "failed" || op.Kind != "service" {
			t.Fatalf("service %s with the services unbuilt: %s %s at %q: %s", verb, op.Kind, op.State, op.Step, op.LastError)
		}
		t.Logf("service %s: failed after step %q: %s", verb, op.Step, op.LastError)
		clean("after the " + verb)
		served("after the " + verb)
	}
}
