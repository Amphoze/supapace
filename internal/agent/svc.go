package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	neturl "net/url"
	"regexp"
	"strings"

	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// ErrNotBuilt is what a service call answers before its service is built.
var ErrNotBuilt = errors.New("agent: not built")

// loadKEK reads the node key (a seam for the tests).
var loadKEK = secrets.LoadKEK

// svcSecret is the node-level service secret name as it enters an
// environment or a command line (svccfg.Render): derived at each use from
// the node key file and the node id, never stored. The value goes into a
// root-only env file or an argument, never into a label, a log or an error.
func (a *Agent) svcSecret(name string) (string, error) {
	k, err := loadKEK(a.p.KEK())
	if err != nil {
		return "", fmt.Errorf("agent: node key: %w", err)
	}
	return svccfg.Render(k, a.cfg.NodeID, name), nil
}

// fnKey is the key of the function header secret (svccfg.FnHeader): 32
// derived bytes, the same for the gateway's key file and every runtime's
// header.
func (a *Agent) fnKey() ([]byte, error) {
	k, err := loadKEK(a.p.KEK())
	if err != nil {
		return nil, fmt.Errorf("agent: node key: %w", err)
	}
	return svccfg.Secret(k, a.cfg.NodeID, svccfg.FnKeyName, 32), nil
}

// ProbeService proves service of ref served through the gateway with the
// project's anon token: Storage lists the buckets (200), Realtime upgrades
// its socket (101), the Auth server answers its health request (200). A
// function runtime starts on a request, so functions prove nothing here:
// nil.
func (a *Agent) ProbeService(ctx context.Context, ref, service, anonToken string) error {
	if err := checkRef(ref); err != nil {
		return err
	}
	if strings.ContainsAny(anonToken, "\r\n\x00") || !tokenRE.MatchString(anonToken) {
		return errors.New("agent: probe token is not a token")
	}
	base := "https://" + ref + "." + a.cfg.Domain
	var url string
	h := http.Header{"Apikey": {anonToken}}
	want := http.StatusOK
	switch service {
	case "storage":
		url = base + "/storage/v1/bucket"
	case "realtime":
		url = base + "/realtime/v1/websocket?vsn=1.0.0&apikey=" + anonToken
		h = http.Header{"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"},
			"Sec-Websocket-Key": {probeWSKey}}
		want = http.StatusSwitchingProtocols
	case "functions":
		return nil
	case "auth":
		url = base + "/auth/v1/health"
	default:
		return fmt.Errorf("agent: no service %q", service)
	}
	err := a.gatewayGet(ctx, url, h, func(r *http.Response) error {
		if r.StatusCode != want {
			return fmt.Errorf("agent: probe %s %s: status %d", service, ref, r.StatusCode)
		}
		return nil
	})
	// A transport error names the address asked, and Realtime's carries the
	// token: only its cause is returned (it ends in an operation's record).
	var ue *neturl.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("agent: probe %s %s: %w", service, ref, ue.Err)
	}
	return err
}

// tokenRE: a JWT's three base64url parts.
var tokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// ServiceImage refuses when the pinned image of service is not in the
// node's image store; nothing is pulled.
func (a *Agent) ServiceImage(ctx context.Context, service string) error {
	var ref string
	var err error
	switch service {
	case "storage":
		ref, err = nodecfg.StorageImage()
	case "realtime":
		ref, err = nodecfg.RealtimeImage()
	case "functions":
		ref, err = nodecfg.EdgeRuntimeImage()
	case "auth":
		ref, err = nodecfg.AuthImage()
	default:
		return fmt.Errorf("agent: no service %q", service)
	}
	if err != nil {
		return err
	}
	if _, err := imageID(ctx, ref); err != nil {
		return fmt.Errorf("agent: the image of %s (%s) is not in the node's image store; nothing is pulled: load it into the node's Docker first: %w", service, ref, err)
	}
	return nil
}

// CheckServices is the rows svc-storage, svc-realtime, svc-functions and
// svc-auth of a project check, each service's from its own file.
func (a *Agent) CheckServices(ctx context.Context, s Spec) []nodecfg.CheckResult {
	var out []nodecfg.CheckResult
	out = append(out, a.checkStorage(ctx, s)...)
	out = append(out, a.checkRealtime(ctx, s)...)
	out = append(out, a.checkFunctions(ctx, s)...)
	return append(out, a.checkAuth(ctx, s)...)
}

// svcExpect is what s's services make of its cluster, for the drift check.
func svcExpect(s Spec) bootstrap.SvcExpect {
	return bootstrap.SvcExpect{Storage: s.Storage != nil, Realtime: s.Realtime != nil,
		RealtimeServiceRole: s.Realtime != nil && s.Realtime.ServiceRole}
}

// probeWSKey is the Realtime probe's WebSocket key: 16 bytes in base64, as a
// key must be (the gateway refuses any other length).
const probeWSKey = "c3VwYXBhY2UtcHJvYmUtMQ=="
