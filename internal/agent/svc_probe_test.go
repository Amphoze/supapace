package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

const probeTok = "aaa.bbb.ccc"

// ProbeService asks the gateway for Storage's bucket list (200) and for
// Realtime's socket (101), each with the anon token; any other status, a
// token that is not one, a bad ref or service is refused; functions ask
// nothing.
func TestProbeService_ThroughGatewayIngress(t *testing.T) {
	a, _, s := prAgent(t, 14)
	var status atomic.Int64
	var seen atomic.Value
	prGateway(t, a, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if k := r.Header.Get("Sec-Websocket-Key"); k != "" {
			if b, err := base64.StdEncoding.DecodeString(k); err != nil || len(b) != 16 || len(k) != 24 {
				t.Errorf("the probe's WebSocket key %q is not 16 bytes in base64", k)
			}
		}
		seen.Store(r.Method + " " + r.URL.Path + "?" + r.URL.RawQuery + " apikey=" + r.Header.Get("apikey") + " upgrade=" + r.Header.Get("Upgrade"))
		if status.Load() == 101 {
			c, buf, err := http.NewResponseController(w).Hijack()
			if err == nil {
				buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
				buf.Flush()
				c.Close()
			}
			return
		}
		w.WriteHeader(int(status.Load()))
	}))
	ctx := context.Background()
	status.Store(200)
	if err := a.ProbeService(ctx, s.Ref, "storage", probeTok); err != nil {
		t.Fatal(err)
	}
	if got := seen.Load().(string); got != "GET /storage/v1/bucket? apikey="+probeTok+" upgrade=" {
		t.Fatalf("storage request %q", got)
	}
	if err := a.ProbeService(ctx, s.Ref, "auth", probeTok); err != nil {
		t.Fatal(err)
	}
	if got := seen.Load().(string); got != "GET /auth/v1/health? apikey="+probeTok+" upgrade=" {
		t.Fatalf("auth request %q", got)
	}
	status.Store(101)
	if err := a.ProbeService(ctx, s.Ref, "auth", probeTok); err == nil || !strings.Contains(err.Error(), "101") {
		t.Errorf("an Auth server answering 101: %v", err)
	}
	if err := a.ProbeService(ctx, s.Ref, "realtime", probeTok); err != nil {
		t.Fatal(err)
	}
	if got := seen.Load().(string); got != "GET /realtime/v1/websocket?vsn=1.0.0&apikey="+probeTok+" apikey= upgrade=websocket" {
		t.Fatalf("realtime request %q", got)
	}
	// Refusals beside their controls.
	if err := a.ProbeService(ctx, s.Ref, "storage", probeTok); err == nil || !strings.Contains(err.Error(), "101") {
		t.Errorf("storage answered 101: %v", err)
	}
	status.Store(404)
	for _, svc := range []string{"storage", "realtime"} {
		if err := a.ProbeService(ctx, s.Ref, svc, probeTok); err == nil || !strings.Contains(err.Error(), "404") {
			t.Errorf("%s answered 404: %v", svc, err)
		}
	}
	// A transport error does not carry the address asked (Realtime's holds the token).
	t.Cleanup(swap(&gatewayDial, func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("dial refused")
	}))
	for _, svc := range []string{"storage", "realtime"} {
		err := a.ProbeService(ctx, s.Ref, svc, probeTok)
		if err == nil || !strings.Contains(err.Error(), "dial refused") || strings.Contains(err.Error(), probeTok) || strings.Contains(err.Error(), "apikey") {
			t.Errorf("%s, no gateway: %v", svc, err)
		}
	}
	seen.Store("")
	for name, err := range map[string]error{
		"functions":   a.ProbeService(ctx, s.Ref, "functions", probeTok),
		"bad token":   a.ProbeService(ctx, s.Ref, "storage", "a&b.c.d"),
		"line break":  a.ProbeService(ctx, s.Ref, "storage", "a.b.c\r\n"),
		"bad ref":     a.ProbeService(ctx, "../x", "storage", probeTok),
		"bad service": a.ProbeService(ctx, s.Ref, "vectors", probeTok),
	} {
		if (name == "functions") != (err == nil) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got := seen.Load().(string); got != "" {
		t.Errorf("a refused or functions probe reached the gateway: %q", got)
	}
}

// ServiceImage refuses a service whose pinned image is not in the node's
// store, and accepts it once it is (nothing is pulled).
func TestServiceImage_PinnedImageInTheStore(t *testing.T) {
	a, f, _ := newTestAgent(t)
	ctx := context.Background()
	ref, err := nodecfg.StorageImage()
	if err != nil {
		t.Fatal(err)
	}
	if err := a.ServiceImage(ctx, "storage"); err == nil || !strings.Contains(err.Error(), "not in the node's image store") {
		t.Fatalf("absent: %v", err)
	}
	if f.images == nil {
		f.images = map[string]string{}
	}
	f.images[ref] = "sha256:" + strings.Repeat("a", 64)
	if err := a.ServiceImage(ctx, "storage"); err != nil {
		t.Fatalf("present: %v", err)
	}
	if err := a.ServiceImage(ctx, "realtime"); err == nil {
		t.Error("realtime's image is absent but accepted")
	}
	if err := a.ServiceImage(ctx, "vectors"); err == nil {
		t.Error("an unknown service accepted")
	}
}
