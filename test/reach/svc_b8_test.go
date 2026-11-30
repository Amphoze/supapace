//go:build reach

package reach

import (
	"net/http"
	"net/url"
	"testing"
)

// TestReach78_RealtimeThroughGateway: Realtime through the gateway.
// "off": for a project without Realtime the socket and the broadcast
// answer the gateway's 404, whatever the key; an upgrade anywhere else is
// refused; the single-message broadcast is in no class. Control: the same
// key is served on REST. The subtests with Realtime on come with the
// Realtime container.
func TestReach78_RealtimeThroughGateway(t *testing.T) {
	A, _ := fixtureAB(t)
	t.Run("off", func(t *testing.T) {
		if resp := gatewayDo(t, A, "GET", whoamiPath, hdr("apikey", A.AnonKey), nil); resp.StatusCode != 200 {
			t.Fatalf("control: REST with the anon key: %s", describe(resp))
		}
		q := "?apikey=" + url.QueryEscape(A.AnonKey) + "&vsn=1.0.0"
		resp, ws := wsDial(t, A, "/realtime/v1/websocket"+q, nil)
		if ws != nil {
			t.Fatal("a socket opened for a project without Realtime")
		}
		wantGatewayRefusal(t, "socket, Realtime off", resp, 404, "not_found")
		resp, _ = wsDial(t, A, "/realtime/v1/websocket?vsn=1.0.0", nil)
		wantGatewayRefusal(t, "socket without a key", resp, 401, "no_apikey")
		resp, _ = wsDial(t, A, "/rest/v1/"+q, nil)
		wantGatewayRefusal(t, "upgrade on REST", resp, 400, "upgrade_not_supported")
		h := hdr("apikey", A.AnonKey, "Content-Type", "application/json")
		body := []byte(`{"messages":[{"topic":"t","event":"e","payload":{}}]}`)
		wantGatewayRefusal(t, "broadcast, Realtime off", gatewayDo(t, A, "POST", "/realtime/v1/api/broadcast", h, body), 404, "not_found")
		wantGatewayRefusal(t, "single-message broadcast", gatewayDo(t, A, "POST", "/realtime/v1/api/broadcast/t/events/e", h, body),
			http.StatusNotFound, "not_found")
	})
}
