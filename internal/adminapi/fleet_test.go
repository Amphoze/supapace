package adminapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/secrets"
)

type fleetOps struct {
	fakeOps
	member bool
	peers  []FleetPeer
	refuse bool
}

func (f *fleetOps) FleetIdentity(context.Context) (FleetIdentity, error) {
	if !f.member {
		return FleetIdentity{}, ErrNotInFleet
	}
	return FleetIdentity{Request: fleet.Request{Fleet: "f1", Node: "a"}, Enrolment: "unknown", Reason: "un\x00readable"}, nil
}

func (f *fleetOps) FleetProbe(_ context.Context, peers []FleetPeer) ([]jobio.ProbeRow, error) {
	if !f.member {
		return nil, ErrNotInFleet
	}
	if f.refuse {
		return nil, fmt.Errorf("%w: peer 0 is not an enrolment\x1b[2K", ErrPeerRefused)
	}
	f.peers = peers
	return []jobio.ProbeRow{{Name: "ledger-read", OK: true}, {Name: "ledger-write-refused", OK: len(peers) == 0, Detail: "x"}}, nil
}

func fleetCall(t *testing.T, ops Ops, method, path, body string) (int, map[string]any) {
	t.Helper()
	h := New(nil, secrets.KEK{}, ops, "sp.test", nodecfg.Paths{})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, strings.NewReader(body)))
	var v map[string]any
	json.Unmarshal(w.Body.Bytes(), &v)
	return w.Code, v
}

func TestFleetRoutes(t *testing.T) {
	f := &fleetOps{member: true}
	code, v := fleetCall(t, f, "GET", "/v1/fleet/identity", "")
	if code != 200 || v["enrolment"] != "unknown" || strings.Contains(v["reason"].(string), "\x00") {
		t.Errorf("identity: %d %v", code, v)
	}
	code, v = fleetCall(t, f, "POST", "/v1/fleet/probe", `{"peers":[]}`)
	if code != 200 || v["ok"] != true || len(v["rows"].([]any)) != 2 {
		t.Errorf("probe: %d %v", code, v)
	}
	peer := `{"enrolment":"` + base64.StdEncoding.EncodeToString([]byte("an enrolment")) + `","region":"us-east-1","path_style":true,"ca_pem":""}`
	code, v = fleetCall(t, f, "POST", "/v1/fleet/probe", `{"peers":[`+peer+`]}`)
	if code != 200 || v["ok"] != false || len(f.peers) != 1 || string(f.peers[0].Enrolment) != "an enrolment" {
		t.Errorf("probe with a peer: %d %v %+v", code, v, f.peers)
	}
	// A location named directly is no longer a request this route takes; nor
	// is an empty or oversized enrolment, a bad region or too many peers.
	f.peers = nil
	for _, bad := range []string{
		`{"locations":[{"endpoint":"https://203.0.113.9:8200","region":"x","path_style":true,"ca_pem":"","bucket":"abc","prefix":""}]}`,
		`{"peers":[` + strings.Replace(peer, `"enrolment":"YW4gZW5yb2xtZW50"`, `"enrolment":""`, 1) + `]}`,
		`{"peers":[` + strings.Replace(peer, `"YW4gZW5yb2xtZW50"`, `"`+base64.StdEncoding.EncodeToString(make([]byte, fleet.MaxObject+1))+`"`, 1) + `]}`,
		`{"peers":[` + strings.Replace(peer, `"us-east-1"`, `"us east"`, 1) + `]}`,
		`{"peers":[` + strings.Replace(peer, `"ca_pem":""`, `"ca_pem":"`+strings.Repeat("x", 64<<10+1)+`"`, 1) + `]}`,
		`{"peers":[],"extra":1}`, `[]`,
		`{"peers":[` + strings.Repeat(peer+",", maxPeers) + peer + `]}`,
	} {
		if code, v := fleetCall(t, f, "POST", "/v1/fleet/probe", bad); code != 400 {
			t.Errorf("%.60s: %d %v", bad, code, v)
		}
	}
	if f.peers != nil {
		t.Errorf("a refused request reached the daemon: %+v", f.peers)
	}
	// A peer the daemon refuses (not an enrolment of its root): 400 peer_refused,
	// its message sanitised.
	f.refuse = true
	if code, v := fleetCall(t, f, "POST", "/v1/fleet/probe", `{"peers":[`+peer+`]}`); code != 400 || v["code"] != "peer_refused" ||
		strings.Contains(fmt.Sprint(v["message"]), "\x1b") {
		t.Errorf("a refused peer: %d %v", code, v)
	}
	f.refuse = false
	// Outside a fleet: 409 not_in_fleet. An Ops without the fleet's: 404.
	f.member = false
	if code, v := fleetCall(t, f, "GET", "/v1/fleet/identity", ""); code != http.StatusConflict || v["code"] != "not_in_fleet" {
		t.Errorf("not in a fleet: %d %v", code, v)
	}
	if code, _ := fleetCall(t, &fakeOps{}, "GET", "/v1/fleet/identity", ""); code != 404 {
		t.Errorf("without fleet ops: %d", code)
	}
}
