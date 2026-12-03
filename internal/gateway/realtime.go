package gateway

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// Realtime's two classes. Its other paths (the single-message broadcast
// below /api/broadcast, the tenants API, metrics, health, long polling) are
// in no row and answer 404.
func init() {
	classes = append(classes,
		class{name: "realtime-ws", methods: []string{http.MethodGet}, path: "/realtime/v1/websocket",
			auth: authRealtime, member: hasRealtime, upgrade: upgradeRealtime},
		class{name: "realtime-http", methods: []string{http.MethodPost}, path: "/realtime/v1/api/broadcast",
			auth: authRealtime, member: hasRealtime, forward: forwardRealtime})
}

func hasRealtime(p *project) bool { return p.realtime != nil }

// authRealtime is the key rule, and then the credential that Realtime will
// read must not carry a role Realtime reserves for itself (the platform's
// own keys never do; an issuer token may name any role the project lists).
func authRealtime(r *http.Request, queryKeys []string, p *project, now time.Time) (bearer, code, msg string) {
	bearer, code, msg = authenticate(r.Header, queryKeys, p, now)
	if code != "" {
		return "", code, msg
	}
	// Realtime takes the role from the token itself and has no default: a
	// token the project's default role admitted elsewhere is refused here.
	_, c, err := jwtx.Verify(bearer, p.keys, now)
	if errors.Is(err, jwtx.ErrNoRole) {
		return "", "invalid_token", "token has no role, which Realtime requires"
	}
	if err != nil || slices.Contains(svccfg.RealtimeRefusedRoles, c.Role) {
		return "", "invalid_token", "token role is not allowed for Realtime"
	}
	return bearer, "", ""
}

// upgradeRealtime relays the socket to Realtime's /socket/websocket under
// the project's own host name, with the accepted credential as the only
// apikey parameter and the client's other parameters as sent.
func upgradeRealtime(g *Gateway, w http.ResponseWriter, r *http.Request, c *classReq) {
	for _, part := range strings.Split(c.query, "&") {
		name, _, _ := strings.Cut(part, "=")
		if n, err := url.QueryUnescape(name); err != nil || strings.HasPrefix(strings.ToLower(n), "apikey") {
			fail(w, http.StatusBadRequest, "bad_request") // a second spelling of the key
			return
		}
	}
	q := "apikey=" + url.QueryEscape(c.bearer)
	if c.query != "" {
		q = c.query + "&" + q
	}
	rt := c.p.realtime
	g.relay(w, r, "http://"+rt.up+"/socket/websocket?"+q, withDoor(r, socketLimits{ref: c.ref, host: c.name,
		sockets: rt.sockets, bytesPerS: rt.bytesPerS,
		// A sleeping project keeps no Realtime socket (an open one keeps it out of the idle report).
		keep: func(p *project) bool { return hasRealtime(p) && !p.asleep }}))
}

// forwardRealtime sends a broadcast to Realtime's /api/broadcast under the
// project's own host name, with the accepted credential as its bearer.
// x-api-key is removed: Realtime's socket reads it before the apikey.
func forwardRealtime(g *Gateway, w http.ResponseWriter, r *http.Request, c *classReq) {
	g.forward(w, r, c.ref, upstream{transport: g.svcTransport, addr: c.p.realtime.up, host: c.name,
		set: func(h http.Header, _ string) {
			for k := range h {
				if strings.EqualFold(k, "x-api-key") {
					delete(h, k)
				}
			}
			h["Authorization"] = []string{"Bearer " + c.bearer}
		}}, "/api/broadcast", c.query)
}
