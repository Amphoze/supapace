package gateway

import (
	"context"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// The browser door: what a dashboard page reaches of its own project's API
// on the page's own origin. Its entries are a closed list, served only once
// the session rules have passed (rules 1 to 9), each by the project API
// pipeline of the host's ref (serveProject) with the request as the browser
// sent it: the door adds no credential, and the pipeline's handler decides
// what of the request goes upstream.

// doorEntry reports whether r is an entry of the browser door: the Realtime
// socket, a GET of /realtime/v1/websocket, spelled exactly, with an upgrade.
// raw is the path as sent.
func doorEntry(r *http.Request, raw string) bool {
	return r.Method == http.MethodGet && raw == "/realtime/v1/websocket" && len(headerValues(r.Header, "Upgrade")) > 0
}

// serveDoor serves a door entry of dr's project: a WebSocket from this
// host's own origin (exactly one Origin, equal to it); fetch metadata, where
// the browser sends it, must say a WebSocket of the same origin; then the
// project's pipeline under the project's API host name. While open, the
// socket is judged again by the session rules every doorRecheck and ends at
// the session's expiry; its opening and its end are logged.
func (g *Gateway) serveDoor(w http.ResponseWriter, r *http.Request, dr *dashRequest) {
	d := g.dash
	if !fetchedAsSocket(r.Header) {
		accessLine(r, dr, http.StatusForbidden, 0)
		d.refuse(w, r, http.StatusForbidden, "not_allowed", true)
		return
	}
	if o := r.Header.Values("Origin"); len(o) != 1 || !d.sameOrigin(o[0], dr.Ref, r.Host) {
		accessLine(r, dr, http.StatusForbidden, 0)
		d.refuse(w, r, http.StatusForbidden, "origin_not_allowed", true)
		return
	}
	tb := g.table.cur.Load()
	var p *project
	if tb != nil {
		p = tb.projects[dr.Ref]
	}
	if p == nil {
		accessLine(r, dr, http.StatusNotFound, 0)
		d.refuse(w, r, http.StatusNotFound, "not_found", true)
		return
	}
	// A session its browser's log-out ended opens no door: the first check
	// of the open socket would end it, and its page would open the next.
	sess, role := dr.Session, dr.Role
	if dt := d.table.cur.Load(); dt == nil || sess.Iat < d.endedNotBefore(dt, principal{sess.Iss, sess.Sub}, sess.Bid) {
		accessLine(r, dr, http.StatusUnauthorized, 0)
		d.refuse(w, r, http.StatusUnauthorized, "login_required", true)
		return
	}
	// The session as at the open: the same rules, the same principal, the same role.
	cookies := &http.Request{Header: http.Header{"Cookie": r.Header.Values("Cookie")}}
	hooks := &doorHooks{
		until: time.Unix(sess.Exp, 0),
		recheck: func() bool {
			dt := d.table.cur.Load()
			if dt == nil {
				return false
			}
			s, ok := d.session(cookies, dt, dr.Ref, doorNow())
			p := principal{s.Iss, s.Sub}
			return ok && s.Iss == sess.Iss && s.Sub == sess.Sub && dt.roles[dr.Ref][p] == role
		},
		opened: func() { doorLine(dr, "open", "", 0) },
		ended:  func(reason string, d time.Duration) { doorLine(dr, "close", reason, d.Milliseconds()) },
	}
	r = r.WithContext(context.WithValue(r.Context(), doorKey{}, hooks))
	g.serveProject(w, r, dr.Ref+"."+tb.domain, dr.Ref, p)
}

// doorRecheck is how often an open door socket is judged again; doorNow the
// clock it is judged by. Variables only so tests can change them.
var (
	doorRecheck = 15 * time.Second
	doorNow     = time.Now
)

// doorKey carries a door's hooks to the pipeline's upgrade handler.
type doorKey struct{}

// doorHooks bind a relayed socket to the session that opened it.
type doorHooks struct {
	recheck func() bool // false ends the socket
	until   time.Time   // the socket ends then, whatever else
	opened  func()
	ended   func(reason string, d time.Duration)
}

// withDoor fills lim from the request's door hooks, when it came through the door.
func withDoor(r *http.Request, lim socketLimits) socketLimits {
	if h, ok := r.Context().Value(doorKey{}).(*doorHooks); ok {
		lim.recheck, lim.recheckEvery, lim.until, lim.opened, lim.ended = h.recheck, doorRecheck, h.until, h.opened, h.ended
	}
	return lim
}

// fetchedAsSocket applies the fetch metadata rule of a door socket: each
// Sec-Fetch header is optional (an engine may send none), at most once, and
// when sent says a WebSocket of the same origin — Mode websocket, Dest
// websocket or empty, Site same-origin.
func fetchedAsSocket(h http.Header) bool {
	for name, allowed := range map[string][]string{
		"Sec-Fetch-Mode": {"websocket"},
		"Sec-Fetch-Dest": {"websocket", "empty"},
		"Sec-Fetch-Site": {"same-origin"},
	} {
		switch vs := h.Values(name); len(vs) {
		case 0:
		case 1:
			if !slices.Contains(allowed, vs[0]) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// doorLine writes the gateway's line of a door socket's open or close: who,
// which project, the event, and at a close the reason and the milliseconds it
// lived. Never a query, a key or a cookie.
func doorLine(dr *dashRequest, event, reason string, ms int64) {
	b, _ := json.Marshal(struct {
		T      string `json:"t"`
		Ref    string `json:"ref"`
		Iss    string `json:"iss"`
		Sub    string `json:"sub"`
		Role   string `json:"role"`
		Door   string `json:"door"`
		Event  string `json:"event"`
		Reason string `json:"reason,omitempty"`
		MS     int64  `json:"ms,omitempty"`
	}{time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), dr.Ref, dr.Session.Iss, dr.Session.Sub, dr.Role,
		"realtime", event, reason, ms})
	log.Print(string(b))
}

// sameOrigin reports whether origin is the dashboard origin of ref on the
// request's port: https, the host <ref>.<studio domain> compared without
// regard to case and with one trailing dot dropped, as the studio zone reads
// a server name; a port written 443 is no port. host is the request's Host.
func (d *Dashboard) sameOrigin(origin, ref, host string) bool {
	u, err := url.Parse(origin)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Opaque != "" ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return false
	}
	_, port, _ := strings.Cut(host, ":")
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".") == ref+"."+d.domain && httpsPort(u.Port()) == httpsPort(port)
}

// httpsPort is a port as written, with 443 written as no port.
func httpsPort(p string) string {
	if p == "443" {
		return ""
	}
	return p
}

// The platform address: the gateway's address on the platform network, which
// Studio's server reaches for a project's API (and the network lets nothing
// else reach). It serves project hosts only, from Studio's address only, and
// of those only the entries Studio's server uses: a function's path, without
// an upgrade. Everything past the entry is the public pipeline's.

// SetPlatform makes the requests of every connection made to local the
// platform address's; studio is the only source it serves (none while it is
// the zero address). Call it before serving.
func (g *Gateway) SetPlatform(local, studio netip.Addr) { g.platform, g.studio = local, studio }

// onPlatform reports whether r came on a connection made to the platform address.
func (g *Gateway) onPlatform(r *http.Request) bool {
	a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	return ok && g.platform.IsValid() && addrIP(a.String()) == g.platform
}

// addrIP is the address of a host:port, unmapped; the zero address when it is none.
func addrIP(hostport string) netip.Addr {
	ap, err := netip.ParseAddrPort(hostport)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// platformClasses are the classes the platform address serves: the
// functions' tester and the Auth admin calls of Studio's server, each under
// the public listener's rules (serveProject: the key rule, the project's
// bucket and wake), the host naming the project.
var platformClasses = map[string]bool{"fn": true, "auth": true}

// servePlatform answers a request on the platform address.
func (g *Gateway) servePlatform(w http.ResponseWriter, r *http.Request) {
	if !g.studio.IsValid() || addrIP(r.RemoteAddr) != g.studio {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	// resolve takes <ref>.<domain> alone: no studio host is one
	tb := g.table.cur.Load()
	if tb == nil {
		fail(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	name, ref, p := tb.resolve(r.Host)
	switch {
	case p == nil:
		fail(w, http.StatusNotFound, "not_found")
		return
	case !sniAgrees(r, name):
		fail(w, http.StatusMisdirectedRequest, "misdirected")
		return
	}
	if c, ok := classify(r.Method, r.URL.EscapedPath()); !ok || !platformClasses[c.name] {
		fail(w, http.StatusNotFound, "not_found")
		return
	}
	if len(headerValues(r.Header, "Upgrade")) > 0 {
		fail(w, http.StatusBadRequest, "upgrade_not_supported")
		return
	}
	g.serveProject(w, r, name, ref, p)
}
