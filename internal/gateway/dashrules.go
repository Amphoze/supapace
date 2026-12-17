package gateway

import (
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// dbPasswordBody is the body cap of the database password route: the
// dashboard socket's (dashsock.MaxPasswordBody).
const dbPasswordBody = 1 << 10

// authUsersBody is the body cap of the Auth user-admin routes.
const authUsersBody = 16 << 10

// uuidRE is a canonical UUID, as the Auth server's user ids are written.
var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// authUserAdmin reports a request of the Auth user-admin routes, spelled
// exactly and without a query, whose handlers take a service_role token:
// POST of users, invite, magiclink or recover; PATCH or DELETE of one user.
func authUserAdmin(r *http.Request, raw, ref string) bool {
	rest, ok := strings.CutPrefix(raw, "/api/platform/auth/"+ref+"/")
	if !ok || r.RequestURI != raw {
		return false
	}
	switch r.Method {
	case http.MethodPost:
		return rest == "users" || rest == "invite" || rest == "magiclink" || rest == "recover"
	case http.MethodPatch, http.MethodDelete:
		id, ok := strings.CutPrefix(rest, "users/")
		return ok && uuidRE.MatchString(id)
	}
	return false
}

// authConfigBody is the body cap of the Auth settings route: the dashboard
// socket's (dashsock.MaxAuthConfigBody).
const authConfigBody = 64 << 10

// sessionCookie is the dashboard's session cookie, host-only.
const sessionCookie = "__Host-sp-session"

// rules applies rules 2 to 10 to a request on a dashboard host, in order,
// and fills in dr's session, role and purpose. The first rule that fails
// answers; rules returns false then. raw is the path as sent.
func (d *Dashboard) rules(w http.ResponseWriter, r *http.Request, dt *dashTable, dr *dashRequest, raw string) bool {
	refuse := func(rule, status int, code string) bool {
		if rule <= 4 {
			d.count(dr.Ref, rule)
		} else {
			accessLine(r, dr, status, 0)
		}
		d.refuse(w, r, status, code, true)
		return false
	}
	lp := dr.Lower
	// 2. Any segment shaped like a ref must be this host's.
	for _, s := range lp {
		if refRE.MatchString(s) && s != dr.Ref {
			return refuse(2, http.StatusNotFound, "not_found")
		}
	}
	// 3. The opt-in routes are not served; nor is Realtime's address but the
	// browser door: no other request under /realtime/ (a client's delivery
	// over HTTP, its token in the query) reaches the Studio server.
	// The MCP endpoint is the one exception, and only while it is on.
	mcp := mcpEntry(dt, dr.Ref, raw)
	if apiPath(lp) && len(lp) >= 2 && (lp[1] == "mcp" && !mcp || lp[1] == "ai") ||
		len(lp) >= 1 && lp[0] == "realtime" && !doorEntry(r, raw) {
		return refuse(3, http.StatusNotFound, "not_found")
	}
	// 4. No service worker can be registered.
	for _, v := range r.Header.Values("Service-Worker") {
		if strings.EqualFold(strings.TrimSpace(v), "script") {
			return refuse(4, http.StatusNotFound, "not_found")
		}
	}
	if mcp {
		release, ok := d.mcpRules(w, r, dt, dr)
		dr.release = release
		return ok
	}
	// 5. A session of this ref, of the table's issuer, not revoked.
	s, ok := d.session(r, dt, dr.Ref, time.Now())
	if !ok {
		if navigation(r) {
			if d.unpresented(r, dr.Ref, time.Now()) {
				dr.Unpresented = true
				call(dashAuth, w, r, dr)
				return false
			}
			h := w.Header()
			h.Set("Location", "/-/auth/login?return="+url.QueryEscape(r.RequestURI))
			h.Set("Cache-Control", "no-store")
			dashHeaders(h)
			accessLine(r, dr, http.StatusFound, 0)
			w.WriteHeader(http.StatusFound)
			return false
		}
		return refuse(5, http.StatusUnauthorized, "login_required")
	}
	dr.Session = s
	// 6. The role, read from the table on every request.
	role := dt.roles[dr.Ref][principal{s.Iss, s.Sub}]
	if role == "" {
		// The page shows the session's own subject, by which the operator adds a
		// member, unless the session has an e-mail: an admin invites that.
		accessLine(r, dr, http.StatusForbidden, 0)
		sub := s.Sub
		if s.Email != "" {
			sub = ""
		}
		d.refuseTo(w, r, http.StatusForbidden, "not_a_member", true, sub)
		return false
	}
	dr.Role = role
	// 7. Same origin, but for a top-level navigation to a page.
	if crossOrigin(r, lp) {
		return refuse(7, http.StatusForbidden, "cross_origin")
	}
	// 8. read_only writes nothing but its two statement paths, spelled exactly.
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
	default:
		if role == dashcfg.RoleReadOnly && !(r.Method == http.MethodPost &&
			(raw == "/api/platform/pg-meta/"+dr.Ref+"/query" || raw == "/api/parse-query")) {
			return refuse(8, http.StatusForbidden, "read_only")
		}
	}
	// 9. The reveal purpose: an owner's or a developer's GET of the project's
	// keys, spelled exactly. The dbpass purpose: an owner's PATCH of the
	// project's database password, spelled exactly and without a query; a
	// developer's is refused here (read_only's was, by rule 8).
	_, query, _ := strings.Cut(r.RequestURI, "?")
	if keys, ok := strings.CutPrefix(raw, "/api/v1/projects/"+dr.Ref+"/api-keys"); ok && (role == dashcfg.RoleOwner || role == dashcfg.RoleDeveloper) &&
		r.Method == http.MethodGet && query == "reveal=true" && (keys == "" || keys[0] == '/' && !strings.Contains(keys[1:], "/")) {
		dr.Purpose = "reveal"
	}
	// The database password route is matched on the decoded, lower-cased
	// path, so that no spelling a server may route as it passes for a
	// developer; only the exact one carries the purpose.
	dbPass := r.Method == http.MethodPatch && strings.Join(lp, "/") == "api/platform/projects/"+dr.Ref+"/db-password"
	if dbPass {
		if role != dashcfg.RoleOwner {
			return refuse(9, http.StatusForbidden, "owner_only")
		}
		if raw == "/api/platform/projects/"+dr.Ref+"/db-password" && r.RequestURI == raw {
			dr.Purpose = "dbpass"
		}
	}
	// The authcfg purpose: an owner's or a developer's PATCH of the project's
	// Auth settings, spelled exactly and without a query (read_only's was
	// refused by rule 8). Its body cap holds on the decoded, lower-cased path,
	// every spelling a server may route as it.
	authCfg := r.Method == http.MethodPatch && strings.Join(lp, "/") == "api/platform/auth/"+dr.Ref+"/config"
	if authCfg && (role == dashcfg.RoleOwner || role == dashcfg.RoleDeveloper) &&
		raw == "/api/platform/auth/"+dr.Ref+"/config" && r.RequestURI == raw {
		dr.Purpose = "authcfg"
	}
	// The token purposes, under which alone the dashboard socket issues a token, each route
	// spelled exactly (the query is the page's and is not read): "token", a member's POST of the
	// project's temporary key route, or (no query) of an Auth user-admin route; "test", a
	// member's POST of the functions' tester, whose server adds the token itself and whose
	// tokens are counted apart. read_only reaches none of them (rule 8).
	if r.Method == http.MethodPost && raw == "/api/platform/projects/"+dr.Ref+"/api-keys/temporary" ||
		(role == dashcfg.RoleOwner || role == dashcfg.RoleDeveloper) && authUserAdmin(r, raw, dr.Ref) {
		dr.Purpose = "token"
	}
	if r.Method == http.MethodPost && raw == "/api/edge-functions/test" {
		dr.Purpose = "test"
	}
	// 10. No upgrade but the browser door's; the body within its cap.
	if len(headerValues(r.Header, "Upgrade")) > 0 && !doorEntry(r, raw) {
		return refuse(10, http.StatusBadRequest, "upgrade_not_supported")
	}
	limit := int64(dashcfg.Limits.BodyBytes)
	if r.Method == http.MethodPost && apiPath(lp) && len(lp) == 2 && lp[1] == "parse-query" {
		limit = int64(dashcfg.Limits.ParseBodyBytes)
	}
	if dbPass {
		limit = dbPasswordBody
	}
	if authCfg {
		limit = authConfigBody
	}
	// The user-admin routes' cap holds on every spelling a server may route as them.
	if len(lp) >= 5 && strings.Join(lp[:4], "/") == "api/platform/auth/"+dr.Ref &&
		(lp[4] == "users" || lp[4] == "invite" || lp[4] == "magiclink" || lp[4] == "recover") {
		limit = authUsersBody
	}
	if r.ContentLength > limit {
		return refuse(10, http.StatusRequestEntityTooLarge, "body_too_large")
	}
	r.Body = http.MaxBytesReader(nil, r.Body, limit) // read on the transport's goroutine: no writer (forwardDash answers the 413)
	return true
}

// session returns the request's session when it carries exactly one session
// cookie, signed by this gateway, for ref and the table's issuer, within the
// table's lifetime and issued no earlier than the principal's revocation
// and the log-outs of its browser.
func (d *Dashboard) session(r *http.Request, dt *dashTable, ref string, now time.Time) (dashtok.Session, bool) {
	cs := r.CookiesNamed(sessionCookie)
	is := dt.file.Issuer
	if len(cs) != 1 || is == nil {
		return dashtok.Session{}, false
	}
	s, err := dashtok.VerifySession(d.pub, cs[0].Value, is.SessionSeconds, now)
	if err != nil || s.Ref != ref || s.Iss != is.Iss || s.Iat < d.endedNotBefore(dt, principal{s.Iss, s.Sub}, s.Bid) {
		return dashtok.Session{}, false
	}
	return s, true
}

// sessionPageWindow is how long after the relay a navigation from the
// session page is rule 5's exception, in seconds.
const sessionPageWindow = 60

// unpresented reports whether r carries exactly one Referer and it is this
// host's own session address, https://<ref>.<studio domain>/-/auth/session?at=<n>,
// with n a plain decimal number of seconds not after now and at most
// sessionPageWindow before it. The gateway wrote n at the relay, by its own
// clock.
func (d *Dashboard) unpresented(r *http.Request, ref string, now time.Time) bool {
	vs := r.Header.Values("Referer")
	if len(vs) != 1 {
		return false
	}
	n, ok := strings.CutPrefix(vs[0], "https://"+ref+"."+d.domain+"/-/auth/session?at=")
	if !ok || n == "" || len(n) > 1 && n[0] == '0' || strings.Trim(n, "0123456789") != "" {
		return false
	}
	at, err := strconv.ParseInt(n, 10, 64)
	return err == nil && at <= now.Unix() && now.Unix()-at <= sessionPageWindow
}

// navigation reports whether r is a navigation, as rule 5 reads one:
// Sec-Fetch-Mode navigate, or a GET that accepts text/html.
func navigation(r *http.Request) bool {
	return r.Header.Get("Sec-Fetch-Mode") == "navigate" ||
		r.Method == http.MethodGet && strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/html")
}

// crossOrigin is rule 7: a Sec-Fetch-Site that is present and neither
// same-origin nor none, unless the request is a top-level navigation by GET
// to something that is not an API path. lp is the lower-cased segments.
func crossOrigin(r *http.Request, lp []string) bool {
	for _, v := range r.Header.Values("Sec-Fetch-Site") {
		if v != "same-origin" && v != "none" && !(r.Method == http.MethodGet && !apiPath(lp) &&
			r.Header.Get("Sec-Fetch-Mode") == "navigate" && r.Header.Get("Sec-Fetch-Dest") == "document") {
			return true
		}
	}
	return false
}

// apiPath reports whether lp, the lower-cased segments, is an API path: /api
// itself or anything under /api/.
func apiPath(lp []string) bool { return len(lp) >= 1 && lp[0] == "api" }
