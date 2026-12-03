package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/dashtok"
	"github.com/Amphoze/supapace/internal/routes"
)

// The project MCP endpoint: POST /api/mcp on a project's dashboard host,
// spelled exactly, served only while the dashboard file carries the project's
// MCP member (the node's switch and the project's both on). It takes no
// session: the credential is a bearer token of a member of this host's
// project, looked up by its SHA-256 among that project's rows alone. The
// request then goes on as a dashboard request of that member, in the token's
// role, under the purpose "mcp:<token id>" ("mcp-ro:<token id>" for a token
// that cannot write), which Studio admits on this path only and the dashboard
// socket checks against the token's row on every call.

// mcpPath is the endpoint's path, exactly as sent.
const mcpPath = "/api/mcp"

// MCPTokenPrefix begins every token; the rest is 43 unpadded base64url
// characters (32 random bytes).
const MCPTokenPrefix = "spmcp_"

// mcpToken is a token row of the table, indexed by its hash.
type mcpToken struct {
	id, iss, sub, role string
	readOnly           bool
	iat, exp           int64
}

// mcpRows indexes a project's MCP member by token hash; nil without one.
func mcpRows(p dashfile.Project) map[[32]byte]mcpToken {
	if p.MCP == nil {
		return nil
	}
	m := make(map[[32]byte]mcpToken, len(p.MCP.Tokens))
	for _, t := range p.MCP.Tokens {
		var h [32]byte
		if n, err := hex.Decode(h[:], []byte(t.SHA256)); err != nil || n != 32 {
			continue // the file's reader refuses such a row; never an entry
		}
		mb := p.Members[t.Member]
		m[h] = mcpToken{id: t.ID, iss: mb.Iss, sub: mb.Sub, role: t.Role, readOnly: t.ReadOnly, iat: t.Iat, exp: t.Exp}
	}
	return m
}

// mcpTokenForm reports whether s has a token's form: the prefix and 43
// base64url characters.
func mcpTokenForm(s string) bool {
	rest, ok := strings.CutPrefix(s, MCPTokenPrefix)
	if !ok || len(rest) != 43 {
		return false
	}
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// mcpEntry reports whether a request is for the MCP endpoint of a project
// whose endpoint is on.
func mcpEntry(dt *dashTable, ref, raw string) bool {
	return raw == mcpPath && dt.mcp[ref] != nil
}

// The endpoint's limits, beside the dashboard's slots: one request in flight
// per project (its tokens together), below Studio's statement slots of a
// project, so one of those is always its dashboard's; a rate per token and
// one per project.
type mcpLimits struct {
	mu       sync.Mutex
	inflight map[string]bool // per ref
	tokens   rates           // per token id
	projects rates           // per ref
}

var mcpRate = struct{ token, project routes.Rate }{
	token:   routes.Rate{RPS: dashcfg.Limits.MCPTokenRPS, Burst: 2 * dashcfg.Limits.MCPTokenRPS},
	project: routes.Rate{RPS: dashcfg.Limits.MCPProjectRPS, Burst: 2 * dashcfg.Limits.MCPProjectRPS},
}

// take admits one request of token id of ref, or reports false.
func (l *mcpLimits) take(ref, id string, now time.Time) (release func(), ok bool) {
	l.mu.Lock()
	if l.inflight == nil {
		l.inflight = map[string]bool{}
	}
	if l.inflight[ref] {
		l.mu.Unlock()
		return nil, false
	}
	l.inflight[ref] = true
	l.mu.Unlock()
	release = func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		delete(l.inflight, ref)
	}
	if !l.tokens.allow(id, &mcpRate.token, now) || !l.projects.allow(ref, &mcpRate.project, now) {
		release()
		return nil, false
	}
	return release, true
}

// mcpPurpose reports whether dr was admitted by the MCP endpoint's rules.
func (dr *dashRequest) mcpPurpose() bool { return dr.Token != "" }

// mcpRules replaces rules 5 to 10 on the MCP endpoint: the bearer token, the
// method, the fetch metadata, no upgrade, the body cap and the endpoint's
// limits. It fills in dr's session (the token's member), role and purpose,
// and returns the release of the token's place in flight.
func (d *Dashboard) mcpRules(w http.ResponseWriter, r *http.Request, dt *dashTable, dr *dashRequest) (func(), bool) {
	refuse := func(status int, code string) (func(), bool) {
		accessLine(r, dr, status, 0)
		if status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		}
		writeDash(w, status, code)
		return nil, false
	}
	now := time.Now()
	vs := r.Header.Values("Authorization")
	if len(vs) != 1 {
		return refuse(http.StatusUnauthorized, "invalid_token")
	}
	tok, ok := strings.CutPrefix(vs[0], "Bearer ")
	if !ok || !mcpTokenForm(tok) {
		return refuse(http.StatusUnauthorized, "invalid_token")
	}
	t, ok := dt.mcp[dr.Ref][sha256.Sum256([]byte(tok))]
	p := principal{t.iss, t.sub}
	if !ok || now.Unix() >= t.exp || t.iat < dt.notBefore[p] || dt.roles[dr.Ref][p] != t.role {
		return refuse(http.StatusUnauthorized, "invalid_token")
	}
	dr.Session = dashtok.Session{Iss: t.iss, Sub: t.sub, Name: "MCP token " + t.id, Ref: dr.Ref}
	dr.Role, dr.Purpose, dr.Token = t.role, dashtok.MCPPurposePrefix+t.id, t.id
	if t.readOnly {
		dr.Purpose = dashtok.MCPReadOnlyPurposePrefix + t.id
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		return refuse(http.StatusMethodNotAllowed, "method_not_allowed")
	}
	if crossOrigin(r, dr.Lower) {
		return refuse(http.StatusForbidden, "cross_origin")
	}
	if len(headerValues(r.Header, "Upgrade")) > 0 {
		return refuse(http.StatusBadRequest, "upgrade_not_supported")
	}
	limit := int64(dashcfg.Limits.BodyBytes)
	if r.ContentLength > limit {
		return refuse(http.StatusRequestEntityTooLarge, "body_too_large")
	}
	release, ok := d.mcp.take(dr.Ref, t.id, now)
	if !ok {
		return refuse(http.StatusTooManyRequests, "too_many_requests")
	}
	r.Header.Del("Cookie") // nothing of a browser's goes to Studio with a token
	r.Body = http.MaxBytesReader(nil, r.Body, limit)
	return release, true
}
