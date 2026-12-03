package adminapi

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"time"

	"github.com/Amphoze/supapace/internal/store"
)

// The project MCP endpoint: the project's switch and its members' tokens. The
// deployment's switch is node.json's dashboard_mcp, read by the daemon. A
// token's text is in the answer to its issue and nowhere else: the store and
// the dashboard file hold its SHA-256.

type mcpSwitch interface{ DashboardMCP() bool }

// MCPTokenPrefix begins every token (the gateway checks the same form).
const MCPTokenPrefix = "spmcp_"

const (
	mcpDefaultDays, mcpMaxDays = 30, 90
	mcpNodeOff                 = "the node's MCP endpoint is off: set \"dashboard_mcp\": true in node.json and restart the daemon"
)

var mcpIDRE = regexp.MustCompile(`^[0-9a-f]{16}$`)

type mcpTokenJSON struct {
	ID        string `json:"id"`
	Issuer    string `json:"issuer"`
	Subject   string `json:"subject"`
	Role      string `json:"role"`
	CreatedAt string `json:"created_at"`
	ExpiresAt string `json:"expires_at"`
	Expired   bool   `json:"expired"`
	ReadOnly  bool   `json:"read_only"`
}

type mcpDocJSON struct {
	Ref        string  `json:"ref"`
	Enabled    *bool   `json:"enabled,omitempty"`
	Token      string  `json:"token,omitempty"` // the issue's answer only
	ID         string  `json:"id,omitempty"`
	Role       string  `json:"role,omitempty"`
	ReadOnly   *bool   `json:"read_only,omitempty"`
	ExpiresAt  string  `json:"expires_at,omitempty"`
	Revoked    string  `json:"revoked,omitempty"`
	Generation *int64  `json:"dashboard_generation"`
	Endpoint   *string `json:"endpoint,omitempty"`
}

// nodeMCP refuses while the deployment's switch is off.
func (a *api) nodeMCP() error {
	if s, ok := a.ops.(mcpSwitch); ok && s.DashboardMCP() {
		return nil
	}
	return conflict(mcpNodeOff)
}

// mcpInForce pushes the dashboard file and answers doc, or not_in_force.
func (a *api) mcpInForce(r *http.Request, p dashboardPusher, doc *mcpDocJSON) (any, error) {
	var failed []string
	if gen, ok := push(r.Context(), p, &failed); ok {
		doc.Generation = &gen
		return doc, nil
	}
	return nil, notInForce("committed; not yet in force: "+failed[0], doc)
}

// PUT /v1/projects/{ref}/mcp {"enabled": bool}: the project's switch. Off
// deletes the project's tokens and is served whatever the node's switch.
func (a *api) setMCP(r *http.Request) (any, error) {
	p, err := a.writer()
	if err != nil {
		return nil, err
	}
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	if req.Enabled == nil {
		return nil, badRequest("enabled is required")
	}
	if *req.Enabled {
		if err := a.nodeMCP(); err != nil {
			return nil, err
		}
		if err := a.grant(); err != nil {
			return nil, err
		}
	}
	if err := a.st.SetMCP(r.Context(), ref, *req.Enabled); err != nil {
		return nil, err
	}
	slog.Info("admin API: MCP endpoint of a project switched by the operator", "ref", ref, "enabled", *req.Enabled)
	doc := &mcpDocJSON{Ref: ref, Enabled: req.Enabled}
	if *req.Enabled {
		d, _ := a.studio()
		e := "https://" + ref + "." + d + "/api/mcp"
		doc.Endpoint = &e
	}
	return a.mcpInForce(r, p, doc)
}

// GET /v1/projects/{ref}/mcp/tokens: the project's tokens, never a hash.
func (a *api) listMCPTokens(r *http.Request) (any, error) {
	if _, err := a.studio(); err != nil {
		return nil, err
	}
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	if _, err := a.st.GetProject(r.Context(), ref); err != nil {
		return nil, err
	}
	on, err := a.st.MCPOn(r.Context(), ref)
	if err != nil {
		return nil, err
	}
	ts, err := a.st.ListMCPTokens(r.Context(), ref)
	if err != nil {
		return nil, err
	}
	out := struct {
		Ref     string         `json:"ref"`
		Enabled bool           `json:"enabled"`
		Node    bool           `json:"node_enabled"`
		Tokens  []mcpTokenJSON `json:"tokens"`
	}{Ref: ref, Enabled: on, Node: a.nodeMCP() == nil, Tokens: []mcpTokenJSON{}}
	now := time.Now()
	for _, t := range ts {
		out.Tokens = append(out.Tokens, mcpTokenJSON{t.ID, t.Issuer, t.Subject, t.Role, stamp(t.CreatedAt), stamp(t.ExpiresAt), !t.ExpiresAt.After(now), t.ReadOnly})
	}
	return out, nil
}

// POST /v1/projects/{ref}/mcp/tokens {"issuer"?, "subject", "days"?}: a new
// token of the member, in the member's role; its text is in this answer only.
func (a *api) issueMCPToken(r *http.Request) (any, error) {
	p, err := a.writer()
	if err != nil {
		return nil, err
	}
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	var req struct {
		Issuer  *string `json:"issuer"`
		Subject string  `json:"subject"`
		Days    *int    `json:"days"`
		// ReadOnly fixes the token read-only: its statements run as the
		// read-only login, whatever its member's role or the client asks.
		ReadOnly bool `json:"read_only"`
	}
	if err := decode(r, &req); err != nil {
		return nil, err
	}
	days := mcpDefaultDays
	if req.Days != nil {
		days = *req.Days
	}
	if days < 1 || days > mcpMaxDays {
		return nil, badRequest("days must be 1 to %d", mcpMaxDays)
	}
	if err := a.nodeMCP(); err != nil {
		return nil, err
	}
	if err := a.grant(); err != nil {
		return nil, err
	}
	ctx := r.Context()
	iss, err := a.principal(ctx, req.Issuer, req.Subject)
	if err != nil {
		return nil, err
	}
	var secret, id [32]byte
	rand.Read(secret[:]) // never fails (crypto/rand)
	rand.Read(id[:8])
	tok := MCPTokenPrefix + base64.RawURLEncoding.EncodeToString(secret[:])
	sum := sha256.Sum256([]byte(tok))
	t := store.MCPToken{ID: hex.EncodeToString(id[:8]), Ref: ref, Issuer: iss, Subject: req.Subject, Hash: sum[:],
		ExpiresAt: time.Now().Add(time.Duration(days) * 24 * time.Hour).Truncate(time.Second), ReadOnly: req.ReadOnly}
	role, err := a.st.IssueMCPToken(ctx, t)
	if errors.Is(err, store.ErrNotFound) {
		return nil, a.notMember(ctx, ref)
	}
	if err != nil {
		return nil, err
	}
	// Who ran it: the node's operator, through the admin socket (root alone).
	slog.Info("admin API: MCP token issued by the operator", "ref", ref, "issuer", iss, "subject", req.Subject, "id", t.ID,
		"role", role, "read_only", req.ReadOnly, "expires_at", stamp(t.ExpiresAt))
	// Not in force yet: the answer still carries the text, once.
	return a.mcpInForce(r, p, &mcpDocJSON{Ref: ref, Token: tok, ID: t.ID, Role: role, ReadOnly: &req.ReadOnly, ExpiresAt: stamp(t.ExpiresAt)})
}

// POST /v1/projects/{ref}/mcp/tokens/{id}/revoke.
func (a *api) revokeMCPToken(r *http.Request) (any, error) {
	p, err := a.writer()
	if err != nil {
		return nil, err
	}
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	id := r.PathValue("id")
	if !mcpIDRE.MatchString(id) {
		return nil, badRequest("a token id is 16 hexadecimal digits; see 'supapace mcp token list %s'", ref)
	}
	if err := noBody(r); err != nil {
		return nil, err
	}
	if err := a.st.RevokeMCPToken(r.Context(), ref, id); errors.Is(err, store.ErrNotFound) {
		return nil, notFound("project " + ref + " has no token " + id)
	} else if err != nil {
		return nil, err
	}
	slog.Info("admin API: MCP token revoked by the operator", "ref", ref, "id", id)
	return a.mcpInForce(r, p, &mcpDocJSON{Ref: ref, Revoked: id})
}
