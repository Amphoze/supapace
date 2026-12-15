// Package dashsock is the dashboard socket: what Studio asks the control plane
// for a project, over HTTP/1.1 on a Unix socket. This file is what both sides
// share: the answers' shapes and the header that carries the assertion.
package dashsock

import "github.com/Amphoze/supapace/internal/dashcfg"

// HeaderAssertion carries the gateway's signed assertion on every request.
const HeaderAssertion = "X-Supapace-Assertion"

// ResolveAnswer is the answer to POST /v1/resolve. DSNRW is set for owner and
// developer only; DSNRO when the project has its read-only login. Empty means
// absent on the wire, never an empty string.
type ResolveAnswer struct {
	Ref        string   `json:"ref"`
	Name       string   `json:"name"`
	State      string   `json:"state"`
	DBVersion  string   `json:"db_version"`
	PgMeta     int      `json:"pg_meta"`
	DSNRW      string   `json:"dsn_rw,omitempty"`
	DSNRO      string   `json:"dsn_ro,omitempty"`
	APIURL     string   `json:"api_url"`
	DataAPI    DataAPI  `json:"data_api"`
	Generation int64    `json:"generation"`
	Services   Services `json:"services"`
	MCP        bool     `json:"mcp"` // the MCP endpoint is on, at the node and at the project
	At         string   `json:"at"`  // RFC 3339, UTC
	// The project's pooled path for the member's login, all four together, on
	// a node with a pooler label only: host <ref>.<label>.<domain>, user
	// <login>.<ref>, and the pooler's two ports. Never a password.
	PoolerHost            string `json:"pooler_host,omitempty"`
	PoolerUser            string `json:"pooler_user,omitempty"`
	PoolerSessionPort     int    `json:"pooler_session_port,omitempty"`
	PoolerTransactionPort int    `json:"pooler_transaction_port,omitempty"`
}

// Services tells which of the project's services are on, and whether
// Realtime serves service_role tokens' subscriptions to database changes
// (the operator's opt-in; never on while Realtime is off).
type Services struct {
	Storage             bool `json:"storage"`
	Realtime            bool `json:"realtime"`
	Functions           bool `json:"functions"`
	RealtimeServiceRole bool `json:"realtime_service_role"`
}

// TokenAnswer is the answer to POST /v1/token: a service_role token of the
// project and when it expires (RFC 3339, UTC).
type TokenAnswer struct {
	Token     string `json:"token"`
	ExpiresAt string `json:"expires_at"`
}

// FunctionsAnswer is the answer to POST /v1/functions: the project's deployed
// functions, each at its newest version, sorted by slug, and the names of the
// variables of its functions' environment, sorted. No value is ever answered.
type FunctionsAnswer struct {
	Functions   []Function `json:"functions"`
	SecretNames []string   `json:"secret_names"`
}

// Function is one deployed function: its newest version and when that was
// deployed (RFC 3339, UTC).
type Function struct {
	Slug      string `json:"slug"`
	Version   int64  `json:"version"`
	VerifyJWT bool   `json:"verify_jwt"`
	CreatedAt string `json:"created_at"`
}

// DataAPI is what the project's PostgREST is configured with; MaxRows is null
// while it sets none.
type DataAPI struct {
	Schemas         []string `json:"schemas"`
	ExtraSearchPath []string `json:"extra_search_path"`
	MaxRows         *int     `json:"max_rows"`
}

// KeysAnswer is the answer to POST /v1/keys. ServiceRoleKey is set only for an
// owner or a developer under an assertion whose purpose is reveal; otherwise
// it is absent.
type KeysAnswer struct {
	AnonKey        string       `json:"anon_key"`
	SigningKeys    []SigningKey `json:"signing_keys"`
	ServiceRoleKey string       `json:"service_role_key,omitempty"`
}

// SigningKey is one public key of the project's key set (alg RS256, kty RSA).
type SigningKey struct {
	Kid   string `json:"kid"`
	Class string `json:"class"`
	Alg   string `json:"alg"`
	Kty   string `json:"kty"`
	N     string `json:"n"`
	E     string `json:"e"`
}

// RoleClass is "rw" for owner and developer, "ro" for read_only, and "" for
// anything else.
func RoleClass(role string) string {
	switch role {
	case dashcfg.RoleOwner, dashcfg.RoleDeveloper:
		return "rw"
	case dashcfg.RoleReadOnly:
		return "ro"
	}
	return ""
}

// Login is the platform login a member role connects as: LoginRW for owner
// and developer, LoginRO for read_only, "" for anything else.
func Login(role string) string {
	switch RoleClass(role) {
	case "rw":
		return dashcfg.LoginRW
	case "ro":
		return dashcfg.LoginRO
	}
	return ""
}
