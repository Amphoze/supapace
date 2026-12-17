// Package dashsock is the dashboard socket: what Studio asks the control plane
// for a project, over HTTP/1.1 on a Unix socket. This file is what both sides
// share: the answers' shapes and the header that carries the assertion.
package dashsock

import (
	"context"
	"errors"
	"net/http"

	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/dashcfg"
)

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
	Auth                bool `json:"auth"`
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

// The Auth settings: GET /v1/auth-config reads them, masked, for every
// member role; PATCH /v1/auth-config changes them, for an owner or a
// developer, under an assertion the gateway made for that (purpose
// "authcfg"). The PATCH body is one JSON object of settings
// (authcfg.DecodeChanges, then authcfg.Validate), at most
// MaxAuthConfigBody bytes; a secret sent empty keeps the stored one.
const MaxAuthConfigBody = 64 << 10

// AuthConfigAnswer is the answer to GET /v1/auth-config: every non-secret
// setting in force (authcfg.Effective: the mailer rule applied), the secret
// settings that hold a value (never a value), and the mailer that sends the
// project's mail: "project" (its own SMTP_HOST), "node" (the node's
// default) or "none".
type AuthConfigAnswer struct {
	authcfg.Masked
	Mailer string `json:"mailer"`
}

// AuthConfigPatchAnswer is the answer to PATCH /v1/auth-config: the
// operation that applies the changes.
type AuthConfigPatchAnswer struct {
	OperationID int64 `json:"operation_id"`
}

// AuthConfigOps is what the daemon does for the two requests.
type AuthConfigOps interface {
	// AuthConfig is ref's settings as GET answers them. ErrAuthOff when the
	// project has Auth off.
	AuthConfig(ctx context.Context, ref string) (AuthConfigAnswer, error)
	// SetAuthConfig applies changes, which passed authcfg.Validate, for the
	// member (iss, sub): it seals each non-empty secret with the project's
	// key, then submits the operation that renders the settings in force
	// and reloads the server, in one transaction under the project's row
	// lock in which the member's role is read. Nothing written: a
	// *authcfg.KeyError for changes authcfg.Check or authcfg.Retarget
	// refuses against the stored settings (the socket's own Retarget check
	// reads them before the lock); ErrNotMember
	// when the member is neither owner nor developer there; ErrAuthOff when
	// Auth is off; ErrBusy when an operation is open, ErrNotActive when the
	// project is not active; ErrUnknownOutcome when the commit was sent and
	// not answered. A commit made is answered as made.
	SetAuthConfig(ctx context.Context, ref, iss, sub string, changes map[string]string) (opID int64, err error)
}

// ErrAuthOff is what AuthConfigOps returns for a project with Auth off.
var ErrAuthOff = errors.New("dashsock: Auth is not enabled for the project")

// AuthConfigRefusals are the refusals of the two requests that carry words,
// by code: the status and the message. bad_config's message is
// BadConfigMessage's, naming the key. None holds a value of the request.
// The refusals without words are dbPassword's: not_allowed (the purpose),
// not_a_member, and owner_or_developer (a read_only member's PATCH), all 403.
// A GET is answered under any purpose; a PATCH only under "authcfg".
var AuthConfigRefusals = map[string]struct {
	Status  int
	Message string
}{
	"unavailable":     {http.StatusServiceUnavailable, "Auth settings cannot be read or changed from the dashboard on this node."},
	"not_enabled":     {http.StatusConflict, "Auth is not enabled for this project. The platform's operator enables it."},
	"containment":     {http.StatusServiceUnavailable, "The node cannot verify its isolation right now, so the settings are not changed. Tell the platform's operator."},
	"body_too_large":  {http.StatusRequestEntityTooLarge, textBadAuthBody},
	"bad_request":     {http.StatusBadRequest, textBadAuthBody},
	"bad_config":      {http.StatusBadRequest, "A setting was refused. Nothing was changed."},
	"busy":            {http.StatusConflict, "Another operation of this project is running. Nothing was changed; try again when it has ended."},
	"not_active":      {http.StatusConflict, "The project is not active: an earlier operation of it did not finish, so its settings cannot be changed. Nothing was changed; tell the platform's operator."},
	"unknown_outcome": {http.StatusServiceUnavailable, "The node could not confirm that the settings were saved: they may have been, and their change may be running. Read the settings again before you change them again."},
}

const textBadAuthBody = `The request must be one JSON object of settings, each a string, true or false, or a whole number, each named once, of at most 64 KiB.`

// AuthConfigRefusal is the body of one of AuthConfigRefusals: its code, as
// "code" and as "error", its message, and for bad_config the refused key
// (empty when the name given was not a setting's name).
type AuthConfigRefusal struct {
	Code    string `json:"code"`
	Error   string `json:"error"`
	Message string `json:"message"`
	Key     string `json:"key,omitempty"`
}

// BadConfigRefusal is bad_config's body for a refused setting: the key and
// the reason, never the value.
func BadConfigRefusal(e *authcfg.KeyError) AuthConfigRefusal {
	m := "The setting " + e.Key + " " + e.Reason + ". Nothing was changed."
	if e.Key == "" {
		m = "A setting was refused: " + e.Reason + ". Nothing was changed."
	}
	return AuthConfigRefusal{Code: "bad_config", Error: "bad_config", Message: m, Key: e.Key}
}
