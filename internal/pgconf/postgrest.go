package pgconf

import (
	"fmt"
	"net/netip"
	"strings"
)

// PostgRESTConfig is what postgrest.conf varies on.
type PostgRESTConfig struct {
	ClusterAddr           netip.Addr
	AuthenticatorPassword string
	// The project's API settings; each zero value renders the as-built line
	// (PostgRESTSchemas, PostgRESTExtraSearchPath, no row limit). The two
	// lists are schema names joined by ", ".
	Schemas, ExtraSearchPath string
	MaxRows                  int
	// NoRoleRole is the role of a request whose token names none ("": anon).
	// PostgREST has one setting for it, db-anon-role, which is also the role
	// of a request without a token: the gateway forwards none of those.
	NoRoleRole string
}

// schemaList reports whether s is one or more schema names of [a-z_][a-z0-9_]*
// (at most 63 bytes each) joined by ", ": nothing that could leave the quoted
// value.
func schemaList(s string) bool {
	for _, n := range strings.Split(s, ", ") {
		if n == "" || len(n) > 63 || n[0] >= '0' && n[0] <= '9' ||
			strings.Trim(n, "abcdefghijklmnopqrstuvwxyz0123456789_") != "" {
			return false
		}
	}
	return true
}

const maxPasswordLen = 256

// PostgRESTSchemas and PostgRESTExtraSearchPath are what postgrest.conf sets as
// db-schemas and db-extra-search-path: the schemas the REST service exposes and
// the search path it adds.
const (
	PostgRESTSchemas         = "public, graphql_public"
	PostgRESTExtraSearchPath = "public, extensions"
)

// PostgREST renders postgrest.conf. The password appears only here, inside
// db-uri, with every byte outside [A-Za-z0-9._~-] percent-encoded (PostgREST's
// configuration syntax gives '$' a meaning of its own). ClusterAddr must be
// IPv4; a password with a NUL or longer than 256 bytes is refused, and so are
// a schema list that is not names joined by ", " and a negative row limit.
// db-config = false makes PostgREST ignore pgrst.* settings stored in the
// database; there is no admin port. PostgREST may re-read this file at any
// moment, so it must be complete when it is renamed into place.
func PostgREST(c PostgRESTConfig) ([]byte, error) {
	if !c.ClusterAddr.Is4() || c.ClusterAddr.IsUnspecified() {
		return nil, fmt.Errorf("pgconf: cluster address %s is not IPv4", c.ClusterAddr)
	}
	pw := c.AuthenticatorPassword
	if len(pw) > maxPasswordLen || strings.IndexByte(pw, 0) >= 0 {
		return nil, fmt.Errorf("pgconf: authenticator password longer than %d bytes or holding a NUL", maxPasswordLen)
	}
	schemas, search := PostgRESTSchemas, PostgRESTExtraSearchPath
	if c.Schemas != "" {
		schemas = c.Schemas
	}
	if c.ExtraSearchPath != "" {
		search = c.ExtraSearchPath
	}
	if !schemaList(schemas) || !schemaList(search) {
		return nil, fmt.Errorf("pgconf: schemas %q or extra search path %q is not schema names joined by \", \"", c.Schemas, c.ExtraSearchPath)
	}
	if c.MaxRows < 0 {
		return nil, fmt.Errorf("pgconf: max rows %d is negative", c.MaxRows)
	}
	anon := "anon"
	if c.NoRoleRole != "" {
		// One role name: the same form as one schema name, so nothing leaves the quotes.
		if strings.Contains(c.NoRoleRole, ",") || !schemaList(c.NoRoleRole) {
			return nil, fmt.Errorf("pgconf: role %.64q is not a role name", c.NoRoleRole)
		}
		anon = c.NoRoleRole
	}
	var enc strings.Builder
	for _, b := range []byte(pw) {
		if b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || strings.IndexByte("._~-", b) >= 0 {
			enc.WriteByte(b)
		} else {
			fmt.Fprintf(&enc, "%%%02X", b)
		}
	}
	b := fmt.Appendf(nil, `db-uri = "postgres://authenticator:%s@%s:5432/postgres?require_auth=scram-sha-256"
db-schemas = "%s"
db-anon-role = "%s"
db-pool = 10
db-extra-search-path = "%s"
jwt-secret = "@/etc/postgrest/jwks.json"
db-config = false
server-host = "*4"
server-port = 3000
`, enc.String(), c.ClusterAddr, schemas, anon, search)
	if c.MaxRows > 0 {
		b = fmt.Appendf(b, "db-max-rows = %d\n", c.MaxRows)
	}
	return b, nil
}
