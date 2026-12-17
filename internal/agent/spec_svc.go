package agent

// The service fields of a specification. This file declares every type it
// names and imports nothing, so that the packages that fill and read the
// fields compile against it in any order. A nil member is a service that is
// off; a zero SvcSpec renders every container and route as before. Secrets
// are left out of JSON, and Spec.String names none of these fields.

type SvcSpec struct {
	Storage   *StorageSpec
	Realtime  *RealtimeSpec
	Functions *FunctionsSpec
	Auth      *AuthSpec
}

type StorageSpec struct {
	QuotaMB, FileSizeLimitMB int
	LoginPassword            string `json:"-"`
	JWTSecret                string `json:"-"`
	AnonToken                string `json:"-"`
	ServiceToken             string `json:"-"`
	Rows                     []byte `json:"-"` // the project's captured Storage rows
	ReadOnly                 bool   // over its object quota: the route turns read_only
	SignKID                  string // the project's URL-signing key id
}

type RealtimeSpec struct {
	ServiceRole   bool
	MaxSockets    int
	LoginPassword string `json:"-"`
	AnonToken     string `json:"-"` // the project's anon key: the enable's first socket
	// TakeBack: the operation takes service_role back from a Realtime enabled
	// with it (from its stored settings, not the process): the enable reloads
	// the tenant whatever the cluster reports, so a retry after a restart
	// still drops the sockets.
	TakeBack bool `json:"-"`
}

type FunctionsSpec struct {
	MemMB  int
	EnvGen int64
	Env    map[string]string `json:"-"`
	Fns    []Fn
	Asleep bool // the runtime is stopped for idleness: the route turns asleep
	// PrevGen is set by an environment change and a delete only: the
	// generation the gateway was last given. Its header secret is rendered
	// after the current one, and the runtime's main accepts it for a few
	// seconds after the write (PREV_GRACE_MS), while the gateway loads the
	// new route. Nil for every other render, a key rotation's included.
	PrevGen *int64 `json:"-"`
}

// AuthSpec is what the node needs to run a project's Auth server.
type AuthSpec struct {
	// Config: the settings in force, every non-secret key of authcfg's table
	// (authcfg.Effective, then the node's mailer values when it sends).
	Config map[string]string
	// Secrets: the secret settings by key (authcfg's secret keys; the node
	// mailer's password as SMTP_PASS when it sends); an absent key is empty.
	Secrets       map[string]string `json:"-"`
	SigningKey    string            `json:"-"` // the server's RSA private key, PKCS #8 PEM
	LoginPassword string            `json:"-"` // supabase_auth_admin's password
	// Held: the round leaves this project's server as it is, neither started
	// nor removed (an open operation owns it, or its specification could not
	// be read). Read by RoundAuth alone.
	Held bool `json:"-"`
}

// Fn is one deployed function.
type Fn struct {
	Slug      string
	Version   int64
	VerifyJWT bool
	SHA256    string // hex digest of its bundle
}
