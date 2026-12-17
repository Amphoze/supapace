package saga

// The dashboard's side of the operation worker: what the dashboard socket
// reads of a project (the worker holds the key that opens its sealed
// secrets), and the purge of a project's dashboard data.

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/dashsock"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// DashProjects is what the dashboard socket reads of the projects.
func (r *Runner) DashProjects() dashsock.Projects { return dashProjects{r} }

type dashProjects struct{ r *Runner }

// The worker seals the dashboard's database password: it holds the key.
var _ dashsock.DBPassword = dashProjects{}

// Facts: a project placed on this node in state active, restarting or
// restoring; any other, and one the store does not know, is ErrNotHere.
func (d dashProjects) Facts(ctx context.Context, ref string) (dashsock.Facts, error) {
	p, err := d.r.st.GetProject(ctx, ref)
	if errors.Is(err, store.ErrNotFound) {
		return dashsock.Facts{}, dashsock.ErrNotHere
	}
	if err != nil {
		return dashsock.Facts{}, err
	}
	switch {
	case p.NodeID != d.r.cfg.NodeID, p.SubnetIndex == nil:
		return dashsock.Facts{}, dashsock.ErrNotHere
	case p.State != "active" && p.State != "restarting" && p.State != "restoring":
		return dashsock.Facts{}, dashsock.ErrNotHere
	}
	set, err := d.r.st.GetSettings(ctx, ref)
	if err != nil {
		return dashsock.Facts{}, err
	}
	mcp := false
	if d.r.cfg.DashboardMCP {
		if mcp, err = d.r.st.MCPOn(ctx, ref); err != nil {
			return dashsock.Facts{}, err
		}
	}
	return dashsock.Facts{Name: p.Name, State: p.State, Generation: p.Generation, SubnetIndex: *p.SubnetIndex,
		Services: dashsock.Services{Storage: set.Services.Storage != nil, Realtime: set.Services.Realtime != nil,
			Functions: set.Services.Functions != nil, Auth: set.Services.Auth != nil,
			RealtimeServiceRole: set.Services.Realtime != nil && set.Services.Realtime.ServiceRole}, MCP: mcp}, nil
}

// MCPToken: the project's token by id, from the store; ErrNotHere for none.
func (d dashProjects) MCPToken(ctx context.Context, ref, id string) (dashsock.MCPToken, error) {
	t, err := d.r.st.MCPTokenRow(ctx, ref, id)
	if errors.Is(err, store.ErrNotFound) {
		return dashsock.MCPToken{}, dashsock.ErrNotHere
	}
	if err != nil {
		return dashsock.MCPToken{}, err
	}
	return dashsock.MCPToken{Iss: t.Issuer, Sub: t.Subject, Role: t.Role, ReadOnly: t.ReadOnly, ExpiresAt: t.ExpiresAt}, nil
}

// Passwords: the postgres role's, and the read-only login's ("" while the
// project has none: a project made before it gets it at a restart).
func (d dashProjects) Passwords(ctx context.Context, ref string) (rw, ro string, err error) {
	dek, err := d.r.dek(ctx, ref, false)
	if err != nil {
		return "", "", err
	}
	defer clear(dek)
	b, err := d.r.secret(ctx, dek, ref, "pg.postgres.password")
	if err != nil {
		return "", "", err
	}
	rw = string(b)
	clear(b)
	b, err = d.r.secret(ctx, dek, ref, dashcfg.SecretROPassword)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return rw, "", nil
	case err != nil:
		return "", "", err
	}
	ro = string(b)
	clear(b)
	return rw, ro, nil
}

// Keys: the anon and service_role tokens and every stored public key of the
// project, in the store's order.
func (d dashProjects) Keys(ctx context.Context, ref string) (anon, service string, public []jwtx.Key, err error) {
	dek, err := d.r.dek(ctx, ref, false)
	if err != nil {
		return "", "", nil, err
	}
	defer clear(dek)
	for _, t := range []struct {
		dst  *string
		name string
	}{{&anon, "token.anon"}, {&service, "token.service_role"}} {
		b, err := d.r.secret(ctx, dek, ref, t.name)
		if err != nil {
			return "", "", nil, err
		}
		*t.dst = string(b)
		clear(b)
	}
	rows, err := d.r.st.ListKeys(ctx, ref)
	if err != nil {
		return "", "", nil, err
	}
	for _, row := range rows {
		k, err := keyFromRow(row)
		if err != nil {
			return "", "", nil, fmt.Errorf("stored key %s: %w", row.KID, err)
		}
		public = append(public, k)
	}
	return anon, service, public, nil
}

// distinctFromPostgres are the secrets of the platform's other logins, which
// bootstrap's verifiers require to differ from the postgres login's.
var distinctFromPostgres = []string{"pg.supabase_admin.password", "pg.authenticator.password",
	dashcfg.SecretROPassword, "pg.supapace_realtime.password", poolcfg.SecretManagerPassword, svccfg.AuthLoginSecret}

// SetDBPassword seals password under the postgres login's secret name with
// the project's key, as the re-key's L1 seals its own, and hands it to the
// store, which stores it as the pending secret, records the issuance and
// submits the chosen re-key in one transaction. Only sealed bytes leave here.
// The store's refusals become the socket's: a re-key open or queued is
// PasswordBusy with the settle time in force (RekeySettle on a node that is
// not a development node).
func (d dashProjects) SetDBPassword(ctx context.Context, ref, iss, sub, password string) (int64, error) {
	const login = "postgres"
	secret := rekeySecrets[login]
	dek, err := d.r.dek(ctx, ref, false)
	if err != nil {
		return 0, err
	}
	defer clear(dek)
	plain := []byte(password)
	defer clear(plain)
	// The platform's logins have distinct passwords: a restore's re-key
	// (bootstrap.Rekey) refuses a project where two are the same, and a
	// login that shared it would log in as postgres.
	for _, name := range distinctFromPostgres {
		b, err := d.r.secret(ctx, dek, ref, name)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return 0, err
		}
		same := subtle.ConstantTimeCompare(b, plain) == 1
		clear(b)
		if same {
			return 0, dashsock.ErrPasswordInUse
		}
	}
	n, ct, err := secrets.Seal(dek, ref, secret, plain)
	if err != nil {
		return 0, err
	}
	id, err := d.r.st.SubmitChosenRekey(ctx, ref, login, secret, n, ct, iss, sub)
	switch {
	case errors.Is(err, store.ErrRekeyOpen):
		return 0, dashsock.PasswordBusy{Settle: settleTime()}
	case errors.Is(err, store.ErrRekeyQueued):
		return 0, dashsock.PasswordBusy{Queued: true, Settle: settleTime()}
	case errors.Is(err, store.ErrNotActive):
		return 0, dashsock.ErrNotActive
	case errors.Is(err, store.ErrConflict):
		return 0, dashsock.ErrBusy
	case errors.Is(err, store.ErrCommitUnknown):
		return 0, dashsock.ErrUnknownOutcome
	case errors.Is(err, store.ErrNotFound):
		return 0, dashsock.ErrNotMember
	}
	return id, err
}

// The dashboard's Auth settings: the worker seals a secret setting, as it
// seals the database password.
var _ dashsock.AuthConfigOps = dashProjects{}

// AuthConfig: ref's Auth settings as a member reads them, a write that is
// still being applied included (AuthViewWritten: the dashboard reads the
// settings again as soon as its write is accepted, and shows that answer);
// dashsock.ErrAuthOff for a project with Auth off.
func (d dashProjects) AuthConfig(ctx context.Context, ref string) (dashsock.AuthConfigAnswer, error) {
	v, err := AuthViewWritten(ctx, d.r.st, ref)
	if errors.Is(err, ErrAuthOff) {
		return dashsock.AuthConfigAnswer{}, dashsock.ErrAuthOff
	}
	if err != nil {
		return dashsock.AuthConfigAnswer{}, err
	}
	return dashsock.AuthConfigAnswer{Masked: v.Masked, Mailer: v.Mailer}, nil
}

// SetAuthConfig: changes merged onto ref's stored Auth settings for the
// member (iss, sub), who must be an owner or a developer there (SetAuth).
// A setting refused — by the table or by the rules between settings on what
// would be in force — is a *authcfg.KeyError naming it; the store's refusals
// become the socket's.
func (d dashProjects) SetAuthConfig(ctx context.Context, ref, iss, sub string, changes map[string]string) (int64, error) {
	if iss == "" || sub == "" {
		return 0, dashsock.ErrNotMember // no member is named: never the operator's write
	}
	id, err := d.r.SetAuth(ctx, ref, AuthWrite{Set: changes, Issuer: iss, Subject: sub})
	switch {
	case errors.Is(err, ErrAuthOff):
		return 0, dashsock.ErrAuthOff
	case errors.Is(err, store.ErrNotActive):
		return 0, dashsock.ErrNotActive
	case errors.Is(err, store.ErrConflict):
		return 0, dashsock.ErrBusy
	case errors.Is(err, store.ErrCommitUnknown):
		return 0, dashsock.ErrUnknownOutcome
	case errors.Is(err, store.ErrNotFound):
		return 0, dashsock.ErrNotMember
	}
	return id, err
}

// Functions: ref's deployed functions at their newest versions, and the names
// of its functions' environment.
func (d dashProjects) Functions(ctx context.Context, ref string) ([]dashsock.Function, []string, error) {
	fs, err := d.r.st.ListFunctions(ctx, ref)
	if err != nil {
		return nil, nil, err
	}
	_, names, err := d.r.FunctionEnvNames(ctx, ref)
	if err != nil {
		return nil, nil, err
	}
	out := make([]dashsock.Function, 0, len(fs))
	for _, f := range fs {
		out = append(out, dashsock.Function{Slug: f.Slug, Version: f.Version, VerifyJWT: f.VerifyJWT,
			CreatedAt: f.CreatedAt.UTC().Format(time.RFC3339)})
	}
	return out, names, nil
}

// ServiceToken: a service_role token of ref signed with its current
// service_role key, as the stored keys are signed; a rotation replaces the key
// and its key id, so a token issued before it is refused after it. The
// member's role and the key are read in one statement: a removal and the
// rotation it brings are never seen half (dashsock.ErrNotMember unless the
// member holds role there).
func (d dashProjects) ServiceToken(ctx context.Context, ref, iss, sub, role string, iat, exp time.Time) (string, error) {
	const name = "jwt.service_role.private"
	got, n, ct, err := d.r.st.MemberSecret(ctx, ref, iss, sub, name)
	if errors.Is(err, store.ErrNotFound) {
		_, _, serr := d.r.st.GetSecret(ctx, ref, name)
		if serr == nil {
			return "", dashsock.ErrNotMember // the key is there: the member is not
		}
		return "", fmt.Errorf("secret %s: %w", name, err)
	}
	if err != nil {
		return "", err
	}
	if got != role {
		return "", dashsock.ErrNotMember
	}
	dek, err := d.r.dek(ctx, ref, false)
	if err != nil {
		return "", err
	}
	defer clear(dek)
	der, err := secrets.Open(dek, ref, name, n, ct)
	if err != nil {
		return "", err
	}
	priv, err := privateKey(der)
	clear(der)
	if err != nil {
		return "", err
	}
	return jwtx.Sign(priv, jwtx.KID(&priv.PublicKey), map[string]any{"role": "service_role", "iss": "supapace",
		"ref": ref, "iat": iat.Unix(), "exp": exp.Unix()})
}

// purgeDashData (purge P4, after the trees): the project's dashboard data —
// its snippets, its audit log and Studio's cache — removed by the agent, on
// a node with a studio domain only after the dashboard file on disk no
// longer lists the project, so that no member is still let in to a project
// whose data is going. An agent without the method has no dashboard data.
func (x *job) purgeDashData(ctx context.Context) error {
	ag, ok := x.r.ag.(interface {
		RemoveDashboardData(context.Context, string) error
	})
	if !ok {
		return nil
	}
	if x.r.cfg.StudioDomain != "" {
		listed, err := dashListed(dashcfg.PathsFor(x.r.p).DashboardFile(), x.op.Ref)
		if err != nil {
			return fmt.Errorf("the dashboard file: %w", err)
		}
		if listed {
			// The daemon's next round writes the file without it: the step is
			// taken again, its attempt given back, until then.
			// ponytail: no bound; a daemon whose push keeps failing holds the
			// purge here, visibly, until the file is written.
			first := param(x.op.Params, "dash_wait") == ""
			if first {
				if err := x.r.patchParams(ctx, &x.op, "dash_wait", "listed"); err != nil {
					return err
				}
			}
			return &later{d: x.r.waitEvery, first: first}
		}
	}
	return ag.RemoveDashboardData(ctx, x.op.Ref)
}

// dashListed reports whether the dashboard file at path lists ref. No file
// lists nothing; anything else that is not a file the reader accepts is an
// error: the gateway may still hold an earlier one.
func dashListed(path, ref string) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return false, fmt.Errorf("%s is not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, dashfile.MaxBytes+1))
	if err != nil {
		return false, err
	}
	if len(b) > dashfile.MaxBytes {
		return false, fmt.Errorf("%s is larger than %d bytes", path, dashfile.MaxBytes)
	}
	file, err := dashfile.Parse(b)
	if err != nil {
		return false, err
	}
	_, listed := file.Projects[ref]
	return listed, nil
}
