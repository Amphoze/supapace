package saga

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// Create steps. Step 1 (the project row and this operation) is the admin
// API's. 10f is the fleet claim (a no-op on a node in no fleet): the project
// is not routed before its claim is read back valid. 5a-5d, 12a and 12b are
// steps of a layout-2 project only. 7a and 8 are in every create: on a node
// without a wire proxy, or without a pooler label, the agent does nothing
// and the step completes at once.
var createSteps = []step{
	{id: "2", do: (*job).createSecrets},
	{id: "3", do: (*job).place},
	{id: "4a", do: (*job).clusterFirstBoot},
	{id: "4", do: (*job).clusterFirstBoot},
	{id: "5a", do: (*job).stanzaCreate},
	{id: "5b", do: func(x *job, ctx context.Context) error { _, err := x.awaitJob(ctx, "backup"); return err }},
	{id: "5c", do: func(x *job, ctx context.Context) error { _, err := x.awaitJob(ctx, "check"); return err }},
	{id: "5d", do: (*job).replicate},
	{id: "6", do: (*job).putKeys},
	{id: "7", do: (*job).mintTokens},
	{id: "7a", do: (*job).attachProxy},
	{id: "8", do: (*job).registerTenant},
	{id: "9", do: (*job).postgrest},
	{id: "10f", do: (*job).fleetClaim},
	{id: "11", do: (*job).publish},
	{id: "12a", do: (*job).switchCP},
	{id: "12b", do: (*job).waitCP},
	{id: "12", do: (*job).activate},
}

// createLayout2 are the create steps of a layout-2 project only: at any other
// layout they are skipped, not recorded and their failpoints never fire.
var createLayout2 = map[string]bool{"5a": true, "5b": true, "5c": true, "5d": true, "12a": true, "12b": true}

// Secret names and how each is made. A secret is written once: a present
// row is never generated again.
var secretMakers = []struct {
	name string
	make func() ([]byte, error)
}{
	{"pg.supabase_admin.password", password},
	{"pg.postgres.password", password},
	{"pg.authenticator.password", password},
	{dashcfg.SecretROPassword, password},
	{"jwt.anon.private", rsaKey},
	{"jwt.service_role.private", rsaKey},
	{"jwt.secret", func() ([]byte, error) { return random(32) }},
	{"pgsodium.root_key", func() ([]byte, error) {
		b, err := random(32)
		return []byte(hex.EncodeToString(b)), err
	}},
}

// scramRoles are the roles the platform logs in as or sets a password for.
// The pooler's manager is among them on every node: its salt is derived,
// never stored, and only a node with a pooler label gives it a password.
var scramRoles = []string{"supabase_admin", "postgres", "authenticator", dashcfg.LoginRO, poolcfg.ManagerRole, svccfg.RealtimeLogin}

// makers are the secrets step 2 writes: on a node with a pooler label also
// the manager's password — one random password a project, which opens
// nothing but that project's own cluster.
func (r *Runner) makers() []struct {
	name string
	make func() ([]byte, error)
} {
	if !r.pooler() {
		return secretMakers
	}
	return append(slices.Clone(secretMakers), struct {
		name string
		make func() ([]byte, error)
	}{poolcfg.SecretManagerPassword, password})
}

// pooler reports whether the node has a pooler label.
func (r *Runner) pooler() bool { return r.cfg.PoolerLabel != "" }

func random(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

// password is 32 random bytes, base64url: printable ASCII, as SCRAM needs.
func password() ([]byte, error) {
	b, err := random(32)
	return []byte(base64.RawURLEncoding.EncodeToString(b)), err
}

// rsaKey is an RSA-2048 key, PKCS#8 DER.
func rsaKey() ([]byte, error) {
	k, _, err := jwtx.GenerateKey()
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKCS8PrivateKey(k)
}

// dek returns the project's data key, wrapping and storing a new one when
// none exists (a row already present, live or destroyed, is kept).
func (r *Runner) dek(ctx context.Context, ref string, create bool) ([]byte, error) {
	n, w, err := r.st.GetDEK(ctx, ref)
	if errors.Is(err, store.ErrNotFound) && create {
		dek, err := random(32)
		if err != nil {
			return nil, err
		}
		n, w, err := secrets.WrapDEK(r.kek, ref, dek)
		clear(dek)
		if err != nil {
			return nil, err
		}
		if err := r.st.PutDEK(ctx, ref, kekID, n, w); err != nil {
			return nil, err
		}
		return r.dek(ctx, ref, false) // whichever row won is the key
	}
	if err != nil {
		return nil, err
	}
	return secrets.UnwrapDEK(r.kek, ref, n, w)
}

func (r *Runner) secret(ctx context.Context, dek []byte, ref, name string) ([]byte, error) {
	n, ct, err := r.st.GetSecret(ctx, ref, name)
	if err != nil {
		return nil, fmt.Errorf("secret %s: %w", name, err)
	}
	return secrets.Open(dek, ref, name, n, ct)
}

func (r *Runner) putSecret(ctx context.Context, dek []byte, ref, name string, plain []byte) error {
	n, ct, err := secrets.Seal(dek, ref, name, plain)
	if err != nil {
		return err
	}
	return r.st.PutSecret(ctx, ref, name, n, ct)
}

func privateKey(der []byte) (*rsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("stored private key does not parse")
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("stored private key is not RSA")
	}
	return rk, nil
}

// keyFromRow is a project_key row as a verification key.
func keyFromRow(row store.KeyRow) (jwtx.Key, error) {
	var j struct{ N, E string }
	if err := json.Unmarshal(row.JWK, &j); err != nil {
		return jwtx.Key{}, err
	}
	return jwtx.KeyFromJWK(row.KID, jwtx.Class(row.Class), j.N, j.E)
}

// keyRow is a verification key as a project_key row (its public JWK).
func keyRow(ref string, k jwtx.Key) (store.KeyRow, error) { return store.KeyRowOf(ref, k) }

// spec is the project's state as the agent applies it at generation gen with
// configuration cfg: placement from the row, secrets unwrapped (the read-only
// password whenever its secret exists), the SCRAM salts of the platform's
// roles, and the keys stored so far.
func (r *Runner) spec(ctx context.Context, p store.Project, epoch, gen int64, cfg store.ProjectConfig) (agent.Spec, error) {
	s, err := bareSpec(r.cfg, p, epoch, gen, cfg)
	if err != nil {
		return s, err
	}
	set, err := r.st.GetSettings(ctx, p.Ref)
	if err != nil {
		return s, fmt.Errorf("project %s: its stored settings cannot be read: %w", p.Ref, err)
	}
	applySettings(&s, set)
	dek, err := r.dek(ctx, p.Ref, false)
	if err != nil {
		return s, err
	}
	defer clear(dek)
	get := func(name string) (string, error) {
		b, err := r.secret(ctx, dek, p.Ref, name)
		return string(b), err
	}
	sec := bootstrap.Secrets{ScramSalts: map[string][]byte{}}
	for _, v := range []struct {
		dst  *string
		name string
	}{
		{&sec.SupabaseAdminPassword, "pg.supabase_admin.password"},
		{&sec.PostgresPassword, "pg.postgres.password"},
		{&sec.AuthenticatorPassword, "pg.authenticator.password"},
		{&sec.PgsodiumRootKey, "pgsodium.root_key"},
	} {
		if *v.dst, err = get(v.name); err != nil {
			return s, err
		}
	}
	// The read-only login's password, when the project has it (a project made
	// before it has none until a restart's R6).
	if sec.ReadOnlyPassword, err = get(dashcfg.SecretROPassword); errors.Is(err, store.ErrNotFound) {
		err = nil
	} else if err != nil {
		return s, err
	}
	// The manager's password, when the project has it (one placed before the
	// node had a pooler label has none until a restart's R7).
	if sec.PoolerPassword, err = get(poolcfg.SecretManagerPassword); errors.Is(err, store.ErrNotFound) {
		err = nil
	} else if err != nil {
		return s, err
	}
	for _, role := range scramRoles {
		if sec.ScramSalts[role], err = pgsock.ScramSalt(dek, p.Ref, role); err != nil {
			return s, err
		}
	}
	s.Secrets = sec
	if err := r.opsSpec(ctx, p, cfg, set, &s); err != nil {
		return s, err
	}
	if cfg.Layout == 2 {
		if s.Stanza, s.StanzaPass, err = r.stanza(ctx, dek, p.Ref); err != nil {
			return s, err
		}
	}
	if s.SvcSpec, err = r.storedSvcSpec(ctx, dek, p.Ref); err != nil {
		return s, err
	}
	// Realtime's login is re-keyed only while the settings have Realtime on.
	if s.Realtime != nil {
		s.Secrets.RealtimePassword = s.Realtime.LoginPassword
	}
	rows, err := r.st.ListKeys(ctx, p.Ref)
	if err != nil {
		return s, err
	}
	for _, row := range rows {
		k, err := keyFromRow(row)
		if err != nil {
			return s, fmt.Errorf("stored key %s: %w", row.KID, err)
		}
		s.Keys = append(s.Keys, k)
	}
	return s, nil
}

// bareSpec is the spec without secrets or keys: enough to stop, remove and
// purge, which must work after the keys are destroyed.
func bareSpec(nc nodecfg.Config, p store.Project, epoch, gen int64, cfg store.ProjectConfig) (agent.Spec, error) {
	if p.UID == nil {
		return agent.Spec{}, fmt.Errorf("project %s is not placed", p.Ref)
	}
	s := agent.Spec{Ref: p.Ref, Epoch: epoch, Generation: gen, UID: *p.UID, GID: *p.UID,
		DiskQuotaMB: cfg.DiskQuotaMB, MemMB: cfg.MemMB, Pids: clusterPids, GUC: cfg.GUC, UserRoles: p.UserRoles,
		Layout: cfg.Layout, RepoQuotaMB: nodecfg.RepoQuotaMB(nc, cfg.DiskQuotaMB)}
	s.IO = ioLimits(cfg)
	s.Image, s.ImageVersion, s.Outbound = cfg.Image, cfg.ImageVersion, cfg.Outbound
	if p.SubnetIndex != nil {
		s.SubnetIndex = *p.SubnetIndex
	}
	return s, nil
}

// SpecFor is a project's desired state from the store (generation =
// project.generation, the current control-plane epoch), secrets unwrapped.
// Boot and `project check` use it.
func (r *Runner) SpecFor(ctx context.Context, ref string) (agent.Spec, error) {
	p, err := r.st.GetProject(ctx, ref)
	if err != nil {
		return agent.Spec{}, err
	}
	epoch, err := r.st.Epoch(ctx)
	if err != nil {
		return agent.Spec{}, err
	}
	return r.spec(ctx, p, epoch, p.Generation, p.Config)
}

// DrainSpec is the spec ref's route is written draining from, at any time
// and outside any operation: SpecFor, and when that cannot be built (the keys
// gone, a secret that does not open) the spec without secrets, which a
// draining route does not need.
func (r *Runner) DrainSpec(ctx context.Context, ref string) (agent.Spec, error) {
	s, err := r.SpecFor(ctx, ref)
	if err == nil {
		return s, nil
	}
	p, perr := r.st.GetProject(ctx, ref)
	if perr != nil {
		return agent.Spec{}, errors.Join(err, perr)
	}
	epoch, perr := r.st.Epoch(ctx)
	if perr != nil {
		return agent.Spec{}, errors.Join(err, perr)
	}
	if s, perr = bareSpec(r.cfg, p, epoch, p.Generation, p.Config); perr != nil {
		return agent.Spec{}, errors.Join(err, perr)
	}
	return s, nil
}

// current is the spec of the operation's project at its desired generation.
func (x *job) current(ctx context.Context) (agent.Spec, error) {
	p, err := x.r.st.GetProject(ctx, x.op.Ref)
	if err != nil {
		return agent.Spec{}, err
	}
	return x.r.spec(ctx, p, x.op.Epoch, p.Generation, p.Config)
}

// 2: the data key, the passwords (the read-only login's among them, and the
// pooler manager's on a node with a pooler label), the two platform key
// pairs, jwt.secret and the pgsodium root key.
func (x *job) createSecrets(ctx context.Context) error {
	dek, err := x.r.dek(ctx, x.op.Ref, true)
	if err != nil {
		return err
	}
	defer clear(dek)
	for _, m := range x.r.makers() {
		_, _, err := x.r.st.GetSecret(ctx, x.op.Ref, m.name)
		if err == nil {
			continue
		}
		if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		plain, err := m.make()
		if err != nil {
			return err
		}
		err = x.r.putSecret(ctx, dek, x.op.Ref, m.name, plain)
		clear(plain)
		if err != nil {
			return err
		}
	}
	return x.backupSecrets(ctx, dek)
}

// 3: placement (a resumed step gets the stored placement back), the project
// directory and the project network.
func (x *job) place(ctx context.Context) error {
	if _, err := x.r.st.Place(ctx, x.op.Ref); err != nil {
		return err
	}
	s, err := x.current(ctx)
	if err != nil {
		return err
	}
	if err := x.r.ag.EnsureDir(ctx, s); err != nil {
		return err
	}
	if s.Layout == 2 {
		if err := x.r.ag.EnsureRepoDir(ctx, s); err != nil {
			return err
		}
		if err := x.r.st.EnsureBackupState(ctx, x.op.Ref); err != nil {
			return err
		}
	}
	return x.r.ag.EnsureNetwork(ctx, s)
}

// 4a and 4: the two-phase first boot. EnsureCluster advances one phase per
// call: the call at 4a performs the first boot, the call at 4 the first
// networked start (or adopts it, when a resumed 4a already made it). These
// are the only specs with FirstBoot set — the one permission to initialise,
// and so empty, a data directory — and only while this create still has the
// project provisioning.
func (x *job) clusterFirstBoot(ctx context.Context) error {
	p, err := x.r.st.GetProject(ctx, x.op.Ref)
	if err != nil {
		return err
	}
	s, err := x.r.spec(ctx, p, x.op.Epoch, p.Generation, p.Config)
	if err != nil {
		return err
	}
	s.FirstBoot = x.op.Kind == "create" && p.State == "provisioning"
	return x.r.ag.EnsureCluster(ctx, s)
}

// 6: the two platform keys and every issuer key. An issuer kid equal to a
// platform kid is refused before any key is written.
func (x *job) putKeys(ctx context.Context) error {
	var params struct {
		IssuerJWKS json.RawMessage `json:"issuer_jwks"`
	}
	if err := json.Unmarshal(x.op.Params, &params); err != nil {
		return final("bad_request", errors.New("create parameters do not parse"))
	}
	issuers, err := jwtx.ParseJWKS(params.IssuerJWKS, "issuer")
	if err != nil {
		return final("bad_request", fmt.Errorf("issuer key set: %w", err))
	}
	dek, err := x.r.dek(ctx, x.op.Ref, false)
	if err != nil {
		return err
	}
	defer clear(dek)
	var keys []jwtx.Key
	for _, class := range []jwtx.Class{"anon", "service_role"} {
		der, err := x.r.secret(ctx, dek, x.op.Ref, "jwt."+string(class)+".private")
		if err != nil {
			return err
		}
		priv, err := privateKey(der)
		clear(der)
		if err != nil {
			return err
		}
		keys = append(keys, jwtx.Key{KID: jwtx.KID(&priv.PublicKey), Class: class, Pub: &priv.PublicKey})
	}
	for _, k := range issuers {
		if k.KID == keys[0].KID || k.KID == keys[1].KID {
			return final("bad_request", errors.New("issuer kid collides with a platform kid"))
		}
	}
	for _, k := range append(keys, issuers...) {
		row, err := keyRow(x.op.Ref, k)
		if err != nil {
			return err
		}
		if err := x.r.st.PutKey(ctx, row); err != nil {
			return err
		}
	}
	return nil
}

// 7: the anon and service_role tokens, signed with the stored keys (their
// kid is the stored key's thumbprint), valid for ten years.
func (x *job) mintTokens(ctx context.Context) error {
	dek, err := x.r.dek(ctx, x.op.Ref, false)
	if err != nil {
		return err
	}
	defer clear(dek)
	for _, class := range []string{"anon", "service_role"} {
		name := "token." + class
		if _, _, err := x.r.st.GetSecret(ctx, x.op.Ref, name); err == nil {
			continue
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		der, err := x.r.secret(ctx, dek, x.op.Ref, "jwt."+class+".private")
		if err != nil {
			return err
		}
		priv, err := privateKey(der)
		clear(der)
		if err != nil {
			return err
		}
		iat := time.Now()
		tok, err := jwtx.Sign(priv, jwtx.KID(&priv.PublicKey), map[string]any{"role": class, "iss": "supapace",
			"ref": x.op.Ref, "iat": iat.Unix(), "exp": iat.AddDate(10, 0, 0).Unix()})
		if err != nil {
			return err
		}
		if err := x.r.putSecret(ctx, dek, x.op.Ref, name, []byte(tok)); err != nil {
			return err
		}
	}
	return nil
}

// 7a: the node's wire proxy attached to the project network, then the
// project's slice added to the proxy's table. The agent knows whether the node
// has a proxy; RemoveNetwork (delete D4, abort C6) undoes both.
func (x *job) attachProxy(ctx context.Context) error {
	s, err := x.current(ctx)
	if err != nil {
		return err
	}
	return x.r.ag.AttachProxy(ctx, s)
}

// 9: PostgREST (its files rendered and its start gate passed by the agent).
func (x *job) postgrest(ctx context.Context) error {
	s, err := x.current(ctx)
	if err != nil {
		return err
	}
	return x.r.ag.EnsurePostgREST(ctx, s)
}

// 11: the active route, the gateway at that route file, and the end-to-end
// probe with the anon token (PostgREST's readiness check).
func (x *job) publish(ctx context.Context) error {
	s, err := x.current(ctx)
	if err != nil {
		return err
	}
	return x.expose(ctx, s)
}

func (x *job) expose(ctx context.Context, s agent.Spec) error {
	rt := x.r.ag.RouteFor(s, "active")
	gen, err := x.r.ag.SetRoute(ctx, x.op.Ref, &rt)
	if err != nil {
		return err
	}
	if err := x.r.waitGateway(ctx, gen); err != nil {
		return err
	}
	if s.Stopped {
		return nil // RouteFor wrote it stopped: there is nothing to probe
	}
	dek, err := x.r.dek(ctx, x.op.Ref, false)
	if err != nil {
		return err
	}
	tok, err := x.r.secret(ctx, dek, x.op.Ref, "token.anon")
	clear(dek)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(x.r.probeWindow)
	for {
		err := x.r.ag.ProbeREST(ctx, x.op.Ref, string(tok))
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			x.drainRoute(ctx, s)
			return err
		}
		if err := sleep(ctx, x.r.probeEvery); err != nil {
			x.drainRoute(ctx, s)
			return err
		}
	}
}

// drainRoute sets the route back to draining after a failed probe: a route
// is never left active for a project that is not. The step's context may
// have expired, so it has its own short bound.
func (x *job) drainRoute(ctx context.Context, s agent.Spec) {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	rt := x.r.ag.RouteFor(s, "draining")
	if _, err := x.r.ag.SetRoute(dctx, x.op.Ref, &rt); err != nil {
		x.r.log.Error("draining the route after a failed probe", "op", x.op.ID, "ref", x.op.Ref, "err", x.r.text(err))
	}
}

// waitGateway waits, within ctx, until the gateway serves route file
// generation gen or later.
func (r *Runner) waitGateway(ctx context.Context, gen int64) error {
	for {
		got, err := r.ag.GatewayGeneration(ctx)
		if err == nil && got >= gen {
			return nil
		}
		if ctx.Err() != nil {
			if err == nil {
				err = fmt.Errorf("gateway at route generation %d, want %d: %w", got, gen, ctx.Err())
			}
			return err
		}
		if err := sleep(ctx, r.probeEvery); err != nil {
			return err
		}
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// 12: active, only now that the probe has passed end to end, and the
// operation done, in one transaction that an abort which won refuses.
func (x *job) activate(ctx context.Context) error {
	beforeFinishCreate()
	if err := x.record(ctx); err != nil {
		return err
	}
	// Under the step's deadline: the write is one transaction, so a cut
	// either left it committed or the step repeats.
	if err := x.r.st.FinishCreate(ctx, x.op.ID); err != nil {
		return err
	}
	return errFinished
}

// strictJSON decodes exactly one JSON value with no unknown members.
func strictJSON(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if d.More() {
		return errors.New("trailing data")
	}
	return nil
}

// beforeFinishCreate runs just before step 12 checks its lock and writes;
// a test seam (no-op otherwise), used to land
// an abort in that window.
var beforeFinishCreate = func() {}

// stanzaPassName is the secret that holds a project's stanza passphrase.
const stanzaPassName = "backup.cipher_pass"

// stanza is a project's stanza name and passphrase, each empty while it
// does not exist yet (before create steps 2 and 3, or a switch's S1).
func (r *Runner) stanza(ctx context.Context, dek []byte, ref string) (name, pass string, err error) {
	bs, err := r.st.GetBackupState(ctx, ref)
	switch {
	case err == nil:
		name = ref + "-" + bs.Incarnation
	case !errors.Is(err, store.ErrNotFound):
		return "", "", err
	}
	b, err := r.secret(ctx, dek, ref, stanzaPassName)
	if errors.Is(err, store.ErrNotFound) {
		return name, "", nil
	}
	return name, string(b), err
}

// The rest of step 2 at layout 2: the stanza passphrase, written once.
func (x *job) backupSecrets(ctx context.Context, dek []byte) error {
	if x.layout != 2 {
		return nil
	}
	if _, _, err := x.r.st.GetSecret(ctx, x.op.Ref, stanzaPassName); errors.Is(err, store.ErrNotFound) {
		plain, err := password()
		if err != nil {
			return err
		}
		err = x.r.putSecret(ctx, dek, x.op.Ref, stanzaPassName, plain)
		clear(plain)
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return nil
}

// 5a: the stanza, unless it exists.
func (x *job) stanzaCreate(ctx context.Context) error {
	bs, err := x.r.st.GetBackupState(ctx, x.op.Ref)
	if err != nil || bs.StanzaCreated {
		return err
	}
	_, err = x.awaitJob(ctx, "stanza-create")
	return err
}

// 12a: the control plane's WAL switched past its position now — past every
// write of the create so far, not only those before step 2 —, the segment
// that holds that position recorded (cp_segment), and a push of it asked for.
// The position of step 2 would do only while nobody else switched the
// segment in between: 12b would then be met by a segment that holds the
// create's first writes alone. The step writes before it reads (cp_switch,
// in the control plane's own database): right after somebody else switched,
// the segment of the position would hold nothing, and the server makes no
// switch in a segment that holds nothing.
func (x *job) switchCP(ctx context.Context) error {
	jobs, err := x.jobRunner()
	if err != nil {
		return err
	}
	if param(x.op.Params, "cp_segment") == "" {
		if err := x.r.patchParams(ctx, &x.op, "cp_switch", time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
			return err
		}
		lsn, err := x.r.st.WALPosition(ctx)
		if err != nil {
			return err
		}
		seg, err := x.r.st.SwitchWAL(ctx, lsn)
		if err != nil {
			return err
		}
		if err := x.r.patchParams(ctx, &x.op, "cp_segment", seg); err != nil {
			return err
		}
	}
	_, err = jobs.PushNow(ctx, "cp", 0)
	return err
}

// 12b: with the off-site store declared, the create waits — no job, no
// worker held — until the control plane's segment of 12a is replicated, so
// that a recovery from the store knows the project; at most cpWait from the
// step's first entry (wait_started).
func (x *job) waitCP(ctx context.Context) error {
	jobs, err := x.jobRunner()
	if err != nil {
		return err
	}
	if jobs.Offsite() != "declared" {
		return nil
	}
	seg := param(x.op.Params, "cp_segment")
	ok, err := x.r.st.SegmentReplicated(ctx, "cp", seg)
	if err != nil || ok {
		return err
	}
	first := false
	started, err := time.Parse(time.RFC3339Nano, param(x.op.Params, "wait_started"))
	if err != nil {
		first, started = true, time.Now()
		if err := x.r.patchParams(ctx, &x.op, "wait_started", started.UTC().Format(time.RFC3339Nano)); err != nil {
			return err
		}
	}
	if time.Since(started) > x.r.cpWait {
		return &failure{code: "cp_not_replicated", err: fmt.Errorf("the control plane's segment %s was not replicated within %s", seg, x.r.cpWait)}
	}
	return &later{d: x.r.waitEvery, first: first}
}

// param is a string member of operation parameters, "" when absent.
func param(params json.RawMessage, key string) string {
	var s string
	json.Unmarshal(paramRaw(params, key), &s)
	return s
}

// opsSpec fills what applySettings leaves out: the stored allow list and the
// proxy allowance by the restart rule. An allow-list entry that is no network
// is an error naming the project — never an empty list, which the agent would
// send as the open one.
func (r *Runner) opsSpec(ctx context.Context, p store.Project, cfg store.ProjectConfig, set store.ProjectSettings, s *agent.Spec) error {
	if q := set.Pooler; q != nil {
		for _, e := range q.AllowList {
			pf, err := netip.ParsePrefix(e)
			if err != nil || !pf.Addr().Is4() || pf != pf.Masked() {
				return fmt.Errorf("project %s: its stored allow list holds %.64q, which is no IPv4 network", p.Ref, e)
			}
			s.AllowList = append(s.AllowList, pf)
		}
	}
	var err error
	s.PoolerAllowance, err = r.allowance(ctx, p, cfg)
	return err
}

// allowance is the project's pooler allowance for a specification at cfg.
func (r *Runner) allowance(ctx context.Context, p store.Project, cfg store.ProjectConfig) (int, error) {
	if p.State != "restarting" {
		return allowanceOf(cfg)
	}
	return PoolerAllowance(ctx, r.st, p)
}

// PoolerAllowance is project p's pooler allowance in the wire proxy, from the
// store alone (no secret is opened): that of its configuration, but while it
// is restarting the lesser of its newest restart's two configurations — so the
// table shrinks before the cluster does and grows after it, whoever renders
// it. A restart's parameters that do not parse are an error.
func PoolerAllowance(ctx context.Context, st interface {
	ListOperations(context.Context, string) ([]store.Operation, error)
}, p store.Project) (int, error) {
	if p.State != "restarting" {
		return allowanceOf(p.Config)
	}
	ops, err := st.ListOperations(ctx, p.Ref)
	if err != nil {
		return 0, err
	}
	for _, op := range ops {
		if op.Kind != "restart" {
			continue
		}
		var rp restartParams
		if err := json.Unmarshal(op.Params, &rp); err != nil {
			return 0, fmt.Errorf("project %s: restart %d's parameters do not parse", p.Ref, op.ID)
		}
		a, err := allowanceOf(rp.Prev)
		if err != nil {
			return 0, err
		}
		b, err := allowanceOf(rp.Next)
		return min(a, b), err
	}
	return allowanceOf(p.Config)
}

// allowanceOf is a configuration's pooler allowance: its share of the proxy
// less the cancels.
func allowanceOf(cfg store.ProjectConfig) (int, error) {
	share, err := store.ProjectShare(cfg)
	return share - poolcfg.CancelsPerProject, err
}

// 8: the pooler tenant registered — after 7a gave the slice its pooler
// allowance, before PostgREST. On a node without a pooler label the agent
// does nothing.
func (x *job) registerTenant(ctx context.Context) error {
	s, err := x.current(ctx)
	if err != nil {
		return err
	}
	return x.r.ag.RegisterPoolerTenant(ctx, s)
}

// ioLimits is a configuration's device limits: the default when it has none.
func ioLimits(s store.ProjectConfig) agent.IOLimits {
	l := store.DefaultIO
	if s.IO != nil {
		l = *s.IO
	}
	return agent.IOLimits{ReadBPS: l.ReadBPS, WriteBPS: l.WriteBPS, ReadIOPS: l.ReadIOPS, WriteIOPS: l.WriteIOPS}
}
