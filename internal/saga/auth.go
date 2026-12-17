package saga

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// A project's Auth server. Its enable and disable are the service operation
// (service.go); a change of its settings is that operation's enable again,
// which renders the settings in force on the node and stores them last. This
// file holds what Auth has beyond the other services: its key and secrets,
// the settings in force (the mailer rule, the node's default mailer), the
// write of its settings, and its re-application outside an operation.
//
// What is sealed, and where: with the project's data key, in the store's
// secret rows — the server's RSA signing key (svccfg.AuthKeySecret, PKCS #8
// DER; its public half is the project's key row of class auth), the password
// of its database login (svccfg.AuthLoginSecret), the value it requires as a
// symmetric secret (store.AuthJWTSecret) and each secret setting
// (authcfg.SecretName); with the node key, in the node's mailer row, the
// node mailer's password. None is ever in an operation's parameters, the
// settings document, a log line or an error.

// AuthAgent is the node agent's part of a project's Auth server, asserted at
// use: an agent without it runs no Auth (agent.ErrNotBuilt). EnableAuth is
// idempotent — it is also how changed settings and changed verification keys
// reach the server — and renders spec.Auth as given; DisableAuth removes the
// server, its files and its login's password, and keeps the auth schema.
// RemoveAuth removes the server and its files alone and asks nothing of the
// project's database: delete, purge and stop call it, so that they go on
// over a cluster that is broken, hostile or gone. DisableAuth, whose
// database call can fail, is for the service's disable and a restore.
type AuthAgent interface {
	EnableAuth(context.Context, agent.Spec) error
	DisableAuth(context.Context, agent.Spec) error
	RemoveAuth(ctx context.Context, ref string) error
}

// AuthJWTSecretKey is the member of agent.AuthSpec.Secrets that carries the
// value the server requires as its symmetric secret (authcfg.Platform's
// JWTSecret). It is no key of the settings table, so rendering the settings
// never writes it.
const AuthJWTSecretKey = "JWT_SECRET"

// ErrAuthOff: the project's Auth is not enabled.
var ErrAuthOff = fmt.Errorf("%w: Auth is not enabled for this project", store.ErrConflict)

// Outcomes of ReapplyAuth.
const (
	AuthReapplied  = "done"
	AuthUnchanged  = "unchanged"
	AuthNotEnabled = "skipped: not enabled"
	AuthStopped    = "skipped: the project is stopped"
	AuthOwed       = "owed"
)

func (r *Runner) authAgent() (AuthAgent, error) {
	aa, ok := r.ag.(AuthAgent)
	if !ok {
		return nil, fmt.Errorf("this node's agent runs no Auth server: %w", agent.ErrNotBuilt)
	}
	return aa, nil
}

// authKey (service V3) makes the server's signing key once and stores its
// public half as the project's key row of class auth, the key id its
// thumbprint. The row is derived from the stored key every time, so a step
// stopped between the two writes ends with the pair.
func (x *job) authKey(ctx context.Context, dek []byte) error {
	ref := x.op.Ref
	if _, _, err := x.r.st.GetSecret(ctx, ref, svccfg.AuthKeySecret); errors.Is(err, store.ErrNotFound) {
		der, err := rsaKey()
		if err != nil {
			return err
		}
		err = x.r.putSecret(ctx, dek, ref, svccfg.AuthKeySecret, der)
		clear(der)
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	der, err := x.r.secret(ctx, dek, ref, svccfg.AuthKeySecret)
	if err != nil {
		return err
	}
	priv, err := privateKey(der)
	clear(der)
	if err != nil {
		return err
	}
	row, err := keyRow(ref, jwtx.Key{KID: jwtx.KID(&priv.PublicKey), Class: jwtx.ClassAuth, Pub: &priv.PublicKey})
	if err != nil {
		return err
	}
	return x.r.st.PutKey(ctx, row)
}

// syncKeys brings the project's stored keys to the REST service's key set
// (and Realtime's copy) after Auth's key row was made or removed, so that a
// token of the server is accepted, or refused, there when the operation
// ends. An agent without the call leaves it to the daemon's round.
func (x *job) syncKeys(ctx context.Context) error {
	ks, ok := x.r.ag.(interface {
		SyncKeySet(context.Context, string) (agent.KeySetOutcome, error)
	})
	if !ok {
		return nil
	}
	_, err := ks.SyncKeySet(ctx, x.op.Ref)
	return err
}

// authInputs is what a project's Auth settings come to on this node, with
// no secret: the mailer that sends, the settings in force, the node's
// mailer when it is the one that sends, and the stamp of all of it.
type authInputs struct {
	mailer string
	cfg    authcfg.Config // authcfg.Effective: the mailer rule applied, the node's values not put in
	node   store.NodeSMTP // set when mailer is "node"
	stamp  string
}

// authInputsOf reads them for the settings a of ref. The stamp is a digest
// of every input of the server's files that can change outside an operation
// of the project: the settings in force, the node mailer's values and the
// time it was last set (which stands for its password), and the ids of the
// keys the server verifies with.
func authInputsOf(ctx context.Context, st *store.Store, ref string, a *store.AuthSettings) (authInputs, error) {
	var in authInputs
	node, err := st.GetNodeSMTP(ctx)
	has := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return in, err
	}
	in.mailer, in.cfg = authcfg.Mailer(a.Config, has), authcfg.Effective(a.Config, has)
	stamped := struct {
		Config authcfg.Config
		Node   authcfg.Config `json:",omitempty"`
		At     int64          `json:",omitempty"`
		Kids   []string
	}{Config: in.cfg}
	if in.mailer == "node" {
		in.node = node
		stamped.Node, stamped.At = node.Config(), node.UpdatedAt.UnixNano()
	}
	rows, err := st.ListKeys(ctx, ref)
	if err != nil {
		return in, err
	}
	for _, row := range rows {
		if row.Class != "issuer" {
			stamped.Kids = append(stamped.Kids, row.Class+":"+row.KID)
		}
	}
	slices.Sort(stamped.Kids)
	b, err := json.Marshal(stamped)
	if err != nil {
		return in, err
	}
	sum := sha256.Sum256(b)
	in.stamp = hex.EncodeToString(sum[:])
	return in, nil
}

// authSpec is the Auth part of ref's spec for the settings a: Config is the
// settings in force with, when the node's mailer sends, its host, port, user
// and sender in place; with dek, Secrets holds the project's secret settings,
// the mailer's password of whichever mailer sends and of no other (a
// project's stored SMTP password is never sent to the node's mailer host,
// nor the node's to a project's), and the server's own secret; SigningKey
// and LoginPassword are empty until the enable's V3 made them.
func (r *Runner) authSpec(ctx context.Context, dek []byte, ref string, a *store.AuthSettings) (*agent.AuthSpec, error) {
	in, err := authInputsOf(ctx, r.st, ref, a)
	if err != nil {
		return nil, err
	}
	out := &agent.AuthSpec{Config: maps.Clone(in.cfg)}
	if in.mailer == "node" {
		maps.Copy(out.Config, in.node.Config())
	}
	if dek == nil {
		return out, nil
	}
	get := func(name string) (string, error) {
		b, err := r.secret(ctx, dek, ref, name)
		if errors.Is(err, store.ErrNotFound) {
			return "", nil
		}
		return string(b), err
	}
	out.Secrets = map[string]string{}
	for _, key := range a.Secrets {
		if key == "SMTP_PASS" && in.mailer != "project" {
			continue
		}
		// A secret the stored settings still name may be gone already: a write
		// that clears it, and a disable, remove the row before the settings
		// follow at the operation's last step.
		v, err := get(authcfg.SecretName(key))
		if err != nil {
			return nil, err
		}
		if v != "" {
			out.Secrets[key] = v
		}
	}
	if in.mailer == "node" {
		b, err := secrets.OpenNode(r.kek, store.NodeSMTPSealName, in.node.Password)
		if err != nil {
			return nil, errors.New("the node mailer's password does not open with this node's key")
		}
		out.Secrets["SMTP_PASS"] = string(b)
	}
	if out.Secrets[AuthJWTSecretKey], err = get(store.AuthJWTSecret); err != nil {
		return nil, err
	}
	if out.LoginPassword, err = get(svccfg.AuthLoginSecret); err != nil {
		return nil, err
	}
	der, err := r.secret(ctx, dek, ref, svccfg.AuthKeySecret)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return nil, err
	default:
		out.SigningKey = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		clear(der)
	}
	return out, nil
}

// AuthView is a project's Auth settings as a read answers them: every
// non-secret setting in force (the mailer rule applied; never the node
// mailer's own values), the secret settings that hold a value, the mailer
// that sends ("project", "node" or "none"), and whether the node side runs
// with exactly these (false from a change — of the settings, of the node's
// mailer, of a verification key — until it is applied).
type AuthView struct {
	authcfg.Masked
	Mailer  string
	Applied bool
}

// AuthViewOf reads it from the store; ErrAuthOff for a project without Auth.
func AuthViewOf(ctx context.Context, st *store.Store, ref string) (AuthView, error) {
	set, err := st.GetSettings(ctx, ref)
	if err != nil {
		return AuthView{}, err
	}
	if set.Services.Auth == nil {
		return AuthView{}, ErrAuthOff
	}
	return authView(ctx, st, ref, set.Services.Auth)
}

// AuthViewWritten is AuthViewOf for a reader that also writes the settings
// and answers before its write is applied (the dashboard): while the
// operation of a settings write is open, it answers the settings that
// operation brings into force — the stored ones follow at its last step, so
// AuthViewOf would answer the settings as they were before the write.
// An operation that failed or is being undone is not open: the stored
// settings are answered again. The operations are read first: one that ends
// in between has stored its settings by then.
func AuthViewWritten(ctx context.Context, st *store.Store, ref string) (AuthView, error) {
	ops, err := st.ListOperations(ctx, ref)
	if err != nil {
		return AuthView{}, err
	}
	set, err := st.GetSettings(ctx, ref)
	if err != nil {
		return AuthView{}, err
	}
	a := set.Services.Auth
	if a == nil {
		return AuthView{}, ErrAuthOff
	}
	for _, o := range ops {
		if o.Kind != "service" || !slices.Contains([]string{"pending", "running", "waiting_job"}, o.State) {
			continue
		}
		var p store.ServiceParams
		if json.Unmarshal(o.Params, &p) == nil && p.Service == "auth" && p.Enable && p.Target.Services.Auth != nil {
			a = p.Target.Services.Auth
		}
		break // a project has one open operation
	}
	return authView(ctx, st, ref, a)
}

func authView(ctx context.Context, st *store.Store, ref string, a *store.AuthSettings) (AuthView, error) {
	in, err := authInputsOf(ctx, st, ref, a)
	if err != nil {
		return AuthView{}, err
	}
	applied, err := st.AuthApplied(ctx, ref)
	if err != nil {
		return AuthView{}, err
	}
	return AuthView{Masked: authcfg.Mask(in.cfg, a.Secrets), Mailer: in.mailer, Applied: applied == in.stamp}, nil
}

// AuthWrite is one write of a project's Auth settings.
type AuthWrite struct {
	// Set are settings by key. A secret setting with an empty value keeps
	// the stored one.
	Set map[string]string
	// Clear are secret settings whose stored value is removed.
	Clear []string
	// Enable: a project with Auth off is enabled with these settings;
	// without it such a write is ErrAuthOff.
	Enable bool
	// Issuer and Subject name the dashboard member who asks, when one does
	// (store.AuthSubmit).
	Issuer, Subject string
}

// SetAuth merges w onto ref's stored Auth settings, holds the result to the
// settings table (authcfg.Validate, then authcfg.Check on what will be in
// force: the first refusal is a *authcfg.KeyError naming the key, never a
// value), seals each secret given with the project's data key and hands all
// of it to the store, which stores the sealed secrets and queues the service
// operation in one commit (store.SubmitAuth, whose refusals are returned as
// they are). Nothing is written when anything is refused.
func SetAuth(ctx context.Context, st *store.Store, kek secrets.KEK, ref string, w AuthWrite) (int64, error) {
	if err := authcfg.Validate(w.Set); err != nil {
		return 0, err
	}
	for _, key := range w.Clear {
		switch v, set := w.Set[key]; {
		case !authcfg.IsSecret(key):
			return 0, &authcfg.KeyError{Key: knownKey(key), Reason: "is not a secret setting, so it cannot be cleared"}
		case set && v != "":
			return 0, &authcfg.KeyError{Key: key, Reason: "is both set and cleared"}
		}
	}
	base, err := st.GetSettings(ctx, ref)
	if err != nil {
		return 0, err
	}
	cur := base.Services.Auth
	if cur == nil {
		if !w.Enable {
			return 0, ErrAuthOff
		}
		cur = &store.AuthSettings{}
	}
	// A stored secret does not follow a new address: a change of SMTP_HOST
	// or of a provider's URL carries its secret again, whoever writes (a
	// member must never receive a secret it cannot read; an operator who
	// forgot it would send the old one to the new place). The stored
	// settings are the ones the store then commits against (SubmitAuth
	// refuses a base that is no longer the stored one, under the row lock).
	held := map[string]bool{}
	for _, key := range cur.Secrets {
		held[key] = !slices.Contains(w.Clear, key) // a cleared one is sent nowhere
	}
	if err := authcfg.Retarget(cur.Config, w.Set, held); err != nil {
		return 0, err
	}
	next := store.AuthSettings{Config: authcfg.Config{}, Secrets: slices.Clone(cur.Secrets)}
	maps.Copy(next.Config, cur.Config)
	sub := store.AuthSubmit{Ref: ref, Base: base, Issuer: w.Issuer, Subject: w.Subject}
	plain := map[string]string{}
	for key, v := range w.Set {
		switch {
		case !authcfg.IsSecret(key):
			next.Config[key] = v
		case v != "":
			plain[key] = v
			if !slices.Contains(next.Secrets, key) {
				next.Secrets = append(next.Secrets, key)
			}
		}
	}
	for _, key := range w.Clear {
		if i := slices.Index(next.Secrets, key); i >= 0 {
			next.Secrets = slices.Delete(next.Secrets, i, i+1)
			sub.Drop = append(sub.Drop, key)
		}
	}
	slices.Sort(next.Secrets)
	if len(next.Config) == 0 {
		next.Config = nil
	}
	if len(next.Secrets) == 0 {
		next.Secrets = nil
	}
	_, err = st.GetNodeSMTP(ctx)
	hasNode := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return 0, err
	}
	clear(held)
	for _, key := range next.Secrets {
		held[key] = true
	}
	if err := authcfg.Check(authcfg.Effective(next.Config, hasNode), held); err != nil {
		return 0, err
	}
	if len(plain) > 0 {
		n, wrapped, err := st.GetDEK(ctx, ref)
		if err != nil {
			return 0, err
		}
		dek, err := secrets.UnwrapDEK(kek, ref, n, wrapped)
		if err != nil {
			return 0, err
		}
		defer clear(dek)
		for _, key := range slices.Sorted(maps.Keys(plain)) {
			name := authcfg.SecretName(key)
			nonce, ct, err := secrets.Seal(dek, ref, name, []byte(plain[key]))
			if err != nil {
				return 0, err
			}
			sub.Put = append(sub.Put, store.SealedSecret{Name: name, Nonce: nonce, Ciphertext: ct})
		}
	}
	sub.Target = base
	sub.Target.Services.Auth = &next
	return st.SubmitAuth(ctx, sub)
}

// knownKey is key when it is a setting's name, else "": an error never
// repeats a name that is not one.
func knownKey(key string) string {
	if _, ok := authcfg.Lookup(key); ok {
		return key
	}
	return ""
}

// SetAuth is the package's SetAuth with the worker's store and key.
func (r *Runner) SetAuth(ctx context.Context, ref string, w AuthWrite) (int64, error) {
	return SetAuth(ctx, r.st, r.kek, ref, w)
}

// applyAuth runs EnableAuth for s and then records the stamp of the settings
// it was made from. The stamp is read before the spec: an input that changes
// in between leaves a stamp older than what runs, and the next round applies
// once more — never the other way round.
func (r *Runner) applyAuth(ctx context.Context, ref string, a *store.AuthSettings, spec func() (agent.Spec, error)) error {
	aa, err := r.authAgent()
	if err != nil {
		return err
	}
	in, err := authInputsOf(ctx, r.st, ref, a)
	if err != nil {
		return err
	}
	s, err := spec()
	if err != nil {
		return err
	}
	if s.Auth == nil {
		return errors.New("the project's specification has no Auth member")
	}
	if err := aa.EnableAuth(ctx, s); err != nil {
		return err
	}
	return r.st.SetAuthApplied(ctx, ref, in.stamp)
}

// ReapplyAuth brings ref's Auth server to the settings in force when they
// are not the ones it was last given: after a service-key rotation (the
// server verifies the service_role key on its admin API), after the node's
// default mailer was set or cleared, after a daemon stopped between a change
// and its application. It runs EnableAuth under the project's lock, taken
// without waiting, only while the project is active and not stopped, has no
// open operation and its newest service operation has not failed (that
// operation's retry or undo owns the server). Owed, with a nil error, when
// the lock, an operation or the project's state is in the way: the daemon's
// round calls again. The answer is derived from the store, so every caller
// sees the same.
func (r *Runner) ReapplyAuth(ctx context.Context, ref string) (string, error) {
	if _, ok := r.ag.(AuthAgent); !ok {
		return AuthNotEnabled, nil
	}
	set, err := r.st.GetSettings(ctx, ref)
	if err != nil {
		return AuthOwed, err
	}
	switch a := set.Services.Auth; {
	case a == nil:
		return AuthNotEnabled, nil
	case set.Stopped:
		return AuthStopped, nil // a start enables it with the settings then in force
	default:
		in, err := authInputsOf(ctx, r.st, ref, a)
		if err != nil {
			return AuthOwed, err
		}
		if applied, err := r.st.AuthApplied(ctx, ref); err != nil || applied == in.stamp {
			return AuthUnchanged, err
		}
	}
	unlock, held, ok, err := r.tryLock(ctx, ref) // a rotation's step waits for a lock held elsewhere (WaitLock)
	if err != nil || !ok {
		return AuthOwed, err
	}
	defer unlock()
	p, err := r.st.GetProject(ctx, ref)
	if err != nil || p.State != "active" {
		return AuthOwed, err
	}
	ops, err := r.st.ListOperations(ctx, ref) // newest first
	if err != nil {
		return AuthOwed, err
	}
	newestService := true
	for _, o := range ops {
		if slices.Contains([]string{"pending", "running", "waiting_job", "aborting"}, o.State) {
			return AuthOwed, nil
		}
		if o.Kind == "service" && newestService {
			if o.State == "failed" {
				return AuthOwed, nil
			}
			newestService = false
		}
	}
	// Read again under the lock: an operation may have ended in between.
	if set, err = r.st.GetSettings(ctx, ref); err != nil {
		return AuthOwed, err
	}
	if set.Services.Auth == nil {
		return AuthNotEnabled, nil
	}
	if set.Stopped {
		return AuthStopped, nil
	}
	err = r.applyAuth(ctx, ref, set.Services.Auth, func() (agent.Spec, error) {
		s, err := r.SpecFor(ctx, ref)
		if err == nil {
			err = held(ctx) // the lock's connection died: an operation may own the project now
		}
		return s, err
	})
	if err != nil {
		return AuthOwed, err
	}
	return AuthReapplied, nil
}

// stopAuth (settings G4 of a stop): a stopped project keeps no Auth server;
// the route says stopped first. Nothing is asked of the cluster, so a stop
// goes on over one that does not answer: the login keeps its password, which
// nothing serves while the project is stopped and the start sets again. Its
// key, its secrets and its settings stay. A project without Auth: no call.
func (x *job) stopAuth(ctx context.Context, s agent.Spec) error {
	aa, ok := x.r.ag.(AuthAgent)
	if !ok || s.Auth == nil {
		return nil
	}
	return aa.RemoveAuth(ctx, s.Ref)
}

// startAuth (settings G4 of a start): the server is enabled again, with the
// settings in force now, before the route turns active.
func (x *job) startAuth(ctx context.Context, s agent.Spec) error {
	if _, ok := x.r.ag.(AuthAgent); !ok || s.Auth == nil {
		return nil
	}
	set, err := x.r.st.GetSettings(ctx, x.op.Ref)
	if err != nil || set.Services.Auth == nil {
		return err
	}
	return x.r.applyAuth(ctx, x.op.Ref, set.Services.Auth, func() (agent.Spec, error) { return s, nil })
}

// authReapplyWait bounds one re-application in the daemon's round.
const authReapplyWait = 60 * time.Second

// ReapplyAuthAll is the round's part: ReapplyAuth for every placed, active
// project, each within its own bound. It returns how many were applied; one
// project's failure is its own and the others go on.
func (r *Runner) ReapplyAuthAll(ctx context.Context) (int, error) {
	if _, ok := r.ag.(AuthAgent); !ok {
		return 0, nil
	}
	ps, err := r.st.ListProjects(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	var errs []error
	for _, p := range ps {
		if p.State != "active" || p.UID == nil || p.SubnetIndex == nil || ctx.Err() != nil {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, authReapplyWait)
		out, err := r.ReapplyAuth(pctx, p.Ref)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", p.Ref, err))
		}
		if out == AuthReapplied {
			n++
		}
	}
	return n, errors.Join(errs...)
}
