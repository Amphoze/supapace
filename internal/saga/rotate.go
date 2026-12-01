package saga

import (
	"context"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/secrets"
	"github.com/Amphoze/supapace/internal/store"
)

// RouteKeys is the ref's stored public keys, the key source of the route
// file and of the REST key set.
func (r *Runner) RouteKeys(ctx context.Context, ref string) ([]jwtx.Key, error) {
	rows, err := r.st.ListKeys(ctx, ref)
	if err != nil {
		return nil, err
	}
	keys := make([]jwtx.Key, 0, len(rows))
	for _, row := range rows {
		k, err := keyFromRow(row)
		if err != nil {
			return nil, fmt.Errorf("stored key %s: %w", row.KID, err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// NewRotation makes the material of a service_role rotation of ref, sealed
// with its data key: a new RSA key and its key row, a service_role token
// signed with it (the claims and lifetime of a create's), and a new
// jwt.secret. DropKID is the stored service_role key id it replaces.
func (r *Runner) NewRotation(ctx context.Context, ref string) (store.Rotation, error) {
	rows, err := r.st.ListKeys(ctx, ref)
	if err != nil {
		return store.Rotation{}, err
	}
	rot := store.Rotation{Ref: ref}
	for _, row := range rows {
		if row.Class == "service_role" {
			rot.DropKID = row.KID
		}
	}
	if rot.DropKID == "" {
		return store.Rotation{}, fmt.Errorf("%w: project %s has no service_role key", store.ErrNotFound, ref)
	}
	priv, kid, err := jwtx.GenerateKey()
	if err != nil {
		return store.Rotation{}, err
	}
	if rot.NewKey, err = keyRow(ref, jwtx.Key{KID: kid, Class: "service_role", Pub: &priv.PublicKey}); err != nil {
		return store.Rotation{}, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return store.Rotation{}, err
	}
	defer clear(der)
	iat := time.Now()
	tok, err := jwtx.Sign(priv, kid, map[string]any{"role": "service_role", "iss": "supapace",
		"ref": ref, "iat": iat.Unix(), "exp": iat.AddDate(10, 0, 0).Unix()})
	if err != nil {
		return store.Rotation{}, err
	}
	jwtSecret, err := random(32)
	if err != nil {
		return store.Rotation{}, err
	}
	defer clear(jwtSecret)
	dek, err := r.dek(ctx, ref, false)
	if err != nil {
		return store.Rotation{}, err
	}
	defer clear(dek)
	for _, s := range []struct {
		name  string
		plain []byte
	}{{"jwt.service_role.private", der}, {"token.service_role", []byte(tok)}, {"jwt.secret", jwtSecret}} {
		n, ct, err := secrets.Seal(dek, ref, s.name, s.plain)
		if err != nil {
			return store.Rotation{}, err
		}
		rot.Secrets = append(rot.Secrets, store.SealedSecret{Name: s.name, Nonce: n, Ciphertext: ct})
	}
	return rot, nil
}

// Failpoint is the worker's crash test hook (inert on a node without the
// development marker), for the daemon's rotation.
func (r *Runner) Failpoint(name string) { hitFailpoint(r.p, name) }
