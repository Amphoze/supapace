package store

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/svccfg"
)

func sealedAs(key, marker string) SealedSecret {
	return SealedSecret{Name: authcfg.SecretName(key), Nonce: []byte("nonce-nonce-"), Ciphertext: []byte(marker)}
}

func authOn(cfg authcfg.Config, secrets ...string) ProjectSettings {
	return ProjectSettings{Services: ServiceSettings{Auth: &AuthSettings{Config: cfg, Secrets: secrets}}}
}

// endService stores target for the open service operation id and ends it.
func endService(t *testing.T, s *Store, id int64, target ProjectSettings) {
	t.Helper()
	ctx := context.Background()
	must(t, s.StoreServices(ctx, id, target.Services))
	must(t, s.StartOperation(ctx, id))
	must(t, s.FinishOperation(ctx, id, "done", ""))
}

func secretBytes(t *testing.T, s *Store, r, name string) string {
	t.Helper()
	_, ct, err := s.GetSecret(context.Background(), r, name)
	if errors.Is(err, ErrNotFound) {
		return ""
	}
	must(t, err)
	return string(ct)
}

// An Auth settings write stores its sealed secrets and queues its operation
// in one commit: a write refused — an operation open, the settings changed
// meanwhile, a project that is not active — stores no secret and queues
// nothing; the operation's parameters name the secret settings and hold no
// value of one, sealed or not.
func TestSubmitAuth_SecretsWithTheOperationOrNothing(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	pass := authcfg.SecretName("SMTP_PASS")
	on := authOn(authcfg.Config{"SMTP_HOST": "smtp.example.test"}, "SMTP_PASS")
	id, err := s.SubmitAuth(ctx, AuthSubmit{Ref: r, Target: on, Put: []SealedSecret{sealedAs("SMTP_PASS", "sealed-one")}})
	must(t, err)
	if got := secretBytes(t, s, r, pass); got != "sealed-one" {
		t.Fatalf("stored %q", got)
	}
	var params string
	must(t, s.pool.QueryRow(ctx, "select params::text from operation where id = $1", id).Scan(&params))
	if !strings.Contains(params, `"secrets": ["SMTP_PASS"]`) || strings.Contains(params, "sealed-one") || strings.Contains(params, "nonce") {
		t.Errorf("parameters %s", params)
	}
	// Open: a second write is refused whole.
	two := AuthSubmit{Ref: r, Target: on, Put: []SealedSecret{sealedAs("SMTP_PASS", "sealed-two")}}
	if _, err := s.SubmitAuth(ctx, two); !errors.Is(err, ErrConflict) || errors.Is(err, ErrNotActive) {
		t.Fatalf("with an operation open: %v", err)
	}
	if got := secretBytes(t, s, r, pass); got != "sealed-one" {
		t.Fatalf("a refused write stored %q", got)
	}
	endService(t, s, id, on)
	// The stored document moved on: a write from the old base is refused.
	if _, err := s.SubmitAuth(ctx, two); !errors.Is(err, ErrConflict) || secretBytes(t, s, r, pass) != "sealed-one" {
		t.Fatalf("from a stale base: %v", err)
	}
	// From the stored base it replaces the value and drops another's.
	two.Base = on
	id, err = s.SubmitAuth(ctx, two)
	must(t, err)
	if got := secretBytes(t, s, r, pass); got != "sealed-two" {
		t.Fatalf("replaced: %q", got)
	}
	endService(t, s, id, on)
	// A clearing write whose operation failed leaves the stored settings
	// naming a secret without a value: the next write is refused, with the
	// setting named and nothing queued, unless it gives the secret again or
	// clears it.
	off := authOn(authcfg.Config{})
	id, err = s.SubmitAuth(ctx, AuthSubmit{Ref: r, Base: on, Target: off, Drop: []string{"SMTP_PASS"}})
	must(t, err)
	must(t, s.StartOperation(ctx, id))
	must(t, s.FinishOperation(ctx, id, "failed", "internal: the node side failed"))
	var ke *authcfg.KeyError
	if _, err := s.SubmitAuth(ctx, AuthSubmit{Ref: r, Base: on, Target: on}); !errors.As(err, &ke) || ke.Key != "SMTP_PASS" {
		t.Fatalf("a named secret without a value: %v", err)
	}
	if ops, err := s.ListOperations(ctx, r); err != nil || ops[0].ID != id {
		t.Fatalf("the refused write queued an operation: %v", err)
	}
	id, err = s.SubmitAuth(ctx, AuthSubmit{Ref: r, Base: on, Target: off, Drop: []string{"SMTP_PASS"}})
	must(t, err)
	if got := secretBytes(t, s, r, pass); got != "" {
		t.Fatalf("after the drop: %q", got)
	}
	endService(t, s, id, off)
	// Not active: refused as such, nothing stored.
	sqlExec(t, s, "update project set state = 'restarting' where ref = $1", r)
	_, err = s.SubmitAuth(ctx, AuthSubmit{Ref: r, Base: off, Target: on, Put: []SealedSecret{sealedAs("SMTP_PASS", "sealed-three")}})
	if !errors.Is(err, ErrNotActive) || secretBytes(t, s, r, pass) != "" {
		t.Fatalf("on a project that is not active: %v", err)
	}
	if _, err := s.SubmitAuth(ctx, AuthSubmit{Ref: ref(99), Target: on, Put: []SealedSecret{sealedAs("SMTP_PASS", "x")}}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("no such project: %v", err)
	}
}

// What a write may carry: sealed values of secret settings the target names,
// removals of secret settings it leaves out, and a value for every secret it
// names. Anything else is refused before the database is asked — a sealed
// value under another secret's name above all.
func TestSubmitAuth_RefusesWhatIsNotASecretSetting(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	on := authOn(nil, "SMTP_PASS")
	for name, w := range map[string]AuthSubmit{
		"another secret's name": {Target: on, Put: []SealedSecret{{Name: "pg.postgres.password", Nonce: []byte("n"), Ciphertext: []byte("c")}}},
		"the signing key":       {Target: on, Put: []SealedSecret{{Name: svccfg.AuthKeySecret, Nonce: []byte("n"), Ciphertext: []byte("c")}}},
		"a setting not secret":  {Target: on, Put: []SealedSecret{sealedAs("SITE_URL", "c")}},
		"not named by target":   {Target: authOn(nil), Put: []SealedSecret{sealedAs("SMTP_PASS", "c")}},
		"sealed twice":          {Target: on, Put: []SealedSecret{sealedAs("SMTP_PASS", "c"), sealedAs("SMTP_PASS", "d")}},
		"named without a value": {Target: on},
		"dropped and named":     {Target: on, Put: []SealedSecret{sealedAs("SMTP_PASS", "c")}, Drop: []string{"SMTP_PASS"}},
		"drop of no secret":     {Target: authOn(nil), Drop: []string{"SITE_URL"}},
		"a disable":             {Base: authOn(nil), Target: ProjectSettings{}},
		"another service too":   {Target: ProjectSettings{Services: ServiceSettings{Auth: &AuthSettings{}, Storage: &StorageSettings{}}}},
	} {
		w.Ref = r
		if _, err := s.SubmitAuth(ctx, w); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if n := count(t, s, "select (select count(*) from operation where kind = 'service') + (select count(*) from secret where name like 'auth.%' or name like 'pg.%')"); n != 0 {
		t.Errorf("%d rows written by refused writes", n)
	}
}

// A dashboard member's write is taken only from an owner or a developer of
// that project, read in the write's own transaction.
func TestSubmitAuth_MemberRole(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r, other := newActive(t, s, 1), newActive(t, s, 2)
	const iss = "https://issuer.test"
	for sub, role := range map[string]string{"o": "owner", "d": "developer", "ro": "read_only"} {
		must(t, s.AddMember(ctx, Member{Ref: r, Issuer: iss, Subject: sub, Role: role}))
	}
	must(t, s.AddMember(ctx, Member{Ref: other, Issuer: iss, Subject: "elsewhere", Role: "owner"}))
	on := authOn(authcfg.Config{"JWT_EXP": "600"})
	for _, sub := range []string{"ro", "nobody", "elsewhere"} {
		if _, err := s.SubmitAuth(ctx, AuthSubmit{Ref: r, Target: on, Issuer: iss, Subject: sub}); !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: %v", sub, err)
		}
	}
	if _, err := s.SubmitAuth(ctx, AuthSubmit{Ref: r, Target: on, Issuer: "https://other.test", Subject: "o"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("another issuer's subject: %v", err)
	}
	if n := count(t, s, "select count(*) from operation where kind = 'service'"); n != 0 {
		t.Fatalf("%d operations queued for non-members", n)
	}
	for _, sub := range []string{"o", "d"} {
		id, err := s.SubmitAuth(ctx, AuthSubmit{Ref: r, Target: on, Issuer: iss, Subject: sub})
		must(t, err)
		must(t, s.StartOperation(ctx, id))
		must(t, s.FinishOperation(ctx, id, "failed", "test"))
	}
}

// DropAuth removes the Auth key row, Auth's own secrets, every secret
// setting and the stamp, and nothing else of the project or of another.
func TestDropAuth(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r, other := newActive(t, s, 1), newActive(t, s, 2)
	for _, p := range []string{r, other} {
		for _, name := range []string{svccfg.AuthKeySecret, svccfg.AuthLoginSecret, AuthJWTSecret, authcfg.SecretName("SMTP_PASS"),
			authcfg.SecretName("EXTERNAL_GOOGLE_SECRET"), "pg.postgres.password", "authentic.not-auth"} {
			must(t, s.PutSecret(ctx, p, name, []byte("n"), []byte("c")))
		}
		for _, class := range []jwtx.Class{jwtx.ClassAuth, "anon", "issuer"} {
			priv, kid, err := jwtx.GenerateKey()
			must(t, err)
			row, err := KeyRowOf(p, jwtx.Key{KID: kid, Class: class, Pub: &priv.PublicKey})
			must(t, err)
			must(t, s.PutKey(ctx, row))
		}
		must(t, s.SetAuthApplied(ctx, p, "stamp"))
	}
	must(t, s.DropAuth(ctx, r))
	must(t, s.DropAuth(ctx, r))
	if n := count(t, s, "select count(*) from secret where ref = $1", r); n != 2 {
		t.Errorf("%d secrets left, want the 2 that are not Auth's", n)
	}
	if n := count(t, s, "select count(*) from project_key where ref = $1 and class <> 'auth'", r); n != 2 || count(t, s, "select count(*) from project_key where ref = $1 and class = 'auth'", r) != 0 {
		t.Errorf("key rows: %d others left", n)
	}
	if st, err := s.AuthApplied(ctx, r); err != nil || st != "" {
		t.Errorf("stamp %q, %v", st, err)
	}
	if n := count(t, s, "select (select count(*) from secret where ref = $1) + (select count(*) from project_key where ref = $1)", other); n != 10 {
		t.Errorf("the other project keeps %d rows, want 10", n)
	}
	if st, _ := s.AuthApplied(ctx, other); st != "stamp" {
		t.Errorf("the other project's stamp %q", st)
	}
}

// Replacing the issuer key set leaves the Auth server's key row as it is.
func TestReplaceIssuerKeys_KeepsTheAuthKey(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	r := newActive(t, s, 1)
	priv, kid, err := jwtx.GenerateKey()
	must(t, err)
	row, err := KeyRowOf(r, jwtx.Key{KID: kid, Class: jwtx.ClassAuth, Pub: &priv.PublicKey})
	must(t, err)
	must(t, s.PutKey(ctx, row))
	must(t, s.PutKey(ctx, issuerRow(r, "old-1", "OLD1")))
	must(t, s.ReplaceIssuerKeys(ctx, r, []KeyRow{issuerRow(r, "new-1", "NEW1")}))
	if n := count(t, s, "select count(*) from project_key where ref = $1 and class = 'auth' and kid = $2", r, kid); n != 1 {
		t.Fatal("the Auth key row went with the issuer keys")
	}
	if n := count(t, s, "select count(*) from project_key where ref = $1 and class = 'issuer'", r); n != 1 {
		t.Errorf("%d issuer rows", n)
	}
	// A set that carries the Auth key as an issuer key is refused: a token of
	// it would pass as the issuer's.
	stolen := row
	stolen.KID, stolen.Class = "as-issuer", "issuer"
	if err := s.ReplaceIssuerKeys(ctx, r, []KeyRow{stolen}); !errors.Is(err, ErrConflict) {
		t.Errorf("the Auth key as an issuer key: %v", err)
	}
}
