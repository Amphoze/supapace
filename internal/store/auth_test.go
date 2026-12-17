package store

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/authcfg"
	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/svccfg"
)

// A database at version 12, as released, takes migration 13: a key of class
// auth is then accepted and any other new class still refused; the node's
// mailer table refuses what the store never writes.
func TestMigrate_V12ToV13(t *testing.T) {
	if schemaVersion != 13 || migrations[len(migrations)-1] != "migration_13.sql" {
		t.Fatalf("schemaVersion %d, newest %s", schemaVersion, migrations[len(migrations)-1])
	}
	s := v1Store(t)
	for _, name := range migrations[:11] {
		b, err := migrationFiles.ReadFile(name)
		must(t, err)
		sqlExec(t, s, string(b))
	}
	sqlExec(t, s, "update cp_meta set schema_ver = 12")
	r := newActive(t, s, 1)
	ctx := context.Background()
	priv, kid, err := jwtx.GenerateKey()
	must(t, err)
	row, err := KeyRowOf(r, jwtx.Key{KID: kid, Class: jwtx.ClassAuth, Pub: &priv.PublicKey})
	must(t, err)
	if err := s.PutKey(ctx, row); err == nil {
		t.Fatal("version 12 took a key of class auth")
	}
	must(t, s.Migrate(ctx))
	if v := schemaVer(t, s); v != 13 {
		t.Fatalf("version %d", v)
	}
	must(t, s.PutKey(ctx, row))
	rows, err := s.ListKeys(ctx, r)
	must(t, err)
	var found bool
	for _, k := range rows {
		found = found || k.KID == kid && k.Class == "auth"
	}
	if !found {
		t.Fatalf("the auth key reads back as %+v", rows)
	}
	other := row
	other.KID, other.Class = "k-other", "Auth"
	if err := s.PutKey(ctx, other); err == nil {
		t.Error("class Auth taken")
	}
	sealed := strings.Repeat("s", minSealedSMTP)
	for _, bad := range []string{
		"insert into node_smtp (host, port, username, password, from_addr) values ('h', 25, 'u', '" + sealed + "', 'a@b.test')",
		"insert into node_smtp (host, port, username, password, from_addr) values ('', 587, 'u', '" + sealed + "', 'a@b.test')",
		"insert into node_smtp (host, port, username, password, from_addr) values ('h', 587, 'u', 'short', 'a@b.test')",
		"insert into node_smtp (singleton, host, port, username, password, from_addr) values (false, 'h', 587, 'u', '" + sealed + "', 'a@b.test')",
	} {
		if _, err := s.pool.Exec(ctx, bad); err == nil {
			t.Errorf("node_smtp took: %s", bad)
		}
	}
}

func sealedPass() []byte { return []byte(strings.Repeat("x", minSealedSMTP+8)) }

// The node's mailer: unset is ErrNotFound; set, read back, replaced and
// cleared; each field held to the Auth settings' rule of its key.
func TestNodeSMTP_SetGetClear(t *testing.T) {
	s := newStore(t, testConfig())
	ctx := context.Background()
	if _, err := s.GetNodeSMTP(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unset: %v", err)
	}
	if cleared, err := s.ClearNodeSMTP(ctx); err != nil || cleared {
		t.Fatalf("clear of none: %v %v", cleared, err)
	}
	m := NodeSMTP{Host: "smtp.example.test", Port: 465, User: "apikey", Password: sealedPass(), From: "no-reply@example.test", SenderName: "Example"}
	must(t, s.SetNodeSMTP(ctx, m))
	got, err := s.GetNodeSMTP(ctx)
	must(t, err)
	got.UpdatedAt = m.UpdatedAt
	if !reflect.DeepEqual(got, m) {
		t.Fatalf("got %+v", got)
	}
	m.Port, m.SenderName = 587, ""
	must(t, s.SetNodeSMTP(ctx, m))
	if got, err := s.GetNodeSMTP(ctx); err != nil || got.Port != 587 || got.SenderName != "" || count(t, s, "select count(*) from node_smtp") != 1 {
		t.Fatalf("replaced: %+v, %v", got, err)
	}
	for name, edit := range map[string]func(*NodeSMTP){
		"port 25":          func(m *NodeSMTP) { m.Port = 25 },
		"no host":          func(m *NodeSMTP) { m.Host = "" },
		"host with port":   func(m *NodeSMTP) { m.Host = "smtp.example.test:587" },
		"no user":          func(m *NodeSMTP) { m.User = "" },
		"user line break":  func(m *NodeSMTP) { m.User = "u\nGOTRUE_JWT_SECRET=x" },
		"no sender":        func(m *NodeSMTP) { m.From = "" },
		"bad sender":       func(m *NodeSMTP) { m.From = "Name <a@example.test>" },
		"name unquotable":  func(m *NodeSMTP) { m.SenderName = `it's "x"` },
		"password short":   func(m *NodeSMTP) { m.Password = []byte("plain") },
		"password missing": func(m *NodeSMTP) { m.Password = nil },
		"password long":    func(m *NodeSMTP) { m.Password = make([]byte, maxSealedSMTP+1) },
	} {
		bad := m
		edit(&bad)
		if err := s.SetNodeSMTP(ctx, bad); !errors.Is(err, ErrConflict) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got, _ := s.GetNodeSMTP(ctx); got.Port != 587 {
		t.Error("a refused set changed the mailer")
	}
	if cleared, err := s.ClearNodeSMTP(ctx); err != nil || !cleared {
		t.Fatalf("clear: %v %v", cleared, err)
	}
	if _, err := s.GetNodeSMTP(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cleared: %v", err)
	}
	if !reflect.DeepEqual(m.Config(), authcfg.Config{"SMTP_HOST": "smtp.example.test", "SMTP_PORT": "587", "SMTP_USER": "apikey",
		"SMTP_ADMIN_EMAIL": "no-reply@example.test", "SMTP_SENDER_NAME": ""}) {
		t.Errorf("config %v", m.Config())
	}
	for k := range m.Config() {
		if !strings.HasPrefix(k, "SMTP_") || authcfg.IsSecret(k) {
			t.Errorf("mailer key %s", k)
		}
	}
}

// Auth's settings: its member is on and off like the others', admitted at
// the server's figures, and held to the table: a secret key never stored in
// Config, Secrets only secret keys, once each. The settings document of a
// project without Auth encodes as before.
func TestAuthSettings(t *testing.T) {
	on := ServiceSettings{Auth: &AuthSettings{Config: authcfg.Config{"SITE_URL": "https://app.example.test"}, Secrets: []string{"SMTP_PASS"}}}
	if !on.member("auth") || on.without("auth").member("auth") || on.without("auth").Auth != nil {
		t.Error("member/without")
	}
	if mem, pids := ServiceAdmission("auth", on); mem != svccfg.AuthMemMB || pids != svccfg.AuthPids {
		t.Errorf("admission %d MiB, %d processes", mem, pids)
	}
	if err := on.validate(); err != nil {
		t.Errorf("valid: %v", err)
	}
	if err := (ServiceSettings{Auth: &AuthSettings{}}).validate(); err != nil {
		t.Errorf("empty: %v", err)
	}
	for name, a := range map[string]AuthSettings{
		"secret in config":     {Config: authcfg.Config{"SMTP_PASS": "hunter2"}},
		"provider secret":      {Config: authcfg.Config{"EXTERNAL_GOOGLE_SECRET": ""}},
		"unknown key":          {Config: authcfg.Config{"JWT_SECRET": "x"}},
		"bad value":            {Config: authcfg.Config{"SMTP_PORT": "25"}},
		"line break":           {Config: authcfg.Config{"SITE_URL": "https://a.example\nGOTRUE_X=1"}},
		"non-secret in list":   {Secrets: []string{"SITE_URL"}},
		"unknown in list":      {Secrets: []string{"JWT_SECRET"}},
		"secret listed twice":  {Secrets: []string{"SMTP_PASS", "SMTP_PASS"}},
		"secret in other case": {Secrets: []string{"smtp_pass"}},
	} {
		err := (ServiceSettings{Auth: &a}).validate()
		if !errors.Is(err, ErrConflict) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: %v", name, err)
		}
	}
	b, err := json.Marshal(ProjectSettings{})
	must(t, err)
	if strings.Contains(string(b), "auth") {
		t.Errorf("a project without Auth: %s", b)
	}
	b, err = json.Marshal(on)
	must(t, err)
	if string(b) != `{"auth":{"config":{"SITE_URL":"https://app.example.test"},"secrets":["SMTP_PASS"]}}` {
		t.Errorf("encoded %s", b)
	}
}
