package agent

import (
	"context"
	"encoding/json"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/poolcfg"
)

// TestRegisterPoolerTenant_EveryMemberOfTheRowIsCompared: a registry row
// that differs from the desired one in any single member — the address and
// the port first of all — is registered again; the control is the equal row,
// which is not.
func TestRegisterPoolerTenant_EveryMemberOfTheRowIsCompared(t *testing.T) {
	x := newTenantFix(t)
	ctx := context.Background()
	want := desiredRow(x.s.Ref, x.a.desiredTenant(x.s))
	x.rows = []PoolerTenantRow{want}
	if err := x.a.RegisterPoolerTenant(ctx, x.s); err != nil || len(x.requests()) != 0 {
		t.Fatalf("control: %v %q", err, x.requests())
	}
	for name, change := range map[string]func(r *PoolerTenantRow){
		"Ref":         func(r *PoolerTenantRow) { r.Ref = strings.Repeat("c", 20) },
		"DBHost":      func(r *PoolerTenantRow) { r.DBHost = x.a.cfg.ClusterAddr(x.s.SubnetIndex).String() },
		"DBPort":      func(r *PoolerTenantRow) { r.DBPort++ },
		"AuthQuery":   func(r *PoolerTenantRow) { r.AuthQuery = "select 'postgres', 'x'" },
		"SNI":         func(r *PoolerTenantRow) { r.SNI = "x" },
		"PoolSize":    func(r *PoolerTenantRow) { r.PoolSize++ },
		"MaxClients":  func(r *PoolerTenantRow) { r.MaxClients++ },
		"AllowList":   func(r *PoolerTenantRow) { r.AllowList = append(slices.Clone(r.AllowList), "203.0.113.0/24") },
		"RequireUser": func(r *PoolerTenantRow) { r.RequireUser = !r.RequireUser },
		"EnforceSSL":  func(r *PoolerTenantRow) { r.EnforceSSL = !r.EnforceSSL },
	} {
		x.reset()
		r := want
		r.AllowList = slices.Clone(want.AllowList)
		change(&r)
		x.rows = []PoolerTenantRow{r}
		if err := x.a.RegisterPoolerTenant(ctx, x.s); err != nil {
			t.Fatal(err)
		}
		if got := x.requests(); !slices.Equal(got, []string{"PUT " + x.path("")}) {
			t.Fatalf("a row that differs in %s: requests %q", name, got)
		}
	}
}

// TestDesiredRow_IsTheDocumentThatIsSent: the row a registration is compared
// with has, member for member, what the registration's document carries —
// the lookup query, both flags and no name among them — so the comparison
// cannot drift from what is sent; and the document's one user is the manager
// with the specification's password.
func TestDesiredRow_IsTheDocumentThatIsSent(t *testing.T) {
	x := newTenantFix(t)
	s := x.s
	s.PoolSize, s.MaxClients = 7, 50
	s.AllowList = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("198.51.100.7/32")}
	if err := x.a.RegisterPoolerTenant(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Tenant struct {
			DBHost      string   `json:"db_host"`
			DBPort      int      `json:"db_port"`
			AuthQuery   string   `json:"auth_query"`
			SNI         *string  `json:"sni_hostname"`
			PoolSize    int      `json:"default_pool_size"`
			MaxClients  int      `json:"default_max_clients"`
			AllowList   []string `json:"allow_list"`
			RequireUser *bool    `json:"require_user"`
			EnforceSSL  *bool    `json:"enforce_ssl"`
			Users       []struct {
				User     string `json:"db_user"`
				Password string `json:"db_password"`
				Manager  bool   `json:"is_manager"`
			} `json:"users"`
		} `json:"tenant"`
	}
	if err := json.Unmarshal(x.bodies["PUT "+x.path("")], &doc); err != nil {
		t.Fatal(err)
	}
	d := doc.Tenant
	if d.SNI != nil || d.RequireUser == nil || d.EnforceSSL == nil {
		t.Fatalf("the document: name %v, flags %v %v", d.SNI, d.RequireUser, d.EnforceSSL)
	}
	sent := PoolerTenantRow{Ref: s.Ref, DBHost: d.DBHost, AuthQuery: d.AuthQuery, DBPort: d.DBPort, PoolSize: d.PoolSize,
		MaxClients: d.MaxClients, AllowList: d.AllowList, RequireUser: *d.RequireUser, EnforceSSL: *d.EnforceSSL}
	if row := desiredRow(s.Ref, x.a.desiredTenant(s)); !row.equal(sent) || row.AuthQuery != poolcfg.AuthQuery || row.RequireUser || !row.EnforceSSL {
		t.Fatalf("desired row %+v, document %+v", row, sent)
	}
	if len(d.Users) != 1 || d.Users[0].User != poolcfg.ManagerRole || !d.Users[0].Manager || d.Users[0].Password != s.Secrets.PoolerPassword {
		t.Fatal("the document's user is not the manager with the specification's password")
	}
}

// TestRegisterPoolerTenant_ASpecificationThatCannotBeATenantSendsNothing: a
// name that is no ref and a slice outside the node's are refused before the
// registry is read; a pool size, a client count or a list the document
// cannot carry is refused before any request; nothing of it reaches the
// pooler. The control is the same specification unchanged.
func TestRegisterPoolerTenant_ASpecificationThatCannotBeATenantSendsNothing(t *testing.T) {
	x := newTenantFix(t)
	ctx := context.Background()
	for name, change := range map[string]func(s *Spec){
		"a path":            func(s *Spec) { s.Ref = "../../api/tenants/x" },
		"a query":           func(s *Spec) { s.Ref = x.s.Ref[:19] + "?" },
		"an option":         func(s *Spec) { s.Ref = "--" + x.s.Ref[:18] },
		"a negative slice":  func(s *Spec) { s.SubnetIndex = -1 },
		"a slice too large": func(s *Spec) { s.SubnetIndex = x.a.cfg.Slices() },
		"the largest slice": func(s *Spec) { s.SubnetIndex = math.MaxInt },
	} {
		x.reset()
		s := x.s
		change(&s)
		if err := x.a.RegisterPoolerTenant(ctx, s); err == nil {
			t.Fatalf("%s: registered", name)
		}
		if len(x.requests()) != 0 || len(x.dials) != 0 || x.reads != 0 {
			t.Fatalf("%s: %q, %d dials, %d reads", name, x.requests(), len(x.dials), x.reads)
		}
	}
	long := make([]netip.Prefix, 33)
	for i := range long {
		long[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), 32)
	}
	for name, change := range map[string]func(s *Spec){
		"a negative pool size":    func(s *Spec) { s.PoolSize = -1 },
		"the smallest pool size":  func(s *Spec) { s.PoolSize = math.MinInt },
		"a negative client count": func(s *Spec) { s.MaxClients = -5 },
		"an entry that is no network": func(s *Spec) {
			s.AllowList = []netip.Prefix{{}}
		},
		"an entry with host bits": func(s *Spec) { s.AllowList = []netip.Prefix{netip.MustParsePrefix("203.0.113.9/24")} },
		"an entry of the other family": func(s *Spec) {
			s.AllowList = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}
		},
		"a list too long":     func(s *Spec) { s.AllowList = long },
		"no manager password": func(s *Spec) { s.Secrets.PoolerPassword = "" },
	} {
		x.reset()
		s := x.s
		change(&s)
		err := x.a.RegisterPoolerTenant(ctx, s)
		if err == nil || len(x.requests()) != 0 || len(x.dials) != 0 {
			t.Fatalf("%s: %v, %q, %d dials", name, err, x.requests(), len(x.dials))
		}
		if strings.Contains(err.Error(), x.s.Secrets.PoolerPassword) {
			t.Fatalf("%s: the error carries the manager password", name)
		}
	}
	x.reset()
	if err := x.a.RegisterPoolerTenant(ctx, x.s); err != nil || len(x.requests()) != 1 {
		t.Fatalf("control: %v %q", err, x.requests())
	}
}

// TestTenantCalls_NoErrorCarriesASecretOrAnAnswer: the pooler answers a
// tenant call with the manager's password in clear; whatever the status, no
// error of a call carries that answer, the manager's password or the API
// secret — a secret file that is refused is named by its path alone.
func TestTenantCalls_NoErrorCarriesASecretOrAnAnswer(t *testing.T) {
	x := newTenantFix(t)
	ctx := context.Background()
	apiSecret := strings.Repeat("s", 64)
	echo := []byte(`{"data":{"users":[{"db_password":"` + x.s.Secrets.PoolerPassword + `"}],"marker":"answer-body-marker"}}`)
	clean := func(what string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: no error", what)
		}
		for _, no := range []string{x.s.Secrets.PoolerPassword, apiSecret, "answer-body-marker"} {
			if strings.Contains(err.Error(), no) {
				t.Fatalf("%s: the error carries %q", what, no)
			}
		}
	}
	for _, code := range []int{400, 403, 404, 422, 500} {
		x.reset()
		for _, k := range []string{"PUT " + x.path(""), "GET " + x.path("/terminate"), "GET " + x.path("/network_bans")} {
			x.status[k], x.answer[k] = code, echo
		}
		clean("register", x.a.RegisterPoolerTenant(ctx, x.s))
		clean("clear bans", x.a.ClearPoolerBans(ctx, x.s.Ref))
		if code != 404 { // an absent tenant is a terminate's success
			clean("terminate", x.a.TerminatePoolerTenant(ctx, x.s.Ref))
			clean("remove", x.a.RemovePoolerTenant(ctx, x.s.Ref))
		}
	}
	// A ban list that is no list: its text stays out of the error too.
	x.reset()
	x.status["GET "+x.path("/network_bans")], x.answer["GET "+x.path("/network_bans")] = 200, echo
	clean("a ban list of another shape", x.a.ClearPoolerBans(ctx, x.s.Ref))
	// A secret file open to others is refused by its path, not shown.
	if err := os.Chmod(filepath.Join(x.a.p.PoolerSecrets(), "api.secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	x.reset()
	clean("a secret file of another mode", x.a.TerminatePoolerTenant(ctx, x.s.Ref))
	if len(x.dials) != 0 {
		t.Fatal("a refused secret file was followed by a dial")
	}
}
