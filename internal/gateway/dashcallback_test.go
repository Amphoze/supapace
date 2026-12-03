package gateway

import (
	"path/filepath"
	"testing"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/nodecfg"
)

// The redirect address is written twice — by the gateway into every
// authorization request, by the daemon into every code redemption — and the
// issuer compares the two byte for byte. Both take it from
// dashcfg.CallbackURL, the gateway with the domain of its file, the daemon
// with the node file's studio_domain; the agent writes the one into the
// other unchanged. A studio domain in another spelling — upper case, a
// trailing dot — would be two addresses for one host: the node file refuses
// it, and a gateway file that holds one serves no sign-in at all.
func TestCallbackAddress_OneSpellingOnBothSides(t *testing.T) {
	e := newCodeEnv(t)
	at := e.login(t, dhostA, "")
	want := "https://sign-in." + studioDom + "/-/auth/callback"
	if got := at.loc.Query().Get("redirect_uri"); got != want || got != dashcfg.CallbackURL(studioDom) {
		t.Fatalf("the gateway's redirect address %q, the daemon's %q, want %q", got, dashcfg.CallbackURL(studioDom), want)
	}
	node := func(domain string) error {
		c := nodecfg.Default("sp.test")
		c.StudioDomain = domain
		return c.Validate()
	}
	if err := node(studioDom); err != nil {
		t.Fatalf("control: the node file with studio_domain %q: %v", studioDom, err)
	}
	for _, bad := range []string{"Studio.test", "STUDIO.TEST", "studio.Test", "studio.test.", "Studio.Test.", " studio.test", "studio.test\n"} {
		if nodecfg.ValidDomain(bad) || node(bad) == nil {
			t.Errorf("the node file takes the studio domain %q", bad)
		}
		dir, _ := dashDir(t)
		put(t, filepath.Join(dir, "dash", "domain"), []byte(bad+"\n"))
		if d := LoadDashboard(dir); d == nil || d.usable() {
			t.Errorf("a gateway file with the domain %q serves the dashboard", bad)
		}
	}
	// Control: the bytes the agent writes (the domain and one line end).
	dir, _ := dashDir(t)
	put(t, filepath.Join(dir, "dash", "domain"), []byte(studioDom+"\n"))
	if d := LoadDashboard(dir); d == nil || !d.usable() || dashcfg.CallbackURL(d.domain) != want {
		t.Errorf("the agent's own bytes do not load to %q", want)
	}
}
