package gateway

import (
	"strings"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// TestTeamPage_InvitesOfTheIssuerOnly: an invitation under an earlier
// issuer is not listed: no sign-in takes it up any more, and its Cancel form,
// which names the node's issuer, would cancel another invitation or none.
func TestTeamPage_InvitesOfTheIssuerOnly(t *testing.T) {
	e, _ := adminEnv(t)
	exp := time.Now().Unix() + 3600
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA}}
		p := f.Projects[refA]
		p.Invites = []dashfile.Invite{{Iss: issuer, Email: "now@x.test", Role: "developer", Exp: exp},
			{Iss: "https://earlier.test", Email: "then@x.test", Role: "owner", Exp: exp}}
		f.Projects[refA] = p
	})
	admin := e.sessionFull(t, dashtok.Session{Iss: issuer, Sub: subOwnerA})
	data := e.pickerDataOf(t, sessionCookie+"="+admin, true)
	if data.T == nil || len(data.T.Invites) != 1 || data.T.Invites[0].Email != "now@x.test" {
		t.Fatalf("invitations %+v", data.T)
	}
	if body := e.teamOf(t, sessionCookie+"="+admin, "").Body.String(); strings.Contains(body, "then@x.test") {
		t.Error("an earlier issuer's invitation is listed")
	}
}
