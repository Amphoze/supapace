package gateway

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// TestTeamPage_SheetsBounded: past maxTeamForms people × projects each
// person's sheet offers their own projects only and says how to give
// another, so that the page grows with the memberships, not with their
// product; below it (TestTeamPage_People) every project is offered.
func TestTeamPage_SheetsBounded(t *testing.T) {
	e, _ := adminEnv(t)
	const projects, each = 64, 2
	e.setTable(t, func(f *dashfile.File) {
		f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA, Email: "admin@x.test"}}
		f.Projects = map[string]dashfile.Project{}
		for p := range projects {
			pr := dashfile.Project{Name: fmt.Sprint("P", p)}
			for m := range each {
				pr.Members = append(pr.Members, dashfile.Member{Iss: issuer, Sub: fmt.Sprintf("s-%d-%d", p, m), Role: "developer", Email: fmt.Sprintf("u%02d.%d@x.test", p, m)})
			}
			f.Projects[fmt.Sprintf("r%019d", p)] = pr
		}
	})
	if (projects*each+1)*projects <= maxTeamForms {
		t.Fatal("the fixture is within the bound")
	}
	admin := e.sessionFull(t, dashtok.Session{Iss: issuer, Sub: subOwnerA, Email: "admin@x.test"})
	body := e.teamOf(t, sessionCookie+"="+admin, "").Body.String()
	if n := strings.Count(body, `action="/-/admin/member"`); n != projects*each+1 {
		t.Errorf("%d forms, want one per membership and the invitation's", n)
	}
	sheet := body[strings.Index(body, `<div class="sheet" id="p-1"`):]
	sheet = sheet[:strings.Index(sheet[1:], `<div class="sheet"`)+1]
	if !strings.Contains(sheet, "u00.0@x.test") || strings.Count(sheet, `name="role"`) != 1 || !strings.Contains(sheet, "Invite member") {
		t.Errorf("the sheet of u00.0@x.test: %s", sheet)
	}
}
