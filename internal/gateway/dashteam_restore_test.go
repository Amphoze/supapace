package gateway

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/dashfile"
	"github.com/Amphoze/supapace/internal/dashtok"
)

// TestTeamPage_FormsNotRestored: every form of the Team page's sheets and
// every role select is autocomplete="off", so that no value a browser keeps
// from an earlier load is put back on a row.
func TestTeamPage_FormsNotRestored(t *testing.T) {
	e, _ := adminEnv(t)
	e.setTable(t, func(f *dashfile.File) { f.Admins = []dashfile.Admin{{Iss: issuer, Sub: subOwnerA}} })
	admin := e.sessionFull(t, dashtok.Session{Iss: issuer, Sub: subOwnerA})
	body := e.teamOf(t, sessionCookie+"="+admin, "").Body.String()
	sheets := body[strings.Index(body, `<div class="sheet"`):]
	forms := regexp.MustCompile(`<form [^>]*>`).FindAllString(sheets, -1)
	selects := regexp.MustCompile(`<select name="role"[^>]*>`).FindAllString(sheets, -1)
	if len(forms) < 2 || len(selects) < 1 {
		t.Fatalf("%d forms, %d role selects in the sheets", len(forms), len(selects))
	}
	for _, tag := range append(forms, selects...) {
		if !strings.Contains(tag, ` autocomplete="off"`) {
			t.Errorf("restorable: %s", tag)
		}
	}
}
