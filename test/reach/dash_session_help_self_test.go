//go:build !reach

package reach

import (
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDashSessionHelp_RecordedRequests(t *testing.T) {
	const origin = "https://abcdefghijklmnopqrst.studio.test"
	for raw, want := range map[string]bool{
		"blob:https://abcdefghijklmnopqrst.studio.test/5d1c":  false, // an object of the page
		"data:text/javascript;base64,AAAA":                    false,
		origin + "/assets/index-x.js":                         false, // an asset of the build
		origin + "/api/platform/profile":                      true,
		"https://cdn.studio.test/lib.js":                      true, // another origin: recorded, so refused
		"http://abcdefghijklmnopqrst.studio.test/assets/x.js": true, // another scheme is another origin
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := dashRecorded(u, origin); got != want {
			t.Errorf("dashRecorded(%s) = %v, want %v", raw, got, want)
		}
	}
}

func TestDashSessionHelp_Listing(t *testing.T) {
	rows := []dashRow{
		{"owner", "/project/{ref}", "GET", "/api/platform/profile", "-", "load", "served"},
		{"owner", "/project/{ref}/editor", "GET", "/api/platform/projects/{ref}/config/postgrest", "-", "load", dashOptional},
		{"owner", "/project/{ref}/storage", "GET", "/api/platform/profile", "-", "load", "guarded"},
		{"owner", "/project/{ref}", "GET", "/api/cli-release-version", "-", "load", "removed"},
		{"owner", "/project/{ref}/editor", "POST", "/api/platform/pg-meta/{ref}/query", "key=7", "load", "served"},
	}
	l := dashListingOf(rows)
	for _, c := range []struct {
		page, path, query string
		want              bool
	}{
		{"/project/{ref}", "/api/platform/profile", "-", true},
		{"/project/{ref}/editor", "/api/platform/projects/{ref}/config/postgrest", "-", true}, // optional
		{"/project/{ref}", "/api/platform/projects/{ref}/config/postgrest", "-", false},       // not on that page
		{"/project/{ref}/editor", "/api/platform/projects/{ref}/settings", "-", false},        // in no row
		{"/project/{ref}", "/api/cli-release-version", "-", false},                            // removed
		{"/project/{ref}", "/api/platform/profile", "a=1", false},                             // other query names
		{"/project/{ref}/storage", "/api/platform/profile", "-", true},
	} {
		if got := l.allows("owner", c.page, "GET", c.path, c.query); got != c.want {
			t.Errorf("allows(%s %s?%s) = %v, want %v", c.page, c.path, c.query, got, c.want)
		}
	}
	if !l.guarded[dashPageKey{"owner", "/project/{ref}/storage"}] || l.guarded[dashPageKey{"owner", "/project/{ref}"}] {
		t.Errorf("guarded pages: %v", l.guarded)
	}
	if l.allows("developer", "/project/{ref}", "GET", "/api/platform/profile", "-") {
		t.Error("a row of one role allows another role's request")
	}
	if l.allows("owner", "/project/{ref}", "POST", "/api/platform/profile", "-") {
		t.Error("a row of one method allows another method's request")
	}
	// a query is held by its names: another length passes, another name does not
	const query = "/api/platform/pg-meta/{ref}/query"
	if !l.allows("owner", "/project/{ref}/editor", "POST", query, "key=12") || l.allows("owner", "/project/{ref}/editor", "POST", query, "other=7") {
		t.Error("a query is not held by its parameter names alone")
	}
	if l.guarded[dashPageKey{"owner", "/project/{ref}/editor"}] {
		t.Error("an optional row marks its page guarded")
	}
}

func TestDashSessionHelp_Carried(t *testing.T) {
	opt := dashRow{"owner", "/project/{ref}/editor", "GET", "/api/x", "-", "load", dashOptional}
	rem := dashRow{"owner", "/project/{ref}", "GET", "/api/y", "-", "load", "removed"}
	srv := dashRow{"owner", "/project/{ref}", "GET", "/api/z", "-", "load", "served"}
	if got := dashCarried([]dashRow{opt, rem, srv}, nil); len(got) != 2 {
		t.Errorf("carried from an empty recording: %v, want the optional and the removed row", got)
	}
	seen := opt
	seen.Outcome = "served"
	if got := dashCarried([]dashRow{opt, rem}, []dashRow{seen}); len(got) != 1 || got[0] != rem {
		t.Errorf("an optional row the new recording saw is carried again: %v", got)
	}
	// seen on another page only: the row of its own page stays
	elsewhere := seen
	elsewhere.Page = "/project/{ref}"
	if got := dashCarried([]dashRow{opt}, []dashRow{elsewhere}); len(got) != 1 || got[0] != opt {
		t.Errorf("an optional row is dropped for a request of another page: %v", got)
	}
}

func TestDashSessionHelp_ReadSession(t *testing.T) {
	for text, ok := range map[string]bool{
		"# c\n\nowner\t/p\tGET\t/a\t-\tload\tserved\n": true,
		"owner\t/p\tGET\t/a\t-\tload\n":                false, // a field short
		"owner\t/p\tGET\t/a\t-\tload\tserved\textra\n": false, // a field more
	} {
		path := filepath.Join(t.TempDir(), "session.tsv")
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if rows, err := dashReadSession(path); (err == nil) != ok || ok && len(rows) != 1 {
			t.Errorf("dashReadSession(%q) = %v, %v", text, rows, err)
		}
	}
}

// The committed recording parses; every row has a known outcome and no request
// of a page has two; the Data API settings the home and the table editor ask
// only for some contents of the project are optional for every role; and an
// optional row is a read of the project's own routes on a page that is kept.
func TestDashSessionHelp_CommittedRecording(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	rows, err := dashReadSession(filepath.Join(filepath.Dir(file), "../../studio/session.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	l := dashListingOf(rows)
	const config = "/api/platform/projects/{ref}/config/postgrest"
	outcomes := map[string]string{}
	for _, r := range rows {
		switch r.Outcome {
		case "served", "guarded", "removed", dashOptional:
		default:
			t.Errorf("an unknown outcome: %s", r)
		}
		if r.Trigger != "load" {
			t.Errorf("an unknown trigger: %s", r)
		}
		// a removed row beside a served or optional one of the same request would be allowed
		k := r.Role + "\t" + r.Page + "\t" + dashRequestKey(r.Method, r.Path, r.Query)
		if o, ok := outcomes[k]; ok && o != r.Outcome {
			t.Errorf("a request of a page with two outcomes (%s and %s): %s", o, r.Outcome, r)
		}
		outcomes[k] = r.Outcome
		if r.Outcome != dashOptional {
			continue
		}
		if r.Method != "GET" || !strings.HasPrefix(r.Path, "/api/platform/projects/{ref}/") {
			t.Errorf("an optional row that is no read of the project's own routes: %s", r)
		}
		if l.guarded[dashPageKey{r.Role, r.Page}] {
			t.Errorf("an optional row on a guarded page: %s", r)
		}
	}
	for _, role := range []string{"owner", "developer", "read_only"} {
		for _, page := range []string{"/project/{ref}", "/project/{ref}/editor"} {
			if o := outcomes[role+"\t"+page+"\t"+dashRequestKey("GET", config, "-")]; o != dashOptional {
				t.Errorf("%s %s: the Data API settings read is %q, want optional", role, page, o)
			}
		}
	}
}
