package reach

// The recorded session's file and what the replay holds against it, with no
// node: the rows, the requests the replay counts, and the requests a page is
// allowed. Untagged, like dashhelp_test.go; the self-test is
// dash_session_help_self_test.go. The recording and the replay are in
// dash_session_test.go.

import (
	"fmt"
	"net/url"
	"os"
	"strings"
)

// dashRow is one line of the file.
type dashRow struct {
	Role, Page, Method, Path, Query, Trigger, Outcome string
}

func (r dashRow) String() string {
	return strings.Join([]string{r.Role, r.Page, r.Method, r.Path, r.Query, r.Trigger, r.Outcome}, "\t")
}

// dashOptional is the outcome of a row a page asks only for some contents of
// the project: the table editor's menu asks the Data API's settings once the
// schema it shows holds a table, the project's home once a table has no
// row-level security. A request is counted on the page that started it, so no
// such row stands for another page's request. The replay requires no row at
// all; an optional row differs from a served one only in that a new recording
// keeps it when it did not see it (dashCarried). It is written by hand.
const dashOptional = "optional"

// dashNames is the parameter names of a dashQuery form, in order.
func dashNames(q string) string {
	if q == "-" {
		return q
	}
	var names []string
	for _, kv := range strings.Split(q, "&") {
		n, _, _ := strings.Cut(kv, "=")
		names = append(names, n)
	}
	return strings.Join(names, "&")
}

// dashRecorded: a request that leaves the page and is not a file of the
// build's assets, whose names change with every build. The browser reports a
// blob: or data: URL it loads as a request too (the SQL editor's worker is
// one), but such a URL names an object the page itself made or holds: no
// connection leaves the page for it, so it is neither recorded nor another
// origin.
func dashRecorded(u *url.URL, origin string) bool {
	if u.Scheme == "blob" || u.Scheme == "data" {
		return false
	}
	return u.Scheme+"://"+u.Host != origin || !strings.HasPrefix(u.Path, "/assets/")
}

// dashPageKey names a page as one role loads it.
type dashPageKey struct{ role, page string }

// dashListing is what the replay holds a recording to: for each role's page,
// the requests it may make (method, path, query names), and whether the page
// is guarded.
type dashListing struct {
	listed  map[dashPageKey]map[string]bool
	guarded map[dashPageKey]bool
	order   []dashPageKey
}

func dashRequestKey(method, path, query string) string {
	return method + " " + path + " " + dashNames(query)
}

// dashListingOf reads rows. Served and optional rows are allowed on their
// page; so are a guarded page's (what the layout around the notice asks);
// removed rows are not allowed anywhere.
func dashListingOf(rows []dashRow) dashListing {
	l := dashListing{listed: map[dashPageKey]map[string]bool{}, guarded: map[dashPageKey]bool{}}
	for _, r := range rows {
		k := dashPageKey{r.Role, r.Page}
		if l.listed[k] == nil {
			l.listed[k] = map[string]bool{}
			l.order = append(l.order, k)
		}
		switch r.Outcome {
		case "served", dashOptional:
			l.listed[k][dashRequestKey(r.Method, r.Path, r.Query)] = true
		case "guarded":
			l.listed[k][dashRequestKey(r.Method, r.Path, r.Query)] = true
			l.guarded[k] = true
		}
	}
	return l
}

// allows: the recording lists method path?query on role's page.
func (l dashListing) allows(role, page, method, path, query string) bool {
	return l.listed[dashPageKey{role, page}][dashRequestKey(method, path, query)]
}

// dashCarried is what a new recording keeps of the committed one: its removed
// rows (their entry points are gone, so no recording of the image makes them
// again) and its optional rows that the new recording did not see.
func dashCarried(old, rows []dashRow) []dashRow {
	seen := map[string]bool{}
	for _, r := range rows {
		seen[r.Role+"\t"+r.Page+"\t"+dashRequestKey(r.Method, r.Path, r.Query)] = true
	}
	var out []dashRow
	for _, r := range old {
		switch {
		case r.Outcome == "removed":
			out = append(out, r)
		case r.Outcome == dashOptional && !seen[r.Role+"\t"+r.Page+"\t"+dashRequestKey(r.Method, r.Path, r.Query)]:
			out = append(out, r)
		}
	}
	return out
}

// dashReadSession reads a recording.
func dashReadSession(path string) ([]dashRow, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rows []dashRow
	for i, l := range strings.Split(string(b), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 7 {
			return nil, fmt.Errorf("%s:%d: %d fields, want 7", path, i+1, len(f))
		}
		rows = append(rows, dashRow{f[0], f[1], f[2], f[3], f[4], f[5], f[6]})
	}
	return rows, nil
}
