//go:build !reach

package reach

import (
	"os"
	"slices"
	"strings"
	"testing"
)

// TestDashServedAPI_MatchesTheRoutesFile: the handler list the dashboard's
// network test probes is exactly the served API routes of studio/routes.tsv,
// each with GET where it answers GET, else its first method, and its served server functions.
func TestDashServedAPI_MatchesTheRoutesFile(t *testing.T) {
	b, err := os.ReadFile("../../studio/routes.tsv")
	if err != nil {
		t.Fatal(err)
	}
	var want [][2]string
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, "\t")
		if strings.HasPrefix(l, "#") || len(f) != 6 || f[3] != "served" {
			continue
		}
		methods := strings.Split(f[2], ",")
		method := methods[0]
		if slices.Contains(methods, "GET") {
			method = "GET"
		}
		switch f[0] {
		case "api":
			want = append(want, [2]string{method, f[1]})
		case "function":
			want = append(want, [2]string{method, "/_serverFn/" + f[1]})
		}
	}
	got := slices.Clone(dashServedAPI)
	cmp := func(a, b [2]string) int { return strings.Compare(a[1]+" "+a[0], b[1]+" "+b[0]) }
	slices.SortFunc(got, cmp)
	slices.SortFunc(want, cmp)
	if len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("dashServedAPI drifted from studio/routes.tsv:\n got  %q\n want %q", got, want)
	}
}
