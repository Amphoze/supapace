//go:build reach

package reach

// Logs through the CLI on a node started with SVC=1: a function's console
// output, a project's database log and the gateway's, each read back through
// the daemon; a control sequence a container wrote reaches neither the
// answer nor the CLI's listing, and one project's lines are not another's.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// fnLogSource prints its query's m with a terminal title change, a colour
// and a bell around it.
const fnLogSource = `
Deno.serve((req) => {
  const m = new URL(req.url).searchParams.get("m") ?? "";
  console.log("reach-fn " + m + " \x1b]0;owned\x07\x1b[31mred\x1b[0m end");
  return new Response("logged");
});
`

// logsCLI runs a log command: its document, its listing and its exit status.
func logsCLI(t *testing.T, args ...string) (doc, listing string, code int) {
	t.Helper()
	r, err := run(cliTimeout, nil, append([]string{cliBin}, args...)...)
	if err != nil {
		t.Fatalf("supapace %s: %v", strings.Join(args[:2], " "), err)
	}
	return r.stdout, r.stderr, r.code
}

type logsDoc struct {
	Lines []struct{ Container, At, Text string }
	Notes []string
}

// waitLogLine reads the log command until a line holds want, at most d; it
// returns that line's text and the listing it came with.
func waitLogLine(t *testing.T, d time.Duration, want string, args ...string) (text, listing string) {
	t.Helper()
	var last string
	if !waitUntil(d, func() bool {
		doc, l, code := logsCLI(t, args...)
		var got logsDoc
		if code != 0 || json.Unmarshal([]byte(doc), &got) != nil {
			last = brief(l)
			return false
		}
		for _, x := range got.Lines {
			if strings.Contains(x.Text, want) {
				text, listing = x.Text, l
				return true
			}
		}
		last = "no such line"
		return false
	}) {
		t.Fatalf("supapace %s: no line with the marker within %v: %s", strings.Join(args, " "), d, last)
	}
	return text, listing
}

// controlFree fails on any byte below 0x20 or DEL in s.
func controlFree(t *testing.T, what, s string) {
	t.Helper()
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 && s[i] != '\n' || s[i] == 0x7f {
			t.Errorf("%s holds the control byte %#x", what, s[i])
			return
		}
	}
}

func TestReach88_LogsThroughTheCLI(t *testing.T) {
	needSvcNode(t)
	_, B := fixtureAB(t)
	S := fixtureScratch(t)
	serviceOp(t, S.Ref, "enable")
	mark := "m" + strings.ReplaceAll(time.Now().UTC().Format("150405.000000"), ".", "")

	// B has functions off: no runtime, a note and no error.
	t.Run("no_runtime", func(t *testing.T) {
		if rs := runtimesOf(t, B.Ref); len(rs) != 0 {
			t.Fatalf("B has a runtime: %v", rs)
		}
		doc, _, code := logsCLI(t, "project", "logs", B.Ref, "--container", "functions")
		var got logsDoc
		if code != 0 || json.Unmarshal([]byte(doc), &got) != nil || len(got.Lines) != 0 ||
			len(got.Notes) != 1 || !strings.HasPrefix(got.Notes[0], "functions: no runtime runs") {
			t.Fatalf("exit %d: %+v", code, got)
		}
	})

	t.Run("function", func(t *testing.T) {
		out := cliOK(t, "functions", "deploy", S.Ref, "logme", "--bundle", fnBuildSource(t, fnLogSource), "--no-verify-jwt")
		var f struct {
			Function struct {
				CreatedAt time.Time `json:"created_at"`
			} `json:"function"`
		}
		decode(t, "functions deploy", out, &f)
		if at := f.Function.CreatedAt; at.IsZero() || time.Since(at) > 10*time.Minute {
			t.Errorf("deploy's created_at %v", at)
		}
		if !waitUntil(time.Minute, func() bool {
			code, _ := fnCall(t, S, "/functions/v1/logme?m="+mark, nil)
			return code == 200
		}) {
			t.Fatal("the function did not answer within a minute")
		}
		text, listing := waitLogLine(t, 2*time.Minute, "reach-fn "+mark, "project", "logs", S.Ref, "--container", "functions", "--tail", "200")
		if strings.ContainsAny(text, "\x1b\x07") || !strings.Contains(text, "end") {
			t.Errorf("the answer's line %q", text)
		}
		controlFree(t, "the listing", listing)
		for l := range strings.Lines(listing) {
			if strings.Contains(l, mark) {
				t.Logf("listed: %q", l)
			}
		}
		if !strings.Contains(listing, "functions ") || !strings.Contains(listing, "reach-fn "+mark) {
			t.Errorf("the listing does not show the line: %s", brief(listing))
		}
		if doc, _, _ := logsCLI(t, "project", "logs", S.Ref, "--container", "functions", "--tail", "20"); true {
			var all logsDoc
			json.Unmarshal([]byte(doc), &all)
			for _, l := range all.Lines {
				t.Logf("runtime line: %s", brief(l.Text))
			}
		}
		// B's answer holds none of S's lines.
		doc, _, code := logsCLI(t, "project", "logs", B.Ref, "--tail", "1000")
		if code != 0 || strings.Contains(doc, mark) {
			t.Errorf("B's logs: exit %d, marker %v", code, strings.Contains(doc, mark))
		}
	})

	t.Run("database", func(t *testing.T) {
		if _, err := sqlAs(t, S, "supabase_admin", "do $$ begin raise warning 'reach-db %', '"+mark+"'; end $$"); err != nil {
			t.Fatal(err)
		}
		waitLogLine(t, time.Minute, "reach-db "+mark, "project", "logs", S.Ref, "--container", "cluster", "--tail", "200")
		doc, _, code := logsCLI(t, "project", "logs", B.Ref, "--container", "cluster", "--tail", "1000")
		if code != 0 || strings.Contains(doc, mark) {
			t.Errorf("B's cluster log: exit %d, marker %v", code, strings.Contains(doc, mark))
		}
	})

	t.Run("gateway", func(t *testing.T) {
		doc, listing, code := logsCLI(t, "node", "logs", "--container", "gateway", "--tail", "20")
		var got logsDoc
		if code != 0 || json.Unmarshal([]byte(doc), &got) != nil {
			t.Fatalf("exit %d: %s", code, brief(listing))
		}
		for _, l := range got.Lines {
			if l.Container != "gateway" {
				t.Fatalf("a line of %q", l.Container)
			}
		}
		controlFree(t, "the gateway listing", listing)
		// A shared container is not a project's.
		if _, _, code := logsCLI(t, "project", "logs", S.Ref, "--container", "gateway"); code != 1 {
			t.Errorf("project logs --container gateway: exit %d", code)
		}
	})
}
