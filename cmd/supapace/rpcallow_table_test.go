package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// Every admitted route is carried with a well-formed ref and id, and the
// near misses of each — a prefix, a suffix, a query, an encoded or doubled
// slash, an upper-case or short ref, a second "?", a fragment, trailing
// bytes — are refused.
func TestRPCAllow_NearMissesRefused(t *testing.T) {
	const ref = "abcdefghij0123456789"
	for _, r := range rpcRoutes {
		good := strings.NewReplacer("{ref}", ref, "{id}", "42").Replace(r.pattern)
		if !rpcAllow(r.method, good) {
			t.Errorf("control: %s %s refused", r.method, good)
			continue
		}
		bad := []string{
			good + "/", good + "x", good + "?", good + "?x=1", good + "&x=1", good + "#f", good + "%2F", good + "/.",
			good + "\n", good + "\x00", good + " ", "/" + good, strings.Replace(good, "/v1/", "/v1//", 1),
			strings.Replace(good, "/v1/", "/V1/", 1), strings.TrimPrefix(good, "/"), strings.Replace(good, "/", "%2F", 2),
			"/v2" + strings.TrimPrefix(good, "/v1"),
		}
		if !strings.HasSuffix(r.pattern, "{id}") { // one digit less is another id
			bad = append(bad, good[:len(good)-1])
		}
		if strings.Contains(r.pattern, "{ref}") {
			bad = append(bad,
				strings.Replace(good, ref, strings.ToUpper(ref), 1),
				strings.Replace(good, ref, ref[1:], 1),
				strings.Replace(good, ref, ref+"0", 1),
				strings.Replace(good, ref, ref[:19]+"-", 1),
				strings.Replace(good, ref, ref[:10]+"%2F"+ref[13:], 1),
				strings.Replace(good, ref, ref[:10]+"/"+ref[10:], 1),
				strings.Replace(good, ref, "..", 1),
				strings.Replace(good, ref, "", 1),
			)
		}
		if strings.Contains(r.pattern, "{id}") {
			for _, id := range []string{"0", "042", "-1", "4 2", "1e3", "0x1", "12345678901234567890", ""} {
				bad = append(bad, strings.Replace(good, "42", id, 1))
			}
		}
		if strings.Contains(r.pattern, "?") {
			bad = append(bad,
				good+"&ref="+ref, good+"?ref="+ref, good+";x", good+"+",
				strings.Replace(good, "?ref=", "?REF=", 1), strings.Replace(good, "?ref=", "?ref%3D", 1),
				strings.Replace(good, "?ref=", "?x=1&ref=", 1), strings.Replace(good, "?ref=", "/?ref=", 1),
				strings.Replace(good, "?ref=", "?ref==", 1), strings.Replace(good, "?ref=", "%3Fref=", 1),
				strings.Replace(good, "operations?", "operation?", 1),
			)
		}
		for _, m := range []string{strings.ToLower(r.method), "HEAD", "OPTIONS", r.method + " "} {
			if rpcAllow(m, good) {
				t.Errorf("%q %s allowed", m, good)
			}
		}
		for _, b := range bad {
			if b == good {
				continue
			}
			if _, ok := rpcMatch(r.method, b); ok {
				t.Errorf("%s %q allowed", r.method, b)
			}
		}
	}
	// A bare ref where a pattern's query segment stands, and the query on
	// the other operations route, are not the one query carried.
	for _, p := range []string{"/v1/" + ref, "/v1/operations/" + ref, "/v1/operations?id=42", "/v1/projects?ref=" + ref,
		"/v1/operations?ref=" + ref + "/x", "/v1/fleet/import/" + ref + "/offer?ref=" + ref} {
		for _, m := range []string{"GET", "POST", "PUT"} {
			if rpcAllow(m, p) {
				t.Errorf("%s %s allowed", m, p)
			}
		}
	}
}

// A JSON request with anything after its document is refused before the
// daemon is asked; the same request alone reaches it. A request whose path
// only the daemon's router would clean is refused as well.
func TestFleetRPC_RefusesTrailingDataAndForeignPaths(t *testing.T) {
	const ref = "abcdefghij0123456789"
	sock := filepath.Join(t.TempDir(), "admin.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Write([]byte(`{"ok":true}`))
	})}
	go srv.Serve(ln)
	defer srv.Close()
	run := func(in string) (int, string) {
		var out bytes.Buffer
		code := fleetRPC(nil, client{sock: sock}, strings.NewReader(in), &out, io.Discard)
		return code, out.String()
	}
	good := `{"method":"GET","path":"/v1/projects/` + ref + `"}`
	if code, out := run(good + "\n"); code != 0 || !strings.Contains(out, `"status":200`) || calls.Load() != 1 {
		t.Fatalf("control: exit %d, %q, %d calls", code, out, calls.Load())
	}
	for name, in := range map[string]string{
		"a second document":                     good + "\n" + good + "\n",
		"bytes after the document":              good + "\nx",
		"bytes on the same line":                good + " x\n",
		"a second document, one line":           good + good + "\n",
		"a dot segment":                         `{"method":"GET","path":"/v1/projects/` + ref + `/../../projects"}` + "\n",
		"an encoded slash":                      `{"method":"GET","path":"/v1/projects/` + ref + `%2Fkeys"}` + "\n",
		"an unknown member":                     `{"method":"GET","path":"/v1/projects/` + ref + `","x":1}` + "\n",
		"a member twice":                        `{"method":"GET","path":"/v1/projects/` + ref + `","path":"/v1/projects/` + ref + `/keys"}` + "\n",
		"an extra query member":                 `{"method":"GET","path":"/v1/operations?ref=` + ref + `&state=failed"}` + "\n",
		"a body on a JSON GET framed as a blob": `{"method":"GET","path":"/v1/projects/` + ref + `","body_bytes":0}` + "\n",
	} {
		before := calls.Load()
		if code, _ := run(in); code != 2 || calls.Load() != before {
			t.Errorf("%s: exit %d, the daemon asked %d times", name, code, calls.Load()-before)
		}
	}
}

// An abort whose wipe the target refuses because it signed its claim says
// what to run next, and not that the import wipes itself: an import whose
// claim is signed is kept. Control: a wipe refused for another reason that
// no code names says the import wipes itself.
func TestMoveAbort_SignedClaimIsNotAnImportThatWipesItself(t *testing.T) {
	wipe := nodeB + " POST /v1/fleet/import/" + mvRef + "/wipe"
	rows := nodeB + " POST /v1/fleet/import/" + mvRef + "/rows"
	for _, code := range []string{"claim_signed", "bundle_refused"} {
		w := newWorld(t)
		w.fail[rows] = 1
		w.move("start")
		w.answer[wipe] = []string{code}
		_, errOut, exit := w.move("abort")
		if exit != 0 || strings.Contains(errOut, "wipes itself") != (code != "claim_signed") {
			t.Errorf("%s: %d %s", code, exit, errOut)
		}
	}
}
