package main

import (
	"bytes"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Amphoze/supapace/internal/jobio"
)

// ledgerStore is a store that answers a version listing (or refuses it),
// listing one version below the probe's place, and accepts or refuses a put
// and a delete, recording each put's conditional header and each delete.
type ledgerStore struct {
	mu     sync.Mutex
	list   int // the listing's status
	put    func(conditional bool) int
	del    func(version bool) int // nil: 403
	puts   []string
	dels   []string
	listed int
}

// probeVersion is the one version below the probe's place the store lists.
const probeVersion = "pre/.probe/fleet-0/del-1"

func (s *ledgerStore) serve(t *testing.T) (*httptest.Server, []byte) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case r.Method == http.MethodGet && r.URL.Query().Has("versions"):
			s.listed++
			w.WriteHeader(s.list)
			if s.list == 200 {
				v := ""
				if strings.HasPrefix(probeVersion, r.URL.Query().Get("prefix")) {
					v = `<Version><Key>` + probeVersion + `</Key><VersionId>v0</VersionId><IsLatest>true</IsLatest>` +
						`<LastModified>2026-01-01T00:00:00Z</LastModified><Size>5</Size></Version>`
				}
				w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?><ListVersionsResult><IsTruncated>false</IsTruncated>` + v + `</ListVersionsResult>`))
			}
		case r.Method == http.MethodPut:
			cond := r.Header.Get("If-None-Match") == "*"
			s.puts = append(s.puts, map[bool]string{true: "create", false: "put"}[cond]+" "+r.URL.Path)
			st := s.put(cond)
			if st == 200 {
				w.Header().Set("X-Amz-Version-Id", "v1")
			}
			w.WriteHeader(st)
		case r.Method == http.MethodDelete:
			s.dels = append(s.dels, r.URL.RequestURI())
			st := http.StatusForbidden
			if s.del != nil {
				st = s.del(r.URL.Query().Has("versionId"))
			}
			w.WriteHeader(st)
		default:
			w.WriteHeader(http.StatusNotImplemented)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
}

// newLedgerJob is a ledger job of mode, one credential pair, pointed at srv.
func newLedgerJob(t *testing.T, mode string, srv *httptest.Server, ca []byte) *replJob {
	t.Helper()
	j := newReplJob(t, "copy", closedPort(t).String())
	b, err := jobio.MarshalInput(jobio.Input{Kind: "ledger", Subject: "ledger", Repl: &jobio.ReplInput{Mode: mode}})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(replJobDir, "input.json"), b, 0o600)
	os.WriteFile(replCred, []byte(replAccess+"\n"+replSecret), 0o600)
	j.pointAt(srv, ca)
	return j
}

func ledgerRow(t *testing.T, j *replJob, code int) jobio.ProbeRow {
	t.Helper()
	v, fail, err := jobio.ParseResult("ledger", bytes.TrimSpace(j.out.Bytes()))
	r, ok := v.(jobio.LedgerResult)
	if code != 0 || err != nil || fail != nil || !ok || r.Mode != "readonly" || len(r.Rows) != 1 {
		t.Fatalf("exit %d %v %+v %s %s", code, err, fail, j.out.String(), j.errb.String())
	}
	j.noKeys(t)
	return r.Rows[0]
}

// The job program's readonly mode: with its one credential at the location
// it is given, a listing answered, then a create, a put, a delete-marker
// request and a version delete all refused (403) pass; a create, a put or
// either delete accepted, a listing refused or a put that answers something
// else fail. Nothing is put with an own location: there is none, and nothing
// is put or deleted outside the probe's place.
func TestReplicateCmd_LedgerReadOnly(t *testing.T) {
	denied := func(bool) int { return http.StatusForbidden }
	for name, c := range map[string]struct {
		list       int
		put        func(bool) int
		del        func(bool) int
		ok         bool
		puts, dels int
		want       string
	}{
		"refused":          {200, denied, nil, true, 2, 2, "a create, a put, a delete marker and a version delete were refused"},
		"create accepted":  {200, func(bool) int { return 200 }, nil, false, 1, 0, "accepted a write"},
		"put accepted":     {200, func(c bool) int { return map[bool]int{true: 403, false: 200}[c] }, nil, false, 2, 0, "accepted a write"},
		"marker accepted":  {200, denied, func(v bool) int { return map[bool]int{true: 403, false: 204}[v] }, false, 2, 2, "delete-marker request answered 204"},
		"version deleted":  {200, denied, func(v bool) int { return map[bool]int{true: 204, false: 403}[v] }, false, 2, 2, "version delete answered 204"},
		"no listing":       {403, denied, nil, false, 0, 0, "control:"},
		"write unanswered": {200, func(bool) int { return 503 }, nil, false, 1, 0, "unknown:"},
	} {
		t.Run(name, func(t *testing.T) {
			s := &ledgerStore{list: c.list, put: c.put, del: c.del}
			srv, ca := s.serve(t)
			j := newLedgerJob(t, "readonly", srv, ca)
			row := ledgerRow(t, j, run([]string{"replicate", "ledger"}))
			if row.OK != c.ok || !strings.Contains(row.Detail, c.want) || len(s.puts) != c.puts || len(s.dels) != c.dels {
				t.Errorf("%+v, puts %v, deletes %v", row, s.puts, s.dels)
			}
			for _, p := range append(slices.Clone(s.puts), s.dels...) {
				if f := strings.Fields(p); !strings.HasPrefix(f[len(f)-1], "/sp-projects/pre/.probe/") {
					t.Errorf("a write outside the probe's place: %s", p)
				}
			}
			if c.dels == 2 && !slices.ContainsFunc(s.dels, func(d string) bool { return strings.HasSuffix(d, "/pre/.probe/fleet-0/del-1?versionId=v0") }) {
				t.Errorf("the version listed was not the one asked deleted: %v", s.dels)
			}
		})
	}
}
