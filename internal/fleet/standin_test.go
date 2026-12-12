package fleet

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/repl"
	"github.com/Amphoze/supapace/internal/s3x"
	"github.com/Amphoze/supapace/internal/teststore"
)

// The ledger and its probe against a real store: the stand-in, or the second
// implementation (SUPAPACE_STANDIN_S3=second). Run with SUPAPACE_STANDIN_TEST=1.
const (
	standinName   = "s3.sp.test"
	standinBucket = "sp-ledger"
)

var (
	standin    *teststore.Store
	standinErr error
)

func TestMain(m *testing.M) {
	if os.Getenv("SUPAPACE_STANDIN_TEST") != "1" {
		os.Exit(m.Run())
	}
	standin, standinErr = teststore.Start("sp-fleet-standin", standinName, []teststore.Identity{
		{Name: "admin", Admin: true},
		{Name: "ledger-write", Read: []string{standinBucket}, List: []string{standinBucket}, Write: []string{standinBucket}},
		{Name: "ledger-read", Read: []string{standinBucket}, List: []string{standinBucket}},
	})
	if standinErr == nil {
		standinErr = makeLedgerBucket()
	}
	code := m.Run()
	standin.Close()
	os.Exit(code)
}

func standinConfig(id string) s3x.Config {
	k := standin.Keys[id]
	return s3x.Config{Endpoint: "https://" + standinName + ":9443", Region: "us-east-1", Bucket: standinBucket, PathStyle: true,
		AccessKey: k[0], SecretKey: k[1], CAPEM: standin.CA, Addrs: []netip.AddrPort{standin.Addr}, Timeout: 30 * time.Second}
}

func standinCred(t testing.TB, id string) ProbeCred {
	cfg := standinConfig(id)
	cl, err := s3x.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	k := standin.Keys[id]
	return ProbeCred{Connect: func() (Store, error) { return s3x.New(cfg) },
		Raw: repl.NewSigner(cl.HTTPClient(), standinName+":9443", standinBucket, "us-east-1", true, repl.Keys{Access: k[0], Secret: k[1]}, "")}
}

// makeLedgerBucket makes the bucket as an operator would for a ledger:
// versioning on, no retention lock. It waits until the store answers.
func makeLedgerBucket() error {
	cfg := standinConfig("admin")
	cl, err := s3x.New(cfg)
	if err != nil {
		return err
	}
	k := standin.Keys["admin"]
	sg := repl.NewSigner(cl.HTTPClient(), standinName+":9443", standinBucket, "us-east-1", true, repl.Keys{Access: k[0], Secret: k[1]}, "")
	ctx := context.Background()
	deadline := time.Now().Add(120 * time.Second)
	for {
		st, code, _, _, err := sg.Send(ctx, repl.RawRequest{Method: "PUT"})
		if err == nil && (st == 200 || code == "BucketAlreadyOwnedByYou") {
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the store did not make the bucket within 120 s: %d %s %v", st, code, err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	st, code, _, _, err := sg.Send(ctx, repl.RawRequest{Method: "PUT", Query: url.Values{"versioning": {""}},
		Body: []byte("<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>")})
	if err != nil || st != 200 {
		return fmt.Errorf("versioning: %d %s %v", st, code, err)
	}
	// The stand-in's write right includes deletes: a bucket policy denies them
	// to every credential (the second's users have no delete right anyway).
	st, code, _, _, err = sg.Send(ctx, repl.RawRequest{Method: "PUT", Query: url.Values{"policy": {""}}, Body: []byte(
		`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":["s3:DeleteObject","s3:DeleteObjectVersion"],"Resource":["arn:aws:s3:::` +
			standinBucket + `/*"]}]}`)})
	if err != nil || st/100 != 2 {
		return fmt.Errorf("policy: %d %s %v", st, code, err)
	}
	return nil
}

func needStandin(t *testing.T) {
	t.Helper()
	if standin == nil && standinErr == nil {
		t.Skip("stand-in tests run only with SUPAPACE_STANDIN_TEST=1")
	}
	if standinErr != nil {
		t.Fatalf("%s store: %v", teststore.Impl(), standinErr)
	}
}

// The store probe, for real, on a bucket made as a ledger's: versioned, no
// lock, deletes denied by a bucket policy. Both implementations pass every row.
func TestStandin_StoreProbe(t *testing.T) {
	needStandin(t)
	start := time.Now()
	// The stand-in takes about a second per losing create: fewer rounds there.
	rounds := ProbeRounds
	if teststore.Impl() == "standin" {
		rounds = 3
	}
	rows := Probe(context.Background(), standinCred(t, "ledger-write"), standinCred(t, "ledger-read"), rounds)
	t.Logf("%s store, probe in %v", teststore.Impl(), time.Since(start).Round(time.Millisecond))
	fail := map[string]bool{}
	for _, r := range rows {
		t.Logf("%-18s ok=%-5v warn=%-5v %s", r.Name, r.OK, r.Warn, r.Detail)
		if !r.OK {
			fail[r.Name] = true
		}
	}
	if len(fail) > 0 {
		t.Errorf("failed rows %v", fail)
	}
	if err := Refusal(rows); err != nil {
		t.Logf("refusal:\n%v", err)
	}
}

// Concurrent creates of one key through the ledger client, each on a
// connection of its own: one wins, every loser learns it lost and reads the
// winner, and the key holds one version.
func TestStandin_LedgerCreateRace(t *testing.T) {
	needStandin(t)
	w := newWorld(t)
	ctx := context.Background()
	run := "run-" + time.Now().Format("150405.000000000")
	ledger := func() *Ledger {
		cl, err := s3x.New(standinConfig("ledger-write"))
		if err != nil {
			t.Fatal(err)
		}
		return NewLedger(prefixed{cl, run + "/"}, pub(w.root), fleetName)
	}
	for _, n := range []string{"a", "b", "c"} {
		if out, v := ledger().Create(ctx, EnrolKey(n), w.enrol[n]); out != Won || v.State != Valid {
			t.Fatalf("enrolment of %s: %v %v %s", n, out, v.State, v.Reason)
		}
	}
	claim := w.claim("a", 1, KindCreate, Hash{})
	if out, v := ledger().Create(ctx, ProjectKey(TypeClaim, ref, 1), claim); out != Won || v.State != Valid {
		t.Fatalf("claim: %v %v %s", out, v.State, v.Reason)
	}
	key := ProjectKey(TypeRelease, ref, 1)
	const n = 16
	outs, vs, ls := make([]Outcome, n), make([]Verdict, n), make([]*Ledger, n)
	bodies := make([][]byte, n)
	for i := range n {
		ls[i] = ledger()
		bodies[i] = w.token("a", Object{Type: TypeRelease, Epoch: 1, Target: fmt.Sprintf("n%d", i), Auth: HashOf(claim), LSN: "0/1"})
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			outs[i], vs[i] = ls[i].Create(ctx, key, bodies[i])
		}()
	}
	close(start)
	wg.Wait()
	won := -1
	for i := range n {
		switch {
		case outs[i] == Won && won >= 0:
			t.Errorf("two winners: %d and %d", won, i)
		case outs[i] == Won:
			won = i
		case outs[i] != Lost:
			t.Errorf("create %d: %v %s", i, outs[i], vs[i].Reason)
		}
	}
	if won < 0 {
		t.Fatal("no winner")
	}
	for i := range n {
		if vs[i].State != Valid || vs[i].Hash != HashOf(bodies[won]) || vs[i].Versions != 1 {
			t.Errorf("create %d reads %v %s, %d versions, not the winner alone", i, vs[i].State, vs[i].Reason, vs[i].Versions)
		}
	}
	// A second version put on the enrolment's key is reported, and the oldest stays the object.
	cl, _ := s3x.New(standinConfig("ledger-write"))
	if _, err := (prefixed{cl, run + "/"}).Put(ctx, EnrolKey("a"), w.enrol["b"], nil, false); err != nil {
		t.Fatal(err)
	}
	if v := ledger().readRule(ctx, EnrolKey("a"), Oldest); v.State != Valid || v.Hash != HashOf(w.enrol["a"]) || v.Versions != 2 {
		t.Errorf("after a second version: %v %s, %d versions", v.State, v.Reason, v.Versions)
	}
	if v := ledger().readRule(ctx, LostKey("a"), AnyValid); v.State != Absent {
		t.Errorf("an absent key: %v %s", v.State, v.Reason)
	}
}

// prefixed puts a test's keys under a prefix of its own, so that runs share a bucket.
type prefixed struct {
	st *s3x.Client
	p  string
}

func (x prefixed) Put(ctx context.Context, key string, body []byte, meta map[string]string, ifAbsent bool) (string, error) {
	return x.st.Put(ctx, x.p+key, body, meta, ifAbsent)
}

func (x prefixed) Get(ctx context.Context, key, vid string, w io.Writer, max int64) (s3x.Object, error) {
	o, err := x.st.Get(ctx, x.p+key, vid, w, max)
	o.Key = strings.TrimPrefix(o.Key, x.p)
	return o, err
}

func (x prefixed) ListVersions(ctx context.Context, prefix, km, vm string) ([]s3x.Object, string, string, error) {
	if km != "" {
		km = x.p + km
	}
	page, nk, nv, err := x.st.ListVersions(ctx, x.p+prefix, km, vm)
	for i := range page {
		page[i].Key = strings.TrimPrefix(page[i].Key, x.p)
	}
	return page, strings.TrimPrefix(nk, x.p), nv, err
}
