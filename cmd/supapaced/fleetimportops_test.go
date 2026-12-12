package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/store"
)

var _ adminapi.FleetImportOps = ops{}

// The import routes' daemon side against the real store, with a fleet
// engine, a sealer and a record store the tests set.

const (
	impSource, impSelf = "node-a", "node-b"
	impLSN             = "0/9000028"
	impSecret          = "transfer-secret-of-the-test"
	impAccess          = "transfer-access-of-the-test"
	impSealed          = "sealed-file-content-of-the-import"
)

// impFleet signs for real (the store reads a release it is given) and
// answers the ledger as the test says: a key without a verdict is absent.
type impFleet struct {
	key ed25519.PrivateKey
	st  *store.Store // as the node's engine: a release is signed only of an epoch whose claim is stored

	mu       sync.Mutex
	verdicts map[string]fleet.Verdict
	unread   bool
	lost     bool // declared lost: Sign refuses, as the node's engine does
	signed   []fleet.Object
}

func (f *impFleet) Member() bool { return true }
func (f *impFleet) Self() string { return impSelf }
func (f *impFleet) Gate(context.Context, string, uint64) (fleet.GateResult, error) {
	return fleet.GateResult{State: fleet.GatePass}, nil
}

func (f *impFleet) Sign(ctx context.Context, o fleet.Object) ([]byte, error) {
	if o.Type != fleet.TypeClaim {
		if _, err := f.st.GetFleetToken(ctx, o.Ref, int64(o.Epoch), "claim"); err != nil {
			return nil, fmt.Errorf("no claim of this node's is stored at epoch %d: %w", o.Epoch, err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lost {
		return nil, fmt.Errorf("%w; it signs nothing", fleet.ErrNodeLost)
	}
	f.signed = append(f.signed, o)
	o.Fleet, o.Signer = "f1", impSelf
	return fleet.Sign(f.key, o)
}

func (f *impFleet) Judge(_ context.Context, keys ...string) (map[string]fleet.Verdict, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]fleet.Verdict{}
	for _, k := range keys {
		v, ok := f.verdicts[k]
		switch {
		case f.unread:
			v = fleet.Verdict{State: fleet.Unknown, Reason: fleet.ReasonUnreadable}
		case !ok:
			v = fleet.Verdict{State: fleet.Absent}
		}
		out[k] = v
	}
	return out, nil
}

// impSealer keeps the import's "sealed" file as the real one does, so that
// what is left in the import directory can be seen.
type impSealer struct {
	p nodecfg.Paths

	mu        sync.Mutex
	hdr       map[string]fleet.BundleHeader // by ref
	inner     map[string]string             // by ref: the project its sealed rows are of, when another
	offers    []offsite.ImportSecrets
	forgotten []string
	offerErr  error
	onOffer   func() // called once the secrets are sealed
}

func (s *impSealer) file(ref string) string {
	return filepath.Join(s.p.FleetImportDir(), ref+".sealed")
}

func (s *impSealer) Offer(_ context.Context, ref string, epoch uint64, src offsite.ImportSecrets) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.offerErr != nil {
		return nil, s.offerErr
	}
	s.offers = append(s.offers, src)
	if err := os.MkdirAll(s.p.FleetImportDir(), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(s.file(ref), []byte(impSealed), 0o600); err != nil {
		return nil, err
	}
	if s.onOffer != nil {
		s.onOffer()
	}
	return []byte(fmt.Sprintf("offer %s %d #%d", ref, epoch, len(s.offers))), nil
}

func (s *impSealer) Seal(context.Context, fleet.BundleHeader, []byte, []byte) ([]byte, error) {
	return nil, errors.New("not in this test")
}

func (s *impSealer) Open(_ context.Context, bundle []byte) (fleet.BundleHeader, []byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ref, ok := strings.CutPrefix(string(bundle), "bundle of ")
	h, known := s.hdr[ref]
	if !ok || !known {
		return fleet.BundleHeader{}, nil, errors.New("not sealed by the source")
	}
	if of := s.inner[ref]; of != "" {
		return h, []byte("rows of " + of), nil
	}
	return h, []byte("rows of " + ref), nil
}

func (s *impSealer) Forget(_ context.Context, ref string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgotten = append(s.forgotten, ref)
	if err := os.Remove(s.file(ref)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// impRecords writes the importing row as the real record store does.
type impRecords struct {
	t  *testing.T
	p  nodecfg.Paths // the test database
	st *store.Store

	bodies []string
	opts   []store.ImportOptions
	loaded []string
	bad    error
}

func (r *impRecords) ExportBody(context.Context, string) ([]byte, error) {
	return nil, errors.New("not in this test")
}
func (r *impRecords) WriteRecord(context.Context, string, string, io.Writer) (fleet.Hash, int, error) {
	return fleet.Hash{}, 0, errors.New("not in this test")
}

func (r *impRecords) ImportBody(ctx context.Context, ref string, body []byte, o store.ImportOptions) error {
	if r.bad != nil {
		return r.bad
	}
	// As the importer does: a body of another project is refused before any write.
	if string(body) != "rows of "+ref {
		return fmt.Errorf("%w: the body is not %s's", store.ErrConflict, ref)
	}
	r.bodies, r.opts = append(r.bodies, string(body)), append(r.opts, o)
	// Over a row a move left behind, or a new one.
	if p, err := r.st.GetProject(ctx, ref); err == nil && p.State != "aborted" && p.State != "moved" {
		return fmt.Errorf("%w: project is %s", store.ErrConflict, p.State)
	} else if err != nil {
		if _, err := r.st.CreateProject(ctx, store.NewProject{Ref: ref, Name: "moved in", Config: store.ProjectConfig{DiskQuotaMB: 8192, MemMB: 512, Layout: 2}}); err != nil {
			return err
		}
		dbExec(r.t, r.p, "delete from operation where ref = $1 and kind = 'create'", ref)
	}
	dbExec(r.t, r.p, "update project set state = 'importing', uid = null, subnet_index = null where ref = $1", ref)
	return nil
}

func (r *impRecords) CheckRecord(context.Context, string, string) error { return nil }

func (r *impRecords) LoadRecord(_ context.Context, ref, loc string, in io.Reader, want fleet.Hash) (int, error) {
	b, err := io.ReadAll(in)
	if err != nil {
		return 0, err
	}
	if fleet.HashOf(b) != want {
		return 0, errors.New("the record's hash differs")
	}
	r.loaded = append(r.loaded, ref+"@"+loc)
	return bytes.Count(b, []byte("\n")), nil
}

type impWorld struct {
	t   *testing.T
	p   nodecfg.Paths // the test database
	st  *store.Store
	d   *daemon
	o   ops
	fl  *impFleet
	sl  *impSealer
	rec *impRecords
}

var impRecord = []byte("archive/a\t1\nbackup/b\t2\n")

func newImpWorld(t *testing.T) *impWorld {
	t.Helper()
	p, _, st := realStore(t, false)
	_, key, err := ed25519.GenerateKey(nil)
	must(t, err)
	w := &impWorld{t: t, p: p, st: st, d: &daemon{p: nodecfg.Paths{Root: t.TempDir()}, st: st}}
	// The source is enrolled with the location the offers name.
	w.fl = &impFleet{key: key, st: st, verdicts: map[string]fleet.Verdict{fleet.EnrolKey(impSource): {State: fleet.Valid,
		Obj: &fleet.Object{Type: fleet.TypeEnrol, Node: impSource, Endpoint: "https://s3.example.test:9443", Bucket: "sp-a", Prefix: "node-a"}}}}
	w.sl = &impSealer{p: w.d.p, hdr: map[string]fleet.BundleHeader{}}
	w.rec = &impRecords{t: t, p: p, st: st}
	w.d.fleet, w.d.sealer, w.d.records = w.fl, w.sl, w.rec
	w.o = ops{w.d}
	old, oldPoll := importWipeWait, importWipePoll
	importWipeWait, importWipePoll = 40*time.Millisecond, 2*time.Millisecond
	t.Cleanup(func() { importWipeWait, importWipePoll = old, oldPoll })
	return w
}

func (w *impWorld) src() offsite.ImportSecrets {
	return offsite.ImportSecrets{Source: impSource, Location: offsite.ForeignLocation{Endpoint: "https://s3.example.test:9443", Region: "us-east-1",
		Bucket: "sp-a", Prefix: "node-a"}, Transfer: offsite.Credential{AccessKey: impAccess, SecretKey: impSecret}}
}

// offered makes this node's offer for ref at epoch 2 and the source's bundle
// header for it.
func (w *impWorld) offered(ref string) {
	w.t.Helper()
	w.sl.mu.Lock()
	w.sl.hdr[ref] = fleet.BundleHeader{Format: fleet.BundleFormat, Schema: store.SchemaVersion(), Fleet: "f1", Ref: ref, Epoch: 1, Source: impSource,
		Target: impSelf, Stanza: ref + "-1", Timeline: 1, LSN: impLSN, Set: "20260101-000000F", Record: fleet.HashOf(impRecord), RecordRows: 2}
	w.sl.mu.Unlock()
	w.claimed(ref, impSource)
	_, err := w.o.FleetImportOffer(context.Background(), ref, 2, w.src())
	must(w.t, err)
}

// claimed puts by's valid claim of ref at epoch 1 in the ledger.
func (w *impWorld) claimed(ref, by string) {
	w.fl.mu.Lock()
	defer w.fl.mu.Unlock()
	w.fl.verdicts[fleet.ProjectKey(fleet.TypeClaim, ref, 1)] = fleet.Verdict{State: fleet.Valid,
		Obj: &fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 1, Signer: by}}
}

// movedAway makes ref a project this node served and moved to node-c at
// epoch: its row moved, its own release stored, its files kept.
func (w *impWorld) movedAway(ref string, epoch int64) {
	w.t.Helper()
	ctx := context.Background()
	_, err := w.st.CreateProject(ctx, store.NewProject{Ref: ref, Name: "moved away", Config: store.ProjectConfig{DiskQuotaMB: 8192, MemMB: 512, Layout: 2}})
	must(w.t, err)
	dbExec(w.t, w.p, "delete from operation where ref = $1 and kind = 'create'", ref)
	dbExec(w.t, w.p, "update project set state = 'moved', moved_to = 'node-c', owner_epoch = $2 where ref = $1", ref, epoch)
	must(w.t, w.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: epoch, Kind: "claim", Body: []byte("this node's claim")}))
	must(w.t, w.st.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: epoch, Kind: "release", Body: []byte("this node's release to node-c")}))
}

// importing takes ref's import as far as its queued operation.
func (w *impWorld) importing(ref string) int64 {
	w.t.Helper()
	ctx := context.Background()
	w.offered(ref)
	must(w.t, w.o.FleetImportBundle(ctx, ref, []byte("bundle of "+ref)))
	must(w.t, w.o.FleetImportRecord(ctx, ref, bytes.NewReader(impRecord)))
	id, err := w.o.FleetImportRows(ctx, ref, false)
	must(w.t, err)
	return id
}

// release puts the source's valid release of epoch 1, naming target, in the ledger.
func (w *impWorld) release(ref, target string) fleet.Hash {
	h := fleet.HashOf([]byte("release of " + ref + " to " + target))
	w.fl.mu.Lock()
	defer w.fl.mu.Unlock()
	w.fl.verdicts[fleet.ProjectKey(fleet.TypeRelease, ref, 1)] = fleet.Verdict{State: fleet.Valid, Hash: h,
		Obj: &fleet.Object{Type: fleet.TypeRelease, Signer: impSource, Target: target, Record: fleet.HashOf(impRecord), LSN: impLSN}}
	return h
}

// worked ends wipe operation id as the worker's last step does.
func (w *impWorld) worked(ref string, id int64) {
	w.t.Helper()
	ctx := context.Background()
	must(w.t, w.st.StartOperation(ctx, id))
	must(w.t, w.st.MarkImportWiped(ctx, ref))
	must(w.t, w.st.FinishOperation(ctx, id, "done", ""))
	must(w.t, w.sl.Forget(ctx, ref))
}

func (w *impWorld) state(ref string) string {
	w.t.Helper()
	p, err := w.st.GetProject(context.Background(), ref)
	if errors.Is(err, store.ErrNotFound) {
		return ""
	}
	must(w.t, err)
	return p.State
}

func (w *impWorld) token(ref string, epoch int64, kind string) string {
	w.t.Helper()
	tok, err := w.st.GetFleetToken(context.Background(), ref, epoch, kind)
	if errors.Is(err, store.ErrNotFound) {
		return ""
	}
	must(w.t, err)
	return string(tok.Body)
}

// left is what the import directory holds.
func (w *impWorld) left() []string {
	w.t.Helper()
	es, err := os.ReadDir(w.d.p.FleetImportDir())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		w.t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// kinds are the kinds and states of ref's operations, oldest first.
func (w *impWorld) kinds(ref string) []string {
	w.t.Helper()
	all, err := w.st.ListOperations(context.Background(), ref)
	must(w.t, err)
	var out []string
	for _, op := range all {
		out = append(out, op.Kind+":"+op.State)
	}
	slices.Reverse(out)
	return out
}

func wantRefusal(t *testing.T, err error, code string) {
	t.Helper()
	var r *adminapi.ImportRefusal
	if !errors.As(err, &r) || r.Code != code {
		t.Fatalf("error %v, want a refusal %s", err, code)
	}
}

func wantConflict(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, store.ErrConflict) {
		t.Fatalf("error %v, want a conflict", err)
	}
}

// A second offer for a ref leaves nothing of the first: its offer, its
// bundle, its record file and its sealed secrets go before the new offer is
// made; an import that wrote its rows is wiped first, by its operation, and
// the offer waits for that. Control: a first offer on a node that holds
// nothing of the ref.
func TestOffer_WipesEarlierImport(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	ref := refN(1)
	w.offered(ref)
	if got := w.token(ref, 2, "offer"); got != "offer "+ref+" 2 #1" || len(w.sl.forgotten) != 1 {
		t.Fatalf("first offer %q, forgotten %v", got, w.sl.forgotten)
	}
	must(t, w.o.FleetImportBundle(ctx, ref, []byte("bundle of "+ref)))
	must(t, w.o.FleetImportRecord(ctx, ref, bytes.NewReader(impRecord)))
	if !slices.Equal(w.left(), []string{ref + ".record", ref + ".sealed"}) || w.token(ref, 1, "bundle") == "" {
		t.Fatalf("the first import left %v", w.left())
	}

	// Again, at another epoch: only the second remains.
	offer, err := w.o.FleetImportOffer(ctx, ref, 4, w.src())
	must(t, err)
	if string(offer) != "offer "+ref+" 4 #2" || w.token(ref, 4, "offer") != string(offer) || w.token(ref, 2, "offer") != "" || w.token(ref, 1, "bundle") != "" {
		t.Fatalf("after the second offer: %q, first offer %q, first bundle %q", offer, w.token(ref, 2, "offer"), w.token(ref, 1, "bundle"))
	}
	if !slices.Equal(w.left(), []string{ref + ".sealed"}) {
		t.Fatalf("the import directory holds %v", w.left())
	}
	// The first import's bundle no longer fits the offer.
	wantConflict(t, w.o.FleetImportBundle(ctx, ref, []byte("bundle of "+ref)))

	// An import whose rows are written is wiped by its operation first: the
	// offer is refused until that has ended, and then leaves nothing of it.
	r2 := refN(2)
	imp := w.importing(r2)
	_, err = w.o.FleetImportOffer(ctx, r2, 2, w.src())
	wantRefusal(t, err, "import_wiping")
	if got := w.kinds(r2); !slices.Equal(got, []string{"import:failed", "import-wipe:pending"}) || w.state(r2) != "importing" {
		t.Fatalf("%v, project %s", got, w.state(r2))
	}
	all, err := w.st.ListOperations(ctx, r2)
	must(t, err)
	w.worked(r2, all[0].ID)
	offer, err = w.o.FleetImportOffer(ctx, r2, 2, w.src())
	must(t, err)
	if w.state(r2) != "aborted" || w.token(r2, 2, "offer") != string(offer) || w.token(r2, 1, "bundle") != "" {
		t.Fatalf("project %s, offer %q", w.state(r2), w.token(r2, 2, "offer"))
	}
	// The new import is a new operation, never the wiped one's.
	must(t, w.o.FleetImportBundle(ctx, r2, []byte("bundle of "+r2)))
	must(t, w.o.FleetImportRecord(ctx, r2, bytes.NewReader(impRecord)))
	again, err := w.o.FleetImportRows(ctx, r2, false)
	must(t, err)
	if again == imp || w.state(r2) != "importing" {
		t.Fatalf("the new import is operation %d, the wiped one was %d", again, imp)
	}

	// Refused: an earlier import the source released to this node (it is not
	// wiped); a project this node serves; an offer from this node itself.
	r3 := refN(3)
	w.importing(r3)
	w.release(r3, impSelf)
	_, err = w.o.FleetImportOffer(ctx, r3, 2, w.src())
	wantRefusal(t, err, "released_here")
	if got := w.kinds(r3); !slices.Equal(got, []string{"import:pending"}) {
		t.Fatalf("%v", got)
	}
	r4 := refN(4)
	_, err = w.st.CreateProject(ctx, store.NewProject{Ref: r4, Name: "served", Config: store.ProjectConfig{DiskQuotaMB: 8192, MemMB: 512}})
	must(t, err)
	_, err = w.o.FleetImportOffer(ctx, r4, 2, w.src())
	wantConflict(t, err)
	own := w.src()
	own.Source = impSelf
	_, err = w.o.FleetImportOffer(ctx, refN(5), 2, own)
	wantConflict(t, err)
}

// The transfer credential and the sealed file's content reach no log line,
// no error text, no operation and no stored token, on the paths that succeed
// and on those that fail.
func TestOffer_SecretInNoLog(t *testing.T) {
	w := newImpWorld(t)
	logs := captureLogs(t)
	ctx := context.Background()
	ref := refN(1)
	var said []string
	say := func(err error) {
		if err != nil {
			said = append(said, err.Error())
		}
	}
	w.importing(ref)
	w.sl.offerErr = errors.New("the key could not be sealed")
	_, err := w.o.FleetImportOffer(ctx, refN(2), 2, w.src())
	say(err)
	w.sl.offerErr = nil
	_, err = w.o.FleetImportOffer(ctx, ref, 2, w.src()) // refused: an import is in flight
	say(err)
	w.fl.mu.Lock()
	w.fl.unread = true
	w.fl.mu.Unlock()
	_, err = w.o.FleetImportWipe(ctx, ref)
	say(err)
	old := importTTL
	importTTL = 0
	t.Cleanup(func() { importTTL = old })
	w.d.sweepImports(ctx)
	if len(said) != 3 || !strings.Contains(logs.String(), "stale import") {
		t.Fatalf("the paths were not taken: %v\n%s", said, logs.String())
	}
	src := w.src()
	said = append(said, logs.String(), fmt.Sprintf("%v %+v %#v %s", src, src, src, src))
	all, err := w.st.ListOperations(ctx, "")
	must(t, err)
	for _, op := range all {
		said = append(said, string(op.Params), string(op.Result), op.LastError)
	}
	for _, e := range []int64{1, 2} {
		for _, k := range []string{"offer", "bundle", "claim", "release"} {
			said = append(said, w.token(ref, e, k))
		}
	}
	for _, s := range said {
		for _, secret := range []string{impSecret, impAccess, impSealed} {
			if strings.Contains(s, secret) {
				t.Fatalf("a secret of the offer is in %.200q", s)
			}
		}
	}
	// Control: the sealer was given the credential, and it alone.
	if len(w.sl.offers) != 1 || w.sl.offers[0].Transfer.SecretKey != impSecret || w.sl.offers[0].Source != impSource {
		t.Fatalf("the sealer was given %d offers", len(w.sl.offers))
	}
}

// The record is kept only when its hash is the one the bundle's header
// names; rows loads it and removes it; a wipe of an import without rows
// removes it too.
func TestRecordFile_CheckedAndRemoved(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	ref := refN(1)
	w.offered(ref)
	file := filepath.Join(w.d.p.FleetImportDir(), ref+".record")
	// Before the bundle there is nothing to check it against.
	wantConflict(t, w.o.FleetImportRecord(ctx, ref, bytes.NewReader(impRecord)))
	wantConflict(t, w.o.FleetImportBundle(ctx, ref, []byte("bundle of "+refN(9)))) // not the source's seal
	must(t, w.o.FleetImportBundle(ctx, ref, []byte("bundle of "+ref)))
	_, err := w.o.FleetImportRows(ctx, ref, false)
	wantConflict(t, err) // no record yet
	// Another record: refused, nothing kept.
	wantConflict(t, w.o.FleetImportRecord(ctx, ref, strings.NewReader("archive/a\t1\nbackup/other\t2\n")))
	if got := w.left(); !slices.Equal(got, []string{ref + ".sealed"}) {
		t.Fatalf("a refused record left %v", got)
	}
	// Control: the record the header names.
	must(t, w.o.FleetImportRecord(ctx, ref, bytes.NewReader(impRecord)))
	fi, err := os.Stat(file)
	must(t, err)
	if b, _ := os.ReadFile(file); fi.Mode().Perm() != 0o600 || !bytes.Equal(b, impRecord) {
		t.Fatalf("the record file is %v with %q", fi.Mode(), b)
	}
	// rows: the bundle's rows, then the record's from that file, then the
	// file removed and the import queued.
	id, err := w.o.FleetImportRows(ctx, ref, true)
	must(t, err)
	if !slices.Equal(w.rec.bodies, []string{"rows of " + ref}) || w.rec.opts[0] != (store.ImportOptions{Loc: impSource, DropMembers: true}) ||
		!slices.Equal(w.rec.loaded, []string{ref + "@" + impSource}) {
		t.Fatalf("rows: %v %+v %v", w.rec.bodies, w.rec.opts, w.rec.loaded)
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the record file outlived its rows: %v", err)
	}
	if got := w.kinds(ref); !slices.Equal(got, []string{"import:pending"}) || w.state(ref) != "importing" {
		t.Fatalf("%v %s", got, w.state(ref))
	}
	again, err := w.o.FleetImportRows(ctx, ref, true)
	must(t, err)
	if again != id || len(w.rec.bodies) != 1 {
		t.Fatalf("a second rows made operation %d beside %d, %d row writes", again, id, len(w.rec.bodies))
	}
	wantConflict(t, w.o.FleetImportRecord(ctx, ref, bytes.NewReader(impRecord))) // the rows are written

	// A record that does not hold the rows the bundle counts queues nothing.
	r2 := refN(2)
	w.offered(r2)
	w.sl.mu.Lock()
	h := w.sl.hdr[r2]
	h.RecordRows = 3
	w.sl.hdr[r2] = h
	w.sl.mu.Unlock()
	must(t, w.o.FleetImportBundle(ctx, r2, []byte("bundle of "+r2)))
	must(t, w.o.FleetImportRecord(ctx, r2, bytes.NewReader(impRecord)))
	_, err = w.o.FleetImportRows(ctx, r2, false)
	wantConflict(t, err)
	if got := w.kinds(r2); len(got) != 0 {
		t.Fatalf("%v", got)
	}

	// A bundle whose header is this project's and whose rows are another's:
	// the importer is given the header's ref, refuses, and nothing is queued.
	r4 := refN(4)
	w.offered(r4)
	w.sl.mu.Lock()
	w.sl.inner = map[string]string{r4: refN(5)}
	w.sl.mu.Unlock()
	must(t, w.o.FleetImportBundle(ctx, r4, []byte("bundle of "+r4)))
	must(t, w.o.FleetImportRecord(ctx, r4, bytes.NewReader(impRecord)))
	writes := len(w.rec.bodies)
	_, err = w.o.FleetImportRows(ctx, r4, false)
	wantConflict(t, err)
	if got := w.kinds(r4); len(got) != 0 || len(w.rec.bodies) != writes || w.state(r4) != "" || w.state(refN(5)) != "" {
		t.Fatalf("%v, %d row writes, rows of %q and %q", got, len(w.rec.bodies)-writes, w.state(r4), w.state(refN(5)))
	}

	// A wipe of an import that wrote no rows removes the file, the offer, the
	// bundle and the sealed secrets, and queues nothing.
	r3 := refN(3)
	w.offered(r3)
	must(t, w.o.FleetImportBundle(ctx, r3, []byte("bundle of "+r3)))
	must(t, w.o.FleetImportRecord(ctx, r3, bytes.NewReader(impRecord)))
	id, err = w.o.FleetImportWipe(ctx, r3)
	must(t, err)
	if id != 0 || w.token(r3, 2, "offer") != "" || w.token(r3, 1, "bundle") != "" || slices.ContainsFunc(w.left(), func(n string) bool { return strings.HasPrefix(n, r3) }) {
		t.Fatalf("operation %d, left %v", id, w.left())
	}
	_, err = w.o.FleetImportWipe(ctx, r3)
	wantRefusal(t, err, "no_import")
}

// A wipe is refused once the source's valid release names this node, and
// while the ledger does not answer; before the release, and when the release
// names another node, it wipes.
func TestImportWipe_RefusedOnceReleased(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	ref := refN(1)
	imp := w.importing(ref)
	w.fl.mu.Lock()
	w.fl.unread = true
	w.fl.mu.Unlock()
	_, err := w.o.FleetImportWipe(ctx, ref)
	wantRefusal(t, err, "ledger_unreadable")
	w.fl.mu.Lock()
	w.fl.unread = false
	w.fl.mu.Unlock()
	w.release(ref, impSelf)
	_, err = w.o.FleetImportWipe(ctx, ref)
	wantRefusal(t, err, "released_here")
	if got := w.kinds(ref); !slices.Equal(got, []string{"import:pending"}) {
		t.Fatalf("a refused wipe changed the operations: %v", got)
	}
	// Control: no release (another ref), and a release to another node.
	r2 := refN(2)
	w.importing(r2)
	id, err := w.o.FleetImportWipe(ctx, r2)
	must(t, err)
	if got := w.kinds(r2); id == 0 || !slices.Equal(got, []string{"import:failed", "import-wipe:pending"}) {
		t.Fatalf("%d %v", id, got)
	}
	w.release(ref, "node-c")
	id, err = w.o.FleetImportWipe(ctx, ref)
	must(t, err)
	if op, err := w.st.GetOperation(ctx, imp); err != nil || op.State != "failed" || id == 0 {
		t.Fatalf("%+v %v", op, err)
	}
	again, err := w.o.FleetImportWipe(ctx, ref)
	must(t, err)
	if again != id {
		t.Fatalf("a second wipe is operation %d beside %d", again, id)
	}
}

// orderStore records the order of the give-back's two writes.
type orderStore struct {
	*store.Store
	mu    sync.Mutex
	order []string
}

func (s *orderStore) GiveBack(ctx context.Context, ref string, claim, release store.FleetToken) error {
	err := s.Store.GiveBack(ctx, ref, claim, release)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.order = append(s.order, fmt.Sprintf("give-back %v", err == nil))
	return err
}

func (s *orderStore) SubmitImportWipe(ctx context.Context, ref string) (int64, error) {
	state := ""
	if p, err := s.Store.GetProject(ctx, ref); err == nil {
		state = p.State
	}
	id, err := s.Store.SubmitImportWipe(ctx, ref)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.order = append(s.order, "wipe of a "+state+" project")
	return id, err
}

// A give-back records the release — the row moved, both tokens stored, in
// one transaction — before it queues the wipe, and answers the two tokens
// for the coordinator. It needs the source's valid release naming this node;
// a project that entered service is not given back.
func TestGiveBack_ReleaseBeforeWipe(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	os := &orderStore{Store: w.st}
	w.d.st = os
	ref := refN(1)
	w.importing(ref)

	// Before the source's release there is nothing to give back.
	_, err := w.o.FleetImportGiveBack(ctx, ref)
	wantRefusal(t, err, "not_released")
	w.release(ref, "node-c")
	_, err = w.o.FleetImportGiveBack(ctx, ref)
	wantRefusal(t, err, "not_released")
	relHash := w.release(ref, impSelf)
	w.fl.mu.Lock()
	w.fl.unread = true
	w.fl.mu.Unlock()
	_, err = w.o.FleetImportGiveBack(ctx, ref)
	wantRefusal(t, err, "ledger_unreadable")
	w.fl.mu.Lock()
	w.fl.unread = false
	w.fl.mu.Unlock()
	if w.state(ref) != "importing" || len(os.order) != 0 || len(w.fl.signed) != 0 {
		t.Fatalf("a refused give-back wrote: %s %v %v", w.state(ref), os.order, w.fl.signed)
	}

	toks, err := w.o.FleetImportGiveBack(ctx, ref)
	must(t, err)
	if !slices.Equal(os.order, []string{"give-back true", "wipe of a moved project"}) {
		t.Fatalf("order %v", os.order)
	}
	p, err := w.st.GetProject(ctx, ref)
	must(t, err)
	if p.State != "moved" || p.MovedTo != impSource || p.OwnerEpoch != 2 {
		t.Fatalf("%+v", p)
	}
	if got := w.kinds(ref); !slices.Equal(got, []string{"import:failed", "import-wipe:pending"}) {
		t.Fatalf("%v", got)
	}
	if len(toks) != 2 || toks[0].Key != fleet.ProjectKey(fleet.TypeClaim, ref, 2) || toks[1].Key != fleet.ProjectKey(fleet.TypeRelease, ref, 2) ||
		toks[0].Hash != fleet.HashOf(toks[0].Body).String() || string(toks[1].Body) != w.token(ref, 2, "release") {
		t.Fatalf("tokens %+v", toks)
	}
	claim, err := fleet.Decode(toks[0].Body)
	must(t, err)
	rel, err := fleet.Decode(toks[1].Body)
	must(t, err)
	if claim.Kind != fleet.KindMove || claim.Auth != relHash || claim.Epoch != 2 || rel.Target != impSource || rel.Epoch != 2 ||
		rel.Auth != fleet.HashOf(toks[0].Body) || rel.Record != fleet.HashOf(impRecord) || rel.LSN != impLSN {
		t.Fatalf("claim %+v\nrelease %+v", claim, rel)
	}
	// Again: the same tokens, nothing signed anew; and after the wipe too.
	again, err := w.o.FleetImportGiveBack(ctx, ref)
	must(t, err)
	if len(w.fl.signed) != 2 || !bytes.Equal(again[1].Body, toks[1].Body) {
		t.Fatalf("a second give-back signed again: %d", len(w.fl.signed))
	}
	all, err := w.st.ListOperations(ctx, ref)
	must(t, err)
	w.worked(ref, all[0].ID)
	again, err = w.o.FleetImportGiveBack(ctx, ref)
	must(t, err)
	if !bytes.Equal(again[0].Body, toks[0].Body) || w.state(ref) != "moved" || len(w.left()) != 0 {
		t.Fatalf("after the wipe: %s, left %v", w.state(ref), w.left())
	}
	// The wipe route does not take a given-back import.
	r3 := refN(3)
	w.importing(r3)
	w.release(r3, impSelf)
	_, err = w.o.FleetImportGiveBack(ctx, r3)
	must(t, err)
	_, err = w.o.FleetImportWipe(ctx, r3)
	wantRefusal(t, err, "given_back")

	// A project that entered service is not given back: nothing is signed.
	r2 := refN(2)
	w.importing(r2)
	w.release(r2, impSelf)
	c, err := w.fl.Sign(ctx, fleet.Object{Type: fleet.TypeClaim, Ref: r2, Epoch: 2, Kind: fleet.KindMove})
	must(t, err)
	must(t, w.st.PutFleetToken(ctx, store.FleetToken{Ref: r2, Epoch: 2, Kind: "claim", Body: c}))
	must(t, w.st.MarkFleetTokenPublished(ctx, r2, 2, "claim"))
	must(t, w.st.FinishImport(ctx, r2, 2))
	signed := len(w.fl.signed)
	_, err = w.o.FleetImportGiveBack(ctx, r2)
	wantConflict(t, err)
	if w.state(r2) != "active" || len(w.fl.signed) != signed || w.token(r2, 2, "release") != "" {
		t.Fatalf("a served project was given back: %s", w.state(r2))
	}
}

// The transfer credential goes only where the source's valid enrolment says
// the source keeps its projects: an offer naming another endpoint, bucket or
// prefix, or a source the ledger does not show enrolled, is refused before
// anything is sealed; an unread ledger refuses it too.
func TestOffer_LocationIsTheSourcesEnrolment(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	ref := refN(1)
	for code, change := range map[string]func(*offsite.ImportSecrets){
		"location_mismatch":   func(s *offsite.ImportSecrets) { s.Location.Endpoint = "https://elsewhere.example.test" },
		"source_not_enrolled": func(s *offsite.ImportSecrets) { s.Source = "node-z" },
	} {
		src := w.src()
		change(&src)
		_, err := w.o.FleetImportOffer(ctx, ref, 2, src)
		wantRefusal(t, err, code)
	}
	for _, change := range []func(*offsite.ImportSecrets){
		func(s *offsite.ImportSecrets) { s.Location.Bucket = "sp-other" },
		func(s *offsite.ImportSecrets) { s.Location.Prefix = "node-a/x" },
	} {
		src := w.src()
		change(&src)
		_, err := w.o.FleetImportOffer(ctx, ref, 2, src)
		wantRefusal(t, err, "location_mismatch")
	}
	w.fl.mu.Lock()
	w.fl.unread = true
	w.fl.mu.Unlock()
	_, err := w.o.FleetImportOffer(ctx, ref, 2, w.src())
	wantRefusal(t, err, "ledger_unreadable")
	if len(w.sl.offers) != 0 || w.token(ref, 2, "offer") != "" || len(w.left()) != 0 {
		t.Fatalf("a refused offer sealed something: %d offers, left %v", len(w.sl.offers), w.left())
	}
	// Control: the enrolment's own location.
	w.fl.mu.Lock()
	w.fl.unread = false
	w.fl.mu.Unlock()
	w.offered(ref)
	if len(w.sl.offers) != 1 || w.token(ref, 2, "offer") == "" {
		t.Fatal("the offer for the enrolled location was not made")
	}
}

// A node in no fleet answers every import route not_in_fleet.
func TestImportOps_NotInFleet(t *testing.T) {
	o := ops{&daemon{}}
	ctx := context.Background()
	_, err := o.FleetImportOffer(ctx, refN(1), 2, offsite.ImportSecrets{})
	errs := []error{err, o.FleetImportBundle(ctx, refN(1), nil), o.FleetImportRecord(ctx, refN(1), strings.NewReader(""))}
	_, err = o.FleetImportRows(ctx, refN(1), false)
	errs = append(errs, err)
	_, err = o.FleetImportPromote(ctx, refN(1), "release")
	errs = append(errs, err)
	_, err = o.FleetImportGiveBack(ctx, refN(1))
	errs = append(errs, err)
	_, err = o.FleetImportWipe(ctx, refN(1))
	for _, err := range append(errs, err) {
		if !errors.Is(err, adminapi.ErrNotInFleet) {
			t.Fatalf("error %v", err)
		}
	}
}

// An offer is refused at an epoch this node already held the project at: a
// row this node moved away keeps its files until the target has claimed, and
// an offer at its release's epoch would make that row pass for an import
// given back — which a give-back call, a second offer or the sweep then
// wipes, keys included. Control: an offer for a later epoch.
func TestOffer_RefusedAtAnEpochThisNodeHeld(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	ref := refN(1)
	w.movedAway(ref, 3)
	for _, epoch := range []uint64{2, 3} {
		_, err := w.o.FleetImportOffer(ctx, ref, epoch, w.src())
		wantConflict(t, err)
	}
	// A give-back call and the sweep find no import to wipe.
	w.o.FleetImportGiveBack(ctx, ref)
	old := importTTL
	importTTL = 0
	t.Cleanup(func() { importTTL = old })
	w.d.sweepImports(ctx)
	if got := w.kinds(ref); len(got) != 0 || w.token(ref, 3, "offer") != "" || len(w.left()) != 0 || len(w.sl.offers) != 0 {
		t.Fatalf("operations %v, offer %q, left %v: the kept copy of a moved project is being wiped", got, w.token(ref, 3, "offer"), w.left())
	}
	_, err := w.o.FleetImportOffer(ctx, ref, 5, w.src())
	must(t, err)
	if w.token(ref, 5, "offer") == "" || w.state(ref) != "moved" {
		t.Fatalf("the offer for a later epoch was not made: %s", w.state(ref))
	}
	// An import this node gave back at an epoch takes no new offer at it either.
	g := refN(2)
	w.importing(g)
	w.release(g, impSelf)
	_, err = w.o.FleetImportGiveBack(ctx, g)
	must(t, err)
	all, err := w.st.ListOperations(ctx, g)
	must(t, err)
	w.worked(g, all[0].ID)
	_, err = w.o.FleetImportOffer(ctx, g, 2, w.src())
	wantConflict(t, err)
	if w.token(g, 2, "offer") != "" || w.token(g, 2, "release") == "" {
		t.Fatal("an offer was stored at the epoch of a give-back")
	}
}

// An object at the release's key that is not valid decides nothing: it is
// neither a release nor the absence of one. The import is not wiped on it —
// by the route, by a new offer or by the sweep — and not given back.
// Control: with no object at the key the wipe runs (TestImportWipe_RefusedOnceReleased).
func TestImportWipe_ReleaseNotValidDecidesNothing(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	ref := refN(1)
	w.importing(ref)
	w.fl.mu.Lock()
	w.fl.verdicts[fleet.ProjectKey(fleet.TypeRelease, ref, 1)] = fleet.Verdict{State: fleet.Invalid, Reason: fleet.ReasonTooManyVersion}
	w.fl.mu.Unlock()
	_, err := w.o.FleetImportWipe(ctx, ref)
	wantRefusal(t, err, "release_not_valid")
	_, err = w.o.FleetImportGiveBack(ctx, ref)
	wantRefusal(t, err, "release_not_valid")
	_, err = w.o.FleetImportOffer(ctx, ref, 2, w.src())
	wantRefusal(t, err, "release_not_valid")
	old := importTTL
	importTTL = 0
	t.Cleanup(func() { importTTL = old })
	w.d.sweepImports(ctx)
	if got := w.kinds(ref); !slices.Equal(got, []string{"import:pending"}) || w.state(ref) != "importing" || w.token(ref, 2, "offer") == "" {
		t.Fatalf("an import was wiped on an object that is not valid: %v, %s", got, w.state(ref))
	}
}

// An offer whose token was not stored leaves nothing sealed: no sweep would
// find it. So does one a stop cut between the two: the sweep removes what
// the import directory holds for a ref without an offer, and nothing else.
func TestOffer_NothingSealedWithoutItsToken(t *testing.T) {
	w := newImpWorld(t)
	ref := refN(1)
	cctx, cancel := context.WithCancel(context.Background())
	w.sl.onOffer = cancel // the caller went away once the secrets were sealed
	_, err := w.o.FleetImportOffer(cctx, ref, 2, w.src())
	if err == nil || w.token(ref, 2, "offer") != "" || len(w.left()) != 0 {
		t.Fatalf("error %v, offer %q, left %v", err, w.token(ref, 2, "offer"), w.left())
	}
	w.sl.onOffer = nil

	ctx := context.Background()
	orphan, kept := refN(2), refN(3)
	w.offered(kept)
	dir := w.d.p.FleetImportDir()
	for _, name := range []string{orphan + ".sealed", orphan + ".record", orphan + ".record.part", "README"} {
		must(t, os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600))
	}
	w.d.sweepImports(ctx)
	got := w.left()
	slices.Sort(got)
	if !slices.Equal(got, []string{"README", kept + ".sealed"}) || !slices.Contains(w.sl.forgotten, orphan) {
		t.Fatalf("left %v, forgotten %v", got, w.sl.forgotten)
	}
}

// The rows of a bundle are written only once the ledger shows the bundle's
// source as the project's owner at the bundle's epoch: until then a row this
// node keeps of the project (moved away, fenced) is not replaced. A read the
// ledger did not answer refuses, to be tried again. Control: the source's
// valid claim.
func TestImportRows_NeedTheSourcesClaim(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	ref := refN(1)
	w.movedAway(ref, 1) // released to node-c, which has not claimed
	w.sl.mu.Lock()
	w.sl.hdr[ref] = fleet.BundleHeader{Format: fleet.BundleFormat, Schema: store.SchemaVersion(), Fleet: "f1", Ref: ref, Epoch: 2, Source: impSource,
		Target: impSelf, Stanza: ref + "-1", Timeline: 1, LSN: impLSN, Set: "20260101-000000F", Record: fleet.HashOf(impRecord), RecordRows: 2}
	w.sl.mu.Unlock()
	_, err := w.o.FleetImportOffer(ctx, ref, 3, w.src())
	must(t, err)
	must(t, w.o.FleetImportBundle(ctx, ref, []byte("bundle of "+ref)))
	must(t, w.o.FleetImportRecord(ctx, ref, bytes.NewReader(impRecord)))
	ck := fleet.ProjectKey(fleet.TypeClaim, ref, 2)
	set := func(v fleet.Verdict, unread bool) {
		w.fl.mu.Lock()
		defer w.fl.mu.Unlock()
		w.fl.verdicts[ck], w.fl.unread = v, unread
	}
	for code, v := range map[string]fleet.Verdict{
		"not_owner":         {State: fleet.Absent},
		"claim_not_valid":   {State: fleet.Invalid, Reason: fleet.ReasonWrongSigner},
		"not_owner ":        {State: fleet.Valid, Obj: &fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 2, Signer: "node-c"}},
		"ledger_unreadable": {},
	} {
		set(v, v.State == fleet.Unknown)
		_, err := w.o.FleetImportRows(ctx, ref, false)
		wantRefusal(t, err, strings.TrimSpace(code))
	}
	if w.state(ref) != "moved" || len(w.rec.bodies) != 0 || len(w.rec.loaded) != 0 || !slices.Contains(w.left(), ref+".record") {
		t.Fatalf("rows were written without the source's claim: %s, %v", w.state(ref), w.rec.bodies)
	}
	set(fleet.Verdict{State: fleet.Valid, Obj: &fleet.Object{Type: fleet.TypeClaim, Ref: ref, Epoch: 2, Signer: impSource}}, false)
	id, err := w.o.FleetImportRows(ctx, ref, false)
	must(t, err)
	if id == 0 || w.state(ref) != "importing" {
		t.Fatalf("operation %d, %s", id, w.state(ref))
	}
}

// The wipe names its refusal over a signed claim: the caller promotes or
// gives back, where a plain conflict — another operation of the project open
// — is waited out. Control: with neither, the same wipe is queued.
func TestImportWipe_ClaimSignedHasItsOwnCode(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	claimed, busy, ctl := refN(1), refN(2), refN(3)
	for _, ref := range []string{claimed, busy, ctl} {
		w.importing(ref)
	}
	must(t, w.st.PutFleetToken(ctx, store.FleetToken{Ref: claimed, Epoch: 2, Kind: "claim", Body: []byte("this node's claim of epoch 2")}))
	_, err := w.o.FleetImportWipe(ctx, claimed)
	wantRefusal(t, err, "claim_signed")
	if got := w.kinds(claimed); !slices.Equal(got, []string{"import:pending"}) {
		t.Fatalf("a refused wipe changed the operations: %v", got)
	}
	dbExec(t, w.p, `insert into operation (ref, kind, state, epoch, generation)
		select ref, 'settings', 'pending', (select epoch from cp_meta), generation from project where ref = $1`, busy)
	_, err = w.o.FleetImportWipe(ctx, busy)
	wantConflict(t, err)
	var r *adminapi.ImportRefusal
	if errors.As(err, &r) {
		t.Fatalf("another operation open answered the refusal %s, want a plain conflict", r.Code)
	}
	if id, err := w.o.FleetImportWipe(ctx, ctl); err != nil || id == 0 {
		t.Fatalf("control: %d %v", id, err)
	}
}

// An import wiped while the source's release was not in the ledger is still
// given back once that release names this node: the node signs its claim and
// its release of the import's epoch, naming the source at the source's own
// record and position, and the row is moved. Without the release, and for a
// project aborted any other way, there is nothing to give back.
func TestGiveBack_OfAWipedImport(t *testing.T) {
	w := newImpWorld(t)
	ctx := context.Background()
	ref := refN(1)
	w.importing(ref)
	id, err := w.o.FleetImportWipe(ctx, ref)
	must(t, err)
	w.worked(ref, id)
	if w.state(ref) != "aborted" || w.token(ref, 2, "offer") != "" {
		t.Fatalf("after the wipe: %s", w.state(ref))
	}
	_, err = w.o.FleetImportGiveBack(ctx, ref)
	wantRefusal(t, err, "not_released")
	w.release(ref, "node-c")
	_, err = w.o.FleetImportGiveBack(ctx, ref)
	wantRefusal(t, err, "not_released")
	if w.state(ref) != "aborted" || len(w.fl.signed) != 0 {
		t.Fatalf("a refused give-back wrote: %s %v", w.state(ref), w.fl.signed)
	}

	relHash := w.release(ref, impSelf)
	toks, err := w.o.FleetImportGiveBack(ctx, ref)
	must(t, err)
	if len(toks) != 2 || toks[0].Key != fleet.ProjectKey(fleet.TypeClaim, ref, 2) || toks[1].Key != fleet.ProjectKey(fleet.TypeRelease, ref, 2) {
		t.Fatalf("tokens %+v", toks)
	}
	claim, err := fleet.Decode(toks[0].Body)
	must(t, err)
	rel, err := fleet.Decode(toks[1].Body)
	must(t, err)
	if claim.Kind != fleet.KindMove || claim.Auth != relHash || rel.Target != impSource || rel.Auth != fleet.HashOf(toks[0].Body) ||
		rel.Record != fleet.HashOf(impRecord) || rel.LSN != impLSN {
		t.Fatalf("claim %+v\nrelease %+v", claim, rel)
	}
	p, err := w.st.GetProject(ctx, ref)
	must(t, err)
	if p.State != "moved" || p.MovedTo != impSource || p.OwnerEpoch != 2 || w.token(ref, 0, store.TokenWiped) != "" {
		t.Fatalf("%+v", p)
	}
	again, err := w.o.FleetImportGiveBack(ctx, ref)
	must(t, err)
	if len(w.fl.signed) != 2 || !bytes.Equal(again[0].Body, toks[0].Body) || !bytes.Equal(again[1].Body, toks[1].Body) {
		t.Fatalf("a second give-back signed again: %d", len(w.fl.signed))
	}

	// Aborted, and never an import: refused, nothing signed.
	other := refN(2)
	_, err = w.st.CreateProject(ctx, store.NewProject{Ref: other, Name: "never imported", Config: store.ProjectConfig{DiskQuotaMB: 8192, MemMB: 512, Layout: 2}})
	must(t, err)
	dbExec(t, w.p, "update project set state = 'aborted' where ref = $1", other)
	w.release(other, impSelf)
	_, err = w.o.FleetImportGiveBack(ctx, other)
	wantConflict(t, err)
	if w.state(other) != "aborted" || len(w.fl.signed) != 2 {
		t.Fatalf("an aborted create was given back: %s", w.state(other))
	}
}

// An offer is for an epoch that leaves room to give the project back: this
// node's release at that epoch, the source's claim at the next. Above it the
// offer is refused and nothing of it stays: no sealed key, no token.
// Control: the highest epoch with that room is offered.
func TestImportOffer_EpochCeiling(t *testing.T) {
	ctx := context.Background()
	w := newImpWorld(t)
	impRef := refN(1)
	w.claimed(impRef, impSource)
	for _, e := range []uint64{fleet.MaxClaimEpoch, fleet.MaxClaimEpoch + 1} {
		_, err := w.o.FleetImportOffer(ctx, impRef, e, w.src())
		wantRefusal(t, err, "epoch_ceiling")
		if left := w.left(); len(left) != 0 || w.token(impRef, int64(e), "offer") != "" || len(w.sl.offers) != 0 {
			t.Fatalf("epoch %d refused and left %v, token %q, %d sealed", e, left, w.token(impRef, int64(e), "offer"), len(w.sl.offers))
		}
	}
	if _, err := w.o.FleetImportOffer(ctx, impRef, fleet.MaxClaimEpoch-1, w.src()); err != nil {
		t.Fatalf("control, epoch %d: %v", fleet.MaxClaimEpoch-1, err)
	}
	if w.token(impRef, fleet.MaxClaimEpoch-1, "offer") == "" || len(w.left()) != 1 {
		t.Fatalf("control: no offer kept (%v)", w.left())
	}
}
