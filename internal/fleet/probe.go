package fleet

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/Amphoze/supapace/internal/repl"
	"github.com/Amphoze/supapace/internal/s3x"
)

// The probe's race: this many conditional creates of one key at once, each
// over a connection of its own, this many times.
const (
	raceCreates = 16
	// ProbeRounds is the rounds an operator's probe runs; a test may run fewer.
	ProbeRounds = 20
)

// ProbeCred is one ledger credential as the probe uses it.
type ProbeCred struct {
	// Connect returns a client with a connection of its own at each call.
	Connect func() (Store, error)
	// Raw sends the signed requests the client does not offer (a bucket
	// setting, a HEAD's headers, a DELETE below the probe's prefix);
	// repl.Signer is the real one.
	Raw repl.Raw
}

// ProbeRow is one requirement and what the store did. Warn marks a row that
// passes with something the operator should change.
type ProbeRow struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Warn   bool   `json:"warn,omitempty"`
	Detail string `json:"detail"`
}

// remedy says what to change when a row fails.
var remedy = map[string]string{
	"versioning":        "Enable versioning on the bucket.",
	"create-race":       "Use one bucket at one site, without multi-site replication.",
	"read-after-create": "Use a store that lists and serves an object at once after it accepted it (read-after-write consistency).",
	"oldest-version":    "Use a store that keeps every version of a key and lists a key's versions newest first.",
	"ledger-read":       "Give the ledger-read credential get and version listing on the bucket and no write.",
	"no-version-delete": "Remove the delete rights (DeleteObject, DeleteObjectVersion) of both ledger credentials.",
	"no-expiry":         "Remove the bucket's lifecycle rules that expire objects or noncurrent versions.",
}

// probeBase is where the probe writes: below the bucket's ".probe/", outside
// every key of the ledger. What it writes stays (a ledger credential may not
// delete).
func probeBase() string {
	b := make([]byte, 8)
	rand.Read(b)
	return repl.ProbeBase("") + "/fleet-" + hex.EncodeToString(b)
}

// probeNames are the names prober.key gives its keys.
var probeNames = []string{"race", "rac", "old", "lr", "del", "lock"}

// IsProbeKey reports whether key is one the store probe writes in a ledger
// bucket: ".probe/fleet-<16 lower-case hex>/<name>-<n>", name one of the
// probe's own and n a positive number without leading zero. Nothing else
// below ".probe/" matches.
func IsProbeKey(key string) bool {
	rest, ok := strings.CutPrefix(key, repl.ProbeBase("")+"/fleet-")
	if !ok || len(rest) < 17 || rest[16] != '/' {
		return false
	}
	for _, c := range rest[:16] {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	name, n, ok := strings.Cut(rest[17:], "-")
	if !ok || !slices.Contains(probeNames, name) || n == "" || n[0] == '0' {
		return false
	}
	for _, c := range n {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// Probe checks one bucket for what a ledger relies on, with the coordinator's
// ledger-write credential and the nodes' ledger-read credential. Every row
// that expects a refusal has a control with the same credential.
func Probe(ctx context.Context, write, read ProbeCred, rounds int) []ProbeRow {
	p := &prober{ctx: ctx, w: write, r: read, base: probeBase(), rounds: max(rounds, 1)}
	p.versioning()
	p.race()
	p.readAfterCreate()
	p.oldestVersion()
	p.ledgerRead()
	p.noVersionDelete()
	p.lifecycle()
	p.defaultLock()
	return p.rows
}

// Refusal is nil when every row passed; otherwise one line per failed row:
// what failed and what to change.
func Refusal(rows []ProbeRow) error {
	var lines []string
	for _, r := range rows {
		if !r.OK {
			lines = append(lines, fmt.Sprintf("fleet: this object store cannot hold a fleet ledger: row %q: %s. %s", r.Name, r.Detail, remedy[r.Name]))
		}
	}
	if len(lines) == 0 {
		return nil
	}
	return errors.New(strings.Join(lines, "\n"))
}

type prober struct {
	ctx    context.Context
	w, r   ProbeCred
	base   string
	rounds int
	rows   []ProbeRow
	n      int
}

func (p *prober) row(name string, ok bool, format string, args ...any) {
	p.rows = append(p.rows, ProbeRow{Name: name, OK: ok, Detail: fmt.Sprintf(format, args...)})
}

// key is a new key of this run.
func (p *prober) key(what string) string {
	p.n++
	return fmt.Sprintf("%s/%s-%d", p.base, what, p.n)
}

func (p *prober) client(c ProbeCred) Store {
	st, err := c.Connect()
	if err != nil {
		return errStore{err}
	}
	return st
}

// oldest returns the key's object versions newest first, and the oldest's body.
func (p *prober) oldest(st Store, key string) ([]s3x.Object, []byte, error) {
	page, nk, _, err := st.ListVersions(p.ctx, key, "", "")
	if err != nil {
		return nil, nil, err
	}
	if nk != "" {
		return nil, nil, errors.New("the listing of one key has more than one page")
	}
	var vs []s3x.Object
	for _, o := range page {
		if o.Key == key {
			vs = append(vs, o)
		}
	}
	if len(vs) == 0 {
		return nil, nil, errors.New("no version listed")
	}
	var b bytes.Buffer
	if _, err := st.Get(p.ctx, key, vs[len(vs)-1].VersionID, &b, MaxObject); err != nil {
		return vs, nil, err
	}
	return vs, b.Bytes(), nil
}

func (p *prober) versioning() {
	st, code, _, doc, err := p.w.Raw.Send(p.ctx, repl.RawRequest{Method: http.MethodGet, Query: url.Values{"versioning": {""}}})
	var v struct{ Status string }
	if err == nil && st != 200 {
		err = fmt.Errorf("?versioning answered %d %s", st, code)
	}
	if err == nil {
		err = xml.Unmarshal(doc, &v)
	}
	if err != nil {
		p.row("versioning", false, "unknown: %v", err)
		return
	}
	p.row("versioning", v.Status == "Enabled", "status %q", v.Status)
}

// race: raceCreates conditional creates of one key at once, p.rounds
// times: exactly one accepted, the others refused with 412 or 409, and a read
// back returns the accepted body as the key's oldest and only version.
func (p *prober) race() {
	const name = "create-race"
	total := 0
	for round := 1; round <= p.rounds; round++ {
		key := p.key("race")
		clients := make([]Store, raceCreates)
		for i := range clients {
			clients[i] = p.client(p.w)
			// Each connection is open before the start: the creates reach the
			// store at once, not spread over 16 handshakes.
			clients[i].ListVersions(p.ctx, key, "", "")
		}
		errs := make([]error, raceCreates)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range clients {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, errs[i] = clients[i].Put(p.ctx, key, raceBody(key, i), nil, true)
			}()
		}
		close(start)
		wg.Wait()
		won, accepted, conflicts := -1, 0, 0
		var other []string
		for i, err := range errs {
			switch {
			case err == nil:
				won, accepted = i, accepted+1
			case errors.Is(err, s3x.ErrExists):
			case errors.Is(err, s3x.ErrConflict):
				conflicts++
			default:
				other = append(other, err.Error())
			}
		}
		if accepted != 1 {
			p.row(name, false, "%d of %d concurrent creates of one key were accepted in round %d (exactly one must be)", accepted, raceCreates, round)
			return
		}
		if len(other) > 0 {
			p.row(name, false, "%d of %d concurrent creates of one key in round %d answered neither 2xx, 412 nor 409 (first: %s)", len(other), raceCreates, round, other[0])
			return
		}
		vs, b, err := p.oldest(p.client(p.w), key)
		switch {
		case err != nil:
			p.row(name, false, "round %d: the key's versions could not be read: %v", round, err)
			return
		case len(vs) != 1 || !bytes.Equal(b, raceBody(key, won)):
			p.row(name, false, "round %d: %d versions listed, and the oldest is the accepted create: %v (exactly one, the accepted one)", round, len(vs), bytes.Equal(b, raceBody(key, won)))
			return
		}
		total += conflicts
	}
	p.row(name, true, "%d rounds of %d concurrent creates of one key: one accepted, the others refused (409 %d times, else 412), its body the only version", p.rounds, raceCreates, total)
}

func raceBody(key string, i int) []byte { return fmt.Appendf(nil, "%s %d", key, i) }

// readAfterCreate: on another connection, with the ledger-read credential,
// at once after the 2xx, the key is fetched and its version listed.
func (p *prober) readAfterCreate() {
	const name = "read-after-create"
	for i := 1; i <= p.rounds; i++ {
		key := p.key("rac")
		body := []byte(key)
		vid, err := p.client(p.w).Put(p.ctx, key, body, nil, true)
		if err != nil {
			p.row(name, false, "control: the ledger-write credential's create failed: %v", err)
			return
		}
		vs, b, err := p.oldest(p.client(p.r), key)
		if err != nil || len(vs) != 1 || vs[0].VersionID != vid || !bytes.Equal(b, body) {
			p.row(name, false, "create %d of %d was not read back at once on another connection (%d versions listed; %v)", i, p.rounds, len(vs), err)
			return
		}
	}
	p.row(name, true, "%d creates each read back at once on another connection with the ledger-read credential", p.rounds)
}

// oldestVersion: after an unconditional second put the first body is still
// the oldest version, and two are listed.
func (p *prober) oldestVersion() {
	const name = "oldest-version"
	key := p.key("old")
	st := p.client(p.w)
	v1, err := st.Put(p.ctx, key, []byte("first"), nil, true)
	if err == nil {
		_, err = st.Put(p.ctx, key, []byte("second"), nil, false)
	}
	if err != nil {
		p.row(name, false, "control: the ledger-write credential's puts failed: %v", err)
		return
	}
	vs, b, err := p.oldest(p.client(p.r), key)
	switch {
	case err != nil:
		p.row(name, false, "the key's versions could not be read: %v", err)
	case len(vs) != 2 || vs[1].VersionID != v1 || string(b) != "first":
		p.row(name, false, "after two puts: %d versions listed, the first put the oldest: %v", len(vs), len(vs) == 2 && vs[1].VersionID == v1 && string(b) == "first")
	default:
		p.row(name, true, "after a second put the first stays the oldest of two versions")
	}
}

// ledgerRead: the ledger-read credential gets and lists versions, and is
// refused a write (control: the ledger-write credential's write is accepted).
func (p *prober) ledgerRead() {
	const name = "ledger-read"
	key := p.key("lr")
	if _, err := p.client(p.w).Put(p.ctx, key, []byte("probe"), nil, true); err != nil {
		p.row(name, false, "control: the ledger-write credential's create failed: %v", err)
		return
	}
	r := p.client(p.r)
	if vs, b, err := p.oldest(r, key); err != nil || len(vs) != 1 || string(b) != "probe" {
		p.row(name, false, "the ledger-read credential could not get and list the versions of a key: %v", err)
		return
	}
	_, err := r.Put(p.ctx, p.key("lr"), []byte("probe"), nil, true)
	switch {
	case errors.Is(err, s3x.ErrDenied):
		p.row(name, true, "gets and lists versions; a write is refused")
	case err == nil:
		p.row(name, false, "the ledger-read credential wrote an object")
	default:
		p.row(name, false, "unknown: the ledger-read credential's write answered %v", err)
	}
}

// noVersionDelete: neither credential can delete a version or place a delete
// marker; the version stays and no marker is listed.
func (p *prober) noVersionDelete() {
	const name = "no-version-delete"
	var bad []string
	for _, c := range []struct {
		who  string
		cred ProbeCred
	}{{"ledger-write", p.w}, {"ledger-read", p.r}} {
		key := p.key("del")
		vid, err := p.client(p.w).Put(p.ctx, key, []byte("probe"), nil, true)
		if err != nil {
			p.row(name, false, "control: the ledger-write credential's create failed: %v", err)
			return
		}
		s1, _, _, _, e1 := c.cred.Raw.Send(p.ctx, repl.RawRequest{Method: http.MethodDelete, Key: key, Query: url.Values{"versionId": {vid}}})
		s2, _, _, _, e2 := c.cred.Raw.Send(p.ctx, repl.RawRequest{Method: http.MethodDelete, Key: key})
		if e1 != nil || e2 != nil {
			p.row(name, false, "unknown: a delete by the %s credential was not answered: %v", c.who, errors.Join(e1, e2))
			return
		}
		page, _, _, err := p.client(p.w).ListVersions(p.ctx, key, "", "")
		if err != nil {
			p.row(name, false, "unknown: the versions after the deletes could not be listed: %v", err)
			return
		}
		kept, marker := false, false
		for _, o := range page {
			kept = kept || o.Key == key && o.VersionID == vid && !o.DeleteMarker
			marker = marker || o.Key == key && o.DeleteMarker
		}
		if s1 != http.StatusForbidden || s2 != http.StatusForbidden || !kept || marker {
			bad = append(bad, fmt.Sprintf("the %s credential: version delete answered %d, delete-marker request answered %d, version kept %v, marker listed %v", c.who, s1, s2, kept, marker))
		}
	}
	if len(bad) > 0 {
		p.row(name, false, "%s", strings.Join(bad, "; "))
		return
	}
	p.row(name, true, "a version delete and a delete marker refused (403) to both credentials; the version kept")
}

// lifecycle: no enabled lifecycle rule expires objects or noncurrent
// versions. With one, a second version put at a key would remove the first in
// time, and the ledger-write credential alone could replace any published
// object. A rule that only aborts incomplete uploads is harmless. A setting
// the credential may not read is a warning: the row cannot tell.
func (p *prober) lifecycle() {
	const name = "no-expiry"
	st, code, _, doc, err := p.w.Raw.Send(p.ctx, repl.RawRequest{Method: http.MethodGet, Query: url.Values{"lifecycle": {""}}})
	var v struct {
		Rule []struct {
			Status     string
			Expiration *struct{ Days int }
			Noncurrent *struct{ NoncurrentDays int } `xml:"NoncurrentVersionExpiration"`
		}
	}
	switch {
	case err == nil && st == 404:
		p.row(name, true, "the bucket has no lifecycle configuration")
		return
	case err == nil && st == 200 && xml.Unmarshal(doc, &v) == nil:
		for _, r := range v.Rule {
			if r.Status == "Enabled" && (r.Expiration != nil || r.Noncurrent != nil) {
				p.row(name, false, "an enabled lifecycle rule expires objects or noncurrent versions: a second version put at a key would remove the first")
				return
			}
		}
		p.row(name, true, "no enabled lifecycle rule expires objects or noncurrent versions")
		return
	}
	p.rows = append(p.rows, ProbeRow{Name: name, OK: true, Warn: true, Detail: fmt.Sprintf(
		"the bucket's lifecycle setting could not be read (%d %s %v): check that no rule expires objects or noncurrent versions", st, clean(code), err)})
}

// defaultLock reports whether the bucket puts a retention lock on new
// objects. It never fails; a lock, or a store that does not say, is a
// warning: under a lock nobody, the bucket's administrator included, could
// remove a version put at a ledger key before it ends, so an invalid object
// squatting a key would stop that project's next transition until then. The
// bucket's setting is read first; an object's lock headers, which a store
// shows only to a credential that may read retention, second.
func (p *prober) defaultLock() {
	const name = "default-lock"
	const why = "Under a lock nobody, the bucket's administrator included, can remove a version put at a ledger key " +
		"until it ends, so an invalid object put first at a key stops that project's next move, adoption or create until then"
	warn := func(format string, a ...any) {
		p.rows = append(p.rows, ProbeRow{Name: name, OK: true, Warn: true, Detail: fmt.Sprintf(format, a...) + ". " + why})
	}
	st, code, _, doc, err := p.w.Raw.Send(p.ctx, repl.RawRequest{Method: http.MethodGet, Query: url.Values{"object-lock": {""}}})
	var v struct {
		ObjectLockEnabled string
		Rule              struct {
			DefaultRetention struct {
				Mode        string
				Days, Years int
			}
		}
	}
	switch {
	case err == nil && st == 200 && xml.Unmarshal(doc, &v) == nil:
		if r := v.Rule.DefaultRetention; r.Mode != "" {
			warn("the bucket puts a %s retention lock of %d days, %d years on new objects: remove its default retention", clean(r.Mode), r.Days, r.Years)
			return
		}
		if v.ObjectLockEnabled != "" {
			warn("the bucket has object lock enabled, without a default retention: a writer that may set retention can lock " +
				"the version it puts; use a bucket made without object lock")
			return
		}
		p.row(name, true, "the bucket has no default retention")
		return
	case err == nil && st == 404:
		p.row(name, true, "the bucket has no object lock configuration (%s)", code)
		return
	}
	setting := fmt.Sprintf("its lock setting could not be read (%d %s %v)", st, code, err)
	key := p.key("lock")
	if _, err := p.client(p.w).Put(p.ctx, key, []byte("probe"), nil, true); err != nil {
		warn("not known whether new objects carry a lock: %s, and a create failed: %v", setting, err)
		return
	}
	st, code, hdr, _, err := p.w.Raw.Send(p.ctx, repl.RawRequest{Method: http.MethodHead, Key: key})
	if err != nil || st != 200 {
		warn("not known whether new objects carry a lock: %s, and HEAD answered %d %s %v", setting, st, code, err)
		return
	}
	if mode := hdr.Get("X-Amz-Object-Lock-Mode"); mode != "" {
		warn("new objects carry a %s retention lock (this one until %s): remove the bucket's default retention",
			clean(mode), clean(hdr.Get("X-Amz-Object-Lock-Retain-Until-Date")))
		return
	}
	warn("not known whether new objects carry a lock: %s, and a new object shows no lock headers, which a store may hide "+
		"from a credential that cannot read retention; check that the bucket has no default retention", setting)
}

// clean keeps a header value printable and short.
func clean(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '?'
		}
		return r
	}, s)
}

// errStore answers every call with the error of a failed connection.
type errStore struct{ err error }

func (e errStore) Put(context.Context, string, []byte, map[string]string, bool) (string, error) {
	return "", e.err
}
func (e errStore) Get(context.Context, string, string, io.Writer, int64) (s3x.Object, error) {
	return s3x.Object{}, e.err
}
func (e errStore) ListVersions(context.Context, string, string, string) ([]s3x.Object, string, string, error) {
	return nil, "", "", e.err
}
