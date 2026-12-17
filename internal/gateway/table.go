package gateway

import (
	"context"
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Amphoze/supapace/internal/jwtx"
	"github.com/Amphoze/supapace/internal/routes"
)

// project is one route entry, its keys already parsed and bounded.
type project struct {
	draining  bool
	asleep    bool     // served only once woken (wake.go)
	upstream  *url.URL // http://<platform address>:3000
	userRoles []string
	keys      []jwtx.Key
	stopped   bool
	aud       []string // an issuer token must carry one of these
	// defaultRole: the role of an issuer token without a role claim; "":
	// such a token is refused. Never set while aud is empty (build).
	defaultRole string
	rate        *routes.Rate // nil: no bucket
	realtime    *rtRoute     // nil: Realtime is off
	functions   *fnRoute     // nil: functions are off
	auth        string       // the Auth server, host:port; "": Auth is off
}

// rtRoute is a project's Realtime member.
type rtRoute struct {
	up                 string // the node's Realtime, host:port
	sockets, bytesPerS int
}

// table is an immutable snapshot of the route file.
type table struct {
	generation int64
	domain     string
	projects   map[string]*project
	idleStop   int           // seconds; 0: no project is reported idle
	fnIdle     time.Duration // a function runtime's idle period; 0: fnIdleStop
}

// Table holds the route table read from the route file. Requests read one
// snapshot each; a reload builds a complete new snapshot and swaps it in, and
// a file that fails to parse or validate leaves the last good one in place.
// Until a first good file is read the table is empty and every project request
// is answered 503.
type Table struct {
	path string
	cur  atomic.Pointer[table]

	mu      sync.Mutex    // serialises Reload
	changed chan struct{} // closed when a new snapshot is in use; under mu
	prev    os.FileInfo   // the file last read, good or bad
	reads   int           // files read, good or bad
}

func NewTable(path string) *Table { return &Table{path: path} }

// Generation is the generation of the table in use; 0 while none is.
func (t *Table) Generation() int64 {
	if tb := t.cur.Load(); tb != nil {
		return tb.generation
	}
	return 0
}

// Reload reads the route file if its inode, mtime or size changed since the
// last read. A file that cannot be read, parsed or validated returns an error and
// changes nothing; a bad file is not read again until it changes.
func (t *Table) Reload() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	fi, err := os.Stat(t.path)
	if err != nil {
		return err
	}
	if t.prev != nil && os.SameFile(t.prev, fi) && fi.ModTime().Equal(t.prev.ModTime()) && fi.Size() == t.prev.Size() {
		return nil
	}
	b, err := os.ReadFile(t.path)
	if err != nil {
		return err
	}
	t.prev = fi
	t.reads++
	f, err := routes.Parse(b)
	if err != nil {
		return err
	}
	tb, err := build(f)
	if err != nil {
		return err
	}
	t.cur.Store(tb)
	if t.changed != nil {
		close(t.changed)
		t.changed = nil
	}
	log.Printf("gateway: route table generation %d, %d projects", tb.generation, len(tb.projects))
	return nil
}

// Watch reloads the table every interval until ctx ends, logging each new
// error once.
func (t *Table) Watch(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	last := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		msg := ""
		if err := t.Reload(); err != nil {
			msg = err.Error()
		}
		if msg != last && msg != "" {
			log.Printf("gateway: route file ignored, last good table kept: %s", msg)
		}
		last = msg
	}
}

// build turns a parsed route file into a snapshot. Keys go through
// jwtx.KeyFromJWK, so one key outside its bounds refuses the whole file.
func build(f routes.File) (*table, error) {
	tb := &table{generation: f.Generation, domain: f.Domain, idleStop: f.IdleStopS, fnIdle: time.Duration(f.FnIdleStopS) * time.Second, projects: make(map[string]*project, len(f.Projects))}
	for ref, p := range f.Projects {
		u, err := url.Parse(p.Rest)
		if err != nil {
			return nil, fmt.Errorf("routes: %s: rest: %w", ref, err)
		}
		np := &project{draining: p.State == "draining", asleep: p.State == "asleep", upstream: u, userRoles: p.UserRoles,
			stopped: p.State == "stopped", aud: p.Aud, rate: p.Rate, defaultRole: p.DefaultRole}
		// A default role is in force only beside an audience list: without
		// one, a token the issuer signed for any other of its clients would
		// run as that role here. The admin API refuses the pair; a file
		// written any other way (a document stored before that rule, a
		// restored store) is held to it here, per project: the role is given
		// to no token, as a forbidden one is, and the table still loads.
		if len(p.Aud) == 0 {
			np.defaultRole = ""
		}
		if r := p.Realtime; r != nil { // Parse has checked the node's upstream is there
			np.realtime = &rtRoute{up: strings.TrimPrefix(f.Realtime, "http://"), sockets: r.Sockets, bytesPerS: r.BytesPerS}
		}
		if a := p.Auth; a != nil { // Parse has checked the address
			np.auth = strings.TrimPrefix(a.Addr, "http://")
		}
		if fr := p.Functions; fr != nil {
			np.functions = newFnRoute(fr)
		}
		for _, k := range p.Keys {
			key, err := jwtx.KeyFromJWK(k.KID, jwtx.Class(k.Class), k.N, k.E)
			if err != nil {
				return nil, fmt.Errorf("routes: %s: key %q: %w", ref, k.KID, err)
			}
			np.keys = append(np.keys, key)
		}
		tb.projects[ref] = np
	}
	return tb, nil
}

// Changed returns a channel closed once a snapshot newer than the one in use
// now is in use. Take it before reading the snapshot, so no change is missed.
func (t *Table) Changed() <-chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.changed == nil {
		t.changed = make(chan struct{})
	}
	return t.changed
}
