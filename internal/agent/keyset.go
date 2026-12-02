package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Amphoze/supapace/internal/jwtx"
)

// KeySetOutcome is what SyncKeySet did with a project's REST key set.
type KeySetOutcome string

const (
	KeySetDone      KeySetOutcome = "done"
	KeySetUnchanged KeySetOutcome = "unchanged"
	KeySetOwed      KeySetOutcome = "owed: signal follows"
	KeySetNoService KeySetOutcome = "skipped: no running service"
)

// keySignalAge: a REST container younger than this is not sent the reload
// signal. Before the service has installed its handler the signal's default
// action ends the process, and the container has no restart policy.
const keySignalAge = 5 * time.Second

// keySource answers a project's stored keys.
type keySource = func(ctx context.Context, ref string) ([]jwtx.Key, error)

// keyState is the agent's key source and, per project, whether a reload
// signal is owed and how often the key-set file was replaced. mu is the
// key-set lock: SyncKeySet and EnsurePostgREST's rendering hold it while
// they ask the source and write the file, so an older set is never written
// back after a newer one.
type keyState struct {
	mu     sync.Mutex
	source atomic.Pointer[keySource]
	owed   map[string]bool
	count  map[string]uint64

	// rtMu orders the reads of the key source with the writes of a project's
	// key set to Realtime; rtSeen is, per project, the digest of the key set
	// last found in or written to Realtime's registry (syncRealtimeKeys).
	// ponytail: one lock for every project — a Realtime that does not answer
	// delays the others' writes by its call's bound; a lock per project if
	// that ever matters.
	rtMu   sync.Mutex
	rtSeen map[string][sha256.Size]byte
	// rtMissing: the projects whose row the last read found absent.
	rtMissing map[string]bool
}

// keyStates holds each Agent's keyState.
// ponytail: keyed by *Agent and never freed — one Agent per daemon; a test
// process keeps one entry per agent it made.
var keyStates sync.Map

func (a *Agent) keys() *keyState {
	if v, ok := keyStates.Load(a); ok {
		return v.(*keyState)
	}
	v, _ := keyStates.LoadOrStore(a, &keyState{owed: map[string]bool{}, count: map[string]uint64{}, rtSeen: map[string][sha256.Size]byte{}, rtMissing: map[string]bool{}})
	return v.(*keyState)
}

func (a *Agent) keySource() keySource {
	if p := a.keys().source.Load(); p != nil {
		return *p
	}
	return nil
}

// SetKeySource makes the route file's and the REST key set's keys come from
// f, asked by each writer while it holds the file's lock — set before the
// first write of either file. Without a source both are written from the
// specification.
func (a *Agent) SetKeySource(f func(ctx context.Context, ref string) ([]jwtx.Key, error)) {
	a.keys().source.Store(&f)
}

// OweKeySetSignal marks ref's reload signal owed; the daemon calls it for
// every live project at its start.
func (a *Agent) OweKeySetSignal(ref string) {
	ks := a.keys()
	ks.mu.Lock()
	ks.owed[ref] = true
	ks.mu.Unlock()
}

// replacedLocked records a replacement of ref's key-set file: the signal is
// owed. ks.mu is held.
func (ks *keyState) replacedLocked(ref string) {
	ks.count[ref]++
	ks.owed[ref] = true
}

// startCount is ref's replacement count, read under the key-set lock
// immediately before a start of its container is issued.
func (a *Agent) startCount(ref string) uint64 {
	ks := a.keys()
	ks.mu.Lock()
	defer ks.mu.Unlock()
	return ks.count[ref]
}

// started clears ref's owed signal after a start that returned, unless the
// file was replaced while the start was in flight (n is startCount's).
func (a *Agent) started(ref string, n uint64) {
	ks := a.keys()
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if ks.count[ref] == n {
		delete(ks.owed, ref)
	}
}

// writeKeySetLocked writes jwks as ref's key set when its bytes differ from
// the file's (always, with always set: the ensure's rendering renames on
// every call), and records a replacement only when they differ. ks.mu is
// held.
func (a *Agent) writeKeySetLocked(ks *keyState, ref string, jwks []byte, always bool) error {
	dir := a.postgrestDir(ref)
	old, err := os.ReadFile(filepath.Join(dir, postgrestKeys))
	same := err == nil && bytes.Equal(old, jwks)
	if same && !always {
		return nil
	}
	if err := writeFile(a.p, dir, postgrestKeys, jwks, 0o444, os.Geteuid(), os.Getegid()); err != nil {
		return err
	}
	if !same {
		ks.replacedLocked(ref)
	}
	return nil
}

// containerStarted is when the container's process last started (a seam).
var containerStarted = func(ctx context.Context, id string) (time.Time, error) {
	out, err := dockerRun(ctx, "container", "inspect", "--format", "{{.State.StartedAt}}", "--", id)
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, strings.TrimSpace(out))
}

// SyncKeySet renders ref's REST key set from the key source under the
// key-set lock; a rendering whose bytes differ from the file replaces it
// and owes the reload signal. An owed signal (SIGUSR2) is sent only while
// the node is contained, the container is running, ref's route entry is
// active and the container started at least keySignalAge ago; otherwise it
// stays owed (KeySetOwed). Without a container nothing is rendered or sent
// and nothing stays owed: its next start renders from the store. A failed
// signal is an error and stays owed. The same call brings the key set of
// ref's tenant row in the shared Realtime to the source's (syncRealtimeKeys):
// a key the store no longer holds is refused there too; its failure is an
// error beside the outcome.
func (a *Agent) SyncKeySet(ctx context.Context, ref string) (KeySetOutcome, error) {
	out, err := a.syncRESTKeySet(ctx, ref)
	if rerr := a.syncRealtimeKeys(ctx, ref); rerr != nil {
		return out, errors.Join(err, rerr)
	}
	return out, err
}

// syncRESTKeySet is SyncKeySet's part for the REST service.
func (a *Agent) syncRESTKeySet(ctx context.Context, ref string) (KeySetOutcome, error) {
	if err := checkRef(ref); err != nil {
		return "", err
	}
	src := a.keySource()
	if src == nil {
		return "", errors.New("agent: no key source")
	}
	ks := a.keys()
	ks.mu.Lock()
	defer ks.mu.Unlock()
	name := postgrestName(ref)
	c, err := dockerInspectContainer(ctx, name)
	if err != nil {
		return "", err
	}
	if c == nil {
		delete(ks.owed, ref)
		return KeySetNoService, nil
	}
	keys, err := src(ctx, ref)
	if err != nil {
		return "", fmt.Errorf("agent: keys of %s: %w", ref, err)
	}
	jwks, err := renderJWKS(keys)
	if err != nil {
		return "", err
	}
	if err := a.writeKeySetLocked(ks, ref, jwks, false); err != nil {
		return "", err
	}
	if !ks.owed[ref] {
		return KeySetUnchanged, nil
	}
	if a.ContainmentFailed() || !c.Running {
		return KeySetOwed, nil
	}
	if state, err := a.RouteState(ref); err != nil {
		return "", err
	} else if state != "active" {
		return KeySetOwed, nil
	}
	at, err := containerStarted(ctx, c.ID)
	if err != nil {
		return "", fmt.Errorf("agent: %s: start time: %w", name, err)
	}
	if time.Since(at) < keySignalAge {
		return KeySetOwed, nil
	}
	if _, err := dockerRun(ctx, "kill", "-s", "SIGUSR2", "--", name); err != nil {
		return "", fmt.Errorf("agent: reload signal to %s: %w", name, err)
	}
	delete(ks.owed, ref)
	return KeySetDone, nil
}
