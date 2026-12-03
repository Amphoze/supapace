package alert

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// deadmanEvery is the period of the dead-man request; tests shorten it.
var deadmanEvery = 5 * time.Minute

// DeadmanEvery is the period of the dead-man request, for the texts that
// state it.
func DeadmanEvery() time.Duration { return deadmanEvery }

// DeadmanState is the record of the dead-man requests: the last that
// succeeded and the last that failed (RFC 3339), the failure's text (scheme
// and host of the address, never its path or query), and, when the last
// period made no request, why.
type DeadmanState struct {
	LastOK   string `json:"last_ok,omitempty"`
	LastFail string `json:"last_fail,omitempty"`
	Error    string `json:"error,omitempty"`
	Held     string `json:"held,omitempty"`
}

// DeadmanStanza is the stanza a node's request names: its node_id when that
// is a stanza, else "node".
func DeadmanStanza(nodeID string) string {
	if stanzaRE.MatchString(nodeID) {
		return nodeID
	}
	return "node"
}

// SetDeadman turns the dead-man request on: once a period, at the sender's
// round, the address is requested for stanza when healthy — the end of the
// node's last healthy round, zero when its last round failed — is after the
// previous period's try and the sender's own last round read the pending
// alerts. A round that fails, or one that stops coming, or a store the
// sender cannot read (no alert would be delivered), stops the requests:
// their absence is the signal. record gets the state after
// every period.
func (s *Sender) SetDeadman(stanza string, healthy func() time.Time, record func(DeadmanState)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dmStanza, s.dmHealthy, s.dmRecord = stanza, healthy, record
}

// deadmanTick makes the period's request, if the period is due.
func (s *Sender) deadmanTick(ctx context.Context, now time.Time) {
	s.mu.Lock()
	healthy, prev, noStore := s.dmHealthy, s.dmTry, s.noStore
	due := healthy != nil && (prev.IsZero() || now.Sub(prev) >= deadmanEvery)
	if due {
		s.dmTry = now
	}
	s.mu.Unlock()
	if !due {
		return
	}
	st := s.dmState
	if h := healthy(); h.IsZero() || !h.After(prev) {
		st.Held = "no healthy node round since the last period: no request made"
	} else if noStore {
		st.Held = "the alert round cannot read the pending alerts: no request made"
	} else {
		switch err := s.Ping(ctx, s.dmStanza); {
		case errors.Is(err, ErrNoDeadman):
			st.Held = "no dead-man address declared"
		case err != nil:
			st.LastFail, st.Error, st.Held = now.UTC().Format(time.RFC3339), err.Error(), ""
		default:
			st.LastOK, st.Error, st.Held = now.UTC().Format(time.RFC3339), "", ""
		}
	}
	s.dmState = st
	if s.dmRecord != nil {
		s.dmRecord(st)
	}
}

// SaveDeadmanState writes the record, 0600 in the run directory, by rename.
func SaveDeadmanState(p nodecfg.Paths, st DeadmanState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	path := p.DeadmanState()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".deadman.json.tmp-*") // 0600
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// LoadDeadmanState reads the record; none is the zero state.
func LoadDeadmanState(p nodecfg.Paths) (DeadmanState, error) {
	var st DeadmanState
	b, _, err := readFile(p.DeadmanState(), 4096)
	if errors.Is(err, fs.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	err = json.Unmarshal(b, &st)
	return st, err
}
