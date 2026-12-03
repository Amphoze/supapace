package main

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/bklimit"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/pgsock"
)

// location is one bucket of one endpoint, with the prefix every key there
// starts with: the ledger's, this node's projects location, or another node's.
type location struct {
	Endpoint, Region string
	PathStyle        bool
	CAPEM            string
	Bucket, Prefix   string
}

func ledgerLocation(l offsite.LedgerLocation) location {
	return location{Endpoint: l.Endpoint, Region: l.Region, PathStyle: l.PathStyle, CAPEM: l.CAPEM, Bucket: l.Bucket}
}

// ledgerJobs runs the daemon's ledger jobs, one at a time (they share one
// container name). The addresses a job is handed are the resolver's part of
// the saved set for its endpoint; an endpoint the set does not hold yet (a
// peer's location) is added for the job's life.
type ledgerJobs struct {
	mu  sync.Mutex
	ag  checkAgent
	res *resolver
}

// addrs returns endpoint's part of the set, adding it for the caller's job
// when it has none; release ends that.
func (l *ledgerJobs) addrs(ctx context.Context, endpoint string) ([]netip.AddrPort, func(), error) {
	set, err := l.res.addrsOf(endpoint)
	if err != nil {
		return nil, nil, err
	}
	if len(set) > 0 {
		return set, func() {}, nil
	}
	release := l.res.with(ctx, endpoint)
	if set, err = l.res.addrsOf(endpoint); err != nil || len(set) == 0 {
		release()
		if err == nil {
			err = fmt.Errorf("%s did not resolve to an address this node may reach", endpoint)
		}
		return nil, nil, err
	}
	return set, release, nil
}

func ownEnv(env map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range env {
		out[strings.Replace(k, "SUPAPACE_S3_", "SUPAPACE_S3_OWN_", 1)] = v
	}
	return out
}

func (l *ledgerJobs) run(ctx context.Context, in jobio.Input, env map[string]string, files map[string][]byte, set []netip.AddrPort,
	cred offsite.Credential) (jobio.LedgerResult, error) {
	b, err := jobio.MarshalInput(in)
	if err != nil {
		return jobio.LedgerResult{}, err
	}
	deadline, _ := bklimit.Deadline("ledger", 0, 0)
	if err := l.ag.EnsureBackupNetwork(ctx); err != nil {
		return jobio.LedgerResult{}, err
	}
	res, err := l.ag.RunJob(ctx, agent.JobSpec{Subject: "ledger", Kind: "ledger", Env: env, Files: files, Addrs: set, Input: b,
		Deadline: deadline, Cred: []byte(cred.AccessKey + "\n" + cred.SecretKey)})
	switch {
	case err != nil:
		return jobio.LedgerResult{}, fmt.Errorf("the ledger job left no result: %w", err)
	case len(res.Result) == 0:
		return jobio.LedgerResult{}, fmt.Errorf("the ledger job left no result (exit %d)", res.ExitCode)
	}
	v, fail, err := jobio.ParseResult("ledger", res.Result)
	switch {
	case err != nil:
		return jobio.LedgerResult{}, fmt.Errorf("the ledger job's result is refused: %w", err)
	case fail != nil:
		return jobio.LedgerResult{}, fmt.Errorf("the ledger job failed: %s: %s", fail.Code, pgsock.Sanitize(fail.Message, 256))
	}
	r := v.(jobio.LedgerResult)
	if r.Mode != in.Repl.Mode {
		return jobio.LedgerResult{}, errors.New("the ledger job answered another mode")
	}
	return r, nil
}

// read reads exact keys of the ledger with the ledger-read credential.
func (l *ledgerJobs) read(ctx context.Context, m offsite.FleetMember, s offsite.FleetSecrets, keys []string) ([]jobio.LedgerKey, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	set, release, err := l.addrs(ctx, m.Ledger.Endpoint)
	if err != nil {
		return nil, err
	}
	defer release()
	loc := ledgerLocation(m.Ledger)
	in := jobio.Input{Kind: "ledger", Subject: "ledger", Repl: &jobio.ReplInput{Mode: "read"}, LedgerKeys: keys}
	r, err := l.run(ctx, in, storeEnv(loc.Endpoint, loc.Region, loc.PathStyle, loc.Bucket, "", set), caFile(loc.CAPEM), set, s.LedgerRead)
	if err != nil {
		return nil, err
	}
	if len(r.Keys) != len(keys) {
		return nil, errors.New("the ledger job answered other keys than it was asked")
	}
	for i, k := range r.Keys {
		if k.Key != keys[i] {
			return nil, errors.New("the ledger job answered other keys than it was asked")
		}
	}
	return r.Keys, nil
}

// readOnly runs the write probe of the ledger-read credential at the ledger:
// every write refused, a listing answered as the control.
func (l *ledgerJobs) readOnly(ctx context.Context, m offsite.FleetMember, s offsite.FleetSecrets) jobio.ProbeRow {
	l.mu.Lock()
	defer l.mu.Unlock()
	set, release, err := l.addrs(ctx, m.Ledger.Endpoint)
	if err != nil {
		return probeFail(err)
	}
	defer release()
	loc := ledgerLocation(m.Ledger)
	in := jobio.Input{Kind: "ledger", Subject: "ledger", Repl: &jobio.ReplInput{Mode: "readonly"}}
	r, err := l.run(ctx, in, storeEnv(loc.Endpoint, loc.Region, loc.PathStyle, loc.Bucket, "", set), caFile(loc.CAPEM), set, s.LedgerRead)
	if err != nil {
		return probeFail(err)
	}
	return oneRow(r)
}

func probeFail(err error) jobio.ProbeRow {
	return jobio.ProbeRow{Name: "write-refused", OK: false, Detail: "unknown: " + pgsock.Sanitize(err.Error(), 256)}
}

func oneRow(r jobio.LedgerResult) jobio.ProbeRow {
	if len(r.Rows) != 1 {
		return probeFail(errors.New("the ledger job answered no row"))
	}
	row := r.Rows[0]
	row.Detail = pgsock.Sanitize(row.Detail, 256)
	return row
}

// refused runs the write probe of cred at target, with own (the credential's
// own location) as its control, and returns its row.
func (l *ledgerJobs) refused(ctx context.Context, target, own location, cred offsite.Credential) jobio.ProbeRow {
	l.mu.Lock()
	defer l.mu.Unlock()
	fail := probeFail
	tset, trel, err := l.addrs(ctx, target.Endpoint)
	if err != nil {
		return fail(err)
	}
	defer trel()
	oset, orel, err := l.addrs(ctx, own.Endpoint)
	if err != nil {
		return fail(err)
	}
	defer orel()
	env := storeEnv(target.Endpoint, target.Region, target.PathStyle, target.Bucket, target.Prefix, tset)
	for k, v := range ownEnv(storeEnv(own.Endpoint, own.Region, own.PathStyle, own.Bucket, own.Prefix, oset)) {
		env[k] = v
	}
	files := map[string][]byte{}
	if target.CAPEM != "" {
		files["ca.pem"] = []byte(target.CAPEM)
	}
	if own.CAPEM != "" {
		files["own-ca.pem"] = []byte(own.CAPEM)
	}
	all := append(append([]netip.AddrPort{}, tset...), oset...)
	in := jobio.Input{Kind: "ledger", Subject: "ledger", Repl: &jobio.ReplInput{Mode: "refused"}}
	r, err := l.run(ctx, in, env, files, all, cred)
	if err != nil {
		return fail(err)
	}
	return oneRow(r)
}
