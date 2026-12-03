package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/repl"
	"github.com/Amphoze/supapace/internal/s3x"
)

func init() { commands["replicate"] = replicateCmd }

// The paths a replication job is given (the launcher's mount targets) and
// the client constructor: seams for the tests.
var (
	replJobDir = "/job"
	replCred   = "/cred"
	replRepo   = "/repo"
	replIndex  = "/index"
	replFetch  = "/fetch"
	replEnv    = os.Environ
	replBound  = repl.Bound
	newS3      = s3x.New
)

// replicateCmd is `supapaced replicate copy|rebuild|probe|fetch|ledger`, the
// program of a replication, probe, fetch or ledger job: it reads its credential file once,
// then its input, runs the mode and prints the one result line. Exit 0 with a result,
// 1 with a failure document, 2 for a usage error — an empty address set among
// them, refused before any client is made.
func replicateCmd(args []string) int {
	if len(args) != 1 || args[0] != "copy" && args[0] != "rebuild" && args[0] != "probe" && args[0] != "fetch" && args[0] != "ledger" {
		fmt.Fprintln(stderr, "usage: supapaced replicate copy|rebuild|probe|fetch|ledger")
		return 2
	}
	mode := args[0]
	env, err := repl.ReadEnv(replEnv())
	if errors.Is(err, repl.ErrNoAddrs) {
		fmt.Fprintln(stderr, err)
		return 2
	}
	if err != nil {
		return replFail("input", err)
	}
	pairs := 1 // copy and rebuild: the write pair; fetch: the read-only pair; ledger: the one it is given
	if mode == "probe" {
		pairs = 2
	}
	keys, err := repl.ReadCred(replCred, pairs)
	if err != nil {
		return replFail("credential", err)
	}
	replKeys = keys
	defer func() { replKeys = nil }()
	repl.Warn = func(s string) { fmt.Fprintln(stderr, "replicate: "+cleanText(scrub(s))) }
	in, err := replInput(mode)
	if err != nil {
		return replFail("input", err)
	}
	ca, err := repl.ReadCA(replJobDir + "/ca.pem")
	if err != nil {
		return replFail("input", fmt.Errorf("the CA bundle: %w", err))
	}
	bound := replBound(mode)
	cfg := env.Config(env.Bucket, keys[0], ca)
	if mode == "fetch" {
		// One GET may move a whole set file: the fetch bounds each call itself.
		bound = repl.FetchBound(in.MaxBytes)
		cfg.Timeout = bound
	}
	write, err := newS3(cfg)
	if err != nil {
		return replFail("input", err)
	}
	st := repl.NewBucket(write, env.Prefix)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	// The program's own bound, below its job's deadline: it always ends with a
	// result line that records what it did.
	ctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	var res any
	switch mode {
	case "copy":
		fd, oerr := syscall.Open(replIndex, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if oerr != nil {
			return replFail("index", oerr)
		}
		idx := os.NewFile(uintptr(fd), replIndex)
		defer idx.Close()
		if fi, serr := idx.Stat(); serr != nil || !fi.Mode().IsRegular() {
			return replFail("index", errors.New("the index is not a regular file"))
		}
		res, err = repl.Copy(ctx, in, replRepo, idx, st)
	case "rebuild":
		res, err = repl.Rebuild(ctx, in, st)
	case "probe":
		res, err = replProbe(ctx, in, env, keys, ca, write)
	case "ledger":
		res, err = replLedger(ctx, in, write, env)
	case "fetch":
		var plan io.Reader
		if !in.ListCurrent {
			fd, oerr := syscall.Open(replJobDir+"/plan", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
			if oerr != nil {
				return replFail("input", fmt.Errorf("the plan: %w", oerr))
			}
			f := os.NewFile(uintptr(fd), "plan")
			defer f.Close()
			if fi, serr := f.Stat(); serr != nil || !fi.Mode().IsRegular() {
				return replFail("input", errors.New("the plan is not a regular file"))
			}
			plan = f
		}
		res, err = repl.Fetch(ctx, in, plan, replFetch, st)
		if code := fetchCode(err); code != "" {
			return replFail(code, err)
		}
	}
	if errors.Is(err, repl.ErrInput) {
		return replFail("input", err)
	}
	if errors.Is(err, repl.ErrIndex) {
		return replFail("index", err)
	}
	if err != nil {
		return replFail(map[string]string{"copy": "repository", "rebuild": "store", "probe": "store", "ledger": "store"}[mode], err)
	}
	line, err := jobio.MarshalResult(res)
	if err != nil {
		return replFail("result", err)
	}
	stdout.Write(line)
	return 0
}

func replProbe(ctx context.Context, in jobio.Input, env repl.Env, keys []repl.Keys, ca string, write *s3x.Client) (jobio.ReplResult, error) {
	read, err := newS3(env.Config(env.Bucket, keys[1], ca))
	if err != nil {
		return jobio.ReplResult{}, err
	}
	t := repl.ProbeTargets{Write: repl.NewBucket(write, env.Prefix), Read: repl.NewBucket(read, env.Prefix)}
	if env.OtherBucket != "" {
		other, err := newS3(env.Config(env.OtherBucket, keys[0], ca))
		if err != nil {
			return jobio.ReplResult{}, err
		}
		t.Other = repl.NewBucket(other, env.Prefix)
	}
	u, err := url.Parse(env.Endpoint)
	if err != nil {
		return jobio.ReplResult{}, err
	}
	s := repl.NewSigner(write.HTTPClient(), u.Host, env.Bucket, env.Region, env.PathStyle, keys[0], env.Prefix)
	t.Raw = s
	return repl.Probe(ctx, in, t, s)
}

// replLedger runs a ledger job: a read of exact keys at the location it is
// given; the write probe there with its own location as the control
// (SUPAPACE_S3_OWN_*, own-ca.pem); or the write and delete probe of a
// credential that only reads, at the location it reads (no own location).
func replLedger(ctx context.Context, in jobio.Input, target *s3x.Client, env repl.Env) (jobio.LedgerResult, error) {
	switch in.Repl.Mode {
	case "read":
		return jobio.LedgerResult{OK: true, Mode: "read", Keys: fleet.ReadKeys(ctx, target, in.LedgerKeys)}, nil
	case "readonly":
		u, err := url.Parse(env.Endpoint)
		if err != nil {
			return jobio.LedgerResult{}, fmt.Errorf("%w: %v", repl.ErrInput, err)
		}
		raw := repl.NewSigner(target.HTTPClient(), u.Host, env.Bucket, env.Region, env.PathStyle, replKeys[0], env.Prefix)
		row := fleet.ReadOnly(ctx, target, raw, env.Prefix)
		row.Detail = cleanText(scrub(row.Detail))
		return jobio.LedgerResult{OK: true, Mode: "readonly", Rows: []jobio.ProbeRow{row}}, nil
	}
	own, err := repl.ReadOwnEnv(replEnv())
	if err != nil {
		return jobio.LedgerResult{}, fmt.Errorf("%w: %v", repl.ErrInput, err)
	}
	ca, err := repl.ReadCA(replJobDir + "/own-ca.pem")
	if err != nil {
		return jobio.LedgerResult{}, fmt.Errorf("%w: the own CA bundle: %v", repl.ErrInput, err)
	}
	oc, err := newS3(own.Config(own.Bucket, replKeys[0], ca))
	if err != nil {
		return jobio.LedgerResult{}, fmt.Errorf("%w: %v", repl.ErrInput, err)
	}
	row := fleet.Refused(ctx, target, env.Prefix, oc, own.Prefix)
	row.Detail = cleanText(scrub(row.Detail))
	return jobio.LedgerResult{OK: true, Mode: "refused", Rows: []jobio.ProbeRow{row}}, nil
}

// fetchCode is the code of a fetch's failure, "" for none: the one table
// from the program's errors to its codes; any other error is the store's.
func fetchCode(err error) string {
	for _, c := range []struct {
		err  error
		code string
	}{{repl.ErrInput, "input"}, {repl.ErrPath, "path"}, {repl.ErrMissing, "missing"}, {repl.ErrMismatch, "mismatch"},
		{repl.ErrQuota, "quota"}, {repl.ErrTooLarge, "too_large"}} {
		if errors.Is(err, c.err) {
			return c.code
		}
	}
	if err != nil {
		return "store"
	}
	return ""
}

// replInput reads /job/input.json (at most 1 MiB, a regular file) and
// checks it is an input of this mode.
func replInput(mode string) (jobio.Input, error) {
	f, err := os.OpenFile(replJobDir+"/input.json", os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return jobio.Input{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return jobio.Input{}, errors.New("the input is not a regular file of at most 1 MiB")
	}
	b := make([]byte, fi.Size())
	if _, err := f.ReadAt(b, 0); err != nil {
		return jobio.Input{}, err
	}
	in, err := jobio.ParseInput(b)
	if err != nil {
		return jobio.Input{}, err
	}
	kind := "replicate"
	if mode == "probe" || mode == "fetch" || mode == "ledger" {
		kind = mode
	}
	if mode == "ledger" {
		if in.Kind != kind { // its modes, read and refused, are checked by ParseInput
			return jobio.Input{}, errors.New("the input is not of kind ledger")
		}
		return in, nil
	}
	if mode != "fetch" && (in.Kind != kind || in.Repl == nil || in.Repl.Mode != mode) {
		return jobio.Input{}, fmt.Errorf("the input is not of kind %s, mode %s", kind, mode)
	}
	return in, nil
}

// replKeys are the job's keys, scrubbed from every text it prints: a store
// may echo the access key it was sent.
var replKeys []repl.Keys

// A key, and every beginning of it of at least scrubMin bytes (an echo the
// client cut), is replaced. Known limit: a key echoed in pieces shorter than
// that, or transformed, is not recognised.
func scrub(s string) string {
	for _, k := range replKeys {
		for _, v := range []string{k.Access, k.Secret} {
			for n := len(v); n >= scrubMin; n-- {
				s = strings.ReplaceAll(s, v[:n], "[key]")
			}
		}
	}
	return s
}

const scrubMin = 8

// cleanText keeps printable ASCII, other bytes as "?", at most 256 bytes.
func cleanText(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	if len(b) > 256 {
		b = b[:256]
	}
	return string(b)
}

// replFail prints a failure document: the message cleaned and cut to 256
// bytes. No error of the program carries a key: Keys never prints.
func replFail(code string, err error) int {
	line, merr := jobio.MarshalResult(jobio.Failure{Code: code, Message: cleanText(scrub(err.Error()))})
	if merr != nil {
		fmt.Fprintln(stderr, merr)
		return 1
	}
	stdout.Write(line)
	return 1
}
