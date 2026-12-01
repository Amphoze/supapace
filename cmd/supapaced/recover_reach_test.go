//go:build reach

package main

// The node proof of a recovery that follows a history left without segments.
// On a full node with the object-store stand-in, the daemon makes the control
// plane's set and archive and is then held; a first recovery from a copy of
// that state, started and pushed into its own repository, gives the history a
// node lost right after its promotion leaves in the store, and segments of
// its timeline. Each case then recovers a wiped node from a copy of the
// store's state under a prefix of its own — the escrow document names the
// prefix — so that no planted object outlives its case (objects are locked
// for a day). Every recovery runs the installed supapaced, as an operator
// does. The cases are split over two invocations (each on a fresh node): the
// recoveries that finish, then the denials.

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/s3x"
	"github.com/Amphoze/supapace/internal/store"
	"github.com/Amphoze/supapace/internal/walname"
)

const (
	proofBin     = "/opt/supapace/bin/supapaced" // the node's installed daemon
	proofS3      = "/var/lib/sp/s3"              // the harness's files of the stand-in
	proofHold    = "/run/sp-hold"                // the node's supervisor starts no daemon while it exists
	standinBytes = 2 << 30                       // the stand-in's data filesystem, as the harness makes it
	recoverLimit = 25 * time.Minute
)

// proofState is the store's state the daemon made, and what the first
// recovery added to it, as every case copies it.
type proofState struct {
	cpW, cpR    *s3x.Client
	esc         offsite.Escrow
	stanza, aid string
	tl          uint32       // the timeline of the newest segment of the base
	epoch       int64        // the control plane's epoch in the base
	base        []s3x.Object // the escrowed stanza's objects when the base was taken, below "cp/"
	newest      s3x.Object   // the base's newest segment
	later       []s3x.Object // genuine segments of timeline tl after the base's newest
	h1          []byte       // the repository's file of the first recovery's promotion history (timeline tl+1)
	own         []repoObject // segments of timeline tl+1 that the first recovery pushed
	run, dir    string
}

type repoObject struct {
	rel  string // below the repository's root: archive/<stanza>/...
	body []byte
}

var (
	proofOnce sync.Once
	proof     *proofState
	proofErr  error
)

// proofSetup sets the node up once per process: a failure fails every case.
func proofSetup(t *testing.T, copies int) *proofState {
	t.Helper()
	if _, err := os.Stat("/run/sp-node-ready"); err != nil || os.Getenv("SUPAPACE_HOST") == "1" {
		t.Skip("wipes the node's state: runs only in the test node (make node-up), never on a host")
	}
	if _, err := os.Stat(filepath.Join(proofS3, "endpoint")); err != nil {
		t.Skip("no object-store stand-in beside this node")
	}
	proofOnce.Do(func() {
		var s proofState
		proofErr = s.setUp(t, copies)
		proof = &s
	})
	if proofErr != nil {
		t.Fatalf("the proof's state: %v", proofErr)
	}
	return proof
}

// s3Role is a client of the stand-in's bucket with a role's keys, dialling
// its declared addresses only.
func s3Role(role, bucket string) (*s3x.Client, error) {
	read := func(name string) (string, error) {
		b, err := os.ReadFile(filepath.Join(proofS3, name))
		return strings.TrimSpace(string(b)), err
	}
	ep, err := read("endpoint")
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(ep)
	if err != nil {
		return nil, err
	}
	keys, err := read(role + ".keys")
	if err != nil {
		return nil, err
	}
	ca, err := read("ca.pem")
	if err != nil {
		return nil, err
	}
	addrs, err := read("addrs")
	if err != nil {
		return nil, err
	}
	k := strings.Fields(keys)
	if len(k) != 2 {
		return nil, fmt.Errorf("%s.keys holds %d fields", role, len(k))
	}
	cfg := s3x.Config{Endpoint: u.String(), Region: "us-east-1", Bucket: bucket, PathStyle: true,
		AccessKey: k[0], SecretKey: k[1], CAPEM: ca, Timeout: 60 * time.Second}
	for _, a := range strings.Fields(addrs) {
		ap, err := netip.ParseAddrPort(a + ":" + u.Port())
		if err != nil {
			return nil, err
		}
		cfg.Addrs = append(cfg.Addrs, ap)
	}
	return s3x.New(cfg)
}

// versions lists every object (no delete marker) under prefix.
func versions(ctx context.Context, cl *s3x.Client, prefix string) ([]s3x.Object, error) {
	var out []s3x.Object
	key, ver := "", ""
	for range 256 {
		page, nk, nv, err := cl.ListVersions(ctx, prefix, key, ver)
		if err != nil {
			return nil, err
		}
		for _, o := range page {
			if !o.DeleteMarker {
				out = append(out, o)
			}
		}
		if nk == "" && nv == "" {
			return out, nil
		}
		key, ver = nk, nv
	}
	return nil, fmt.Errorf("listing %q: more than 256 pages", prefix)
}

// sp runs the installed supapaced.
func sp(timeout time.Duration, args ...string) (code int, stdout, stderr string) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var o, e bytes.Buffer
	c := exec.CommandContext(ctx, proofBin, args...)
	c.Stdout, c.Stderr = &o, &e
	err := c.Run()
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		code = ee.ExitCode()
	case err != nil:
		code, e = -1, *bytes.NewBufferString(err.Error())
	}
	return code, o.String(), e.String()
}

// daemons are the running daemons' processes.
func daemons() []int {
	var out []int
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		// A daemon whose executable was replaced since it started shows " (deleted)".
		if l, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid)); err != nil || filepath.Base(strings.TrimSuffix(l, " (deleted)")) != "supapaced" {
			continue
		}
		if cl, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)); slices.Contains(strings.Split(string(cl), "\x00"), "serve") {
			out = append(out, pid)
		}
	}
	return out
}

// holdDaemon stops the daemon and keeps the supervisor from starting it again.
func holdDaemon() error {
	if err := os.WriteFile(proofHold, nil, 0o600); err != nil {
		return err
	}
	// The supervisor may be between its check of the hold and the daemon's
	// start: done once no daemon runs and its lock is free three times running.
	for deadline, free := time.Now().Add(time.Minute), 0; free < 3; time.Sleep(time.Second) {
		ps := daemons()
		for _, p := range ps {
			syscall.Kill(p, syscall.SIGKILL)
		}
		free++
		if lock, err := claimRunDir(paths.AdminSock()); err != nil || len(ps) > 0 {
			free = 0
		} else {
			lock.Close()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("supapaced still runs a minute into the hold: %v", ps)
		}
	}
	return nil
}

// releaseDaemon lets the supervisor start the daemon and waits for its socket.
func releaseDaemon() error {
	if err := os.Remove(proofHold); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for deadline := time.Now().Add(6 * time.Minute); ; time.Sleep(time.Second) {
		if c, err := net.DialTimeout("unix", paths.AdminSock(), time.Second); err == nil {
			c.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("the daemon did not answer within 6 minutes of the hold's end")
		}
	}
}

func docker(args ...string) (string, error) {
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("docker %s: %v: %s", strings.Join(args, " "), err, out)
	}
	return string(out), nil
}

// wipe makes the node a replaced one, as the recovery drill does: every
// container, network and volume of its Docker removed, the node directory
// removed, the two filesystems emptied, every other entry of the state
// directory removed. The images stay.
func wipe() error {
	out, err := docker("ps", "-aq")
	if err != nil {
		return err
	}
	if ids := strings.Fields(out); len(ids) > 0 {
		if _, err := docker(append([]string{"rm", "-f", "-v"}, ids...)...); err != nil {
			return err
		}
	}
	if out, err = docker("network", "ls", "--format", "{{.Name}}"); err != nil {
		return err
	}
	for _, n := range strings.Fields(out) {
		if n != "bridge" && n != "host" && n != "none" {
			if _, err := docker("network", "rm", n); err != nil {
				return err
			}
		}
	}
	if out, err = docker("volume", "ls", "-q"); err != nil {
		return err
	}
	if vs := strings.Fields(out); len(vs) > 0 {
		if _, err := docker(append([]string{"volume", "rm"}, vs...)...); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(filepath.Dir(paths.NodeJSON())); err != nil {
		return err
	}
	if err := os.Remove(paths.Failpoint()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	empty := func(dir string, keep ...string) error {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range ents {
			if !slices.Contains(keep, e.Name()) {
				if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
					return err
				}
			}
		}
		return nil
	}
	for _, d := range []string{paths.ProjectsDir(), paths.RepoRoot()} {
		if err := empty(d); err != nil {
			return err
		}
	}
	return empty(filepath.Dir(paths.ProjectsDir()), filepath.Base(paths.ProjectsDir()), filepath.Base(paths.RepoRoot()))
}

var manifestRE = regexp.MustCompile(`/backup\.manifest$`)

// setUp waits for the daemon's set and archive, takes the base, lets the
// archive grow, holds the daemon, and makes the first recovery's history and
// segments.
func (s *proofState) setUp(t *testing.T, copies int) error {
	ctx := context.Background()
	var err error
	if s.cpW, err = s3Role("cp-write", "sp-cp"); err != nil {
		return err
	}
	if s.cpR, err = s3Role("cp-read", "sp-cp"); err != nil {
		return err
	}
	// Not a test's temporary directory: the escrow files serve every case.
	if s.dir, err = os.MkdirTemp("", "recover-proof-"); err != nil {
		return err
	}
	s.run = strconv.FormatInt(time.Now().UnixNano(), 36)
	start := time.Now()
	// The escrow document, once the daemon has a control plane and a store.
	for deadline := time.Now().Add(15 * time.Minute); ; time.Sleep(5 * time.Second) {
		code, out, errs := sp(time.Minute, "escrow", "show")
		if code == 0 {
			if s.esc, err = offsite.ParseEscrow(bytes.TrimSpace([]byte(out))); err != nil {
				return err
			}
			break
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("escrow show: exit %d: %s", code, strings.TrimSpace(errs))
		}
	}
	s.stanza = s.esc.ControlPlane.Stanza
	st, err := store.Open(ctx, filepath.Join(paths.CPDir(), "sock"))
	if err != nil {
		return err
	}
	defer st.Close()
	// A set off-site, then the segment after it.
	for deadline := time.Now().Add(30 * time.Minute); ; time.Sleep(10 * time.Second) {
		objs, err := versions(ctx, s.cpR, "cp/backup/"+s.stanza+"/")
		if err != nil {
			return err
		}
		if slices.ContainsFunc(objs, func(o s3x.Object) bool { return manifestRE.MatchString(o.Key) }) {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("no set of the control plane reached the store within 30 minutes")
		}
	}
	if _, err := s.switchReplicated(ctx, st); err != nil {
		return err
	}
	if s.epoch, err = st.Epoch(ctx); err != nil {
		return err
	}
	if s.base, err = s.listStanza(ctx); err != nil {
		return err
	}
	for _, o := range s.base {
		if k, _, _, ok := walname.RepoPath(s.stanza, strings.TrimPrefix(o.Key, "cp/")); ok && k == walname.Segment &&
			(s.newest.Key == "" || segNum(segOf(o.Key)) > segNum(segOf(s.newest.Key))) {
			s.newest = o
		}
	}
	if s.newest.Key == "" {
		return errors.New("the base holds no segment")
	}
	s.aid = strings.Split(strings.TrimPrefix(s.newest.Key, "cp/"), "/")[2]
	tl, _ := strconv.ParseUint(segOf(s.newest.Key)[:8], 16, 32)
	s.tl = uint32(tl)
	t.Logf("proof: base taken after %v: %d objects, newest segment %s, timeline %d, epoch %d",
		time.Since(start).Round(time.Second), len(s.base), segOf(s.newest.Key), s.tl, s.epoch)
	// Genuine WAL of the same timeline after the base: two more segments.
	for deadline := time.Now().Add(15 * time.Minute); len(s.later) < 2; time.Sleep(15 * time.Second) {
		if _, err := s.switchReplicated(ctx, st); err != nil {
			return err
		}
		all, err := s.listStanza(ctx)
		if err != nil {
			return err
		}
		s.later = slices.DeleteFunc(all, func(o s3x.Object) bool {
			k, otl, _, ok := walname.RepoPath(s.stanza, strings.TrimPrefix(o.Key, "cp/"))
			return !ok || k != walname.Segment || otl != s.tl || segNum(segOf(o.Key)) <= segNum(segOf(s.newest.Key))
		})
		if len(s.later) < 2 && time.Now().After(deadline) {
			return fmt.Errorf("%d later segments of timeline %d within 15 minutes", len(s.later), s.tl)
		}
	}
	st.Close()
	if err := holdDaemon(); err != nil {
		return err
	}
	if err := s.measure(ctx, t, copies); err != nil {
		return err
	}
	return s.firstRecovery(ctx, t)
}

// segOf is the segment name of a segment's key.
func segOf(key string) string { return filepath.Base(key)[:24] }

// switchReplicated switches the control plane's WAL and waits until the
// switched segment is off-site.
func (s *proofState) switchReplicated(ctx context.Context, st *store.Store) (string, error) {
	lsn, err := st.WALPosition(ctx)
	if err != nil {
		return "", err
	}
	seg, err := st.SwitchWAL(ctx, lsn)
	if err != nil {
		return "", err
	}
	for deadline := time.Now().Add(15 * time.Minute); ; time.Sleep(3 * time.Second) {
		if ok, err := st.SegmentReplicated(ctx, "cp", seg); err != nil || ok {
			return seg, err
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("segment %s not replicated within 15 minutes", seg)
		}
	}
}

// listStanza lists the escrowed stanza's two trees below "cp/".
func (s *proofState) listStanza(ctx context.Context) ([]s3x.Object, error) {
	var out []s3x.Object
	for _, tree := range []string{"archive/", "backup/"} {
		objs, err := versions(ctx, s.cpR, "cp/"+tree+s.stanza+"/")
		if err != nil {
			return nil, err
		}
		for _, o := range objs {
			if _, _, _, ok := walname.RepoPath(s.stanza, strings.TrimPrefix(o.Key, "cp/")); ok {
				out = append(out, o)
			}
		}
	}
	return out, nil
}

// measure prints what one copy of the store's state takes and what the
// stand-in has free, and stops when this invocation's copies do not fit.
func (s *proofState) measure(ctx context.Context, t *testing.T, copies int) error {
	var one int64
	for _, o := range slices.Concat(s.base, s.later) {
		one += o.Size
	}
	one += 1 << 20 // the first recovery's history and segments, at most a little more
	var used int64
	for _, b := range []string{"sp-cp", "sp-projects"} {
		cl, err := s3Role("admin", b)
		if err != nil {
			return err
		}
		objs, err := versions(ctx, cl, "")
		if err != nil {
			return err
		}
		for _, o := range objs {
			used += o.Size
		}
	}
	free := int64(standinBytes) - used
	t.Logf("proof: one copy of the store's state takes about %d bytes; the stand-in holds %d of %d bytes, %d free; %d copies need %d",
		one, used, int64(standinBytes), free, copies, int64(copies)*one)
	if int64(copies)*one > free {
		return fmt.Errorf("%d copies of %d bytes do not fit in the %d bytes the stand-in has free", copies, one, free)
	}
	return nil
}

// firstRecovery recovers the base, starts the daemon on it — on the partial
// declaration it pushes into its repository and uploads nothing — and takes
// from the repository the history of the promotion and the segments of the
// new timeline, as a node lost later would have left them to upload.
func (s *proofState) firstRecovery(ctx context.Context, t *testing.T) error {
	start := time.Now()
	escrow, err := s.prefix(ctx, "first", s.base)
	if err != nil {
		return err
	}
	if err := wipe(); err != nil {
		return err
	}
	code, out, errs := sp(recoverLimit, "recover", "--escrow", escrow)
	if code != 0 {
		return fmt.Errorf("the first recovery: exit %d: %s %s", code, out, errs)
	}
	if code, _, errs := sp(5*time.Minute, "init", "--dev", "--no-systemd", "--ack-escrow", "--domain", "sp.test"); code != 0 {
		return fmt.Errorf("init after the first recovery: exit %d: %s", code, firstLine(errs))
	}
	if code, _, errs := sp(time.Minute, "nft", "load"); code != 0 {
		return fmt.Errorf("nft load: exit %d: %s", code, errs)
	}
	if err := releaseDaemon(); err != nil {
		return err
	}
	st, err := store.Open(ctx, filepath.Join(paths.CPDir(), "sock"))
	if err != nil {
		return err
	}
	defer st.Close()
	repo := filepath.Join(paths.RepoDir("cp"), "repo")
	arch := filepath.Join("archive", s.stanza, s.aid)
	h1 := filepath.Join(arch, fmt.Sprintf("%08X.history", s.tl+1))
	for deadline := time.Now().Add(15 * time.Minute); len(s.own) < 2; time.Sleep(10 * time.Second) {
		if lsn, err := st.WALPosition(ctx); err == nil {
			st.SwitchWAL(ctx, lsn)
		}
		s.own = nil
		ents, _ := os.ReadDir(filepath.Join(repo, arch))
		for _, d := range ents {
			if !d.IsDir() || !strings.HasPrefix(d.Name(), fmt.Sprintf("%08X", s.tl+1)) {
				continue
			}
			files, _ := os.ReadDir(filepath.Join(repo, arch, d.Name()))
			for _, f := range files {
				rel := filepath.Join(arch, d.Name(), f.Name())
				if k, _, _, ok := walname.RepoPath(s.stanza, rel); ok && k == walname.Segment {
					b, err := os.ReadFile(filepath.Join(repo, rel))
					if err != nil {
						return err
					}
					s.own = append(s.own, repoObject{rel, b})
				}
			}
		}
		if len(s.own) < 2 && time.Now().After(deadline) {
			return fmt.Errorf("%d segments of timeline %d pushed within 15 minutes", len(s.own), s.tl+1)
		}
	}
	if s.h1, err = os.ReadFile(filepath.Join(repo, h1)); err != nil {
		return err
	}
	st.Close()
	if err := holdDaemon(); err != nil {
		return err
	}
	t.Logf("proof: first recovery, its history (%d bytes) and %d segments of timeline %d: %v",
		len(s.h1), len(s.own), s.tl+1, time.Since(start).Round(time.Second))
	return nil
}

func firstLine(s string) string { l, _, _ := strings.Cut(strings.TrimSpace(s), "\n"); return l }

// prefix copies objs, and then the extra objects, under a prefix of its own —
// the control plane's keys lie below "<prefix>/cp/" — and returns an escrow
// document that names it.
func (s *proofState) prefix(ctx context.Context, name string, objs []s3x.Object, extra ...repoObject) (string, error) {
	p := "proof/" + s.run + "/" + name
	work := make(chan s3x.Object)
	errs := make(chan error, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for o := range work {
				var b bytes.Buffer
				_, err := s.cpR.Get(ctx, o.Key, o.VersionID, &b, 256<<20)
				if err == nil {
					_, err = s.cpW.Put(ctx, p+"/"+o.Key, b.Bytes(), nil, true)
				}
				if err != nil {
					select { // the first errors are enough
					case errs <- err:
					default:
					}
				}
			}
		}()
	}
	for _, o := range objs {
		work <- o
	}
	close(work)
	wg.Wait()
	close(errs)
	if err := <-errs; err != nil {
		return "", fmt.Errorf("copying under %s: %w", p, err)
	}
	for _, x := range extra {
		if _, err := s.cpW.Put(ctx, p+"/cp/"+x.rel, x.body, nil, true); err != nil {
			return "", fmt.Errorf("putting %s under %s: %w", x.rel, p, err)
		}
	}
	o := s.esc.Offsite
	d := offsite.Declaration{Endpoint: o.Endpoint, Region: o.Region, PathStyle: o.PathStyle, CAPEM: o.CAPEM,
		ControlPlane: offsite.Bucket{Name: o.Bucket, Prefix: p, Read: o.Read}}
	all, _, _, err := offsite.BuildEscrow(s.esc.KEK, d, s.esc.ControlPlane, s.esc.WorkerImage, s.esc.SupapacedVersion, time.Now())
	if err != nil {
		return "", err
	}
	f := filepath.Join(s.dir, name+".json")
	return f, os.WriteFile(f, all, 0o600)
}

// h1Object is the first recovery's history at its key, with other content
// when body is not nil.
func (s *proofState) h1Object(tl uint32, body []byte) repoObject {
	if body == nil {
		body = s.h1
	}
	return repoObject{fmt.Sprintf("archive/%s/%s/%08X.history", s.stanza, s.aid, tl), body}
}

// proofRun is one run of recover on a wiped node, timed.
type proofRun struct {
	code           int
	stdout, stderr string
}

func (s *proofState) recover(t *testing.T, escrow string, args ...string) proofRun {
	t.Helper()
	if err := wipe(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	code, out, errs := sp(recoverLimit, append([]string{"recover", "--escrow", escrow}, args...)...)
	t.Logf("proof: recover %v: exit %d in %v\n%s%s", args, code, time.Since(start).Round(time.Second), out, errs)
	if code == -1 {
		t.Fatalf("recover did not end within %v", recoverLimit)
	}
	return proofRun{code, out, errs}
}

// promoted is the history the recovery's promotion wrote, as text.
func promoted(t *testing.T, tl uint32) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(paths.CPProjectDir(), "data", "pg_wal", fmt.Sprintf("%08X.history", tl)))
	if err != nil {
		t.Fatalf("the promoted history of timeline %d: %v", tl, err)
	}
	return string(b)
}

func (s *proofState) followedLine(k, n uint32) string {
	return fmt.Sprintf("timeline %d: a node recovered from this store onto it, and nothing that node did afterwards is in the store; this recovery takes timeline %d", k, n)
}

// epochIn is the new epoch the report's first line names.
var epochRE = regexp.MustCompile(`new epoch ([0-9]+)`)

func epochIn(t *testing.T, out string) int64 {
	t.Helper()
	m := epochRE.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no new epoch in the report:\n%s", out)
	}
	e, _ := strconv.ParseInt(m[1], 10, 64)
	return e
}

func timed(t *testing.T) {
	start := time.Now()
	t.Cleanup(func() { t.Logf("proof: %s took %v", t.Name(), time.Since(start).Round(time.Second)) })
}

// The recoveries that finish use five copies, the first recovery's among them; the denials eight.
const finishCopies, denialCopies = 5, 8

// A node lost in the window — its promotion's history off-site, no segment
// of that timeline — recovers with no flag, says what it followed and takes
// the promoted timeline's number as its epoch.
func TestNode_Recover_TheWindowWithoutAFlag(t *testing.T) {
	s := proofSetup(t, finishCopies)
	timed(t)
	escrow, err := s.prefix(context.Background(), "window", s.base, s.h1Object(s.tl+1, nil))
	if err != nil {
		t.Fatal(err)
	}
	want := max(s.epoch+1, int64(s.tl+2))
	if want == s.epoch+1 {
		t.Fatalf("on this node the restored epoch plus one (%d) is not below the promoted timeline's number (%d): the floor would not show", s.epoch+1, s.tl+2)
	}
	r := s.recover(t, escrow)
	switch {
	case r.code != 0:
		t.Fatalf("exit %d without a flag", r.code)
	case !strings.Contains(r.stdout, s.followedLine(s.tl+1, s.tl+2)):
		t.Fatalf("no line for timeline %d", s.tl+1)
	case strings.Contains(r.stdout, "shortfall") || strings.Contains(r.stdout, "past its fork"):
		t.Fatal("a shortfall or a fork passed is said")
	case epochIn(t, r.stdout) != want || !strings.Contains(r.stdout, "passed over"):
		t.Fatalf("new epoch %d, want %d (restored %d) with the epochs passed over named", epochIn(t, r.stdout), want, s.epoch)
	}
	t.Logf("proof: the promoted history:\n%s", promoted(t, s.tl+2))
}

// The lost node's own later segments, where fetched, are consumed: no false
// shortfall, nothing followed without a segment, no fork passed.
func TestNode_Recover_OwnLaterSegmentsAreConsumed(t *testing.T) {
	s := proofSetup(t, finishCopies)
	timed(t)
	escrow, err := s.prefix(context.Background(), "own", s.base, append([]repoObject{s.h1Object(s.tl+1, nil)}, s.own...)...)
	if err != nil {
		t.Fatal(err)
	}
	r := s.recover(t, escrow)
	switch {
	case r.code != 0:
		t.Fatalf("exit %d without a flag", r.code)
	case strings.Contains(r.stdout, "shortfall") || strings.Contains(r.stdout, "a node recovered from this store") || strings.Contains(r.stdout, "past its fork"):
		t.Fatal("a shortfall, a timeline followed without a segment or a fork passed is said")
	case !strings.Contains(r.stdout, fmt.Sprintf("reached segment %08X", s.tl+1)):
		t.Fatalf("replay did not end on timeline %d, by its segment's name", s.tl+1)
	}
	t.Logf("proof: the promoted history:\n%s", promoted(t, s.tl+2))
}

// Genuine WAL of the older timeline beyond the fork of the history followed
// is replayed: "reached" advances past the fork, no shortfall, and a line
// names the timeline and the segment.
func TestNode_Recover_OlderWALBeyondAForkIsReplayedAndSaid(t *testing.T) {
	s := proofSetup(t, finishCopies)
	timed(t)
	escrow, err := s.prefix(context.Background(), "older", slices.Concat(s.base, s.later), s.h1Object(s.tl+1, nil))
	if err != nil {
		t.Fatal(err)
	}
	r := s.recover(t, escrow)
	newest := segOf(s.later[len(s.later)-1].Key)
	for _, o := range s.later {
		if segNum(segOf(o.Key)) > segNum(newest) {
			newest = segOf(o.Key)
		}
	}
	switch {
	case r.code != 0:
		t.Fatalf("exit %d without a flag", r.code)
	case strings.Contains(r.stdout, "shortfall"):
		t.Fatal("a shortfall is said")
	case !strings.Contains(r.stdout, fmt.Sprintf("timeline %d: replay went on past its fork in the older timeline's WAL, to segment %s;", s.tl+1, newest[8:])):
		t.Fatalf("no line naming timeline %d and segment %s", s.tl+1, newest[8:])
	case !strings.Contains(r.stdout, "reached segment "+newest[8:]):
		t.Fatalf("reached is not segment %s", newest[8:])
	}
	// The form of the promoted history — the followed timeline's line ends
	// later than it begins — recorded.
	t.Logf("proof: the promoted history:\n%s", promoted(t, s.tl+2))
}

// Two recoveries run independently from one state of the store promote to
// the same timeline and take the same epoch.
func TestNode_Recover_TwoRecoveriesFromOneStateTakeTheSameEpoch(t *testing.T) {
	s := proofSetup(t, finishCopies)
	timed(t)
	escrow, err := s.prefix(context.Background(), "twice", s.base, s.h1Object(s.tl+1, nil))
	if err != nil {
		t.Fatal(err)
	}
	var epochs []int64
	for range 2 {
		r := s.recover(t, escrow)
		if r.code != 0 || !strings.Contains(r.stdout, s.followedLine(s.tl+1, s.tl+2)) {
			t.Fatalf("exit %d, or no line taking timeline %d", r.code, s.tl+2)
		}
		epochs = append(epochs, epochIn(t, r.stdout))
	}
	if epochs[0] != epochs[1] {
		t.Fatalf("epochs %v", epochs)
	}
}

// wantDenied fails unless the run is the order check's denial, or another the
// text names: exit 1, the store's denial, no shortfall, the marker kept.
func wantDenied(t *testing.T, r proofRun, what, text string) {
	t.Helper()
	switch {
	case r.code != 1:
		t.Errorf("%s: exit %d, want 1", what, r.code)
	case !strings.Contains(r.stderr, "the store denies this recovery") || !strings.Contains(r.stderr, text):
		t.Errorf("%s: not the denial %q: %s", what, text, r.stderr)
	case strings.Contains(r.stderr, "shortfall:") || strings.Contains(r.stdout, "recovered point"):
		t.Errorf("%s: a shortfall or a report", what)
	}
	if _, err := os.Lstat(paths.CPRestoring()); err != nil {
		t.Errorf("%s: the restore marker is gone: %v", what, err)
	}
}

// A copy of an existing history under the next name — alone, and with a
// planted segment name of that timeline — is the order check's denial, which
// the flag does not pass; nothing is written.
func TestNode_Recover_ACopiedHistoryIsDenied(t *testing.T) {
	s := proofSetup(t, denialCopies)
	timed(t)
	ctx := context.Background()
	state := append([]repoObject{s.h1Object(s.tl+1, nil)}, s.own...)
	// The copy: the history of timeline tl+1 under the name of tl+2.
	alone, err := s.prefix(ctx, "copied", s.base, append(slices.Clone(state), s.h1Object(s.tl+2, nil))...)
	if err != nil {
		t.Fatal(err)
	}
	// And a valid object of the stanza at the key of the next segment of tl+2.
	last := s.own[0]
	for _, o := range s.own {
		if segNum(filepath.Base(o.rel)[:24]) > segNum(filepath.Base(last.rel)[:24]) {
			last = o
		}
	}
	seg := filepath.Base(last.rel)
	next := fmt.Sprintf("%08X%s", s.tl+2, nextSeg(seg[8:24]))
	plant := repoObject{fmt.Sprintf("archive/%s/%s/%s/%s%s", s.stanza, s.aid, next[:16], next, seg[24:]), last.body}
	if _, _, _, ok := walname.RepoPath(s.stanza, plant.rel); !ok {
		t.Fatalf("the planted name %s is not a segment's", plant.rel)
	}
	withSeg, err := s.prefix(ctx, "copied-seg", s.base, append(slices.Clone(state), s.h1Object(s.tl+2, nil), plant)...)
	if err != nil {
		t.Fatal(err)
	}
	for what, escrow := range map[string]string{"alone": alone, "with a segment name": withSeg} {
		for _, args := range [][]string{nil, {"--accept-shortfall"}} {
			wantDenied(t, s.recover(t, escrow, args...), fmt.Sprint(what, args), "does not name every timeline below its own")
		}
	}
}

// nextSeg is the 16 hex digits of the segment after n (16 MiB segments).
func nextSeg(n string) string {
	hi, _ := strconv.ParseUint(n[:8], 16, 32)
	lo, _ := strconv.ParseUint(n[8:], 16, 32)
	if lo++; lo == 256 {
		hi, lo = hi+1, 0
	}
	return fmt.Sprintf("%08X%08X", hi, lo)
}

// An object the archive tool cannot read — random bytes, a truncation — at
// the next history's name and at a needed segment, and a history altered
// within a block so that it no longer reads as one: a denial each.
func TestNode_Recover_UnreadableObjectsAndARefusedHistoryAreDenied(t *testing.T) {
	s := proofSetup(t, denialCopies)
	timed(t)
	ctx := context.Background()
	random := func(n int) []byte { b := make([]byte, n); rand.Read(b); return b }
	altered := bytes.Clone(s.h1)
	if len(altered) < 48 {
		t.Fatalf("the history's file is %d bytes", len(altered))
	}
	altered[20] ^= 0x5A // the first cipher block after the salt
	// The base without its newest segment, which the case puts back unreadable.
	rest := slices.DeleteFunc(slices.Clone(s.base), func(o s3x.Object) bool { return o.Key == s.newest.Key })
	var newestBody bytes.Buffer
	if _, err := s.cpR.Get(ctx, s.newest.Key, s.newest.VersionID, &newestBody, 256<<20); err != nil {
		t.Fatal(err)
	}
	segRel := strings.TrimPrefix(s.newest.Key, "cp/")
	for _, c := range []struct {
		name string
		objs []s3x.Object
		obj  repoObject
		text string
	}{
		{"history-random", s.base, s.h1Object(s.tl+1, random(len(s.h1))), "the restore job"},
		{"history-truncated", s.base, s.h1Object(s.tl+1, s.h1[:len(s.h1)/2]), "the restore job"},
		{"segment-random", rest, repoObject{segRel, random(newestBody.Len())}, "exited before it promoted"},
		{"segment-truncated", rest, repoObject{segRel, newestBody.Bytes()[:newestBody.Len()/2]}, "exited before it promoted"},
		{"history-altered", s.base, s.h1Object(s.tl+1, altered), ""},
	} {
		escrow, err := s.prefix(ctx, c.name, c.objs, c.obj)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		wantDenied(t, s.recover(t, escrow), c.name, c.text)
		t.Logf("proof: %s denied in %v", c.name, time.Since(start).Round(time.Second))
	}
}
