package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/repl"
	"github.com/Amphoze/supapace/internal/s3x"
)

// The coordinator's directory (--dir), which the operator keeps and backs
// up: fleet.json (the fleet, the root's public key, the ledger's location),
// the two ledger credentials, the root's key (root.key, until the operator
// moves it offline) and nodes/<name>.json (each node's channel). Every file
// is the operator's alone (0600, the directory 0700).
type coordFile struct {
	Fleet   string    `json:"fleet"`
	RootPub string    `json:"root_pub"`
	Ledger  ledgerLoc `json:"ledger"`
}

type nodeFile struct {
	// Exec is the node's channel: a command, run without a shell, that takes
	// one request on stdin and prints its answer (`supapace fleet-rpc` on
	// the node: by SSH with a forced command, or docker exec).
	Exec []string `json:"exec"`
}

const (
	rootKeyFile  = "root.key"
	writeKeyFile = "ledger-write.keys"
	readKeyFile  = "ledger-read.keys"
	maxCoordFile = 1 << 20
	rpcTimeout   = 15 * time.Minute // a probe runs a few jobs on the node
	maxRPCAnswer = 4 << 20
)

type coord struct {
	dir         string
	f           coordFile
	write, read repl.Keys
}

// readSmallFile reads a regular file of at most maxCoordFile bytes, refusing
// a link in the last component.
func readSmallFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxCoordFile {
		return nil, fmt.Errorf("%s is not a regular file of at most %d bytes", path, maxCoordFile)
	}
	return os.ReadFile(path)
}

func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

func loadCoord(dir string) (*coord, error) {
	b, err := readSmallFile(filepath.Join(dir, "fleet.json"))
	if err != nil {
		return nil, fmt.Errorf("the coordinator's directory: %w", err)
	}
	c := &coord{dir: dir}
	if err := strictJSON(b, &c.f); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Join(dir, "fleet.json"), err)
	}
	if _, err := hex.DecodeString(c.f.RootPub); err != nil || len(c.f.RootPub) != 64 || !fleet.ValidName(c.f.Fleet) {
		return nil, fmt.Errorf("%s: no fleet or root key", filepath.Join(dir, "fleet.json"))
	}
	if c.write, err = readKeysFile(filepath.Join(dir, writeKeyFile)); err != nil {
		return nil, err
	}
	if c.read, err = readKeysFile(filepath.Join(dir, readKeyFile)); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *coord) rootPub() ed25519.PublicKey { b, _ := hex.DecodeString(c.f.RootPub); return b }

// ledgerClient is what the coordinator uses of the ledger's store;
// *s3x.Client is the real one.
type ledgerClient = fleet.Store

// Seams for the tests: the ledger's client, and the store probe that root
// init and node add run.
var (
	newLedgerClient = func(cfg s3x.Config) (ledgerClient, error) { return s3x.New(cfg) }
	runStoreProbe   = probeStore
)

// ledger is the ledger under the coordinator's ledger-write credential.
func (c *coord) ledger() (*fleet.Ledger, ledgerClient, error) {
	cfg, err := c.f.Ledger.config(c.write)
	if err != nil {
		return nil, nil, err
	}
	cl, err := newLedgerClient(cfg)
	if err != nil {
		return nil, nil, err
	}
	return fleet.NewLedger(cl, c.rootPub(), c.f.Fleet), cl, nil
}

// writeNew writes a file of the operator's that must not exist yet.
func writeNew(path string, b []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// rootInit makes the fleet: the store probe passes, then the directory, the
// root key and the coordinator's files are written. It refuses an existing
// directory's files.
func rootInit(c fleetCall) int {
	dir, name := c.fs.String("dir", "", ""), c.fs.String("fleet", "", "")
	sf := addStoreFlags(c.fs)
	writeKeys, readKeys := c.fs.String("write-keys", "", ""), c.fs.String("read-keys", "", "")
	rounds := c.fs.Int("rounds", fleet.ProbeRounds, "")
	if code, done := c.parse(); done {
		return code
	}
	switch {
	case *dir == "" || *name == "" || *sf.endpoint == "" || *sf.bucket == "" || *writeKeys == "" || *readKeys == "":
		return c.usage("--dir, --fleet, --endpoint, --bucket, --write-keys and --read-keys are required")
	case !fleet.ValidName(*name):
		return c.usage("--fleet: 1 to 63 of a-z, 0-9 and '-', starting with a letter or digit")
	case *rounds < 1 || *rounds > 100:
		return c.usage("--rounds is 1 to 100")
	}
	l, err := sf.location()
	if err != nil {
		return c.usage("%v", err)
	}
	var keys [2]repl.Keys
	for i, f := range []string{*writeKeys, *readKeys} {
		if keys[i], err = readKeysFile(f); err != nil {
			return c.usage("%s: %v", f, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(*dir, "fleet.json")); err == nil {
		return c.fail(fmt.Errorf("%s holds a fleet already", *dir))
	}
	rows, refusal, err := runStoreProbe(c, l, keys[0], keys[1], *rounds)
	if err != nil {
		return c.fail(err)
	}
	if refusal != nil {
		c.json(struct {
			OK   bool             `json:"ok"`
			Rows []fleet.ProbeRow `json:"rows"`
		}{false, rows})
		fmt.Fprintln(c.stderr, refusal)
		return 1
	}
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return c.fail(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return c.fail(err)
	}
	f := coordFile{Fleet: *name, RootPub: hex.EncodeToString(pub), Ledger: l}
	fb, _ := json.MarshalIndent(f, "", "  ")
	if err := os.MkdirAll(filepath.Join(*dir, "nodes"), 0o700); err != nil {
		return c.fail(err)
	}
	if err := os.Chmod(*dir, 0o700); err != nil {
		return c.fail(err)
	}
	for _, w := range []struct {
		name string
		b    []byte
	}{
		{rootKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})},
		{writeKeyFile, []byte(keys[0].Access + "\n" + keys[0].Secret + "\n")},
		{readKeyFile, []byte(keys[1].Access + "\n" + keys[1].Secret + "\n")},
		{"fleet.json", append(fb, '\n')},
	} {
		if err := writeNew(filepath.Join(*dir, w.name), w.b, 0o600); err != nil {
			return c.fail(err)
		}
	}
	clear(der)
	c.json(struct {
		Fleet   string           `json:"fleet"`
		RootPub string           `json:"root_pub"`
		Rows    []fleet.ProbeRow `json:"rows"`
	}{f.Fleet, f.RootPub, rows})
	return 0
}

func (c *coord) rootKey() (ed25519.PrivateKey, error) {
	b, err := readSmallFile(filepath.Join(c.dir, rootKeyFile))
	if err != nil {
		return nil, fmt.Errorf("the root's key (put %s back for this command): %w", rootKeyFile, err)
	}
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" {
		return nil, errors.New("the root's key file holds no key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	priv, ok := k.(ed25519.PrivateKey)
	if err != nil || !ok || !priv.Public().(ed25519.PublicKey).Equal(c.rootPub()) {
		return nil, errors.New("the root's key file does not hold this fleet's root key")
	}
	return priv, nil
}

// rootEnrol signs a node's request as its enrolment, written to --out. A
// node declared lost (or one whose declaration cannot be read) is refused:
// a lost name is never enrolled again.
func rootEnrol(c fleetCall) int {
	dir, reqFile, out := c.fs.String("dir", "", ""), c.fs.String("request", "", ""), c.fs.String("out", "", "")
	if code, done := c.parse(); done {
		return code
	}
	if *dir == "" || *reqFile == "" || *out == "" {
		return c.usage("--dir, --request and --out are required")
	}
	co, err := loadCoord(*dir)
	if err != nil {
		return c.fail(err)
	}
	b, err := readSmallFile(*reqFile)
	if err != nil {
		return c.fail(err)
	}
	var r fleet.Request
	if err := strictJSON(b, &r); err != nil {
		return c.fail(fmt.Errorf("the request: %w", err))
	}
	if r.Fleet != co.f.Fleet {
		return c.fail(fmt.Errorf("the request is for fleet %q, not %q", r.Fleet, co.f.Fleet))
	}
	o, err := r.Enrolment()
	if err != nil {
		return c.fail(err)
	}
	l, _, err := co.ledger()
	if err != nil {
		return c.fail(err)
	}
	if v := l.Read(context.Background(), fleet.LostKey(r.Node)); v.State != fleet.Absent && v.State != fleet.Invalid {
		return c.fail(fmt.Errorf("node %s: its loss declaration is %s: a lost name is never enrolled again", r.Node, v.State))
	}
	key, err := co.rootKey()
	if err != nil {
		return c.fail(err)
	}
	signed, err := fleet.Sign(key, o)
	clear(key)
	if err != nil {
		return c.fail(err)
	}
	if err := writeNew(*out, signed, 0o644); err != nil {
		return c.fail(err)
	}
	c.json(map[string]string{"node": r.Node, "key": fleet.EnrolKey(r.Node), "hash": fleet.HashOf(signed).String()})
	return 0
}

// rpcRequest is one request over a node's channel.
type rpcRequest struct {
	Method string          `json:"method"`
	Path   string          `json:"path"`
	Body   json.RawMessage `json:"body,omitempty"`
}

// rpcAnswer is fleet-rpc's answer: the admin API's status and body.
type rpcAnswer struct {
	Status int             `json:"status"`
	Body   json.RawMessage `json:"body"`
}

// rpcRoute is one request a node's channel carries: a method and a path
// pattern whose {ref} is 20 of [a-z0-9] and {id} an operation's number. A
// blob route carries raw bytes, at most max, in the blob framing (a GET's
// answer, a PUT's request); every other route carries one JSON document.
type rpcRoute struct {
	method, pattern string
	max             int64 // a blob route's bound; 0: a JSON route
}

// rpcRoutes are the only requests a node's channel carries.
var rpcRoutes = []rpcRoute{
	{"GET", "/v1/fleet/identity", 0},
	{"POST", "/v1/fleet/probe", 0},
	{"GET", "/v1/fleet/self", 0},
	{"GET", "/v1/fleet/pending", 0},
	{"POST", "/v1/fleet/published", 0},
	{"POST", "/v1/projects", 0},
	{"GET", "/v1/projects", 0},
	{"GET", "/v1/projects/{ref}", 0},
	{"GET", "/v1/operations/{id}", 0},
	{"GET", "/v1/operations?ref={ref}", 0}, // a project's operations: the one query carried
	{"GET", "/v1/projects/{ref}/backups", 0},
	{"GET", "/v1/projects/{ref}/move/preflight", 0},
	{"POST", "/v1/projects/{ref}/move/out", 0},
	{"GET", "/v1/projects/{ref}/move/bundle", fleet.MaxBundle},
	{"GET", "/v1/projects/{ref}/move/record", fleet.MaxRecord},
	{"POST", "/v1/projects/{ref}/move/release", 0},
	{"POST", "/v1/projects/{ref}/move/resume", 0},
	{"POST", "/v1/projects/{ref}/move/cleanup", 0},
	{"POST", "/v1/projects/{ref}/move/take-back", 0},
	{"POST", "/v1/fleet/import/{ref}/offer", 0},
	{"PUT", "/v1/fleet/import/{ref}/bundle", fleet.MaxBundle},
	{"PUT", "/v1/fleet/import/{ref}/record", fleet.MaxRecord},
	{"POST", "/v1/fleet/import/{ref}/rows", 0},
	{"POST", "/v1/fleet/import/{ref}/promote", 0},
	{"POST", "/v1/fleet/import/{ref}/give-back", 0},
	{"POST", "/v1/fleet/import/{ref}/wipe", 0},
	{"POST", "/v1/fleet/import/{ref}/admission", 0},
}

var (
	rpcRefRE = regexp.MustCompile(`^[a-z0-9]{20}$`)
	rpcIDRE  = regexp.MustCompile(`^[1-9][0-9]{0,18}$`)
)

// rpcMatch is the route method and path take, if any: the path segment by
// segment, exactly, nothing else (no query but a project's operations' one
// ref, no dot segment, no trailing "/").
func rpcMatch(method, path string) (rpcRoute, bool) {
	got := strings.Split(path, "/")
	for _, r := range rpcRoutes {
		want := strings.Split(r.pattern, "/")
		if r.method != method || len(want) != len(got) {
			continue
		}
		ok := true
		for i, w := range want {
			switch w {
			case "{ref}":
				ok = ok && rpcRefRE.MatchString(got[i])
			case "{id}":
				ok = ok && rpcIDRE.MatchString(got[i])
			case "operations?ref={ref}":
				ref, found := strings.CutPrefix(got[i], "operations?ref=")
				ok = ok && found && rpcRefRE.MatchString(ref)
			default:
				ok = ok && w == got[i]
			}
		}
		if ok {
			return r, true
		}
	}
	return rpcRoute{}, false
}

// rpcAllow reports whether a node's channel carries method and path.
func rpcAllow(method, path string) bool { _, ok := rpcMatch(method, path); return ok }

// runChannel runs a node's channel with stdin and writes its answer to stdout
// (at most max bytes; more is an error); a seam for the tests.
var runChannel = func(ctx context.Context, n nodeFile, stdin io.Reader, stdout io.Writer) error {
	cmd := exec.CommandContext(ctx, n.Exec[0], n.Exec[1:]...)
	cmd.Stdin = stdin
	var errOut limitedBuffer
	errOut.max = 4 << 10
	cmd.Stdout, cmd.Stderr = stdout, &errOut
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the node's channel: %v: %s", err, nodeText(strings.TrimSpace(errOut.String())))
	}
	return nil
}

// rpc sends one request over a node's channel and returns the body of a 2xx
// answer; any other answer is an error with its body.
func rpc(ctx context.Context, n nodeFile, method, path string, body any, v any) error {
	req := rpcRequest{Method: method, Path: path}
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		req.Body = b
	}
	in, _ := json.Marshal(req)
	ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	var out limitedBuffer
	out.max = maxRPCAnswer
	if err := runChannel(ctx, n, bytes.NewReader(in), &out); err != nil && out.Len() == 0 {
		return err
	}
	if out.over {
		return errors.New("the node's answer is over 4 MiB")
	}
	var a rpcAnswer
	if err := strictJSON(out.Bytes(), &a); err != nil {
		return fmt.Errorf("the node's answer: %s", nodeText(err.Error()))
	}
	if a.Status/100 != 2 {
		return fmt.Errorf("the node answered %d: %s", a.Status, nodeText(strings.TrimSpace(string(a.Body))))
	}
	if err := json.Unmarshal(a.Body, v); err != nil {
		return fmt.Errorf("the node's answer: %s", nodeText(err.Error()))
	}
	return nil
}

type limitedBuffer struct {
	bytes.Buffer
	max  int
	over bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		b.over = true
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

var nodeNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

func (c *coord) nodes() (map[string]nodeFile, error) {
	ents, err := os.ReadDir(filepath.Join(c.dir, "nodes"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	out := map[string]nodeFile{}
	for _, e := range ents {
		name, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !nodeNameRE.MatchString(name) {
			continue
		}
		b, err := readSmallFile(filepath.Join(c.dir, "nodes", e.Name()))
		if err != nil {
			return nil, err
		}
		var n nodeFile
		if err := strictJSON(b, &n); err != nil || len(n.Exec) == 0 {
			return nil, fmt.Errorf("%s: no channel", e.Name())
		}
		out[name] = n
	}
	return out, nil
}

type probeAnswer struct {
	OK   bool             `json:"ok"`
	Rows []fleet.ProbeRow `json:"rows"`
}

// nodeAdd publishes a node's enrolment, after: the enrolment is valid under
// the root; the node's channel answers with the same name and key; the
// store probe passes; the node's own probe passes (it reads the ledger, and
// neither its ledger-read credential nor its write credentials can write
// the ledger); and, in both
// directions with every node the ledger enrols (not declared lost),
// neither node's write credentials can write the other's location. Its
// channel is then kept.
func nodeAdd(c fleetCall) int {
	dir, enrolFile := c.fs.String("dir", "", ""), c.fs.String("enrolment", "", "")
	execLine := c.fs.String("exec", "", "")
	rounds := c.fs.Int("rounds", fleet.ProbeRounds, "")
	if code, done := c.parse(); done {
		return code
	}
	if *dir == "" || *enrolFile == "" || strings.TrimSpace(*execLine) == "" {
		return c.usage("--dir, --enrolment and --exec are required")
	}
	if *rounds < 1 || *rounds > 100 {
		return c.usage("--rounds is 1 to 100")
	}
	ctx := context.Background()
	co, err := loadCoord(*dir)
	if err != nil {
		return c.fail(err)
	}
	b, err := readSmallFile(*enrolFile)
	if err != nil {
		return c.fail(err)
	}
	o, err := fleet.Decode(b)
	if err != nil || o.Type != fleet.TypeEnrol {
		return c.fail(fmt.Errorf("%s is not an enrolment", *enrolFile))
	}
	l, cl, err := co.ledger()
	if err != nil {
		return c.fail(err)
	}
	if v := fleet.Check(co.rootPub(), co.f.Fleet, o.Key, b, func(k string) fleet.Verdict { return l.Read(ctx, k) }); v.State != fleet.Valid {
		return c.fail(fmt.Errorf("the enrolment is %s (%s)", v.State, v.Reason))
	}
	n := nodeFile{Exec: strings.Fields(*execLine)}
	var id adminapi.FleetIdentity
	if err := rpc(ctx, n, "GET", "/v1/fleet/identity", nil, &id); err != nil {
		return c.fail(err)
	}
	if err := identityIs(o, id, false); err != nil {
		return c.fail(err)
	}
	_, refusal, err := runStoreProbe(c, co.f.Ledger, co.write, co.read, *rounds)
	if err != nil {
		return c.fail(err)
	}
	if refusal != nil {
		fmt.Fprintln(c.stderr, refusal)
		return 1
	}
	others, lost, err := enrolledPeers(ctx, l, cl, o.Node)
	if err != nil {
		return c.fail(err)
	}
	channels, err := co.nodes()
	if err != nil {
		return c.fail(err)
	}
	var rows []fleet.ProbeRow
	peers := []adminapi.FleetPeer{}
	for _, name := range others {
		ch, ok := channels[name]
		if !ok {
			return c.fail(fmt.Errorf("node %s is enrolled in the ledger and this directory holds no channel to it (nodes/%s.json): "+
				"a node is added only after a probe in both directions with every enrolled node", name, name))
		}
		var oid adminapi.FleetIdentity
		if err := rpc(ctx, ch, "GET", "/v1/fleet/identity", nil, &oid); err != nil {
			return c.fail(fmt.Errorf("node %s: %w", name, err))
		}
		// The location probed is the one its enrolment names in the ledger.
		ev := l.Read(ctx, fleet.EnrolKey(name))
		if ev.State != fleet.Valid {
			return c.fail(fmt.Errorf("node %s: its enrolment in the ledger is %s (%s)", name, ev.State, ev.Reason))
		}
		if err := identityIs(ev.Obj, oid, true); err != nil {
			return c.fail(fmt.Errorf("node %s: %w", name, err))
		}
		// The peer is given to the new node as its enrolment, which the new node
		// checks under its root; the bytes are the ones the ledger holds.
		eb, err := ev.Obj.Encode()
		if err != nil || fleet.HashOf(eb) != ev.Hash {
			return c.fail(fmt.Errorf("node %s: its enrolment could not be given as the ledger holds it", name))
		}
		peers = append(peers, peerOf(eb, oid.Location))
		var a probeAnswer
		stop := c.step("node %s probes that its write credentials cannot write %s's location", name, o.Node)
		err = rpc(ctx, ch, "POST", "/v1/fleet/probe", map[string]any{"peers": []adminapi.FleetPeer{peerOf(b, id.Location)}}, &a)
		stop()
		if err != nil {
			return c.fail(fmt.Errorf("node %s: %w", name, err))
		}
		if err := rowsComplete(a.Rows, 1); err != nil {
			return c.fail(fmt.Errorf("node %s: %w", name, err))
		}
		for _, r := range a.Rows {
			r.Name, r.Detail = name+": "+nodeText(r.Name), nodeText(r.Detail)
			rows = append(rows, r)
		}
	}
	var a probeAnswer
	stop := c.step("node %s probes that it reads the ledger and cannot write it, nor %d other nodes' locations", o.Node, len(peers))
	err = rpc(ctx, n, "POST", "/v1/fleet/probe", map[string]any{"peers": peers}, &a)
	stop()
	if err != nil {
		return c.fail(fmt.Errorf("node %s: %w", o.Node, err))
	}
	if err := rowsComplete(a.Rows, len(peers)); err != nil {
		return c.fail(fmt.Errorf("node %s: %w", o.Node, err))
	}
	for _, r := range a.Rows {
		r.Name, r.Detail = o.Node+": "+nodeText(r.Name), nodeText(r.Detail)
		rows = append(rows, r)
	}
	bad := 0
	for _, r := range rows {
		if !r.OK {
			bad++
			fmt.Fprintf(c.stderr, "supapace: %s: row %q failed: %s\n", c.verb, r.Name, r.Detail)
		}
	}
	if bad > 0 || len(rows) == 0 {
		c.json(map[string]any{"ok": false, "node": o.Node, "rows": rows})
		return 1
	}
	out, v, err := l.Publish(ctx, b)
	switch {
	case err != nil:
		return c.fail(err)
	case out != fleet.Won:
		return c.fail(fmt.Errorf("the enrolment was not published: %s, the key holds an object that is %s (%s)", out, v.State, v.Reason))
	}
	nb, _ := json.MarshalIndent(n, "", "  ")
	path := filepath.Join(co.dir, "nodes", o.Node+".json")
	if err := os.WriteFile(path, append(nb, '\n'), 0o600); err != nil {
		return c.fail(err)
	}
	c.json(map[string]any{"ok": true, "node": o.Node, "published": fleet.EnrolKey(o.Node), "versions": v.Versions, "rows": rows,
		"not_probed_lost": lost})
	return 0
}

// enrolledNames lists the names that have a key under nodes/ in the ledger:
// the view only (each is then read exactly). It lists versions, as a read
// does: a key under a delete marker is left out of a listing of current
// objects while its enrolment still reads valid. A listing that fails or does
// not end within its pages is an error, never a shorter list.
func enrolledNames(ctx context.Context, cl ledgerClient) ([]string, error) {
	var names []string
	km, vm := "", ""
	for range 100 {
		page, nk, nv, err := cl.ListVersions(ctx, "nodes/", km, vm)
		if err != nil {
			return nil, unanswered(err)
		}
		for _, o := range page {
			if n, ok := strings.CutSuffix(strings.TrimPrefix(o.Key, "nodes/"), ".enrol"); ok && fleet.ValidName(n) && !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
		if nk == "" {
			slices.Sort(names)
			return names, nil
		}
		km, vm = nk, nv
	}
	return nil, errors.New("the ledger's listing of nodes/ did not end within 100 pages")
}

// enrolledPeers is every node the ledger holds a valid enrolment of, but
// self, and not declared lost: the nodes a new node is probed with, in both
// directions. lost names those left out as declared lost. A key whose
// enrolment or declaration cannot be read refuses (an unknown is never read
// as no node); a key that holds no valid enrolment is no node.
func enrolledPeers(ctx context.Context, l *fleet.Ledger, cl ledgerClient, self string) (peers, lost []string, err error) {
	names, err := enrolledNames(ctx, cl)
	if err != nil {
		return nil, nil, err
	}
	lost = []string{}
	for _, name := range names {
		if name == self {
			continue
		}
		switch v := l.Read(ctx, fleet.EnrolKey(name)); v.State {
		case fleet.Unknown:
			return nil, nil, fmt.Errorf("node %s: its enrolment could not be read (%s)", name, v.Reason)
		case fleet.Absent, fleet.Invalid:
			continue
		}
		switch v := l.Read(ctx, fleet.LostKey(name)); v.State {
		case fleet.Unknown:
			return nil, nil, fmt.Errorf("node %s: whether it is declared lost could not be read (%s)", name, v.Reason)
		case fleet.Valid:
			lost = append(lost, name)
			continue
		}
		peers = append(peers, name)
	}
	return peers, lost, nil
}

// peerOf is a node as its peers' probe takes it: its enrolment's bytes, which
// name the location, and the region, addressing and CA bundle it answered.
func peerOf(enrolment []byte, l adminapi.FleetLocation) adminapi.FleetPeer {
	return adminapi.FleetPeer{Enrolment: enrolment, Region: l.Region, PathStyle: l.PathStyle, CAPEM: l.CAPEM}
}

// rowsComplete says whether a node's probe answer holds every row it owes,
// asked to probe peers locations: ledger-read; ledger-write-refused for its
// ledger-read credential and for each of its two write credentials; and
// peer-write-refused for each write credential at each location. A row left
// out has shown nothing, whatever the others say.
func rowsComplete(rows []fleet.ProbeRow, peers int) error {
	want := map[string]int{"ledger-read": 1, "ledger-write-refused": 3, "peer-write-refused": 2 * peers}
	got, readOnly := map[string]int{}, 0
	for _, r := range rows {
		got[r.Name]++
		if r.Name == "ledger-write-refused" && strings.HasPrefix(r.Detail, "ledger-read: ") {
			readOnly++
		}
	}
	for _, name := range []string{"ledger-read", "ledger-write-refused", "peer-write-refused"} {
		if got[name] != want[name] {
			return fmt.Errorf("the node answered %d %s rows, not %d", got[name], name, want[name])
		}
	}
	switch {
	case len(rows) != 4+2*peers:
		return fmt.Errorf("the node answered %d rows, not %d", len(rows), 4+2*peers)
	case readOnly != 1:
		return errors.New("the node answered no row for its ledger-read credential at the ledger")
	}
	return nil
}

// identityIs says whether the node that answered id over its channel is the
// enrolment o's: the request it makes now is what the root signed (for a node
// enrolled earlier, placeOnly: its name, key and projects location, which an
// enrolment fixes for good), and the location its peers are probed at is the
// enrolment's. A request changed on its way to the root, a channel that
// reaches another node and a node whose off-site store was declared again
// are all refused here, before anything is probed or published.
func identityIs(o *fleet.Object, id adminapi.FleetIdentity, placeOnly bool) error {
	if d := id.Request.Differs(o, placeOnly); d != "" {
		return fmt.Errorf("the node behind the channel (%q of fleet %q) is not the enrolment's: its %s differs",
			nodeText(id.Request.Node), nodeText(id.Request.Fleet), d)
	}
	if id.Location.Endpoint != o.Endpoint || id.Location.Bucket != o.Bucket || id.Location.Prefix != o.Prefix {
		return fmt.Errorf("the node behind the channel names another projects location than the enrolment's (%s, bucket %s)", o.Endpoint, o.Bucket)
	}
	return nil
}

type listedNode struct {
	Node     string   `json:"node"`
	State    string   `json:"state"` // the enrolment: valid, invalid or unknown
	Reason   string   `json:"reason,omitempty"`
	Versions int      `json:"versions"` // more than one is reported
	Lost     string   `json:"lost"`     // the loss declaration: valid, invalid, absent or unknown
	Endpoint string   `json:"endpoint,omitempty"`
	Bucket   string   `json:"bucket,omitempty"`
	Prefix   string   `json:"prefix,omitempty"`
	Domain   string   `json:"domain,omitempty"`
	Addrs    []string `json:"addrs,omitempty"`
}

// nodeList lists the enrolments of the ledger: a listing of nodes/ finds the
// keys (the view only), each is then read exactly and judged.
func nodeList(c fleetCall) int {
	dir := c.fs.String("dir", "", "")
	if code, done := c.parse(); done {
		return code
	}
	if *dir == "" {
		return c.usage("--dir is required")
	}
	ctx := context.Background()
	co, err := loadCoord(*dir)
	if err != nil {
		return c.fail(err)
	}
	l, cl, err := co.ledger()
	if err != nil {
		return c.fail(err)
	}
	stop := c.step("reading the ledger")
	names, err := enrolledNames(ctx, cl)
	stop()
	if err != nil {
		return c.fail(err)
	}
	out := []listedNode{}
	for _, n := range names {
		v := l.Read(ctx, fleet.EnrolKey(n))
		ln := listedNode{Node: n, State: v.State.String(), Reason: string(v.Reason), Versions: v.Versions,
			Lost: l.Read(ctx, fleet.LostKey(n)).State.String()}
		if v.State == fleet.Valid {
			ln.Endpoint, ln.Bucket, ln.Prefix, ln.Domain = v.Obj.Endpoint, v.Obj.Bucket, v.Obj.Prefix, v.Obj.Domain
			for _, a := range v.Obj.Addrs {
				ln.Addrs = append(ln.Addrs, a.String())
			}
		}
		out = append(out, ln)
	}
	c.json(map[string]any{"fleet": co.f.Fleet, "nodes": out})
	return 0
}

// fleetRPC is `supapace fleet-rpc`, the node side of the channel: one
// request on stdin, of the allowed ones only (rpcRoutes), sent to the admin
// socket; the answer's status and body on stdout. A JSON route: the request
// is one document {"method","path","body"} and so is the answer
// {"status","body"}. A blob route: the request is a line
// {"method","path","body_bytes":N} then N raw bytes (0 for a GET), the answer
// a line {"status","body_bytes":N} then N raw bytes. Exit 0 when the daemon
// answered, 1 when it could not be reached, 2 for a request refused here.
func fleetRPC(args []string, c client, stdin io.Reader, stdout, stderr io.Writer) int {
	refuse := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "supapace fleet-rpc: "+format+"\n", a...)
		return 2
	}
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: supapace fleet-rpc (one request on stdin)")
		return 2
	}
	br := bufio.NewReaderSize(stdin, 64<<10)
	line, err := readLine(br, maxBody)
	if err != nil {
		return refuse("the request is not readable or over its bound")
	}
	var head struct {
		Method    string          `json:"method"`
		Path      string          `json:"path"`
		Body      json.RawMessage `json:"body,omitempty"`
		BodyBytes *int64          `json:"body_bytes,omitempty"`
	}
	if err := strictJSON(line, &head); err != nil {
		return refuse("the request: %v", err)
	}
	route, ok := rpcMatch(head.Method, head.Path)
	if !ok {
		return refuse("%s %s is not a request this channel carries", nodeText(head.Method), nodeText(head.Path))
	}
	if (route.max > 0) != (head.BodyBytes != nil) || head.BodyBytes != nil && head.Body != nil {
		return refuse("%s %s takes the %s framing", head.Method, head.Path, map[bool]string{true: "blob", false: "JSON"}[route.max > 0])
	}
	if route.max == 0 {
		if rest, _ := io.ReadAll(io.LimitReader(br, 1)); len(bytes.TrimSpace(rest)) > 0 {
			return refuse("the request: trailing data")
		}
		status, body, err := c.do(context.Background(), head.Method, head.Path, head.Body, maxResponse)
		if err != nil {
			fmt.Fprintf(stderr, "supapace fleet-rpc: %v\n", err)
			return 1
		}
		if len(bytes.TrimSpace(body)) == 0 {
			body = []byte("null")
		}
		out, err := json.Marshal(rpcAnswer{Status: status, Body: body})
		if err != nil {
			out, _ = json.Marshal(rpcAnswer{Status: status, Body: []byte("null")})
		}
		fmt.Fprintf(stdout, "%s\n", out)
		return 0
	}
	n := *head.BodyBytes
	if n < 0 || n > route.max || head.Method == "GET" && n != 0 {
		return refuse("the request's body of %d bytes is out of its bound (%d)", n, route.max)
	}
	var body []byte
	if head.Method != "GET" {
		body = make([]byte, n)
		if _, err := io.ReadFull(br, body); err != nil {
			return refuse("the request's body ended before its %d bytes", n)
		}
	}
	if extra, _ := br.Peek(1); len(extra) > 0 {
		return refuse("the request: trailing data")
	}
	status, answer, err := c.do(context.Background(), head.Method, head.Path, body, route.max)
	if err != nil {
		fmt.Fprintf(stderr, "supapace fleet-rpc: %v\n", err)
		return 1
	}
	hb, _ := json.Marshal(struct {
		Status    int   `json:"status"`
		BodyBytes int64 `json:"body_bytes"`
	}{status, int64(len(answer))})
	stdout.Write(append(hb, '\n'))
	stdout.Write(answer)
	return 0
}

// nodeText is text a node (or a request on its channel) supplied, as it may
// reach the operator's terminal: control characters (escape sequences among
// them), bidirectional and other format characters and invalid UTF-8 are
// removed, and it is cut at maxNodeText bytes. Every such text passes
// through it before it is printed.
func nodeText(s string) string { return pgsock.Sanitize(s, maxNodeText) }

const maxNodeText = 512

// readLine reads one line (without its newline) of at most max bytes; the
// whole input when it has no newline.
func readLine(br *bufio.Reader, max int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > max+1 {
			return nil, errors.New("over its bound")
		}
		switch {
		case err == nil, errors.Is(err, io.EOF):
			if line = bytes.TrimSuffix(line, []byte("\n")); len(line) > max {
				return nil, errors.New("over its bound")
			}
			return line, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return nil, err
		}
	}
}

// rpcBlobAnswer reads a blob answer's line and its body: a 2xx body of at
// most max bytes into w; any other status is an error with its body.
func rpcBlobAnswer(out *bufio.Reader, w io.Writer, max int64) error {
	line, err := readLine(out, 4<<10)
	if err != nil {
		return fmt.Errorf("the node's answer: %w", err)
	}
	var a struct {
		Status    int   `json:"status"`
		BodyBytes int64 `json:"body_bytes"`
	}
	if err := strictJSON(line, &a); err != nil {
		return fmt.Errorf("the node's answer: %w", err)
	}
	if a.Status/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(out, min(a.BodyBytes, 64<<10)))
		return fmt.Errorf("the node answered %d: %s", a.Status, nodeText(strings.TrimSpace(string(b))))
	}
	if a.BodyBytes < 0 || a.BodyBytes > max {
		return fmt.Errorf("the node's answer of %d bytes is over its bound (%d)", a.BodyBytes, max)
	}
	if n, err := io.CopyN(w, out, a.BodyBytes); err != nil || n != a.BodyBytes {
		return fmt.Errorf("the node's answer ended after %d of its %d bytes", n, a.BodyBytes)
	}
	if extra, _ := out.Peek(1); len(extra) > 0 {
		return errors.New("the node's answer: trailing data")
	}
	return nil
}

// rpcGetBlob GETs a blob route over a node's channel into w, at most max bytes.
func rpcGetBlob(ctx context.Context, n nodeFile, path string, w io.Writer, max int64) error {
	if r, ok := rpcMatch("GET", path); !ok || r.max == 0 {
		return fmt.Errorf("GET %s is not a blob route", path)
	}
	return rpcBlob(ctx, n, "GET", path, nil, 0, w, max)
}

// rpcPutBlob PUTs size bytes of r to a blob route over a node's channel.
func rpcPutBlob(ctx context.Context, n nodeFile, path string, r io.Reader, size int64) error {
	rt, ok := rpcMatch("PUT", path)
	if !ok || rt.max == 0 {
		return fmt.Errorf("PUT %s is not a blob route", path)
	}
	if size < 0 || size > rt.max {
		return fmt.Errorf("a body of %d bytes is over the route's bound (%d)", size, rt.max)
	}
	return rpcBlob(ctx, n, "PUT", path, io.LimitReader(r, size), size, io.Discard, 0)
}

func rpcBlob(ctx context.Context, n nodeFile, method, path string, body io.Reader, size int64, w io.Writer, max int64) error {
	hb, _ := json.Marshal(struct {
		Method    string `json:"method"`
		Path      string `json:"path"`
		BodyBytes int64  `json:"body_bytes"`
	}{method, path, size})
	in := io.Reader(bytes.NewReader(append(hb, '\n')))
	if body != nil {
		in = io.MultiReader(in, body)
	}
	ctx, cancel := context.WithTimeout(ctx, rpcTimeout)
	defer cancel()
	pr, pw := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := runChannel(ctx, n, in, pw)
		pw.CloseWithError(err)
		done <- err
	}()
	err := rpcBlobAnswer(bufio.NewReader(pr), w, max)
	pr.CloseWithError(errors.New("read"))
	if cerr := <-done; err == nil && cerr != nil {
		err = cerr
	}
	return err
}

// maxBody bounds a request read from the channel.
const maxBody = 1 << 20

// stdin is fleet-rpc's request stream; a variable for the tests.
var stdin io.Reader = os.Stdin

// do sends one request to the admin socket and returns the status and the
// body, at most limit bytes.
func (c client) do(ctx context.Context, method, path string, body []byte, limit int64) (int, []byte, error) {
	hc := &http.Client{Timeout: requestTimeout, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", c.sock)
		},
	}}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://supapaced"+path, rd)
	if err != nil {
		return 0, nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("the daemon could not be reached: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(b)) > limit {
		return 0, nil, errors.New("the daemon's answer is not readable or over its bound")
	}
	return resp.StatusCode, b, nil
}
