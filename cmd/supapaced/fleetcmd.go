package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/s3x"
)

// fleetCommands maps a sub-command of `fleet` to its entry point.
var fleetCommands = map[string]func(args []string) int{}

func init() {
	commands["fleet"] = fleetCmd
	fleetCommands["init"] = fleetInit
	fleetCommands["identity"] = fleetIdentityCmd
}

func fleetCmd(args []string) int {
	if len(args) > 0 {
		if cmd, ok := fleetCommands[args[0]]; ok {
			return cmd(args[1:])
		}
	}
	names := make([]string, 0, len(fleetCommands))
	for k := range fleetCommands {
		names = append(names, k)
	}
	slices.Sort(names)
	fmt.Fprintf(stderr, "usage: supapaced fleet %s ...\n", strings.Join(names, "|"))
	return 2
}

// addrList is a repeatable flag.
type addrList []string

func (l *addrList) String() string     { return strings.Join(*l, ",") }
func (l *addrList) Set(v string) error { *l = append(*l, v); return nil }

// fleetInit makes this node a fleet's member: it writes fleet.json and
// fleet.sealed (a new signing key, the ledger-read credential), has the
// running daemon show through its ledger jobs that the credential reads the
// ledger and is refused every write and delete there (else both files go
// again), and
// prints the enrolment request, which the fleet's root signs. The node's off-site
// store must be declared: its projects location is what the enrolment names.
// It never replaces a membership. The daemon takes the ledger's endpoint
// into its egress set at its next round.
func fleetInit(args []string) int {
	fl := flag.NewFlagSet("fleet init", flag.ContinueOnError)
	fl.SetOutput(stderr)
	var m offsite.FleetMember
	var caFile, readKeys string
	var addrs addrList
	virtualHost := false
	fl.StringVar(&m.Fleet, "fleet", "", "the fleet's name (required)")
	fl.StringVar(&m.Node, "name", "", "this node's name in the fleet (required)")
	fl.StringVar(&m.RootPub, "root-pub", "", "the fleet root's public key, 64 hex digits (required)")
	fl.StringVar(&m.Ledger.Endpoint, "ledger-endpoint", "", "the ledger's store, https://host[:port] (required)")
	fl.StringVar(&m.Ledger.Bucket, "ledger-bucket", "", "the ledger's bucket (required)")
	fl.StringVar(&m.Ledger.Region, "ledger-region", "us-east-1", "the ledger store's region")
	fl.BoolVar(&virtualHost, "ledger-virtual-host", false, "address the bucket as bucket.host (default: path style)")
	fl.StringVar(&caFile, "ledger-ca-file", "", "CA bundle (PEM) for the ledger's endpoint")
	fl.StringVar(&readKeys, "ledger-read-keys", "", "file: the ledger-read access key, newline, secret key (required)")
	fl.Var(&addrs, "public-addr", "an address this node's projects are reached at (repeatable, at least one)")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	if fl.NArg() != 0 || m.Fleet == "" || m.Node == "" || m.RootPub == "" || m.Ledger.Endpoint == "" || m.Ledger.Bucket == "" ||
		readKeys == "" || len(addrs) == 0 {
		fmt.Fprintln(stderr, "supapaced fleet init: --fleet, --name, --root-pub, --ledger-endpoint, --ledger-bucket, --ledger-read-keys and --public-addr are required")
		return 2
	}
	if rootOnly && os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "supapaced fleet init: must run as root")
		return 1
	}
	m.Ledger.PathStyle, m.Addrs = !virtualHost, []string(addrs)
	if err := initFleet(m, caFile, readKeys); err != nil {
		fmt.Fprintf(stderr, "supapaced fleet init: %s\n", clean(err))
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), selfCheckMax)
	rows, err := fleetSelfCheck(ctx, paths.AdminSock())
	cancel()
	if err := readOnlyShown(rows, err); err != nil {
		// Not a member: the files this run wrote go, nothing else does.
		rerr := errors.Join(os.Remove(paths.FleetJSON()), os.Remove(paths.FleetSealed()))
		fmt.Fprintf(stderr, "supapaced fleet init: %s; the membership was not kept\n", clean(err))
		if rerr != nil {
			fmt.Fprintf(stderr, "supapaced fleet init: removing the membership: %s\n", clean(rerr))
		}
		return 1
	}
	return fleetIdentityCmd(nil)
}

// selfCheckMax bounds fleet init's wait for the daemon's ledger checks.
const selfCheckMax = 10 * time.Minute

// fleetSelfCheck asks the running daemon, over its admin socket, for the
// node's ledger checks (the probe route, no peer); a seam for the tests.
var fleetSelfCheck = adminProbe

func adminProbe(ctx context.Context, sock string) ([]jobio.ProbeRow, error) {
	hc := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}}
	req, err := http.NewRequestWithContext(ctx, "POST", "http://supapaced/v1/fleet/probe", strings.NewReader(`{"peers":[]}`))
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("the daemon could not be reached (it runs the node's ledger checks): %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the daemon answered %d: %s", resp.StatusCode, pgsock.Sanitize(string(b), 256))
	}
	var a struct {
		Rows []jobio.ProbeRow `json:"rows"`
	}
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, fmt.Errorf("the daemon's answer: %w", err)
	}
	return a.Rows, nil
}

// readOnlyShown says whether the daemon's ledger checks showed that the
// node's ledger-read credential reads the ledger and is refused every write
// and delete there. A node never keeps a ledger credential that can write it
// or remove from it; a check
// that did not run shows nothing.
func readOnlyShown(rows []jobio.ProbeRow, err error) error {
	if err != nil {
		return fmt.Errorf("the ledger checks did not run: %w", err)
	}
	var read, refused bool
	for _, r := range rows {
		switch {
		case r.Name == "ledger-read":
			if !r.OK {
				return fmt.Errorf("the ledger-read credential does not read the ledger: %s", r.Detail)
			}
			read = true
		case r.Name == "ledger-write-refused" && strings.HasPrefix(r.Detail, readOnlyLabel):
			if !r.OK {
				return fmt.Errorf("the ledger-read credential is not shown to be refused a write or a delete at the ledger: %s", r.Detail)
			}
			refused = true
		}
	}
	if !read || !refused {
		return errors.New("the daemon's answer holds no ledger-read rows")
	}
	return nil
}

func initFleet(m offsite.FleetMember, caFile, readKeysFile string) error {
	if !fleet.ValidName(m.Fleet) || !fleet.ValidName(m.Node) {
		return errors.New("the fleet's and the node's names are 1 to 63 of a-z, 0-9 and '-', starting with a letter or digit")
	}
	if caFile != "" {
		b, err := os.ReadFile(caFile)
		if err != nil {
			return err
		}
		m.Ledger.CAPEM = string(b)
	}
	c, err := readKeys(readKeysFile)
	if err != nil {
		return fmt.Errorf("--ledger-read-keys: %w", err)
	}
	if _, err := s3x.New(s3x.Config{Endpoint: m.Ledger.Endpoint, Region: m.Ledger.Region, Bucket: m.Ledger.Bucket, PathStyle: m.Ledger.PathStyle,
		AccessKey: c.AccessKey, SecretKey: c.SecretKey, CAPEM: m.Ledger.CAPEM, Timeout: time.Minute}); err != nil {
		return err
	}
	k, err := loadKEK(paths.KEK())
	if err != nil {
		return err
	}
	defer clear(k[:])
	if _, st, err := offsite.Load(paths, k); err != nil {
		return err
	} else if st != offsite.StateDeclared {
		return fmt.Errorf("the node's off-site store must be declared first (supapaced offsite set); it is %s", st)
	}
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	return offsite.CreateFleet(paths, k, m, offsite.FleetSecrets{NodeKey: key, LedgerRead: c})
}

// fleetIdentityCmd prints the node's enrolment request.
func fleetIdentityCmd(args []string) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: supapaced fleet identity")
		return 2
	}
	r, err := enrolmentRequest()
	if err != nil {
		fmt.Fprintf(stderr, "supapaced fleet identity: %s\n", clean(err))
		return 1
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	stdout.Write(append(b, '\n'))
	return 0
}

// enrolmentRequest builds the request from the node's files: its membership,
// its key, its projects location and its domains.
func enrolmentRequest() (fleet.Request, error) {
	m, in, err := offsite.LoadFleetMember(paths)
	if err != nil {
		return fleet.Request{}, err
	}
	if !in {
		return fleet.Request{}, adminapi.ErrNotInFleet
	}
	k, err := loadKEK(paths.KEK())
	if err != nil {
		return fleet.Request{}, err
	}
	defer clear(k[:])
	s, err := offsite.LoadFleetSecrets(paths, k)
	if err != nil {
		return fleet.Request{}, err
	}
	d, st, err := offsite.Load(paths, k)
	if err != nil {
		return fleet.Request{}, err
	}
	if st != offsite.StateDeclared {
		return fleet.Request{}, fmt.Errorf("the node's off-site store is %s, not declared", st)
	}
	cfg, err := nodecfg.Load(paths.NodeJSON())
	if err != nil {
		return fleet.Request{}, err
	}
	im, err := nodecfg.LockedImages()
	if err != nil {
		return fleet.Request{}, err
	}
	_, digest, _ := strings.Cut(im.Postgres, "@")
	r := fleet.Request{Fleet: m.Fleet, Node: m.Node, PublicKey: hex.EncodeToString(s.NodeKey.Public().(ed25519.PublicKey)),
		Endpoint: d.Endpoint, Bucket: d.Projects.Name, Prefix: d.Projects.Prefix, Domain: cfg.Domain, Studio: cfg.StudioDomain,
		Addrs: m.Addrs, Image: digest, Arch: runtime.GOARCH}
	if _, err := r.Enrolment(); err != nil {
		return fleet.Request{}, err
	}
	return r, nil
}

// FleetIdentity is the identity route: the request, and the state of the
// node's enrolment in the ledger, read by a ledger job.
func (o ops) FleetIdentity(ctx context.Context) (adminapi.FleetIdentity, error) {
	r, err := enrolmentRequest()
	if err != nil {
		return adminapi.FleetIdentity{}, err
	}
	id := adminapi.FleetIdentity{Request: r, Enrolment: fleet.Unknown.String()}
	m, s, err := o.d.fleetFiles()
	if err != nil {
		return adminapi.FleetIdentity{}, err
	}
	k, err := loadKEK(o.d.p.KEK())
	if err != nil {
		return adminapi.FleetIdentity{}, err
	}
	d, _, err := offsite.Load(o.d.p, k)
	clear(k[:])
	if err != nil {
		return adminapi.FleetIdentity{}, err
	}
	id.Location = adminapi.FleetLocation{Endpoint: d.Endpoint, Region: d.Region, PathStyle: d.PathStyle, CAPEM: d.CAPEM,
		Bucket: d.Projects.Name, Prefix: d.Projects.Prefix}
	key := fleet.EnrolKey(m.Node)
	keys, err := o.d.be.fleet.read(ctx, m, s, []string{key})
	if err != nil {
		id.Reason = err.Error()
		return id, nil
	}
	v := fleet.NewLedger(fleet.NewSnapshot(keys), m.RootKey(), m.Fleet).Read(ctx, key)
	id.Enrolment, id.Reason = ownEnrolment(r, v)
	return id, nil
}

// ownEnrolment is what the node answers of the enrolment at its key: one the
// rule finds valid is the node's own only while it names this node's key and
// its projects location as they are now. A node whose off-site store was
// declared again since says so here; its enrolment still names the old place.
func ownEnrolment(r fleet.Request, v fleet.Verdict) (state, reason string) {
	if v.State == fleet.Valid {
		if d := r.Differs(v.Obj, true); d != "" {
			return fleet.Invalid.String(), "the enrolment names another " + d + " than this node's"
		}
	}
	return v.State.String(), string(v.Reason)
}

func (d *daemon) fleetFiles() (offsite.FleetMember, offsite.FleetSecrets, error) {
	if d.be == nil || d.be.fleet == nil {
		return offsite.FleetMember{}, offsite.FleetSecrets{}, errors.New("the daemon runs no ledger jobs")
	}
	m, in, err := offsite.LoadFleetMember(d.p)
	if err != nil {
		return offsite.FleetMember{}, offsite.FleetSecrets{}, err
	}
	if !in {
		return offsite.FleetMember{}, offsite.FleetSecrets{}, adminapi.ErrNotInFleet
	}
	k, err := loadKEK(d.p.KEK())
	if err != nil {
		return offsite.FleetMember{}, offsite.FleetSecrets{}, err
	}
	defer clear(k[:])
	s, err := offsite.LoadFleetSecrets(d.p, k)
	return m, s, err
}

// readOnlyLabel begins the detail of the row that proves the node's
// ledger-read credential cannot write the ledger or delete from it.
const readOnlyLabel = "ledger-read: "

// FleetProbe runs the node's ledger checks: ledger-read (the ledger-read
// credential reads an exact key of the ledger; absent counts);
// ledger-write-refused for that credential (every write and delete refused,
// a listing answered as the control); then, for each of the node's two write
// credentials, ledger-write-refused (refused a write at the ledger) and
// peer-write-refused at the location each peer's enrolment names (see
// peerLocations), each refusal with the credential's own location as its
// control.
func (o ops) FleetProbe(ctx context.Context, peers []adminapi.FleetPeer) ([]jobio.ProbeRow, error) {
	m, s, err := o.d.fleetFiles()
	if err != nil {
		return nil, err
	}
	targets, err := peerLocations(m, peers)
	if err != nil {
		return nil, err
	}
	k, err := loadKEK(o.d.p.KEK())
	if err != nil {
		return nil, err
	}
	d, st, err := offsite.Load(o.d.p, k)
	clear(k[:])
	if err != nil {
		return nil, err
	}
	if st != offsite.StateDeclared {
		return nil, fmt.Errorf("the node's off-site store is %s, not declared", st)
	}
	var rows []jobio.ProbeRow
	keys, err := o.d.be.fleet.read(ctx, m, s, []string{fleet.EnrolKey(m.Node)})
	switch {
	case err != nil:
		rows = append(rows, jobio.ProbeRow{Name: "ledger-read", Detail: "unknown: " + clean(err)})
	case keys[0].Unknown != "":
		rows = append(rows, jobio.ProbeRow{Name: "ledger-read", Detail: "the ledger did not answer a read: " + keys[0].Unknown})
	default:
		rows = append(rows, jobio.ProbeRow{Name: "ledger-read", OK: true, Detail: "the ledger-read credential listed an exact key"})
	}
	row := o.d.be.fleet.readOnly(ctx, m, s)
	row.Name, row.Detail = "ledger-write-refused", readOnlyLabel+row.Detail
	rows = append(rows, row)
	ledger := ledgerLocation(m.Ledger)
	for _, b := range []struct {
		role string
		own  offsite.Bucket
	}{{"projects", d.Projects}, {"cp", d.ControlPlane}} {
		own := location{Endpoint: d.Endpoint, Region: d.Region, PathStyle: d.PathStyle, CAPEM: d.CAPEM, Bucket: b.own.Name, Prefix: b.own.Prefix}
		row := o.d.be.fleet.refused(ctx, ledger, own, b.own.Write)
		row.Name, row.Detail = "ledger-write-refused", b.role+"-write: "+row.Detail
		rows = append(rows, row)
		for _, target := range targets {
			row := o.d.be.fleet.refused(ctx, target, own, b.own.Write)
			row.Name, row.Detail = "peer-write-refused", b.role+"-write at "+target.Endpoint+"/"+target.Bucket+": "+row.Detail
			rows = append(rows, row)
		}
	}
	return rows, nil
}

// peerLocations is the location each peer's enrolment names, after every
// enrolment is found to be one this node's root signed, for this fleet, of
// another node: a caller of the probe chooses no place for the node to
// resolve, reach or sign a write at. The region, the addressing and the CA
// bundle are the caller's (an enrolment does not carry them).
func peerLocations(m offsite.FleetMember, peers []adminapi.FleetPeer) ([]location, error) {
	out := make([]location, 0, len(peers))
	for i, p := range peers {
		o, err := fleet.Decode(p.Enrolment)
		if err != nil {
			return nil, fmt.Errorf("%w: peer %d: %v", adminapi.ErrPeerRefused, i, err)
		}
		v := fleet.Check(m.RootKey(), m.Fleet, fleet.EnrolKey(o.Node), p.Enrolment, func(string) fleet.Verdict { return fleet.Verdict{State: fleet.Unknown} })
		switch {
		case o.Type != fleet.TypeEnrol || v.State != fleet.Valid:
			return nil, fmt.Errorf("%w: peer %d is not an enrolment of this fleet's root (%s %s)", adminapi.ErrPeerRefused, i, v.State, v.Reason)
		case o.Node == m.Node:
			return nil, fmt.Errorf("%w: peer %d is this node", adminapi.ErrPeerRefused, i)
		}
		out = append(out, location{Endpoint: o.Endpoint, Region: p.Region, PathStyle: p.PathStyle, CAPEM: p.CAPEM, Bucket: o.Bucket, Prefix: o.Prefix})
	}
	return out, nil
}
