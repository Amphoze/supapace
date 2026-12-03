package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/repl"
	"github.com/Amphoze/supapace/internal/s3x"
)

// storeTimeout bounds each request to an object store.
const storeTimeout = 30 * time.Second

// fleetVerbs are the fleet commands, which run on the operator's machine:
// they talk to an object store and, through each node's channel, to a
// node's admin socket; never to a daemon of this machine.
var fleetVerbs = map[string]func(fv fleetCall) int{
	"fleet store probe": storeProbe,
	"fleet root init":   rootInit,
	"fleet root enrol":  rootEnrol,
	"fleet node add":    nodeAdd,
	"fleet node list":   nodeList,
}

// fleetCall is one parsed fleet command line: its verb, flag set and streams.
type fleetCall struct {
	verb           string
	fs             *flag.FlagSet
	args           []string
	stdout, stderr io.Writer
}

// usage prints a usage error of the verb; exit 2.
func (c fleetCall) usage(format string, a ...any) int {
	fmt.Fprintf(c.stderr, "supapace: %s: "+format+"\nusage:\n%s", append(append([]any{c.verb}, a...), commandUsage(c.verb))...)
	return 2
}

// fail prints an error of the command; exit 1.
func (c fleetCall) fail(err error) int {
	fmt.Fprintf(c.stderr, "supapace: %s: %v\n", c.verb, err)
	return 1
}

// parse parses the flags; done is set with the exit status when the command
// ends here (help, a usage error).
func (c fleetCall) parse() (code int, done bool) {
	err := c.fs.Parse(c.args)
	switch {
	case errors.Is(err, flag.ErrHelp):
		io.WriteString(c.stdout, "usage:\n"+commandUsage(c.verb))
		return 0, true
	case err != nil:
		return c.usage("%v", err), true
	case c.fs.NArg() > 0:
		return c.usage("unexpected argument %q", c.fs.Arg(0)), true
	}
	return 0, false
}

func (c fleetCall) json(v any) {
	b, _ := json.Marshal(v)
	fmt.Fprintf(c.stdout, "%s\n", b)
}

func runFleet(args []string, stdout, stderr io.Writer) int {
	if len(args) >= 3 {
		verb := strings.Join(args[:3], " ")
		if f, ok := fleetVerbs[verb]; ok {
			fs := flag.NewFlagSet(verb, flag.ContinueOnError)
			fs.SetOutput(io.Discard)
			return f(fleetCall{verb: verb, fs: fs, args: args[3:], stdout: stdout, stderr: stderr})
		}
	}
	if len(args) > 1 && isHelp(args[len(args)-1]) {
		io.WriteString(stdout, usageText())
		return 0
	}
	fmt.Fprintf(stderr, "supapace: unknown command %q\nsee 'supapace --help' for the usage of every command\n", strings.Join(args, " "))
	return 2
}

// storeFlags are a store's connection flags: endpoint, bucket, region, CA
// file and addresses.
type storeFlags struct {
	endpoint, bucket, region, ca *string
	addrs                        []netip.AddrPort
}

func addStoreFlags(fs *flag.FlagSet) *storeFlags {
	s := &storeFlags{endpoint: fs.String("endpoint", "", ""), bucket: fs.String("bucket", "", ""),
		region: fs.String("region", "us-east-1", ""), ca: fs.String("ca", "", "")}
	fs.Func("addr", "", func(v string) error {
		a, err := netip.ParseAddrPort(v)
		s.addrs = append(s.addrs, a)
		return err
	})
	return s
}

// ledgerConfig is the client configuration of a ledger location, without keys.
func (s *storeFlags) location() (ledgerLoc, error) {
	l := ledgerLoc{Endpoint: *s.endpoint, Region: *s.region, PathStyle: true, Bucket: *s.bucket}
	for _, a := range s.addrs {
		l.Addrs = append(l.Addrs, a.String())
	}
	if *s.ca != "" {
		b, err := os.ReadFile(*s.ca)
		if err != nil {
			return ledgerLoc{}, fmt.Errorf("--ca: %w", err)
		}
		l.CAPEM = string(b)
	}
	_, err := l.config(repl.Keys{Access: "x", Secret: "x"})
	return l, err
}

// ledgerLoc is the ledger's location as the coordinator keeps it.
type ledgerLoc struct {
	Endpoint  string   `json:"endpoint"`
	Region    string   `json:"region"`
	PathStyle bool     `json:"path_style"`
	CAPEM     string   `json:"ca_pem"`
	Bucket    string   `json:"bucket"`
	Addrs     []string `json:"addrs"` // dial these instead of resolving the endpoint; none: resolve
}

func (l ledgerLoc) config(k repl.Keys) (s3x.Config, error) {
	c := s3x.Config{Endpoint: l.Endpoint, Region: l.Region, Bucket: l.Bucket, PathStyle: l.PathStyle, CAPEM: l.CAPEM,
		AccessKey: k.Access, SecretKey: k.Secret, Timeout: storeTimeout}
	for _, a := range l.Addrs {
		ap, err := netip.ParseAddrPort(a)
		if err != nil {
			return s3x.Config{}, fmt.Errorf("address %q: %w", a, err)
		}
		c.Addrs = append(c.Addrs, ap)
	}
	_, err := s3x.New(c)
	return c, err
}

// probeCred is the store probe's view of one credential at l.
func (l ledgerLoc) probeCred(k repl.Keys) (fleet.ProbeCred, error) {
	c, err := l.config(k)
	if err != nil {
		return fleet.ProbeCred{}, err
	}
	cl, err := s3x.New(c)
	if err != nil {
		return fleet.ProbeCred{}, err
	}
	u, _ := url.Parse(c.Endpoint)
	return fleet.ProbeCred{Connect: func() (fleet.Store, error) { return s3x.New(c) },
		Raw: repl.NewSigner(cl.HTTPClient(), u.Host, c.Bucket, c.Region, c.PathStyle, k, "")}, nil
}

// probeStore runs the store probe with the two credentials, prints its rows'
// warnings, and returns the rows and the refusal (nil when it passed).
func probeStore(c fleetCall, l ledgerLoc, write, read repl.Keys, rounds int) ([]fleet.ProbeRow, error, error) {
	w, err := l.probeCred(write)
	if err != nil {
		return nil, nil, err
	}
	r, err := l.probeCred(read)
	if err != nil {
		return nil, nil, err
	}
	rows := fleet.Probe(context.Background(), w, r, rounds)
	for _, row := range rows {
		if row.Warn {
			fmt.Fprintf(c.stderr, "supapace: warning: row %q: %s\n", row.Name, row.Detail)
		}
	}
	return rows, fleet.Refusal(rows), nil
}

func readKeysFile(path string) (repl.Keys, error) {
	k, err := repl.ReadCred(path, 1)
	if err != nil {
		return repl.Keys{}, err
	}
	return k[0], nil
}

func storeProbe(c fleetCall) int {
	sf := addStoreFlags(c.fs)
	writeKeys, readKeys := c.fs.String("write-keys", "", ""), c.fs.String("read-keys", "", "")
	rounds := c.fs.Int("rounds", fleet.ProbeRounds, "")
	if code, done := c.parse(); done {
		return code
	}
	switch {
	case *rounds < 1 || *rounds > 100:
		return c.usage("--rounds is 1 to 100")
	case *sf.endpoint == "" || *sf.bucket == "" || *writeKeys == "" || *readKeys == "":
		return c.usage("--endpoint, --bucket, --write-keys and --read-keys are required")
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
	rows, refusal, err := probeStore(c, l, keys[0], keys[1], *rounds)
	if err != nil {
		return c.usage("%v", err)
	}
	c.json(struct {
		OK   bool             `json:"ok"`
		Rows []fleet.ProbeRow `json:"rows"`
	}{refusal == nil, rows})
	if refusal != nil {
		fmt.Fprintln(c.stderr, refusal)
		return 1
	}
	return 0
}
