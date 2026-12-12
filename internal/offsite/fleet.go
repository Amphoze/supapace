package offsite

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/nodefs"
	"github.com/Amphoze/supapace/internal/secrets"
)

// LedgerLocation is where a fleet's ledger is: one bucket of one endpoint.
// It holds no secret.
type LedgerLocation struct {
	Endpoint  string `json:"endpoint"`
	Region    string `json:"region"`
	PathStyle bool   `json:"path_style"`
	CAPEM     string `json:"ca_pem"`
	Bucket    string `json:"bucket"`
}

// FleetMember is the node's fleet.json: the fleet, the node's name in it, the
// root's public key (hex), the ledger's location and the node's public
// addresses (its enrolment names them).
type FleetMember struct {
	Fleet   string         `json:"fleet"`
	Node    string         `json:"node"`
	RootPub string         `json:"root_pub"`
	Ledger  LedgerLocation `json:"ledger"`
	Addrs   []string       `json:"addrs"`
}

// FleetSecrets are fleet.sealed: the node's signing key and the ledger-read
// credential. They print and marshal redacted.
type FleetSecrets struct {
	NodeKey    ed25519.PrivateKey
	LedgerRead Credential
}

func (FleetSecrets) String() string               { return "offsite.FleetSecrets{" + redacted + "}" }
func (s FleetSecrets) GoString() string           { return s.String() }
func (s FleetSecrets) Format(f fmt.State, _ rune) { io.WriteString(f, s.String()) }
func (FleetSecrets) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

const (
	fleetSealedName = "fleet"
	maxFleetFile    = 1 << 20 // a CA bundle included
)

var (
	fleetNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	bucketRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	hex64RE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// RootKey is the root's public key of m.
func (m FleetMember) RootKey() ed25519.PublicKey {
	b, _ := hex.DecodeString(m.RootPub) // checked by checkMember
	return b
}

func checkMember(m FleetMember) error {
	if !fleetNameRE.MatchString(m.Fleet) || !fleetNameRE.MatchString(m.Node) {
		return errors.New("fleet: the fleet's and the node's names are 1 to 63 of a-z, 0-9 and '-', starting with a letter or digit")
	}
	if !hex64RE.MatchString(m.RootPub) {
		return errors.New("fleet: the root's public key is not 64 lowercase hex digits")
	}
	if _, _, err := hostPort(m.Ledger.Endpoint); err != nil {
		return fmt.Errorf("fleet: the ledger's %w", err)
	}
	if !bucketRE.MatchString(m.Ledger.Bucket) || m.Ledger.Region == "" || len(m.Ledger.Region) > 64 {
		return errors.New("fleet: the ledger's bucket or region is not admitted")
	}
	if len(m.Addrs) == 0 || len(m.Addrs) > 16 {
		return errors.New("fleet: a fleet member names 1 to 16 public addresses")
	}
	for _, a := range m.Addrs {
		if ip, err := netip.ParseAddr(a); err != nil || ip.String() != a || ip.Zone() != "" {
			return fmt.Errorf("fleet: %.64q is not an address", a)
		}
	}
	return nil
}

// LoadFleetMember reads fleet.json; no file is not in a fleet, without an error.
func LoadFleetMember(p nodecfg.Paths) (FleetMember, bool, error) {
	b, err := readFile(p.FleetJSON(), maxFleetFile)
	if errors.Is(err, fs.ErrNotExist) {
		return FleetMember{}, false, nil
	}
	if err != nil {
		return FleetMember{}, false, err
	}
	var m FleetMember
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil || dec.More() {
		return FleetMember{}, false, fmt.Errorf("fleet: %s does not hold a fleet membership", p.FleetJSON())
	}
	if err := checkMember(m); err != nil {
		return FleetMember{}, false, err
	}
	return m, true, nil
}

type wireFleetSecrets struct {
	NodeKey    string `json:"node_key"`
	ReadAccess string `json:"ledger_read_access_key"`
	ReadSecret string `json:"ledger_read_secret_key"`
}

// LoadFleetSecrets opens fleet.sealed under k.
func LoadFleetSecrets(p nodecfg.Paths, k secrets.KEK) (FleetSecrets, error) {
	b, err := readFile(p.FleetSealed(), maxFleetFile)
	if err != nil {
		return FleetSecrets{}, err
	}
	plain, err := secrets.OpenNode(k, fleetSealedName, b)
	if err != nil {
		return FleetSecrets{}, fmt.Errorf("fleet: %s: %w", p.FleetSealed(), err)
	}
	defer clear(plain)
	var w wireFleetSecrets
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil || dec.More() {
		return FleetSecrets{}, fmt.Errorf("fleet: %s does not hold the fleet's secrets", p.FleetSealed())
	}
	seed, err := hex.DecodeString(w.NodeKey)
	if err != nil || len(seed) != ed25519.SeedSize || w.ReadAccess == "" || w.ReadSecret == "" {
		return FleetSecrets{}, fmt.Errorf("fleet: %s does not hold the fleet's secrets", p.FleetSealed())
	}
	return FleetSecrets{NodeKey: ed25519.NewKeyFromSeed(seed), LedgerRead: Credential{w.ReadAccess, w.ReadSecret}}, nil
}

// CreateFleet writes the node's membership: fleet.sealed, then fleet.json,
// whose presence makes the node a fleet's. An existing fleet.json is never
// replaced (fs.ErrExist): the node is in a fleet already.
func CreateFleet(p nodecfg.Paths, k secrets.KEK, m FleetMember, s FleetSecrets) error {
	if err := checkMember(m); err != nil {
		return err
	}
	if len(s.NodeKey) != ed25519.PrivateKeySize || !s.LedgerRead.present() {
		return errors.New("fleet: the node's key and the ledger-read credential are required")
	}
	if _, err := os.Lstat(p.FleetJSON()); err == nil {
		return fmt.Errorf("fleet: %s exists: this node is in a fleet already (fleet init runs once per node): %w", p.FleetJSON(), fs.ErrExist)
	}
	plain, err := json.Marshal(wireFleetSecrets{hex.EncodeToString(s.NodeKey.Seed()), s.LedgerRead.AccessKey, s.LedgerRead.SecretKey})
	if err != nil {
		return err
	}
	sealed, err := secrets.SealNode(k, fleetSealedName, plain)
	clear(plain)
	if err != nil {
		return err
	}
	path := p.FleetSealed()
	if err := nodefs.WriteFile(p, filepath.Dir(path), filepath.Base(path), sealed, 0o600, os.Geteuid(), os.Getegid()); err != nil {
		return err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return createOnce(p.FleetJSON(), append(b, '\n'), 0o444)
}
