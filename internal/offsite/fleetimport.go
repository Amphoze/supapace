package offsite

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/nodefs"
	"github.com/Amphoze/supapace/internal/secrets"
)

// ForeignLocation is another node's projects location: where an import
// fetches from.
type ForeignLocation struct {
	Endpoint, Region string
	PathStyle        bool
	CAPEM            string
	Bucket, Prefix   string
}

// ImportSecrets are an import's: its X25519 private key (nil once the rows
// are written), the source node, the source's location and the read-only
// transfer credential. They print and marshal redacted.
type ImportSecrets struct {
	Key      []byte
	Source   string
	Location ForeignLocation
	Transfer Credential
}

func (ImportSecrets) String() string               { return "offsite.ImportSecrets{" + redacted + "}" }
func (s ImportSecrets) GoString() string           { return s.String() }
func (s ImportSecrets) Format(f fmt.State, _ rune) { io.WriteString(f, s.String()) }
func (ImportSecrets) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

var importRefRE = regexp.MustCompile(`^[a-z0-9]{20}$`)

type wireImport struct {
	Key            []byte          `json:"key"`
	Source         string          `json:"source"`
	Location       ForeignLocation `json:"location"`
	TransferAccess string          `json:"transfer_access_key"`
	TransferSecret string          `json:"transfer_secret_key"`
}

// importName binds a sealed import to its ref: a file of one ref never opens
// as another's.
func importName(ref string) string { return "fleet-import:" + ref }

func importPath(p nodecfg.Paths, ref string) (string, error) {
	if !importRefRE.MatchString(ref) {
		return "", fmt.Errorf("offsite: %.32q is not a ref", ref)
	}
	return filepath.Join(p.FleetImportDir(), ref+".sealed"), nil
}

// SealImport writes <FleetImportDir>/<ref>.sealed (0600), sealed under k and
// bound to ref, replacing an earlier one. The directory is made (0700) when absent.
func SealImport(p nodecfg.Paths, k secrets.KEK, ref string, s ImportSecrets) error {
	if _, err := importPath(p, ref); err != nil {
		return err
	}
	if s.Source == "" || !s.Transfer.present() {
		return errors.New("offsite: an import names its source and its transfer credential")
	}
	if _, _, err := hostPort(s.Location.Endpoint); err != nil {
		return err
	}
	plain, err := json.Marshal(wireImport{s.Key, s.Source, s.Location, s.Transfer.AccessKey, s.Transfer.SecretKey})
	if err != nil {
		return err
	}
	sealed, err := secrets.SealNode(k, importName(ref), plain)
	clear(plain)
	if err != nil {
		return err
	}
	if err := os.Mkdir(p.FleetImportDir(), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	return nodefs.WriteFile(p, p.FleetImportDir(), ref+".sealed", sealed, 0o600, os.Geteuid(), os.Getegid())
}

// LoadImport opens ref's import; none is fs.ErrNotExist. A file that does not
// open under k and ref is an error.
func LoadImport(p nodecfg.Paths, k secrets.KEK, ref string) (ImportSecrets, error) {
	path, err := importPath(p, ref)
	if err != nil {
		return ImportSecrets{}, err
	}
	b, err := readFile(path, maxFleetFile)
	if err != nil {
		return ImportSecrets{}, err
	}
	plain, err := secrets.OpenNode(k, importName(ref), b)
	if err != nil {
		return ImportSecrets{}, fmt.Errorf("offsite: %s: %w", path, err)
	}
	defer clear(plain)
	var w wireImport
	dec := json.NewDecoder(bytes.NewReader(plain))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil || dec.More() {
		return ImportSecrets{}, fmt.Errorf("offsite: %s does not hold an import", path)
	}
	return ImportSecrets{Key: w.Key, Source: w.Source, Location: w.Location, Transfer: Credential{w.TransferAccess, w.TransferSecret}}, nil
}

// RemoveImport removes ref's import; none is done.
func RemoveImport(p nodecfg.Paths, ref string) error {
	path, err := importPath(p, ref)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
