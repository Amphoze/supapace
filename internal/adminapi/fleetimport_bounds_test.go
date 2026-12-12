package adminapi

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/fleet"
)

// Values at the import routes' edges: the epoch's bounds,
// the transfer credential's shape, the record's bound.

// discardOps reads a record to its end without keeping it.
type discardOps struct {
	importOps
	read int64
}

func (f *discardOps) FleetImportRecord(_ context.Context, _ string, r io.Reader) error {
	n, err := io.Copy(io.Discard, r)
	f.read = n
	return err
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { clear(p); return len(p), nil }

func TestFleetImportRoutes_Edges(t *testing.T) {
	base := "/v1/fleet/import/" + importRef
	with := func(old, new string) string { return strings.Replace(offerBody, old, new, 1) }
	for body, want := range map[string]int{
		with(`"epoch":2`, fmt.Sprintf(`"epoch":%d`, uint64(1)<<53-1)):                      200,
		with(`"epoch":2`, fmt.Sprintf(`"epoch":%d`, uint64(1)<<53)):                        400,
		with(`"epoch":2`, `"epoch":0`):                                                     400,
		with(`"epoch":2`, `"epoch":-2`):                                                    400,
		with(`"epoch":2`, `"epoch":"2"`):                                                   400,
		with(`"epoch":2`, `"epoch":2.5`):                                                   400,
		with(`"secret_key":"`, `"secret_key":"a b`):                                        400,
		with(`"secret_key":"`, `"secret_key":"\n`):                                         400,
		with(`"secret_key":"`, `"secret_key":"é`):                                          400,
		with(`"secret_key":"`, `"secret_key":"`+strings.Repeat("s", 257-len(offerSecret))): 400,
		with(`"secret_key":"`, `"secret_key":"`+strings.Repeat("s", 256-len(offerSecret))): 200,
		with(`"access_key":"transfer-access-of-the-test"`, `"access_key":""`):              400,
		with(`"source":"node-a"`, `"source":""`):                                           400,
		with(`"source":"node-a"`, `"source":"../node-a"`):                                  400,
		with(`"transfer":{`, `"transfer":{"session_token":"x",`):                           400,
	} {
		f := &importOps{}
		code, v, raw := importCall(t, f, "POST", base+"/offer", strings.NewReader(body))
		if code != want {
			t.Errorf("%.120s: %d %v, want %d", body[strings.Index(body, "epoch")-1:], code, v, want)
		}
		if code != 200 && f.ref != "" {
			t.Errorf("a refused offer reached the daemon: %.80s", body)
		}
		if strings.Contains(raw, offerSecret) {
			t.Errorf("the answer carries the secret: %s", raw)
		}
	}
	// The record: one byte over its bound refused, at its bound taken.
	f := &discardOps{}
	if code, v, _ := importCall(t, f, "PUT", base+"/record", io.LimitReader(zeros{}, fleet.MaxRecord+1)); code != 413 {
		t.Errorf("a record over its bound: %d %v", code, v)
	}
	f = &discardOps{}
	if code, _, _ := importCall(t, f, "PUT", base+"/record", io.LimitReader(zeros{}, fleet.MaxRecord)); code != 204 || f.read != fleet.MaxRecord {
		t.Errorf("a record at its bound: %d, %d read", code, f.read)
	}
	// Give-back takes {} and nothing else.
	for _, b := range []string{``, `[]`, `{"tokens":[]}`, `{} {}`} {
		if code, v, _ := importCall(t, &importOps{}, "POST", base+"/give-back", strings.NewReader(b)); code != 400 {
			t.Errorf("give-back with %q: %d %v", b, code, v)
		}
	}
}
