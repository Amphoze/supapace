package adminapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/store"
)

// FleetImportOps is what the routes of a move's target side need of the
// daemon. An Ops without it answers them 404. Each answers ErrNotInFleet on
// a node in no fleet, an *ImportRefusal for a refusal with a code of its
// own, and the store's errors otherwise.
type FleetImportOps interface {
	// FleetImportOffer wipes any earlier import of ref, then makes this
	// node's offer for the epoch it will claim: the key the source seals its
	// bundle to. src names the source, its location and the transfer
	// credential; nothing of it is logged or stored in clear.
	FleetImportOffer(ctx context.Context, ref string, epoch uint64, src offsite.ImportSecrets) (offer []byte, err error)
	// FleetImportBundle takes the source's bundle for the offer.
	FleetImportBundle(ctx context.Context, ref string, bundle []byte) error
	// FleetImportRecord takes the source's record, checked against the hash
	// the bundle's header names.
	FleetImportRecord(ctx context.Context, ref string, record io.Reader) error
	// FleetImportRows writes the bundle's rows and the record's, and queues
	// the import.
	FleetImportRows(ctx context.Context, ref string, dropMembers bool) (opID int64, err error)
	// FleetImportPromote queues the promotion of an import that ended ready.
	FleetImportPromote(ctx context.Context, ref, authority string) (opID int64, err error)
	// FleetImportGiveBack signs the import back to its source and queues its wipe.
	FleetImportGiveBack(ctx context.Context, ref string) ([]FleetSigned, error)
	// FleetImportWipe queues the wipe of an import no release names.
	FleetImportWipe(ctx context.Context, ref string) (opID int64, err error)
}

// ImportRefusal is a refusal of an import route with a code of its own,
// answered 409: ledger_unreadable (the ledger did not answer a read the
// request rests on: try again), import_wiping (an earlier import of the ref
// is still being wiped: try again), released_here (a release names this
// node: promote, or give back), claim_signed (this node signed its claim for
// the import: promote, or give back), given_back, not_released, no_import,
// source_not_enrolled and location_mismatch (an offer that names a source the
// ledger does not show enrolled, or another location than its enrolment's),
// release_not_valid and claim_not_valid (the key holds an object that is not
// valid: it decides nothing, and nothing is wiped or written on it),
// not_owner (the ledger does not show the bundle's source as the owner).
type ImportRefusal struct{ Code, Message string }

func (e *ImportRefusal) Error() string { return e.Code + ": " + e.Message }

// FleetSigned is one object this node signed for the coordinator to publish.
type FleetSigned struct {
	Key  string `json:"key"`
	Hash string `json:"hash"`
	Body []byte `json:"body"` // base64
}

type importOfferBody struct {
	Epoch    uint64        `json:"epoch"` // the epoch this node will claim
	Source   string        `json:"source"`
	Location FleetLocation `json:"location"`
	Transfer struct {
		AccessKey string `json:"access_key"`
		SecretKey string `json:"secret_key"`
	} `json:"transfer"`
}

// importQueued is the answer of an import route that queued an operation.
type importQueued struct {
	Operation int64 `json:"operation"`
}

func (a *api) routeFleetImport(m *http.ServeMux) {
	m.HandleFunc("POST /v1/fleet/import/{ref}/offer", read(a.notLost(a.importOffer)))
	m.HandleFunc("PUT /v1/fleet/import/{ref}/bundle", a.importBlob(fleet.MaxBundle, func(f FleetImportOps, r *http.Request, ref string) error {
		b, err := io.ReadAll(r.Body)
		if err != nil {
			return err
		}
		return f.FleetImportBundle(r.Context(), ref, b)
	}))
	m.HandleFunc("PUT /v1/fleet/import/{ref}/record", a.importBlob(fleet.MaxRecord, func(f FleetImportOps, r *http.Request, ref string) error {
		return f.FleetImportRecord(r.Context(), ref, r.Body)
	}))
	m.HandleFunc("POST /v1/fleet/import/{ref}/rows", a.mutation(a.notLost(a.importRows)))
	m.HandleFunc("POST /v1/fleet/import/{ref}/promote", a.mutation(a.notLost(a.importPromote)))
	m.HandleFunc("POST /v1/fleet/import/{ref}/give-back", read(a.importGiveBack))
	m.HandleFunc("POST /v1/fleet/import/{ref}/wipe", a.mutation(a.importWipe))
	m.HandleFunc("POST /v1/fleet/import/{ref}/admission", read(a.notLost(a.importAdmission)))
}

// FleetImportAdmitOps answers, changing nothing, whether this node would
// admit an import of ref that needs n now, by the rule its import applies:
// nil, a store.ErrNodeFull naming the shortfall, or ErrNotInFleet.
type FleetImportAdmitOps interface {
	FleetImportAdmission(ctx context.Context, ref string, n store.ImportNeed) error
}

// importAdmission is the admission route: {"admitted":true}, or node_full.
func (a *api) importAdmission(r *http.Request) (any, error) {
	f, ok := a.ops.(FleetImportAdmitOps)
	if !ok {
		return nil, notFound("no such route")
	}
	ref, err := pathRef(r)
	if err != nil {
		return nil, err
	}
	var n store.ImportNeed
	if err := decode(r, &n); err != nil {
		return nil, err
	}
	if n.MemMB < 1 || n.Pids < 1 || n.Conns < 0 {
		return nil, badRequest("mem_mb and pids must be positive, conns not negative")
	}
	if err := f.FleetImportAdmission(r.Context(), ref, n); errors.Is(err, store.ErrNodeFull) {
		return nil, &apiError{http.StatusConflict, "node_full", strings.TrimPrefix(err.Error(), store.ErrNodeFull.Error()+": ")}
	} else if err != nil {
		return nil, importError(err)
	}
	return map[string]bool{"admitted": true}, nil
}

// importOps is the daemon's import side and the path's ref.
func (a *api) importOps(r *http.Request) (FleetImportOps, string, error) {
	f, ok := a.ops.(FleetImportOps)
	if !ok {
		return nil, "", notFound("no such route")
	}
	ref, err := pathRef(r)
	return f, ref, err
}

// importError gives the import routes' refusals their codes.
func importError(err error) error {
	var ir *ImportRefusal
	var mb *http.MaxBytesError
	switch {
	case errors.As(err, &ir):
		return &apiError{http.StatusConflict, ir.Code, ir.Message}
	case errors.As(err, &mb):
		return &apiError{http.StatusRequestEntityTooLarge, "bad_request", fmt.Sprintf("request body over %d bytes", mb.Limit)}
	}
	return notInFleet(err)
}

// importBlob serves a blob upload: the raw body, at most limit bytes; 204
// with no body when it is taken.
func (a *api) importBlob(limit int64, put func(FleetImportOps, *http.Request, string) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		f, ref, err := a.importOps(r)
		if err == nil {
			err = put(f, r, ref)
		}
		if err == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		status, v := toError(r, importError(err))
		b, _ := json.Marshal(v)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		w.Write(append(b, '\n'))
	}
}

var bucketRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// check holds a location a request names to its shape: an https endpoint
// without path or user, a bucket, a region, a prefix and a CA bundle within
// their bounds. It says nothing of whose location it is.
func (l FleetLocation) check() error {
	u, err := url.Parse(l.Endpoint)
	switch {
	case err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "":
		return badRequest("a location's endpoint is https://host[:port]")
	case !bucketRE.MatchString(l.Bucket) || l.Region == "" || len(l.Region) > 64 || strings.ContainsAny(l.Region, " \n\t"):
		return badRequest("a location's bucket or region is not admitted")
	case len(l.Prefix) > 256 || strings.HasPrefix(l.Prefix, "/") || strings.HasSuffix(l.Prefix, "/") || strings.Contains(l.Prefix, "//") ||
		strings.ContainsAny(l.Prefix, "\x00\n\r\t"):
		return badRequest("a location's prefix is not admitted")
	case len(l.CAPEM) > 64<<10:
		return badRequest("a location's CA bundle is over 64 KiB")
	}
	return nil
}

func (a *api) importOffer(r *http.Request) (any, error) {
	f, ref, err := a.importOps(r)
	if err != nil {
		return nil, err
	}
	var b importOfferBody
	if err := decode(r, &b); err != nil {
		return nil, err
	}
	if err := b.Location.check(); err != nil {
		return nil, err
	}
	switch {
	case b.Epoch < 2 || b.Epoch >= 1<<53:
		return nil, badRequest("epoch is the epoch this node will claim: 2 or above")
	case !fleet.ValidName(b.Source):
		return nil, badRequest("source is a node's name")
	case !keyPart(b.Transfer.AccessKey) || !keyPart(b.Transfer.SecretKey):
		return nil, badRequest("transfer is the read-only credential of the source's location: access_key and secret_key")
	}
	offer, err := f.FleetImportOffer(r.Context(), ref, b.Epoch, offsite.ImportSecrets{Source: b.Source,
		Location: offsite.ForeignLocation{Endpoint: b.Location.Endpoint, Region: b.Location.Region, PathStyle: b.Location.PathStyle,
			CAPEM: b.Location.CAPEM, Bucket: b.Location.Bucket, Prefix: b.Location.Prefix},
		Transfer: offsite.Credential{AccessKey: b.Transfer.AccessKey, SecretKey: b.Transfer.SecretKey}})
	if err != nil {
		return nil, importError(err)
	}
	return map[string]string{"offer": base64.StdEncoding.EncodeToString(offer)}, nil
}

// keyPart: one half of an access key pair, printable and bounded.
func keyPart(s string) bool {
	if s == "" || len(s) > 256 {
		return false
	}
	for _, c := range []byte(s) {
		if c <= ' ' || c > '~' {
			return false
		}
	}
	return true
}

func (a *api) importRows(r *http.Request) (any, error) {
	f, ref, err := a.importOps(r)
	if err != nil {
		return nil, err
	}
	// redeploy_functions is the operator's acknowledgement that the project's
	// functions are not carried; the coordinator asks for it, nothing here
	// depends on it.
	var b struct {
		DropMembers       bool `json:"drop_members"`
		RedeployFunctions bool `json:"redeploy_functions"`
	}
	if err := decode(r, &b); err != nil {
		return nil, err
	}
	id, err := f.FleetImportRows(r.Context(), ref, b.DropMembers)
	return importQueued{id}, importError(err)
}

func (a *api) importPromote(r *http.Request) (any, error) {
	f, ref, err := a.importOps(r)
	if err != nil {
		return nil, err
	}
	var b struct {
		Authority string `json:"authority"`
	}
	if err := decode(r, &b); err != nil {
		return nil, err
	}
	if b.Authority != "release" {
		return nil, badRequest(`authority is "release": the source's release naming this node`)
	}
	id, err := f.FleetImportPromote(r.Context(), ref, b.Authority)
	return importQueued{id}, importError(err)
}

// emptyBody takes {} and nothing else.
func emptyBody(r *http.Request) error {
	var b struct{}
	return decode(r, &b)
}

func (a *api) importGiveBack(r *http.Request) (any, error) {
	f, ref, err := a.importOps(r)
	if err != nil {
		return nil, err
	}
	if err := emptyBody(r); err != nil {
		return nil, err
	}
	toks, err := f.FleetImportGiveBack(r.Context(), ref)
	if err != nil {
		return nil, importError(err)
	}
	return map[string][]FleetSigned{"tokens": toks}, nil
}

func (a *api) importWipe(r *http.Request) (any, error) {
	f, ref, err := a.importOps(r)
	if err != nil {
		return nil, err
	}
	if err := emptyBody(r); err != nil {
		return nil, err
	}
	id, err := f.FleetImportWipe(r.Context(), ref)
	return importQueued{id}, importError(err)
}
