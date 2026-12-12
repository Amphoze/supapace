package adminapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/store"
)

// FleetMoveOutOps is what the routes of a project's move need of the daemon
// on the node the project leaves. An Ops without it answers them 404.
type FleetMoveOutOps interface {
	// MovePreflight says, changing nothing, whether the project may move
	// from this node and what it uses.
	MovePreflight(ctx context.Context, ref string) (MovePreflight, error)
	// MoveOut queues the move-out to target with its signed offer; the same
	// target and offer again answer the operation already begun.
	MoveOut(ctx context.Context, ref, target string, offer []byte) (opID int64, err error)
	// MoveBundle writes the sealed bundle of the project's finished move-out,
	// MoveRecord the record that move-out signed for.
	MoveBundle(ctx context.Context, ref string, w io.Writer) error
	MoveRecord(ctx context.Context, ref string, w io.Writer) error
	// MoveRelease signs the release to target and commits the move; again it
	// answers the same release.
	MoveRelease(ctx context.Context, ref, target string) (MoveRelease, error)
	// MoveResume, MoveCleanup and MoveTakeBack queue their operation.
	MoveResume(ctx context.Context, ref string) (opID int64, err error)
	MoveCleanup(ctx context.Context, ref string) (opID int64, err error)
	MoveTakeBack(ctx context.Context, ref string) (opID int64, err error)
	// FleetResume is the operator's word, given on the node itself, that a
	// parked project or a restore at its end may go on while the ledger does
	// not answer.
	FleetResume(ctx context.Context, ref string) (FleetResumed, error)
}

// ErrLedgerAnswers refuses the operator's override: the ledger answered, so
// the ordinary way decides.
var ErrLedgerAnswers = errors.New("the fleet's ledger answers from this node: nothing is overridden")

// MovePreflight is the preflight route's answer.
type MovePreflight struct {
	State      string        `json:"state"`
	OwnerEpoch int64         `json:"owner_epoch"`
	Refusals   []MoveRefusal `json:"refusals"`
	Uses       MoveUses      `json:"uses"`
	Set        string        `json:"set"`
	RecordRows int           `json:"record_rows"`
	// Need is what the project's import asks of its new node's admission.
	Need *store.ImportNeed `json:"need,omitempty"`
}

// MoveRefusal is one reason the project does not move from this node now.
type MoveRefusal struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// MoveUses is what the project uses that its new node must offer.
type MoveUses struct {
	Realtime  bool   `json:"realtime"`
	Pooler    bool   `json:"pooler"`
	MCP       bool   `json:"mcp"`
	Storage   bool   `json:"storage"`
	Functions int    `json:"functions"`
	Issuer    string `json:"issuer"`
}

// MoveRelease is the release route's answer: the signed release, for the
// coordinator to publish at key. Operation is the finished move-out it signs.
type MoveRelease struct {
	Key       string `json:"key"`
	Hash      string `json:"hash"`
	Body      []byte `json:"body"`
	Operation int64  `json:"operation"`
}

// FleetResumed is the override route's answer: the operation that goes on,
// and what the node could not check.
type FleetResumed struct {
	Operation  int64    `json:"operation"`
	NotChecked []string `json:"not_checked"`
}

type moveOperationJSON struct {
	Operation int64 `json:"operation"`
}

type moveOutBody struct {
	Target string `json:"target"`
	Offer  []byte `json:"offer"`
}

type moveReleaseBody struct {
	Target string `json:"target"`
}

func (a *api) routeFleetMoveOut(m *http.ServeMux) {
	m.HandleFunc("GET /v1/projects/{ref}/move/preflight", read(a.movePreflight))
	m.HandleFunc("POST /v1/projects/{ref}/move/out", a.mutation(a.notLost(a.moveOut)))
	m.HandleFunc("GET /v1/projects/{ref}/move/bundle", a.moveBlob(fleet.MaxBundle, FleetMoveOutOps.MoveBundle))
	m.HandleFunc("GET /v1/projects/{ref}/move/record", a.moveBlob(fleet.MaxRecord, FleetMoveOutOps.MoveRecord))
	m.HandleFunc("POST /v1/projects/{ref}/move/release", read(a.notLost(a.moveRelease)))
	m.HandleFunc("POST /v1/projects/{ref}/move/resume", a.mutation(a.notLost(a.moveQueue(FleetMoveOutOps.MoveResume))))
	m.HandleFunc("POST /v1/projects/{ref}/move/cleanup", a.mutation(a.moveQueue(FleetMoveOutOps.MoveCleanup)))
	m.HandleFunc("POST /v1/projects/{ref}/move/take-back", a.mutation(a.notLost(a.moveQueue(FleetMoveOutOps.MoveTakeBack))))
	// The operator's override: this socket only, never the fleet's channel.
	m.HandleFunc("POST /v1/fleet/resume/{ref}", a.mutation(a.notLost(a.fleetResume)))
}

func (a *api) moveOps(r *http.Request) (FleetMoveOutOps, string, error) {
	f, ok := a.ops.(FleetMoveOutOps)
	if !ok {
		return nil, "", notFound("no such route")
	}
	ref, err := pathRef(r)
	return f, ref, err
}

// moveError names the refusals a caller acts on by their own code.
func moveError(err error) error {
	switch {
	case errors.Is(err, ErrNotInFleet):
		return notInFleet(err)
	case errors.Is(err, ErrLedgerAnswers):
		return &apiError{http.StatusConflict, "ledger_answers", ErrLedgerAnswers.Error()}
	case errors.Is(err, store.ErrNotParked):
		return &apiError{http.StatusConflict, "not_parked", strings.TrimPrefix(err.Error(), store.ErrConflict.Error()+": ")}
	case errors.Is(err, store.ErrReleased):
		return &apiError{http.StatusConflict, "released", strings.TrimPrefix(err.Error(), store.ErrConflict.Error()+": ")}
	case errors.Is(err, store.ErrEpochCeiling):
		return &apiError{http.StatusConflict, "epoch_ceiling", strings.TrimPrefix(err.Error(), store.ErrConflict.Error()+": ")}
	}
	return err
}

// noOrEmptyBody takes no body, or the empty object.
func noOrEmptyBody(r *http.Request) error {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return bodyError(err)
	}
	if s := bytes.TrimSpace(b); len(s) != 0 && !bytes.Equal(s, []byte("{}")) {
		return badRequest("this request takes an empty object")
	}
	return nil
}

func (a *api) movePreflight(r *http.Request) (any, error) {
	f, ref, err := a.moveOps(r)
	if err != nil {
		return nil, err
	}
	if err := noBody(r); err != nil {
		return nil, err
	}
	p, err := f.MovePreflight(r.Context(), ref)
	if err != nil {
		return nil, moveError(err)
	}
	out := p.Refusals
	p.Refusals = []MoveRefusal{}
	for _, x := range out {
		p.Refusals = append(p.Refusals, MoveRefusal{pgsock.Sanitize(x.Code, maxName), pgsock.Sanitize(x.Detail, maxDetail)})
	}
	return p, nil
}

func (a *api) moveOut(r *http.Request) (any, error) {
	f, ref, err := a.moveOps(r)
	if err != nil {
		return nil, err
	}
	var b moveOutBody
	if err := decode(r, &b); err != nil {
		return nil, err
	}
	if !fleet.ValidName(b.Target) || len(b.Offer) == 0 || len(b.Offer) > fleet.MaxObject {
		return nil, badRequest("a move needs a target node's name and its offer of at most %d bytes", fleet.MaxObject)
	}
	id, err := f.MoveOut(r.Context(), ref, b.Target, b.Offer)
	if err != nil {
		return nil, moveError(err)
	}
	return moveOperationJSON{id}, nil
}

func (a *api) moveRelease(r *http.Request) (any, error) {
	f, ref, err := a.moveOps(r)
	if err != nil {
		return nil, err
	}
	var b moveReleaseBody
	if err := decode(r, &b); err != nil {
		return nil, err
	}
	if !fleet.ValidName(b.Target) {
		return nil, badRequest("a release names its target node")
	}
	rel, err := f.MoveRelease(r.Context(), ref, b.Target)
	return rel, moveError(err)
}

func (a *api) moveQueue(submit func(FleetMoveOutOps, context.Context, string) (int64, error)) handler {
	return func(r *http.Request) (any, error) {
		f, ref, err := a.moveOps(r)
		if err != nil {
			return nil, err
		}
		if err := noOrEmptyBody(r); err != nil {
			return nil, err
		}
		id, err := submit(f, r.Context(), ref)
		if err != nil {
			return nil, moveError(err)
		}
		return moveOperationJSON{id}, nil
	}
}

func (a *api) fleetResume(r *http.Request) (any, error) {
	f, ref, err := a.moveOps(r)
	if err != nil {
		return nil, err
	}
	if err := noOrEmptyBody(r); err != nil {
		return nil, err
	}
	res, err := f.FleetResume(r.Context(), ref)
	if err != nil {
		return nil, moveError(err)
	}
	if res.NotChecked == nil {
		res.NotChecked = []string{}
	}
	return res, nil
}

// errBlobTooLarge ends a blob that outgrows its route's bound.
var errBlobTooLarge = errors.New("the answer is over its bound")

// boundedBuffer holds a blob of at most max bytes.
type boundedBuffer struct {
	bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		return 0, errBlobTooLarge
	}
	return b.Buffer.Write(p)
}

// moveBlob serves a GET whose answer is raw bytes, at most max of them. An
// error answers its status with the JSON error body, never part of a blob.
//
// ponytail: the blob is held whole before the first byte is sent (a record
// is at most 96 MiB), so that a read that fails answers an error; write it
// through with a trailer if that memory matters.
func (a *api) moveBlob(max int, write func(FleetMoveOutOps, context.Context, string, io.Writer) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		buf := &boundedBuffer{max: max}
		f, ref, err := a.moveOps(r)
		if err == nil {
			err = noBody(r)
		}
		if err == nil {
			err = moveError(write(f, r.Context(), ref, buf))
		}
		if errors.Is(err, errBlobTooLarge) {
			err = conflict("the project's bundle or record is over %d bytes", max)
		}
		if err != nil {
			status, v := toError(r, err)
			b, _ := json.Marshal(v)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			w.Write(append(b, '\n'))
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		w.Write(buf.Bytes())
	}
}
