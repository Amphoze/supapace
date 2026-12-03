package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/adminapi"
	"github.com/Amphoze/supapace/internal/fleet"
	"github.com/Amphoze/supapace/internal/saga"
	"github.com/Amphoze/supapace/internal/store"
)

// `supapaced fleet resume REF --ledger-unreadable`: the one exit an operator
// has, on the node itself and as root, when a project waits to be served
// here and the fleet's ledger does not answer — a project parked for a move
// that was given up, or a restore at its end. The node cannot check that
// nobody else owns the project meanwhile; the operator says so. The daemon
// reads the ledger first and refuses when it answers; it refuses on a node
// that holds its own loss declaration, for a fenced project, and for one
// with a release stored. Otherwise it marks the project (a recheck token),
// raises an alert, and lets the waiting operation go on; the project's keys
// are read again at every round of the periodic check until the ledger
// answers.

func init() { fleetCommands["resume"] = fleetResumeCmd }

// resumeGateStep is the last step a restore has completed when it waits at
// its end for the ledger.
const resumeGateStep = saga.RestoreBeforeGate

// resumeConfirm is what the operator types: the one fact the node cannot
// check for itself.
const resumeConfirm = "not declared lost"

var resumeRefRE = regexp.MustCompile(`^[a-z0-9]{20}$`)

// FleetResume is the override behind POST /v1/fleet/resume/{ref}.
func (o ops) FleetResume(ctx context.Context, ref string) (adminapi.FleetResumed, error) {
	var none adminapi.FleetResumed
	ms, fl, err := o.move()
	if err != nil {
		return none, err
	}
	p, err := ms.GetProject(ctx, ref)
	if err != nil {
		return none, err
	}
	if _, err := ms.GetFleetToken(ctx, "", 0, "lost"); err == nil {
		return none, conflictf("this node holds its own loss declaration: it serves nothing until it is wiped")
	} else if !errors.Is(err, store.ErrNotFound) {
		return none, err
	}
	if _, err := ms.GetFleetToken(ctx, ref, p.OwnerEpoch, "release"); err == nil {
		return none, store.ErrReleased
	} else if !errors.Is(err, store.ErrNotFound) {
		return none, err
	}
	opsOf, err := ms.ListOperations(ctx, ref)
	if err != nil {
		return none, err
	}
	open := func(kind string) (store.Operation, bool) {
		for _, op := range opsOf { // newest first
			if op.Kind == kind && (op.State == "pending" || op.State == "running") {
				return op, true
			}
		}
		return store.Operation{}, false
	}
	restore, restoring := open("restore")
	restoring = restoring && p.State == "restoring" && restore.Step == resumeGateStep
	switch {
	case p.State == "fenced":
		return none, conflictf("the project is fenced: the ledger said another node owns it")
	case p.OwnerEpoch == 0:
		return none, conflictf("the project has no claim in the fleet's ledger: nothing of it waits for the ledger")
	case p.State != "parked" && !restoring:
		return none, conflictf("the project is %s: only a parked project, or a restore waiting at its end, is resumed this way", p.State)
	}
	// The node reads for itself: the override covers a ledger that does not
	// answer, and nothing else.
	g, err := fl.Gate(ctx, ref, uint64(p.OwnerEpoch))
	if err != nil {
		return none, err
	}
	switch {
	case g.State == fleet.GatePass || g.State == fleet.GateWait && g.Cause == causeOwnClaim:
		return none, adminapi.ErrLedgerAnswers
	case g.State == fleet.GateFence:
		return none, conflictf("the fleet's ledger says this node no longer owns the project (%s)", cleanText(g.Cause))
	case g.State != fleet.GateWait:
		return none, conflictf("the project's claim is not this node's")
	}
	res := adminapi.FleetResumed{NotChecked: []string{fleet.LostKey(fl.Self())}}
	for _, k := range []struct {
		t     fleet.Type
		epoch int64
	}{{fleet.TypeClaim, p.OwnerEpoch}, {fleet.TypeRelease, p.OwnerEpoch}, {fleet.TypeTomb, p.OwnerEpoch}, {fleet.TypeClaim, p.OwnerEpoch + 1}} {
		res.NotChecked = append(res.NotChecked, fleet.ProjectKey(k.t, ref, uint64(k.epoch)))
	}
	// The operation first: a refused submit leaves no mark behind for a later
	// resume to pass its gate on. The operation reads the mark at its gate, and
	// waits there until it is written.
	switch op, ok := open("move-resume"); {
	case restoring:
		res.Operation = restore.ID
	case ok:
		res.Operation = op.ID
	default:
		if res.Operation, err = ms.SubmitMoveResume(ctx, ref, p.OwnerEpoch); err != nil {
			return none, err
		}
	}
	if err := ms.PutFleetToken(ctx, store.FleetToken{Ref: ref, Epoch: p.OwnerEpoch, Kind: "recheck", Body: []byte("ledger-unreadable")}); err != nil {
		return none, err
	}
	if err := ms.RaiseAlert(ctx, ref, "fleet-resume-unchecked", "page", nil); err != nil {
		return none, err
	}
	return res, nil
}

func fleetResumeCmd(args []string) int {
	const usage = "usage: supapaced fleet resume REF --ledger-unreadable"
	var ref string
	flag := false
	for _, a := range args {
		switch {
		case a == "--ledger-unreadable" && !flag:
			flag = true
		case resumeRefRE.MatchString(a) && ref == "":
			ref = a
		default:
			fmt.Fprintln(stderr, usage)
			return 2
		}
	}
	if ref == "" || !flag {
		fmt.Fprintln(stderr, usage)
		fmt.Fprintln(stderr, "this command only overrides a ledger that does not answer; while it answers, give a move up with 'supapace fleet move abort'")
		return 2
	}
	if rootOnly && os.Geteuid() != 0 {
		fmt.Fprintln(stderr, "supapaced fleet resume: must run as root")
		return 1
	}
	fmt.Fprintf(stderr, "Project %s will be served from this node without a read of the fleet's ledger. The node cannot check that it\n"+
		"was not declared lost, nor that no other node has claimed the project. If either is so, two nodes serve it and what\n"+
		"this one acknowledges from now on is lost.\nType %q to go on: ", ref, resumeConfirm)
	line, _ := bufio.NewReader(io.LimitReader(stdin, 256)).ReadString('\n')
	if strings.TrimSpace(line) != resumeConfirm {
		fmt.Fprintln(stderr, "\nsupapaced fleet resume: not confirmed; nothing was changed")
		return 1
	}
	status, body, err := adminPost(paths.AdminSock(), "/v1/fleet/resume/"+ref)
	if err != nil {
		fmt.Fprintf(stderr, "supapaced fleet resume: the daemon could not be reached: %s\n", clean(err))
		return 1
	}
	if status != http.StatusAccepted {
		var e struct{ Code, Message string }
		json.Unmarshal(body, &e)
		fmt.Fprintf(stderr, "supapaced fleet resume: refused (%s): %s\n", cleanText(e.Code), clean(errors.New(e.Message)))
		return 1
	}
	var res adminapi.FleetResumed
	if err := json.Unmarshal(body, &res); err != nil {
		fmt.Fprintf(stderr, "supapaced fleet resume: the daemon's answer does not parse: %s\n", clean(err))
		return 1
	}
	fmt.Fprintf(stdout, "operation %d goes on without the ledger; see 'supapace op show %d'\n", res.Operation, res.Operation)
	fmt.Fprintln(stdout, "not checked (the ledger did not answer):")
	for _, k := range res.NotChecked {
		fmt.Fprintf(stdout, "  %s\n", cleanText(k))
	}
	fmt.Fprintln(stdout, "an alert is raised; the project's ledger keys are read again at every check until the ledger answers")
	return 0
}

// adminPost sends an empty object to path on the daemon's admin socket.
func adminPost(sock, path string) (status int, body []byte, err error) {
	hc := &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
	resp, err := hc.Post("http://supapaced"+path, "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return resp.StatusCode, body, err
}
