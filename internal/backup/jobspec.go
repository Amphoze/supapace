package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/bklimit"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/offsite"
	"github.com/Amphoze/supapace/internal/pgconf"
	"github.com/Amphoze/supapace/internal/store"
)

// The replication and fetch halves of launching and recording, assigned by
// the files that implement them. While one is nil, a job of its kind ends
// failed with code internal.
//
// A builder completes the job's input and spec from the job row (the mode
// and markers, the memory, the plan, the replicator's quota); a recorder
// writes what the job's parsed result says and returns the document stored
// as the job's result. Each is handed the job row.
var (
	buildReplicate, buildFetch func(ctx context.Context, r *Runner, j store.Job, in *jobio.Input, spec *agent.JobSpec) error
	recordReplicate            func(ctx context.Context, r *Runner, j store.Job, v jobio.ReplResult) (json.RawMessage, error)
	recordFetch                func(ctx context.Context, r *Runner, j store.Job, v jobio.FetchResult) (json.RawMessage, error)
)

// jobError is a refusal to launch, with the code the job ends with.
type jobError struct{ code, msg string }

func (e *jobError) Error() string { return e.code + ": " + e.msg }

// jobErr is how a builder refuses a launch with a code of its own
// (record_not_rebuilt, fetch_too_large).
func jobErr(code, msg string) error { return &jobError{code, msg} }

func specFailure(err error) outcome {
	var je *jobError
	if errors.As(err, &je) {
		return failed(je.code, je.msg)
	}
	return failed("internal", err.Error())
}

// subject is what a job needs of its subject.
type subject struct {
	name           string
	uid, gid       int
	stanza, pass   string
	diskMB, repoMB int
	spec           agent.Spec // a project's; zero for the control plane
	admitted       []uint32   // the timelines a project admits; nil for the control plane (every one)
}

// subjectOf reads the subject: a project's spec, or the control plane's
// fixed ids, its stanza and its sealed passphrase.
func (r *Runner) subjectOf(ctx context.Context, name string) (subject, error) {
	if name == nodecfg.ControlPlaneSubject {
		bs, err := r.st.GetBackupState(ctx, name)
		if err != nil {
			return subject{}, err
		}
		// The passphrase is made once by init; a missing file is never made here.
		if _, err := os.Lstat(r.p.CPStanzaSealed()); err != nil {
			return subject{}, fmt.Errorf("the control plane's passphrase: %w", err)
		}
		pass, err := offsite.EnsureControlPlanePass(r.p, r.kek)
		if err != nil {
			return subject{}, err
		}
		disk, repo := nodecfg.CPQuotas(r.cfg, r.p)
		return subject{name: name, uid: nodecfg.ControlPlaneUID, gid: nodecfg.ControlPlaneUID,
			stanza: name + "-" + bs.Incarnation, pass: pass, diskMB: disk, repoMB: repo}, nil
	}
	sp, err := r.pr.SpecFor(ctx, name)
	if err != nil {
		return subject{}, err
	}
	if sp.Stanza == "" || sp.StanzaPass == "" {
		return subject{}, fmt.Errorf("project %s has no stanza or passphrase", name)
	}
	tls, err := r.st.Timelines(ctx, name)
	if err != nil {
		return subject{}, err
	}
	admitted := make([]uint32, 0, len(tls)) // never nil: an empty list admits none
	for _, t := range tls {
		admitted = append(admitted, uint32(t.TLI))
	}
	return subject{name: name, uid: sp.UID, gid: sp.GID, stanza: sp.Stanza, pass: sp.StanzaPass,
		diskMB: sp.DiskQuotaMB, repoMB: nodecfg.RepoQuotaMB(r.cfg, sp.DiskQuotaMB), spec: sp, admitted: admitted}, nil
}

// stanzaAdmits gives the job that makes a project's stanza the timeline the
// project's first start runs on. That timeline's row is written when the
// stanza is recorded, after the job; the job's own push takes what the
// cluster archived before it, and with nothing admitted it would set every
// one of those segments aside and report gaps in a fresh archive.
func stanzaAdmits(s subject, kind string) subject {
	if kind == "stanza-create" && s.admitted != nil && len(s.admitted) == 0 {
		s.admitted = []uint32{1}
	}
	return s
}

// passKinds are the kinds that take the stanza passphrase. seed, replicate,
// fetch, probe and drop-spool never do.
var passKinds = map[string]bool{"push": true, "stanza-create": true, "backup": true, "check": true, "restore": true, "serve": true,
	"expire": true, "verify": true}

// jobSpec builds the container of job j: its input, its ids, its deadline,
// and the secrets by kind — the passphrase in the environment for the
// kinds that take one, for replicate the write and for fetch the read-only
// credential of the subject's own bucket as a file, never both, never a
// passphrase beside a credential — and for those two the loaded address set,
// whole.
func (r *Runner) jobSpec(ctx context.Context, j store.Job, s subject) (agent.JobSpec, error) {
	// The timelines the job admits are the subject's, as its result is checked
	// against them: nil for the control plane, which admits every one.
	in := jobio.Input{Job: j.ID, Kind: j.Kind, Subject: s.name, Stanza: s.stanza, UID: s.uid, Timelines: s.admitted}
	spec := agent.JobSpec{ID: j.ID, Subject: s.name, Kind: j.Kind, UID: s.uid, GID: s.gid,
		Deadline: time.Duration(j.DeadlineS) * time.Second}
	if passKinds[j.Kind] {
		spec.SecretEnv = map[string]string{"PGBACKREST_REPO1_CIPHER_PASS": s.pass}
	}
	switch j.Kind {
	case "expire":
		// The count kept is the schedule's at launch, from the sets then.
		rows, err := r.ss.Schedule(ctx)
		if err != nil {
			return agent.JobSpec{}, err
		}
		c := r.cadence()
		in.Keep = nodecfg.KeepFulls(r.cfg, bklimit.FullEvery)
		if i := slices.IndexFunc(rows, func(x store.SubjectSchedule) bool { return x.Subject == s.name }); i >= 0 {
			in.Keep = c.KeepFor(r.cfg, rows[i], r.now())
		}
		// Never past an unreplicated file: unless the daemon said the off-site
		// store is undeclared, a complete copy must have been launched after the
		// newest job that wrote the repository (the store's rule, on its own
		// records). A state not handed over yet is not "undeclared": the rule holds.
		if !r.offsiteUndeclared() {
			ok, err := r.st.ExpireAllowed(ctx, s.name, j.ID)
			if err != nil {
				return agent.JobSpec{}, err
			}
			if !ok {
				return agent.JobSpec{}, jobErr("unreplicated", "no complete off-site copy since the repository was last written")
			}
		}
	case "push":
		in.MaxEntries = bklimit.PushMaxEntries
	case "backup":
		// A scheduled differential names its type; every other backup is full.
		in.Type = "full"
		var p struct{ Type string }
		if json.Unmarshal(j.Params, &p) == nil && p.Type == "diff" && s.name != nodecfg.ControlPlaneSubject {
			in.Type = "diff"
		}
	case "serve":
		in.MaxAnswers = bklimit.ServeMaxAnswers
	case "restore":
		p, err := parseRestoreParams(j.Params)
		if err != nil {
			return agent.JobSpec{}, err
		}
		in.Set, in.Mode, in.TargetTimeline = p.Set, p.Mode, p.TargetTimeline
	case "replicate", "fetch":
		build := buildReplicate
		if j.Kind == "fetch" {
			build = buildFetch
		}
		if build == nil {
			return agent.JobSpec{}, jobErr("internal", "this node does not run "+j.Kind+" jobs yet")
		}
		loc := ""
		if p, _, err := parseFetchParams(j.Params); j.Kind == "fetch" && err == nil {
			loc = p.Loc // parameters out of shape: the builder refuses them
		}
		if err := r.networked(ctx, &spec, j, s.name, loc); err != nil {
			return agent.JobSpec{}, err
		}
		if err := build(ctx, r, j, &in, &spec); err != nil {
			return agent.JobSpec{}, err
		}
	}
	b, err := jobio.MarshalInput(in)
	if err != nil {
		return agent.JobSpec{}, err
	}
	spec.Input = b
	return spec, nil
}

// networked gives a replicate or fetch job its credential, the endpoint and
// the loaded address set. The subject's bucket only: the control plane's
// for "cp", the projects' for a project; for a fetch from another node's
// location, that location (foreignNetworked).
func (r *Runner) networked(ctx context.Context, spec *agent.JobSpec, j store.Job, subj, loc string) error {
	if loc != "" {
		return r.foreignNetworked(ctx, spec, j.ID, subj, loc)
	}
	kind := j.Kind
	d, st, addrs := r.offsite()
	if st != offsite.StateDeclared {
		return jobErr("internal", "the off-site store is not declared")
	}
	b := d.Projects
	if subj == nodecfg.ControlPlaneSubject {
		b = d.ControlPlane
	}
	c := b.Write
	if kind == "fetch" {
		c = b.Read
	}
	spec.Cred = []byte(c.AccessKey + "\n" + c.SecretKey)
	spec.Addrs = addrs
	list := make([]string, len(addrs))
	for i, a := range addrs {
		list[i] = a.String()
	}
	style := "0"
	if d.PathStyle {
		style = "1"
	}
	spec.Env = map[string]string{"SUPAPACE_S3_ENDPOINT": d.Endpoint, "SUPAPACE_S3_REGION": d.Region,
		"SUPAPACE_S3_BUCKET": b.Name, "SUPAPACE_S3_PREFIX": b.Prefix, "SUPAPACE_S3_PATH_STYLE": style,
		"SUPAPACE_S3_ADDRS": strings.Join(list, ",")}
	if d.CAPEM != "" {
		spec.Files = map[string][]byte{"ca.pem": []byte(d.CAPEM)}
	}
	return nil
}

// foreignNetworked gives a fetch from location loc the import's sealed
// endpoint, bucket, prefix, CA and read-only transfer credential — never this
// node's own credential — and the addresses the daemon's resolver hands out
// for that endpoint (SetForeign). The addresses are held until the job's end
// is recorded. Refused with no sealed import of the project, or one whose
// source is not loc (no_import).
func (r *Runner) foreignNetworked(ctx context.Context, spec *agent.JobSpec, job int64, subj, loc string) error {
	imp, err := offsite.LoadImport(r.p, r.kek, subj)
	if errors.Is(err, fs.ErrNotExist) {
		return jobErr("no_import", "no import of this project is sealed on this node")
	}
	if err != nil {
		return err
	}
	clear(imp.Key) // the fetch has no use for the import key
	if imp.Source != loc {
		return jobErr("no_import", "the sealed import is from another node than "+loc)
	}
	r.mu.Lock()
	resolve := r.foreign
	r.mu.Unlock()
	if resolve == nil {
		return jobErr("internal", "this node resolves no foreign location yet")
	}
	l := imp.Location
	addrs, release, err := resolve(ctx, l.Endpoint)
	if err == nil && len(addrs) == 0 {
		release()
		err = errors.New("no address this node may reach")
	}
	if err != nil {
		return jobErr("internal", "the location of "+loc+": "+err.Error())
	}
	r.holdRelease(job, release)
	spec.Cred = []byte(imp.Transfer.AccessKey + "\n" + imp.Transfer.SecretKey)
	spec.Addrs = slices.Clone(addrs)
	list := make([]string, len(addrs))
	for i, a := range addrs {
		list[i] = a.String()
	}
	style := "0"
	if l.PathStyle {
		style = "1"
	}
	spec.Env = map[string]string{"SUPAPACE_S3_ENDPOINT": l.Endpoint, "SUPAPACE_S3_REGION": l.Region,
		"SUPAPACE_S3_BUCKET": l.Bucket, "SUPAPACE_S3_PREFIX": l.Prefix, "SUPAPACE_S3_PATH_STYLE": style,
		"SUPAPACE_S3_ADDRS": strings.Join(list, ",")}
	if l.CAPEM != "" {
		spec.Files = map[string][]byte{"ca.pem": []byte(l.CAPEM)}
	}
	return nil
}

// strictObject decodes b, one JSON object, into v when its member names are
// exactly among names and each appears once: encoding/json alone folds case,
// keeps the last of two equal names and ignores unknown members.
func strictObject(b []byte, v any, names ...string) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return errors.New("not an object")
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		k, _ := t.(string)
		if seen[k] || !slices.Contains(names, k) {
			return fmt.Errorf("member %.32q", k)
		}
		seen[k] = true
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return err
		}
	}
	return json.Unmarshal(b, v) // it also refuses anything after the object
}

// restoreParams are a restore job's parameters, written by the restore:
// {"set":"<label>","mode":"none"|"standby","target_timeline":N}, the target
// timeline with standby only.
type restoreParams struct {
	Set            string `json:"set"`
	Mode           string `json:"mode"`
	TargetTimeline int    `json:"target_timeline"`
}

func parseRestoreParams(b []byte) (restoreParams, error) {
	var p restoreParams
	if err := strictObject(b, &p, "set", "mode", "target_timeline"); err != nil {
		return p, fmt.Errorf("restore job parameters: %w", err)
	}
	if !labelRE.MatchString(p.Set) || (p.Mode != "none" || p.TargetTimeline != 0) && (p.Mode != "standby" || p.TargetTimeline < 1) {
		return p, errors.New("restore job parameters: set, mode or target timeline out of shape")
	}
	return p, nil
}

var (
	paramLSNRE      = regexp.MustCompile(`^[0-9A-Fa-f]{1,8}/[0-9A-Fa-f]{1,8}$`)
	paramTimelineRE = regexp.MustCompile(`^(latest|current|[1-9][0-9]{0,9})$`)
)

// parseRecoverParams reads a recover job's parameters, written by the
// restore: {"target":{"time":"<RFC 3339>","lsn":"<hex>/<hex>","immediate":
// true,"timeline":"latest"|"current"|"<decimal>"}}, time, lsn and immediate
// omitted when unset (RecoveryPins refuses them together); and by an import
// "hold":true beside the target: the server shuts down once replay reaches
// the target instead of promoting (RecoveryPins takes a hold with a position only).
func parseRecoverParams(b []byte) (pgconf.RecoveryTarget, error) {
	var outer struct {
		Target json.RawMessage `json:"target"`
		Hold   bool            `json:"hold"`
	}
	var t struct {
		Time      *time.Time `json:"time"`
		LSN       *string    `json:"lsn"`
		Immediate bool       `json:"immediate"`
		Timeline  string     `json:"timeline"`
	}
	err := strictObject(b, &outer, "target", "hold")
	// A missing or null target is no object: the nested call refuses it.
	if err == nil {
		err = strictObject(outer.Target, &t, "time", "lsn", "immediate", "timeline")
	}
	if err == nil && (!paramTimelineRE.MatchString(t.Timeline) || t.LSN != nil && !paramLSNRE.MatchString(*t.LSN) || t.Time != nil && t.Time.IsZero()) {
		err = errors.New("target out of shape")
	}
	if err != nil {
		return pgconf.RecoveryTarget{}, fmt.Errorf("recover job parameters: %w", err)
	}
	rt := pgconf.RecoveryTarget{Timeline: t.Timeline, Immediate: t.Immediate, Hold: outer.Hold}
	if t.Time != nil {
		rt.Time = *t.Time
	}
	if t.LSN != nil {
		rt.LSN = *t.LSN
	}
	return rt, nil
}
