package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/store"
)

// memberOps is an Ops that also admits images and names the egress subnet.
// Its Submit hands the store a restart as the saga runner does — the merged
// configuration as "next", the stored one as "prev" — so that the store's
// egress count sees an open restart that turns the option on.
type memberOps struct {
	*fakeOps
	mu            sync.Mutex
	versions      map[string]string // image → version; absent: refused
	refuse        map[string]string // image → the agent's refusal
	ensured       []string          // images whose files were asked for, in order
	ensureFailure error             // the files' extraction fails with it
	subnet        string
	order         []string // "ensure <image>", "submit <ref>"
	hold          func(ref string)
}

func (m *memberOps) ImageVersion(_ context.Context, image string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if why, ok := m.refuse[image]; ok {
		return "", errors.New("agent: image " + image + " " + why)
	}
	v, ok := m.versions[image]
	if !ok {
		return "", errors.New("agent: image " + image + " is not named by the node's image lock")
	}
	return v, nil
}

func (m *memberOps) EnsureImageFilesFor(_ context.Context, image string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensured = append(m.ensured, image)
	m.order = append(m.order, "ensure "+image)
	return m.ensureFailure
}

func (m *memberOps) EgressSubnet() string { return m.subnet }

func (m *memberOps) Submit(ctx context.Context, kind, ref string, params json.RawMessage) (int64, error) {
	m.mu.Lock()
	m.order = append(m.order, "submit "+ref)
	hold := m.hold
	m.mu.Unlock()
	m.fakeOps.record("submit " + kind + " " + ref)
	if hold != nil {
		hold(ref)
	}
	var in restartShape
	if err := json.Unmarshal(params, &in); err != nil {
		return 0, err
	}
	p, err := m.st.GetProject(ctx, ref)
	if err != nil {
		return 0, err
	}
	out, err := json.Marshal(map[string]any{"base_generation": in.BaseGeneration, "prev": p.Config, "next": in.Config})
	if err != nil {
		return 0, err
	}
	m.fakeOps.mu.Lock()
	m.fakeOps.params = params
	m.fakeOps.mu.Unlock()
	return m.st.SubmitOperation(ctx, ref, kind, out, in.BaseGeneration, time.Now())
}

const (
	lockedImage = "sp.test/postgres@sha256:" + "1111111111111111111111111111111111111111111111111111111111111111"
	copyImage   = "sp.test/postgres-copy@sha256:" + "2222222222222222222222222222222222222222222222222222222222222222"
	otherMajor  = "sp.test/postgres-next@sha256:" + "3333333333333333333333333333333333333333333333333333333333333333"
	noBaseline  = "sp.test/postgres-patch@sha256:" + "4444444444444444444444444444444444444444444444444444444444444444"
	absent      = "sp.test/postgres-absent@sha256:" + "5555555555555555555555555555555555555555555555555555555555555555"
)

// memberEnv is an API whose Ops admits images: the locked version, a labelled
// copy of it, a version of another major and one with no baseline.
func memberEnv(t *testing.T, subnet string) (*env, *memberOps) {
	t.Helper()
	e := newEnv(t)
	v, err := nodecfg.LockedPostgresVersion()
	must(t, err)
	maj, _, _ := strings.Cut(v, ".")
	n, _ := strconv.Atoi(maj)
	m := &memberOps{fakeOps: e.ops, subnet: subnet,
		versions: map[string]string{lockedImage: v, copyImage: v, otherMajor: strconv.Itoa(n+1) + ".0.0", noBaseline: maj + ".0.0"},
		refuse:   map[string]string{absent: "is not present in the node's Docker: no such image"}}
	e.h = New(e.st, e.kek, m, "sp.test", e.p)
	return e, m
}

// activeRef makes an active project of a ref numbered i.
func (e *env) activeRef(t *testing.T, i int) string {
	t.Helper()
	ref := fmt.Sprintf("member%014d", i)
	e.active(t, ref)
	return ref
}

func restartPath(ref string) string { return "/v1/projects/" + ref + "/restart" }

// nextOf is the configuration the last submitted restart carries.
func nextOf(t *testing.T, m *memberOps) store.ProjectConfig {
	t.Helper()
	var got restartShape
	m.fakeOps.mu.Lock()
	b := m.fakeOps.params
	m.fakeOps.mu.Unlock()
	strict(t, b, &got)
	return got.Config
}

func TestRestart_ImageMustBeAdmittedPresentAndOfTheSameMajor(t *testing.T) {
	e, m := memberEnv(t, "10.212.10.0/24")
	ref := e.activeRef(t, 1)
	// Control: the labelled copy of the locked version is admitted.
	e.wantOK(t, "POST", restartPath(ref), `{"image":"`+copyImage+`"}`, 202)
	if got := nextOf(t, m); got.Image != copyImage {
		t.Fatalf("admitted image not in the configuration: %+v", got)
	}
	e2, m2 := memberEnv(t, "10.212.10.0/24")
	ref = e2.activeRef(t, 1)
	for _, c := range []struct{ image, status, word string }{
		{"sp.test/postgres:17", "bad_request", "name@sha256"}, // not pinned
		{lockedImage + "x", "bad_request", "name@sha256"},     // malformed digest
		{"sp.test/unlocked@sha256:" + strings.Repeat("6", 64), "conflict", "image lock"},
		{absent, "conflict", "not present"},
		{otherMajor, "conflict", "major"},
	} {
		st := 409
		if c.status == "bad_request" {
			st = 400
		}
		eb := e2.wantCode(t, "POST", restartPath(ref), `{"image":"`+c.image+`"}`, st, c.status)
		if !strings.Contains(eb.Message, c.word) {
			t.Errorf("%s: %q does not name %q", c.image, eb.Message, c.word)
		}
	}
	if calls := m2.fakeOps.Calls(); len(calls) != 0 || len(m2.ensured) != 0 {
		t.Fatalf("a refused image reached Submit or the image files: %v %v", calls, m2.ensured)
	}
	// The major is that of the project's current image: a project on the
	// other major's image takes another image of that major only.
	e2.sql(t, `update project set config = config || '{"image":"`+otherMajor+`","image_version":"`+m2.versions[otherMajor]+`"}' where ref = '`+ref+`'`)
	if eb := e2.wantCode(t, "POST", restartPath(ref), `{"image":"`+copyImage+`"}`, 409, "conflict"); !strings.Contains(eb.Message, "major") {
		t.Fatalf("back to the old major: %q", eb.Message)
	}
}

func TestRestart_ImageWithoutAnEmbeddedBaselineRefused(t *testing.T) {
	e, m := memberEnv(t, "10.212.10.0/24")
	ref := e.activeRef(t, 1)
	eb := e.wantCode(t, "POST", restartPath(ref), `{"image":"`+noBaseline+`"}`, 409, "conflict")
	if !strings.Contains(eb.Message, "no baseline for version") || !strings.Contains(eb.Message, m.versions[noBaseline]) {
		t.Fatalf("refusal %q does not name the missing baseline", eb.Message)
	}
	if len(m.fakeOps.Calls()) != 0 || len(m.ensured) != 0 {
		t.Fatalf("refused image reached Submit or the files: %v %v", m.fakeOps.Calls(), m.ensured)
	}
	// Control: the same request with the locked version's image passes.
	e.wantOK(t, "POST", restartPath(ref), `{"image":"`+lockedImage+`"}`, 202)
}

func TestRestart_ImageVersionStoredBesideTheImage(t *testing.T) {
	e, m := memberEnv(t, "10.212.10.0/29") // room for 4 outbound projects
	ref := e.activeRef(t, 1)
	e.wantOK(t, "POST", restartPath(ref), `{"image":"`+copyImage+`"}`, 202)
	got := nextOf(t, m)
	if got.Image != copyImage || got.ImageVersion != m.versions[copyImage] {
		t.Fatalf("image %q version %q, want %q %q", got.Image, got.ImageVersion, copyImage, m.versions[copyImage])
	}
	if want := []string{"ensure " + copyImage, "submit " + ref}; !slices.Equal(m.order, want) {
		t.Fatalf("order %v, want the files before the submit %v", m.order, want)
	}
	// The refusal of a full subnet carries the store's words and the subnet.
	for i := 2; i <= 5; i++ {
		o := e.activeRef(t, i)
		e.sql(t, `update project set config = config || '{"outbound":true}' where ref = '`+o+`'`)
	}
	other := e.activeRef(t, 6)
	eb := e.wantCode(t, "POST", restartPath(other), `{"outbound":true}`, 409, "conflict")
	if !strings.Contains(eb.Message, "the node's egress subnet has no free address (room for 4 projects, 4 outbound projects)") ||
		!strings.Contains(eb.Message, "10.212.10.0/29") {
		t.Fatalf("refusal %q: want the store's words and the subnet", eb.Message)
	}
}

func TestRestart_OutboundAndIOAreConfiguration(t *testing.T) {
	e, m := memberEnv(t, "10.212.10.0/29") // room for 4
	a := e.activeRef(t, 1)
	var mu mutation
	strict(t, e.wantOK(t, "POST", restartPath(a), `{"outbound":true,"io":{"read_iops":500}}`, 202), &mu)
	if o := e.op(t, mu.OperationID); o.Kind != "restart" || o.Generation != 2 {
		t.Fatalf("the members take a generation: %+v", o)
	}
	got := nextOf(t, m)
	want := store.DefaultIO
	want.ReadIOPS = 500
	if s := got; !s.Outbound || s.IO == nil || ioOf(s) != want {
		t.Fatalf("configuration %+v, want outbound and io %+v", got, want)
	}

	// Full: three other projects with the option, one open restart that turns
	// it on (a's) — the fifth is refused, nothing submitted.
	for i := 2; i <= 4; i++ {
		o := e.activeRef(t, i)
		e.sql(t, `update project set config = config || '{"outbound":true}' where ref = '`+o+`'`)
	}
	b := e.activeRef(t, 5)
	before := len(m.fakeOps.Calls())
	e.wantCode(t, "POST", restartPath(b), `{"outbound":true}`, 409, "conflict")
	if len(m.fakeOps.Calls()) != before {
		t.Fatalf("a refused restart reached Submit: %v", m.fakeOps.Calls())
	}
	// Control on the same path: a restart that does not turn it on passes.
	e.wantOK(t, "POST", restartPath(b), `{"outbound":false}`, 202)

	t.Run("two_at_once_for_the_last_address", func(t *testing.T) {
		e, m := memberEnv(t, "10.212.10.0/29")
		for i := 2; i <= 4; i++ {
			o := e.activeRef(t, i)
			e.sql(t, `update project set config = config || '{"outbound":true}' where ref = '`+o+`'`)
		}
		p1, p2, p3 := e.activeRef(t, 11), e.activeRef(t, 12), e.activeRef(t, 13)
		entered, release, p2submit := make(chan struct{}), make(chan struct{}), make(chan struct{}, 1)
		m.hold = func(ref string) {
			switch ref {
			case p1:
				close(entered)
				<-release
			case p2:
				p2submit <- struct{}{}
			}
		}
		codes := make(chan [2]int, 2)
		go func() { c, _ := e.do(t, "POST", restartPath(p1), `{"outbound":true}`); codes <- [2]int{1, c} }()
		<-entered
		go func() { c, _ := e.do(t, "POST", restartPath(p2), `{"outbound":true}`); codes <- [2]int{2, c} }()
		// A restart that does not touch the option is submitted while p1
		// holds the lock.
		if c, b := e.do(t, "POST", restartPath(p3), `{"io":{"write_bps":2097152}}`); c != 202 {
			t.Fatalf("a restart without the option waited or failed while the lock was held: %d %s", c, b)
		}
		// p2 must not reach its submit while p1 holds the lock; if it does,
		// p1 is released at once and both are submitted (the failure).
		select {
		case <-p2submit:
		case <-time.After(2 * time.Second):
		}
		close(release)
		got := map[int]int{}
		for range 2 {
			c := <-codes
			got[c[0]] = c[1]
		}
		if got[1] != 202 || got[2] != 409 {
			t.Fatalf("two restarts for the last address: %v, want p1 202 and p2 409", got)
		}
	})

	t.Run("retry_of_a_failed_one", func(t *testing.T) {
		e, _ := memberEnv(t, "10.212.10.0/29")
		p := e.activeRef(t, 1)
		var mu mutation
		strict(t, e.wantOK(t, "POST", restartPath(p), `{"outbound":true}`, 202), &mu)
		e.failed(t, mu.OperationID, "R3: the start failed")
		retry := "/v1/operations/" + strconv.FormatInt(mu.OperationID, 10) + "/retry"
		for i := 2; i <= 5; i++ {
			o := e.activeRef(t, i)
			e.sql(t, `update project set config = config || '{"outbound":true}' where ref = '`+o+`'`)
		}
		eb := e.wantCode(t, "POST", retry, "", 409, "conflict")
		if !strings.Contains(eb.Message, "no free address") {
			t.Fatalf("retry refusal %q", eb.Message)
		}
		if o := e.op(t, mu.OperationID); o.State != "failed" {
			t.Fatalf("refused retry re-opened the operation: %s", o.State)
		}
		// Control: with an address free again the same retry re-opens it.
		e.sql(t, `update project set config = config - 'outbound' where ref = '`+fmt.Sprintf("member%014d", 5)+`'`)
		e.wantOK(t, "POST", retry, "", 202)
		if o := e.op(t, mu.OperationID); o.State != "pending" {
			t.Fatalf("retry with room: %s", o.State)
		}
	})
}

func TestRestart_IOBounds(t *testing.T) {
	e, m := memberEnv(t, "10.212.10.0/24")
	ref := e.activeRef(t, 1)
	for _, c := range []struct {
		limits string
		ok     bool
	}{
		{`{"read_bps":1048576}`, true},
		{`{"read_bps":4294967296}`, true},
		{`{"write_iops":100}`, true},
		{`{"read_iops":100000}`, true},
		{`{"read_bps":1048575}`, false},
		{`{"write_bps":4294967297}`, false},
		{`{"read_iops":99}`, false},
		{`{"write_iops":100001}`, false},
		{`{"write_iops":0}`, false},
		{`{"read_bps":-1}`, false},
		{`{"reads":5}`, false},
		{`{"read_bps":"1"}`, false},
	} {
		before := len(m.fakeOps.Calls())
		if !c.ok {
			e.wantCode(t, "POST", restartPath(ref), `{"io":`+c.limits+`}`, 400, "bad_request")
			if len(m.fakeOps.Calls()) != before {
				t.Errorf("%s: a refused restart reached Submit", c.limits)
			}
			continue
		}
		var mu mutation
		strict(t, e.wantOK(t, "POST", restartPath(ref), `{"io":`+c.limits+`}`, 202), &mu)
		e.failed(t, mu.OperationID, "x") // free the project for the next case
	}
	// Members not named keep the stored values.
	e.sql(t, `update project set config = config || '{"io":{"read_bps":5242880,"write_bps":3145728,"read_iops":300,"write_iops":200}}' where ref = '`+ref+`'`)
	e.wantOK(t, "POST", restartPath(ref), `{"io":{"write_iops":250}}`, 202)
	if s := nextOf(t, m); s.IO == nil || ioOf(s) != (store.IOLimits{ReadBPS: 5242880, WriteBPS: 3145728, ReadIOPS: 300, WriteIOPS: 250}) {
		t.Fatalf("merged io %+v", ioOf(s))
	}
}

// The image reference's form is the API's own refusal (400), before the
// agent is asked: option-shaped, padded, upper-case, over-long and tagged
// words never reach ImageVersion. A registry with a port is a form the
// API takes; the lock decides it.
func TestRestart_ImageReferenceForm(t *testing.T) {
	e, m := memberEnv(t, "10.212.10.0/24")
	ref := e.activeRef(t, 1)
	digest := "@sha256:" + strings.Repeat("7", 64)
	for _, image := range []string{
		"-sp.test/postgres" + digest,
		"--sp.test/postgres" + digest,
		" sp.test/postgres" + digest,
		"sp.test/postgres" + digest + " ",
		"sp.test/postgres" + digest + `\n`,
		"SP.test/postgres" + digest,
		"sp.test/" + strings.Repeat("p", 250) + digest,
		"sp.test/postgres@sha256:" + strings.Repeat("A", 64),
		"sp.test/postgres@sha512:" + strings.Repeat("7", 64),
	} {
		e.wantCode(t, "POST", restartPath(ref), `{"image":"`+image+`"}`, 400, "bad_request")
	}
	if len(m.fakeOps.Calls()) != 0 || len(m.ensured) != 0 {
		t.Fatalf("a malformed reference reached Submit or the files: %v %v", m.fakeOps.Calls(), m.ensured)
	}
	// Control: the longest admitted name, and a registry with a port, reach
	// the lock (a conflict, not a form refusal).
	for _, image := range []string{"s" + strings.Repeat("p", 254) + digest, "sp.test:5000/postgres" + digest} {
		if eb := e.wantCode(t, "POST", restartPath(ref), `{"image":"`+image+`"}`, 409, "conflict"); !strings.Contains(eb.Message, "image lock") {
			t.Errorf("%.40s…: %q", image, eb.Message)
		}
	}
}

// A failed extraction of the image's files submits nothing.
func TestRestart_ImageFilesFailureSubmitsNothing(t *testing.T) {
	e, m := memberEnv(t, "10.212.10.0/24")
	ref := e.activeRef(t, 1)
	m.ensureFailure = errors.New("docker cp: exit status 1")
	if c, b := e.do(t, "POST", restartPath(ref), `{"image":"`+copyImage+`"}`); c == 202 {
		t.Fatalf("submitted with the files missing: %s", b)
	}
	if len(m.fakeOps.Calls()) != 0 {
		t.Fatalf("reached Submit: %v", m.fakeOps.Calls())
	}
	// Control: the same request with the files extracted.
	m.ensureFailure = nil
	e.wantOK(t, "POST", restartPath(ref), `{"image":"`+copyImage+`"}`, 202)
}

// Only turning the option on is counted against the subnet: a project that
// has it keeps restarting when the subnet is over-full (a smaller subnet in
// the node file), and a retry that resumes a rollback to a configuration
// without it needs no address.
func TestRestart_OutboundAlreadyOnAndRollbackRetryNotCounted(t *testing.T) {
	e, _ := memberEnv(t, "10.212.10.0/29") // room for 4
	for i := 2; i <= 5; i++ {
		o := e.activeRef(t, i)
		e.sql(t, `update project set config = config || '{"outbound":true}' where ref = '`+o+`'`)
	}
	on := e.activeRef(t, 1)
	e.sql(t, `update project set config = config || '{"outbound":true}' where ref = '`+on+`'`)
	e.wantOK(t, "POST", restartPath(on), `{"io":{"read_iops":300}}`, 202)
	// Control on the same subnet: turning it on is refused.
	off := e.activeRef(t, 6)
	e.wantCode(t, "POST", restartPath(off), `{"outbound":true}`, 409, "conflict")

	e2, _ := memberEnv(t, "10.212.10.0/29")
	p := e2.activeRef(t, 1)
	var mu mutation
	strict(t, e2.wantOK(t, "POST", restartPath(p), `{"outbound":true}`, 202), &mu)
	e2.failed(t, mu.OperationID, "R3: the start failed")
	for i := 2; i <= 5; i++ {
		o := e2.activeRef(t, i)
		e2.sql(t, `update project set config = config || '{"outbound":true}' where ref = '`+o+`'`)
	}
	retry := "/v1/operations/" + strconv.FormatInt(mu.OperationID, 10) + "/retry"
	// Control: the forward pass turns it on and is refused.
	e2.wantCode(t, "POST", retry, "", 409, "conflict")
	e2.sql(t, `update operation set params = params || '{"rollback_gen":3}' where id = `+strconv.FormatInt(mu.OperationID, 10))
	e2.wantOK(t, "POST", retry, "", 202)
}

// A node file's egress subnet that is no IPv4 network of four addresses or
// more admits nothing.
func TestRestart_OutboundOnABadSubnetSubmitsNothing(t *testing.T) {
	for _, subnet := range []string{"2001:db8::/16", "10.212.10.0/31", ""} {
		e, m := memberEnv(t, subnet)
		ref := e.activeRef(t, 1)
		e.wantCode(t, "POST", restartPath(ref), `{"outbound":true}`, 500, "internal")
		if len(m.fakeOps.Calls()) != 0 {
			t.Fatalf("%q: reached Submit: %v", subnet, m.fakeOps.Calls())
		}
	}
}
