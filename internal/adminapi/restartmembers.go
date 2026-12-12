package adminapi

// The restart's members beyond the database settings: the cluster's image,
// the outbound option and the IO limits. Each is a member of the project's
// configuration, applied by the restart that stores it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"sync"

	"github.com/Amphoze/supapace/internal/bootstrap"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/store"
)

// RestartAgent is what the restart's image and outbound members need of the
// daemon beyond Ops; an Ops without it refuses both.
type RestartAgent interface {
	// ImageVersion is the version an image is admitted with: the node's
	// image lock row that names it or, on a development node, its version
	// label. The image must be present in the node's Docker; each refusal
	// says which condition failed.
	ImageVersion(ctx context.Context, image string) (string, error)
	// EnsureImageFilesFor extracts the image's files the cluster is
	// rendered from, once per digest.
	EnsureImageFilesFor(ctx context.Context, image string) error
	// EgressSubnet is the node's outbound network, an IPv4 prefix.
	EgressSubnet() string
}

// ioJSON is the request's io member: each absent key keeps its value.
type ioJSON struct {
	ReadBPS   *int64 `json:"read_bps"`
	WriteBPS  *int64 `json:"write_bps"`
	ReadIOPS  *int64 `json:"read_iops"`
	WriteIOPS *int64 `json:"write_iops"`
}

// The bounds of one IO limit: bytes a second, operations a second.
const (
	minBPS  = store.MinBPS
	maxBPS  = store.MaxBPS
	minIOPS = store.MinIOPS
	maxIOPS = store.MaxIOPS
)

var imageRefRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._/:-]{0,254}@sha256:[0-9a-f]{64}$`)

// egressMu is held by a restart that turns the outbound option on, and by
// the retry of a failed one, across the egress check and the submit or the
// re-open — two store calls, no agent call — so two of them cannot both take
// the last address. Nothing else takes it. The count is read afresh each
// time: nothing kept here outlives a submit that did not happen.
var egressMu sync.Mutex

// checkMembers refuses a request member's form before anything is read.
func checkMembers(image *string, in *ioJSON) error {
	if image != nil && !imageRefRE.MatchString(*image) {
		return badRequest("image: %.80q is not name@sha256:<64 hex>", *image)
	}
	if in == nil {
		return nil
	}
	for _, f := range []struct {
		name     string
		v        *int64
		min, max int64
		unit     string
	}{
		{"read_bps", in.ReadBPS, minBPS, maxBPS, "bytes a second (1 MiB to 4 GiB)"},
		{"write_bps", in.WriteBPS, minBPS, maxBPS, "bytes a second (1 MiB to 4 GiB)"},
		{"read_iops", in.ReadIOPS, minIOPS, maxIOPS, "operations a second (100 to 100000)"},
		{"write_iops", in.WriteIOPS, minIOPS, maxIOPS, "operations a second (100 to 100000)"},
	} {
		if f.v != nil && (*f.v < f.min || *f.v > f.max) {
			return badRequest("io.%s: %d is outside %s", f.name, *f.v, f.unit)
		}
	}
	return nil
}

// applyMembers sets next's image (with its version), outbound option and IO
// limits from the request. The image is admitted here: one the node's lock
// names or, on a development node, a labelled local build — present in the
// node's Docker, of the major of the project's current image, of a version
// with an embedded baseline —, and its files are extracted before the
// submit. The version is always stored beside the image.
func (a *api) applyMembers(ctx context.Context, cur store.ProjectConfig, next *store.ProjectConfig, image *string, outbound *bool, in *ioJSON) error {
	if in != nil {
		io := ioOf(cur)
		for _, f := range []struct{ src, dst *int64 }{
			{in.ReadBPS, &io.ReadBPS}, {in.WriteBPS, &io.WriteBPS}, {in.ReadIOPS, &io.ReadIOPS}, {in.WriteIOPS, &io.WriteIOPS},
		} {
			if f.src != nil {
				*f.dst = *f.src
			}
		}
		*next = withIO(*next, io)
	}
	if outbound != nil {
		next.Outbound = *outbound // turned on, it is admitted at the submit (underEgress)
	}
	if image == nil {
		return nil
	}
	ra, ok := a.ops.(RestartAgent)
	if !ok {
		return conflict("an image of a project's own is not offered by this daemon")
	}
	v, err := ra.ImageVersion(ctx, *image)
	if err != nil {
		return conflict("image refused: %s", clean(err.Error(), maxMessage, "not admitted"))
	}
	was := cur.ImageVersion
	if was == "" {
		if was, err = nodecfg.LockedPostgresVersion(); err != nil {
			return err
		}
	}
	if major(v) != major(was) {
		return conflict("image refused: its version %s is not of the major %s of the project's current image (%s)", v, major(was), was)
	}
	if _, err := bootstrap.BaselineFor(v); err != nil {
		return conflict("image refused: %s", clean(err.Error(), maxMessage, "no baseline for its version"))
	}
	if err := ra.EnsureImageFilesFor(ctx, *image); err != nil {
		return err
	}
	next.Image, next.ImageVersion = *image, v
	return nil
}

// major is a version's first number.
func major(v string) string {
	m, _, _ := strings.Cut(v, ".")
	return m
}

// turnsOutboundOn reports whether a restart from prev to next turns the
// outbound option on.
func turnsOutboundOn(prev, next store.ProjectConfig) bool { return next.Outbound && !prev.Outbound }

// underEgress runs do — a submit or a re-open — and, when on, first checks
// the node's egress subnet under egressMu, held across both. A full subnet
// is a conflict naming it, and do does not run.
func (a *api) underEgress(ctx context.Context, ref string, on bool, do func() error) error {
	if !on {
		return do()
	}
	ra, ok := a.ops.(RestartAgent)
	if !ok {
		return conflict("the outbound option is not offered by this daemon")
	}
	subnet := ra.EgressSubnet()
	pf, err := netip.ParsePrefix(subnet)
	if err != nil || !pf.Addr().Is4() || pf.Bits() > 30 {
		return fmt.Errorf("the node's egress subnet %q is no IPv4 network of four addresses or more", subnet)
	}
	// Its host addresses less the bridge's gateway and the node check's probe.
	capacity := 1<<(32-pf.Bits()) - 2 - 2
	egressMu.Lock()
	defer egressMu.Unlock()
	if err := a.st.CheckEgress(ctx, ref, capacity); errors.Is(err, store.ErrConflict) {
		return conflict("%s, on %s", strings.TrimPrefix(err.Error(), store.ErrConflict.Error()+": "), pf)
	} else if err != nil {
		return err
	}
	return do()
}

// retryTurnsOutboundOn reports whether operation o is a restart that turns
// the outbound option on; parameters that do not parse are not one (the
// worker refuses them), and neither is a rollback, whose target is prev.
func retryTurnsOutboundOn(o store.Operation) bool {
	if o.Kind != "restart" {
		return false
	}
	var p struct {
		Prev        store.ProjectConfig `json:"prev"`
		Next        store.ProjectConfig `json:"next"`
		RollbackGen int64               `json:"rollback_gen"`
	}
	return json.Unmarshal(o.Params, &p) == nil && p.RollbackGen == 0 && turnsOutboundOn(p.Prev, p.Next)
}

// ioOf is a configuration's IO limits; none stored are the defaults.
func ioOf(s store.ProjectConfig) store.IOLimits {
	if s.IO != nil {
		return *s.IO
	}
	return store.DefaultIO
}

// withIO is s with the IO limits l.
func withIO(s store.ProjectConfig, l store.IOLimits) store.ProjectConfig {
	s.IO = &l
	return s
}
