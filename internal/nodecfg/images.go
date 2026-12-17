package nodecfg

import (
	"bytes"
	"cmp"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// images.lock pins every upstream image: "tag" is the human name, "digest" the
// multi-platform index the platform pulls, "amd64"/"arm64" the per-platform
// manifests (recorded for audit; empty where a platform is not published).
// One entry per line, so scripts/cache-images.sh can read it without a JSON tool.
//
//go:embed images.lock
var imagesLock []byte

type lockEntry struct {
	Tag    string `json:"tag"`
	Digest string `json:"digest"`
	AMD64  string `json:"amd64"`
	ARM64  string `json:"arm64"`
}

var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// lockedRef returns "<repository>@<index digest>" for one key of images.lock.
func lockedRef(key string) (string, error) {
	var lock map[string]lockEntry
	dec := json.NewDecoder(bytes.NewReader(imagesLock))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&lock); err != nil {
		return "", fmt.Errorf("images.lock: %w", err)
	}
	e, ok := lock[key]
	if !ok {
		return "", fmt.Errorf("images.lock: no %q entry", key)
	}
	repo := e.Tag
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo = repo[:i]
	}
	if repo == "" || !digestRE.MatchString(e.Digest) {
		return "", fmt.Errorf("images.lock: %q: bad tag or digest", key)
	}
	return repo + "@" + e.Digest, nil
}

// LockedImages returns the images a node runs, each pinned by digest; the gateway
// and the worker are the locally built GatewayImage and WorkerImage.
func LockedImages() (Images, error) {
	var im Images
	for _, f := range []struct {
		key string
		dst *string
	}{{"postgres", &im.Postgres}, {"postgrest", &im.PostgREST}, {"control_plane", &im.ControlPlane}} {
		ref, err := lockedRef(f.key)
		if err != nil {
			return Images{}, err
		}
		*f.dst = ref
	}
	im.Gateway, im.Worker = GatewayImage, WorkerImage
	return im, nil
}

// NodeImage returns the pinned base image of the test harness node.
func NodeImage() (string, error) { return lockedRef("node") }

var versionRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)+$`)

// LockedPostgresVersion returns the version part of the lock's "postgres" tag
// (the text after its colon: dot-separated numbers). It goes through
// lockedRef, so the entry is checked as the image reference is.
func LockedPostgresVersion() (string, error) {
	if _, err := lockedRef("postgres"); err != nil {
		return "", err
	}
	var lock map[string]lockEntry
	if err := json.Unmarshal(imagesLock, &lock); err != nil {
		return "", fmt.Errorf("images.lock: %w", err)
	}
	tag := lock["postgres"].Tag
	v := tag[strings.LastIndex(tag, ":")+1:]
	if strings.LastIndex(tag, ":") < strings.LastIndex(tag, "/") || !versionRE.MatchString(v) {
		return "", fmt.Errorf("images.lock: %q: the tag has no version", "postgres")
	}
	return v, nil
}

// PgMetaImage returns the pinned postgres-meta image the dashboard runs,
// "<repository>@<index digest>". Only a node with a studio domain uses it.
func PgMetaImage() (string, error) { return lockedRef("pgmeta") }

// SupavisorImage returns the pinned connection pooler image,
// "<repository>@<index digest>". Only a node with a pooler label uses it.
func SupavisorImage() (string, error) { return lockedRef("supavisor") }

// RealtimeImage, StorageImage and EdgeRuntimeImage return the pinned images
// of the three services, "<repository>@<index digest>". A node runs each only
// while a project has the service enabled.
func RealtimeImage() (string, error)    { return lockedRef("realtime") }
func StorageImage() (string, error)     { return lockedRef("storage") }
func EdgeRuntimeImage() (string, error) { return lockedRef("edge_runtime") }

// AuthImage returns the pinned Auth server image, "<repository>@<index
// digest>". A node runs it once per project that has Auth enabled.
func AuthImage() (string, error) { return lockedRef("auth") }

// PostgresImages maps every cluster image of the lock to its version: the
// "postgres" row, at LockedPostgresVersion, and each "postgres@<version>"
// row, whose tag must carry that version. Two rows naming one image are an
// error.
func PostgresImages() (map[string]string, error) {
	var lock map[string]lockEntry
	if err := json.Unmarshal(imagesLock, &lock); err != nil {
		return nil, fmt.Errorf("images.lock: %w", err)
	}
	v, err := LockedPostgresVersion()
	if err != nil {
		return nil, err
	}
	ref, _ := lockedRef("postgres") // checked by LockedPostgresVersion
	out := map[string]string{ref: v}
	for key, e := range lock {
		v, ok := strings.CutPrefix(key, "postgres@")
		if !ok {
			continue
		}
		if !versionRE.MatchString(v) || !strings.HasSuffix(e.Tag, ":"+v) {
			return nil, fmt.Errorf("images.lock: %q: the tag %q does not carry the key's version", key, e.Tag)
		}
		ref, err := lockedRef(key)
		if err != nil {
			return nil, err
		}
		if _, dup := out[ref]; dup {
			return nil, fmt.Errorf("images.lock: %q: %s is named by another row", key, ref)
		}
		out[ref] = v
	}
	return out, nil
}

// ImageChange is one image of the node file the build's lock moves.
type ImageChange struct{ Key, From, To, FromVersion, ToVersion string }

// UpgradeImages moves the node file's postgres, postgrest and control_plane
// images to this build's lock; see upgradeImages.
func UpgradeImages(cur Images) (Images, []ImageChange, error) { return upgradeImages(imagesLock, cur) }

// upgradeImages returns cur with each of the three keys at the lock's image,
// and what changed, or a refusal and nothing. The image the node file names
// now must be one the lock names, under the key itself or under a history row
// "<key>@<version>": an image it does not name is a newer build's (the move
// would be a downgrade) or none of the platform's. Its version, from the
// tag, must not be above the lock's, and for postgres and control_plane —
// whose data directories are written in their major version's format, which
// another major's server refuses to start on — its major must be the lock's.
func upgradeImages(lock []byte, cur Images) (Images, []ImageChange, error) {
	var rows map[string]lockEntry
	if err := json.Unmarshal(lock, &rows); err != nil {
		return Images{}, nil, fmt.Errorf("images.lock: %w", err)
	}
	next := cur
	var changes []ImageChange
	for _, k := range []struct {
		key   string
		dst   *string
		major bool
	}{{upgradeKeys[0], &next.Postgres, true}, {upgradeKeys[1], &next.PostgREST, false}, {upgradeKeys[2], &next.ControlPlane, true}} {
		e := rows[k.key]
		to, err := entryRef(k.key, e)
		if err != nil {
			return Images{}, nil, err
		}
		if *k.dst == to {
			continue
		}
		toV, err := tagVersion(k.key, e.Tag)
		if err != nil {
			return Images{}, nil, err
		}
		fromV, err := keyVersion(rows, k.key, *k.dst)
		if err != nil {
			return Images{}, nil, err
		}
		switch {
		case fromV == "":
			return Images{}, nil, fmt.Errorf("%s: the node file's image %s is not named by this build's lock, so its version is not known. "+
				"Either it is older than %s, the oldest release this build upgrades from: upgrade through a release between them first; "+
				"or it is a newer build's: going back is not supported, run that build again; or it is no release's image: put back "+
				"the node file of the last release that ran here", k.key, *k.dst, UpgradeFrom)
		case compareVersions(toV, fromV) < 0:
			return Images{}, nil, fmt.Errorf("%s: this build's image (%s) is older than the node's (%s): a downgrade is refused", k.key, toV, fromV)
		case k.major && major(toV) != major(fromV):
			return Images{}, nil, fmt.Errorf("%s: a major version change, %s to %s, is refused: a data directory is written in its "+
				"major version's format, and a server of another major does not start on it", k.key, fromV, toV)
		}
		changes = append(changes, ImageChange{Key: k.key, From: *k.dst, To: to, FromVersion: fromV, ToVersion: toV})
		*k.dst = to
	}
	return next, changes, nil
}

// entryRef is lockedRef for one decoded row.
func entryRef(key string, e lockEntry) (string, error) {
	repo := e.Tag
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo = repo[:i]
	}
	if repo == "" || !digestRE.MatchString(e.Digest) {
		return "", fmt.Errorf("images.lock: %q: bad tag or digest", key)
	}
	return repo + "@" + e.Digest, nil
}

var tagVersionRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

// tagVersion is the version a tag carries: the text after its colon, without
// a leading "v" and without a suffix from the first "-" ("v16.5" → 16.5,
// "17-alpine" → 17).
func tagVersion(key, tag string) (string, error) {
	i := strings.LastIndex(tag, ":")
	if i < strings.LastIndex(tag, "/") || i < 0 {
		return "", fmt.Errorf("images.lock: %q: the tag %q has no version", key, tag)
	}
	v, _, _ := strings.Cut(strings.TrimPrefix(tag[i+1:], "v"), "-")
	if !tagVersionRE.MatchString(v) {
		return "", fmt.Errorf("images.lock: %q: the tag %q has no version", key, tag)
	}
	return v, nil
}

// compareVersions orders dot-separated numbers; a missing part is 0.
func compareVersions(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := range max(len(as), len(bs)) {
		var x, y int
		if i < len(as) {
			x, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			y, _ = strconv.Atoi(bs[i])
		}
		if x != y {
			return cmp.Compare(x, y)
		}
	}
	return 0
}

func major(v string) string { m, _, _ := strings.Cut(v, "."); return m }

// keyVersion is the version of image under key's own rows — the key itself
// and its "<key>@<version>" history rows — or "" when none names it. Two rows
// naming it with different versions are an error of the lock.
func keyVersion(rows map[string]lockEntry, key, image string) (string, error) {
	names := make([]string, 0, len(rows))
	for name := range rows {
		if name == key || strings.HasPrefix(name, key+"@") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	v := ""
	for _, name := range names {
		ref, err := entryRef(name, rows[name])
		if err != nil || ref != image {
			continue
		}
		w, err := tagVersion(name, rows[name].Tag)
		if err != nil {
			return "", err
		}
		if v != "" && w != v {
			return "", fmt.Errorf("images.lock: %s is named under %s with two versions, %s and %s", image, key, v, w)
		}
		v = w
	}
	return v, nil
}

// UpgradeFrom is the oldest release a node can upgrade from with this build:
// every image the lock of that release, or of any later one, named for
// postgres, postgrest or control_plane is still named here, as the key's row
// or a "<key>@<version>" history row (TestLock_KeepsEveryImageOfAnUpgradableRelease
// checks it against the release tags). Dropping such a row means raising
// this past every release that named it; a node of an older release then
// upgrades through one in between.
const UpgradeFrom = "v0.1.0"

// releaseVersion is a release tag's version: "v0.2.0" → "0.2.0", a suffix
// from the first "-" left out.
func releaseVersion(tag string) string {
	v, _, _ := strings.Cut(strings.TrimPrefix(tag, "v"), "-")
	return v
}

// upgradeKeys are the node file's images an upgrade moves.
var upgradeKeys = []string{"postgres", "postgrest", "control_plane"}

// lockKeeps returns every image prev names for the upgrade keys (their rows
// and history rows) that cur does not name under the same key, as
// "<key>: <image>".
func lockKeeps(prev, cur []byte) ([]string, error) {
	var p, c map[string]lockEntry
	if err := json.Unmarshal(prev, &p); err != nil {
		return nil, fmt.Errorf("the earlier lock: %w", err)
	}
	if err := json.Unmarshal(cur, &c); err != nil {
		return nil, fmt.Errorf("images.lock: %w", err)
	}
	var missing []string
	for _, key := range upgradeKeys {
		names := make([]string, 0, len(p))
		for name := range p {
			if name == key || strings.HasPrefix(name, key+"@") {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		for _, name := range names {
			ref, err := entryRef(name, p[name])
			if err != nil {
				return nil, fmt.Errorf("the earlier lock: %w", err)
			}
			if v, err := keyVersion(c, key, ref); err != nil {
				return nil, err
			} else if v == "" {
				missing = append(missing, key+": "+ref)
			}
		}
	}
	return missing, nil
}

// RecoverableControlPlane reports whether this build recovers a control
// plane that ran image: the lock's control_plane image, or one of its
// "control_plane@<version>" history rows of the same major version, whose
// data directory the lock's image starts on.
func RecoverableControlPlane(image string) bool { return recoverableCP(imagesLock, image) }

func recoverableCP(lock []byte, image string) bool {
	var rows map[string]lockEntry
	if json.Unmarshal(lock, &rows) != nil {
		return false
	}
	main, err := entryRef("control_plane", rows["control_plane"])
	if err != nil {
		return false
	}
	if image == main {
		return true
	}
	mainV, err := tagVersion("control_plane", rows["control_plane"].Tag)
	if err != nil {
		return false
	}
	v, err := keyVersion(rows, "control_plane", image)
	return err == nil && v != "" && major(v) == major(mainV)
}

// lockMajorMoves returns the keys among postgres and control_plane whose row
// is of another major version in cur than in prev, as "<key>: <prev> to
// <cur>": a node of prev's release could never take cur's image (the upgrade
// refuses a major change), and a control plane on it no build of cur's
// recovers.
func lockMajorMoves(prev, cur []byte) ([]string, error) {
	var p, c map[string]lockEntry
	if err := json.Unmarshal(prev, &p); err != nil {
		return nil, fmt.Errorf("the earlier lock: %w", err)
	}
	if err := json.Unmarshal(cur, &c); err != nil {
		return nil, fmt.Errorf("images.lock: %w", err)
	}
	var moves []string
	for _, key := range []string{"postgres", "control_plane"} {
		pe, ok := p[key]
		if !ok {
			continue
		}
		pv, err := tagVersion(key, pe.Tag)
		if err != nil {
			return nil, fmt.Errorf("the earlier lock: %w", err)
		}
		cv, err := tagVersion(key, c[key].Tag)
		if err != nil {
			return nil, err
		}
		if major(pv) != major(cv) {
			moves = append(moves, key+": "+pv+" to "+cv)
		}
	}
	return moves, nil
}

// historyAbove returns the history rows of postgrest and control_plane whose
// version is above their key's row, as "<row>: <version> above <version>":
// the upgrade would move a node down to the key's image, and a recovery of a
// set on that row would start an older server on its data directory.
// (postgres@ rows also name project images of other versions, and are left out.)
func historyAbove(lock []byte) ([]string, error) {
	var rows map[string]lockEntry
	if err := json.Unmarshal(lock, &rows); err != nil {
		return nil, fmt.Errorf("images.lock: %w", err)
	}
	var above []string
	for _, key := range []string{"postgrest", "control_plane"} {
		mv, err := tagVersion(key, rows[key].Tag)
		if err != nil {
			return nil, err
		}
		names := make([]string, 0, len(rows))
		for name := range rows {
			if strings.HasPrefix(name, key+"@") {
				names = append(names, name)
			}
		}
		slices.Sort(names)
		for _, name := range names {
			v, err := tagVersion(name, rows[name].Tag)
			if err != nil {
				return nil, err
			}
			if compareVersions(v, mv) > 0 {
				above = append(above, name+": "+v+" above "+mv)
			}
		}
	}
	return above, nil
}
