package nodecfg

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The services' rows: each pinned by its index digest and both platform
// digests, and read by the accessors.
func TestImagesLock_ServiceRowsPinnedForBothPlatforms(t *testing.T) {
	var lock map[string]lockEntry
	if err := json.Unmarshal(imagesLock, &lock); err != nil {
		t.Fatal(err)
	}
	for key, get := range map[string]func() (string, error){"realtime": RealtimeImage, "storage": StorageImage, "edge_runtime": EdgeRuntimeImage, "auth": AuthImage} {
		e, ok := lock[key]
		if !ok {
			t.Fatalf("images.lock has no %s row", key)
		}
		for _, d := range []string{e.Digest, e.AMD64, e.ARM64} {
			if !digestRE.MatchString(d) {
				t.Errorf("%s: %q is not a digest", key, d)
			}
		}
		ref, err := get()
		if err != nil || !strings.HasSuffix(ref, "@"+e.Digest) || !strings.HasPrefix(e.Tag, ref[:strings.Index(ref, "@")]+":") {
			t.Errorf("%s: %q, %v; want the tag's repository at the index digest %s", key, ref, err, e.Digest)
		}
	}
}

func TestCacheScript_ServiceArchivesInTheirSubdirectoryOnlyWithSvc(t *testing.T) {
	var lock map[string]lockEntry
	if err := json.Unmarshal(imagesLock, &lock); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	code, out, calls := cacheRun(t, []string{"SP_SVC=1"}, dir)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, key := range []string{"realtime", "storage", "edge_runtime", "auth"} {
		e := lock[key]
		name := key + "-" + e.Digest[7:19] + ".tar"
		if idx := archiveIndex(t, filepath.Join(dir, "svc", name)); !strings.Contains(idx, `"digest":"`+e.Digest+`"`) {
			t.Errorf("svc/%s does not name the index: %s", name, idx)
		}
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s is at the cache's top level (%v): every node would load it", name, err)
		}
	}
	// Control on the same path: without SP_SVC no row is pulled or saved,
	// and the other rows are.
	dir2 := t.TempDir()
	code, out, calls = cacheRun(t, nil, dir2)
	if code != 0 || strings.Contains(calls, "realtime") || strings.Contains(calls, "storage-api") || strings.Contains(calls, "edge-runtime") || strings.Contains(calls, "gotrue") {
		t.Fatalf("without SP_SVC: exit %d\n%s\n%s", code, out, calls)
	}
	if _, err := os.Stat(filepath.Join(dir2, "svc")); !os.IsNotExist(err) {
		t.Errorf("svc/ made without SP_SVC: %v", err)
	}
	if !strings.Contains(calls, "save -o "+filepath.Join(dir2, "postgrest-")) {
		t.Errorf("control: the other rows were not saved:\n%s", calls)
	}
	// Pull-only pulls them by their index digests.
	code, out, calls = cacheRun(t, []string{"SP_SVC=1"}, "--pull-only")
	for _, key := range []string{"realtime", "storage", "edge_runtime", "auth"} {
		if !strings.Contains(calls, "@"+lock[key].Digest+"\n") {
			t.Errorf("pull-only: %s not pulled by its index (exit %d)\n%s\n%s", key, code, out, calls)
		}
	}
}

// The harness: SVC=1 reaches the image-cache script and the node container,
// the node stops without the archives, loads them and keeps the marker, and
// make reach turns the marker into SUPAPACE_SVC=1.
func TestHarness_SvcNodeMarkerAndArchives(t *testing.T) {
	mk := readText(t, "../../Makefile")
	for _, s := range []string{"export SP_SVC := 1", "$(if $(SVC), -e SVC=1)", "test -e /var/lib/sp/svc && echo --env SUPAPACE_SVC=1"} {
		if !strings.Contains(mk, s) {
			t.Errorf("the Makefile lacks %q", s)
		}
	}
	ni := readText(t, "../../test/harness/node/node-init.sh")
	guard := `if [ "${SVC:-}" = 1 ]; then
	svc=1
	[ "$(ls /images/svc/*.tar 2>/dev/null | wc -l)" -ge 4 ] || { log "a node started with SVC=1 lacks the services' image archives: run make images SVC=1"; exit 1; }
	: >"$STATE/svc"
else
	rm -f "$STATE/svc"
fi`
	at, load := strings.Index(ni, guard), strings.Index(ni, "${svc:+/images/svc/*.tar}")
	if at < 0 || load < 0 || load < at {
		t.Error("node-init.sh does not stop an SVC=1 node without the archives, keep the marker, then load /images/svc")
	}
}

// The functions network: the default lies beside the egress subnet and holds
// a runtime for every slice (svccfg.For refuses one that does not); a subnet
// that overlaps another network or is not private is refused; the object quota may not be negative.
func TestValidate_EdgeSubnetAndStorageQuota(t *testing.T) {
	c := Default("sp.test")
	if err := c.Validate(); err != nil || c.Edge() != "10.212.16.0/21" || c.StorageQuota() != 20480 {
		t.Fatalf("control: %v, %s, %d", err, c.Edge(), c.StorageQuota())
	}
	for _, tc := range []struct{ edge, want string }{
		{"10.212.10.0/24", "overlaps"},          // the egress subnet
		{"10.212.0.0/21", "overlaps"},           // the platform subnet
		{"192.0.2.0/21", "not an IPv4 network"}, // not masked
		{"203.0.113.0/24", "not private"},
	} {
		c := Default("sp.test")
		c.EdgeSubnet = tc.edge
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "edge_subnet") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("edge_subnet %s: %v; want refused, %q", tc.edge, err, tc.want)
		}
	}
	c.EdgeSubnet = "10.212.32.0/21"
	if err := c.Validate(); err != nil {
		t.Errorf("control: another free /21: %v", err)
	}
	c.StorageQuotaMB = -1
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "storage_quota_mb") {
		t.Errorf("a negative storage quota: %v", err)
	}
}

// A pull that fails is tried again, three times in all, and the image is
// cached once one succeeds; three failures end the script, after exactly
// three tries of that image.
func TestCacheScript_PullRetriedThreeTimes(t *testing.T) {
	dir := t.TempDir()
	code, out, calls := cacheRun(t, []string{"FAIL_PULL_TIMES=2"}, dir)
	first := strings.Fields(strings.SplitN(strings.Split(calls, "pull -q ")[1], "\n", 2)[0])[0]
	if code != 0 || strings.Count(calls, "pull -q "+first+"\n") != 3 {
		t.Fatalf("two failures then a success: exit %d, %d pulls of %s\n%s\n%s", code, strings.Count(calls, "pull -q "+first+"\n"), first, out, calls)
	}
	code, out, calls = cacheRun(t, []string{"FAIL_PULL=postgrest"}, "--pull-only")
	if code == 0 || strings.Count(calls, "pull -q postgrest/postgrest@") != 3 || !strings.Contains(out, "failed three times") {
		t.Fatalf("always failing: exit %d\n%s\n%s", code, out, calls)
	}
}
