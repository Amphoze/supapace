package realtime

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os/exec"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// added are the four lines the platform adds to the image's file.
const added = `      ip: (case System.get_env("BIND_IP") do
             nil -> {0, 0, 0, 0}
             s -> elem(:inet.parse_address(String.to_charlist(s)), 1)
           end),
`

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// TestOverlay_IsTheImagesFilePlusFourLines: the overlay is the pinned image's
// file with exactly the four lines of the listener's address, after the port
// line of the endpoint; without them it hashes to the image's file. Where the
// image is present, its own file is read and hashed too.
func TestOverlay_IsTheImagesFilePlusFourLines(t *testing.T) {
	anchor := "      port: Env.get_integer(\"PORT\", 4000),\n"
	if n := bytes.Count(RuntimeExs, []byte(added)); n != 1 {
		t.Fatalf("the four lines occur %d times", n)
	}
	if !bytes.Contains(RuntimeExs, []byte(anchor+added)) {
		t.Fatal("the four lines do not follow the endpoint's port line")
	}
	base := bytes.Replace(RuntimeExs, []byte(added), nil, 1)
	if got := sum(base); got != ImageRuntimeExsSHA256 {
		t.Fatalf("the overlay without the four lines hashes to %s, the image's file to %s", got, ImageRuntimeExsSHA256)
	}
	// Control: a fifth changed byte is seen.
	if sum(append(bytes.Clone(base), '\n')) == ImageRuntimeExsSHA256 {
		t.Fatal("control: a changed file hashes the same")
	}
	ref, err := nodecfg.RealtimeImage()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(ref, "@"+ImageDigest) {
		t.Fatalf("images.lock's realtime row is %s; the overlay and the dump were recorded at %s", ref, ImageDigest)
	}
	if exec.Command("docker", "image", "inspect", ref).Run() != nil {
		t.Logf("%s not present: the image's own files are not read", ref)
		return
	}
	for path, want := range map[string]string{RuntimeExsPath: ImageRuntimeExsSHA256, TenantDumpPath: TenantDumpSHA256} {
		out, err := exec.Command("docker", "run", "--rm", "--network", "none", "--label", "supapace.test=1",
			"--entrypoint", "cat", ref, path).Output()
		if err != nil {
			t.Fatalf("reading %s from the image: %v", path, err)
		}
		if got := sum(out); got != want {
			t.Fatalf("the image's %s hashes to %s, recorded %s", path, got, want)
		}
	}
}
