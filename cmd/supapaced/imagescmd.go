package main

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/Amphoze/supapace/internal/dashcfg"
	"github.com/Amphoze/supapace/internal/dockerx"
	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/release"
)

func init() { commands["images"] = imagesCmd }

// releaseImages are the archives of the locally built images a release
// (make dist) carries, each with the name the daemon runs it by. The gateway
// and the worker are in every release; the wire proxy in one for a dashboard
// or a pooler, Studio in one for a dashboard.
var releaseImages = []struct {
	file, name string
	required   bool
}{
	{"images/supapace-gateway.tar", nodecfg.GatewayImage, true},
	{"images/supapace-worker.tar", nodecfg.WorkerImage, true},
	{"images/supapace-pgcap.tar", dashcfg.PgcapImage, false},
	{"images/supapace-studio.tar", dashcfg.StudioImage, false},
}

// imagesCmd: `supapaced images verify DIR` checks the unpacked release at DIR
// against its SHA256SUMS (release.Check) and changes nothing; `supapaced
// images load DIR` checks it the same way and then, only if it passed, loads
// each image archive of the release into Docker and gives the image the name
// the daemon runs it by. The images pinned in images.lock are pulled by their
// digests (scripts/cache-images.sh --pull-only), never carried in a release.
func imagesCmd(args []string) int {
	if len(args) != 2 || args[0] != "verify" && args[0] != "load" {
		fmt.Fprintln(stderr, "usage: supapaced images verify|load DIR")
		return 2
	}
	dir := args[1]
	names, err := release.Check(dir)
	if err != nil {
		fmt.Fprintf(stderr, "supapaced images: %v\n", err)
		return 1
	}
	if args[0] == "verify" {
		fmt.Fprintf(stdout, "release verified: %d files match %s\n", len(names), release.SumsFile)
		return 0
	}
	if err := loadImages(context.Background(), dir, names); err != nil {
		fmt.Fprintf(stderr, "supapaced images: %v\n", err)
		return 1
	}
	return 0
}

// loadImages loads the release's image archives in releaseImages' order.
// Every archive of images/ must be one of releaseImages, and the required
// ones must be there, before the first is loaded.
func loadImages(ctx context.Context, dir string, names []string) error {
	have := map[string]bool{}
	for _, n := range names {
		if !strings.HasPrefix(n, "images/") {
			continue
		}
		known := false
		for _, im := range releaseImages {
			known = known || im.file == n
		}
		if !known {
			return fmt.Errorf("%s is not an image archive this daemon knows", n)
		}
		have[n] = true
	}
	for _, im := range releaseImages {
		if im.required && !have[im.file] {
			return fmt.Errorf("the release lacks %s", im.file)
		}
	}
	for _, im := range releaseImages {
		if !have[im.file] {
			continue
		}
		out, err := dockerx.Run(ctx, "load", "--quiet", "--input", filepath.Join(dir, filepath.FromSlash(im.file)))
		if err != nil {
			return fmt.Errorf("docker load %s: %w", im.file, err)
		}
		// One image per archive: "Loaded image: NAME", or "Loaded image ID: ID"
		// for an archive whose name this image store does not take.
		var loaded []string
		for _, l := range strings.Split(out, "\n") {
			l = strings.TrimSpace(l)
			if ref, ok := strings.CutPrefix(l, "Loaded image ID: "); ok {
				loaded = append(loaded, ref)
			} else if ref, ok := strings.CutPrefix(l, "Loaded image: "); ok {
				loaded = append(loaded, ref)
			}
		}
		if len(loaded) != 1 {
			return fmt.Errorf("docker load %s: %d images loaded, want 1", im.file, len(loaded))
		}
		// The archive names its image as the daemon runs it, or names nothing: a
		// load under any other name has already moved that name, so it is refused.
		if loaded[0] != im.name && !imageIDRE.MatchString(loaded[0]) {
			return fmt.Errorf("docker load %s: the archive named its image %q, not %s; that name now refers to it", im.file, loaded[0], im.name)
		}
		if loaded[0] != im.name {
			if _, err := dockerx.Run(ctx, "tag", loaded[0], im.name); err != nil {
				return fmt.Errorf("docker tag %s %s: %w", loaded[0], im.name, err)
			}
		}
		id, err := imageID(ctx, im.name)
		if err != nil {
			return fmt.Errorf("%s after loading %s: %w", im.name, im.file, err)
		}
		fmt.Fprintf(stdout, "loaded %s as %s (%s)\n", im.file, im.name, id)
	}
	return nil
}
