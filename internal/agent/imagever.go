package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Amphoze/supapace/internal/nodecfg"
	"github.com/Amphoze/supapace/internal/pgsock"
)

// labelPGVersion is the configuration label by which a development node's
// local build of a cluster image states its version.
const labelPGVersion = "supapace.pg_version"

var pgVersionRE = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*$`)

// ImageVersion is the version a project's cluster image is admitted with:
// the version of the node's image lock row that names it or, on a
// development node only (the dev-mode marker beside node.json), the version
// its own supapace.pg_version label states. The image must be pinned by
// digest and present in the node's Docker. Anything else is refused, naming
// why; the label of an image the lock does not name counts for nothing on
// any other node.
func (a *Agent) ImageVersion(ctx context.Context, image string) (string, error) {
	if !imageRefRE.MatchString(image) {
		return "", fmt.Errorf("agent: image %q is not pinned by digest", image)
	}
	out, err := dockerRun(ctx, "image", "inspect", "--format", "{{json .Config.Labels}}", "--", image)
	if err != nil {
		return "", fmt.Errorf("agent: image %s is not present in the node's Docker: %w", image, err)
	}
	locked, err := nodecfg.PostgresImages()
	if err != nil {
		return "", err
	}
	if v, ok := locked[image]; ok {
		return v, nil
	}
	if !isRegular(filepath.Join(filepath.Dir(a.p.NodeJSON()), "dev-mode")) {
		return "", fmt.Errorf("agent: image %s is not named by the node's image lock", image)
	}
	var labels map[string]string
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &labels); err != nil {
		return "", fmt.Errorf("agent: image %s: labels unreadable: %w", image, err)
	}
	v := labels[labelPGVersion]
	if !pgVersionRE.MatchString(v) {
		return "", fmt.Errorf("agent: image %s: not named by the node's image lock, and its %s label %q is no version",
			image, labelPGVersion, pgsock.Sanitize(v, 64))
	}
	return v, nil
}
