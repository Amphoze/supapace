package bkjob

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/Amphoze/supapace/internal/jobio"
)

// Expire removes the full sets beyond the retention count and the archive
// only they need (the environment's PGBACKREST_REPO1_RETENTION_FULL), with the
// repository alone — no data directory is mounted or named — then reads the
// labels of the sets the repository still holds. Failure code: pgbackrest.
func Expire(ctx context.Context, in jobio.Input) (jobio.ExpireResult, error) {
	exit, out, err := Run(ctx, "expire")
	switch {
	case err != nil:
		return jobio.ExpireResult{}, refuse(CodePgbackrest, "expire: %v", err)
	case exit != 0:
		return jobio.ExpireResult{}, refuse(CodePgbackrest, "expire: exit %d: %s", exit, errorLine(out))
	}
	exit, out, err = run(ctx, infoMax, "info", "--output=json")
	switch {
	case err != nil:
		return jobio.ExpireResult{}, refuse(CodePgbackrest, "info: %v", err)
	case len(out) >= infoMax:
		return jobio.ExpireResult{}, refuse(CodePgbackrest, "the info answer is above %d MiB", infoMax>>20)
	case exit != 0:
		return jobio.ExpireResult{}, refuse(CodePgbackrest, "info: exit %d: %s", exit, errorLine(out))
	}
	labels, err := setLabels(in.Stanza, out)
	if err != nil {
		return jobio.ExpireResult{}, refuse(CodePgbackrest, "info: %v", err)
	}
	return jobio.ExpireResult{OK: true, Remaining: labels}, nil
}

// setLabels reads every set's label of stanza from the tool's info answer
// (its last line that is a JSON array), sorted; each must be a full set's.
func setLabels(stanza, out string) ([]string, error) {
	var doc string
	for l := range strings.SplitSeq(out, "\n") {
		if strings.HasPrefix(l, "[") {
			doc = l
		}
	}
	var info []infoStanza
	if err := json.NewDecoder(strings.NewReader(doc)).Decode(&info); err != nil {
		return nil, fmt.Errorf("the answer is not the tool's document: %v", err)
	}
	if len(info) != 1 || info[0].Name != stanza {
		return nil, fmt.Errorf("the answer does not hold one stanza %s", stanza)
	}
	labels := []string{}
	for _, s := range info[0].Backup {
		if !labelRE.MatchString(s.Label) || s.Type != "full" {
			return nil, fmt.Errorf("set label %q (%q) is not a full set's", s.Label, s.Type)
		}
		labels = append(labels, s.Label)
	}
	slices.Sort(labels)
	return labels, nil
}
