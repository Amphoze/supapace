package bkjob

import (
	"context"
	"strings"

	"github.com/Amphoze/supapace/internal/jobio"
)

// CodeDamaged: the tool's verify of the repository found something.
const CodeDamaged = "damaged"

// Verify runs the tool's verify of the repository with its text output and
// without its verbose summary. Nothing it prints is read for a verdict or a
// list: the repository is valid only when the tool exits 0 and prints
// nothing at all. pgBackRest 2.58 exits 0 for a file whose checksum does not
// match and prints the finding — that is damaged, as is any other output (a
// warning included) and any non-zero exit. A tool that could not be run (or
// was stopped) is an error, not damaged.
func Verify(ctx context.Context, in jobio.Input) (jobio.VerifyResult, error) {
	exit, out, err := Run(ctx, "--output=text", "verify")
	switch {
	case err != nil:
		return jobio.VerifyResult{}, err
	case exit != 0 || strings.TrimSpace(out) != "":
		return jobio.VerifyResult{}, refuse(CodeDamaged, "verify: exit %d, %d bytes of findings: %s", exit, len(out), errorLine(out))
	}
	return jobio.VerifyResult{OK: true}, nil
}
