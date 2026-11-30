package bkjob

import (
	"context"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/bklimit"
	"github.com/Amphoze/supapace/internal/jobio"
	"github.com/Amphoze/supapace/internal/walname"
)

// dropBudget is how long a spool drop lists and removes before it stops and
// reports: well under the job's deadline, at which the job is killed and
// what it removed would be in no result (a spool of millions of entries is
// the cluster's to make). The rest goes with the next drop.
var dropBudget = 60 * time.Second

// DropSpool removes every regular file of the spool whose name is a WAL
// segment's — never a history file, never a backup label, never a link or a
// directory, whatever its name: each is unlinked by name through the
// spool's descriptor, nothing is opened or followed. It reports the lowest
// and highest segment names it removed and how many other entries it left.
// The archive binary's old temporaries are removed as the push job removes
// them and are not dropped data: they are in no count. Failure code: spool.
func DropSpool(ctx context.Context, in jobio.Input, spool string) (jobio.DropResult, error) {
	res := jobio.DropResult{OK: true}
	ctx, cancel := context.WithTimeout(ctx, dropBudget)
	defer cancel()
	d, err := os.Open(spool)
	if err != nil {
		return res, fail(CodeSpool, "opening the spool: %v", err)
	}
	defer d.Close()
	dfd := int(d.Fd())
	tmps, now := 0, time.Now()
	for {
		ents, err := d.ReadDir(1024)
		for _, e := range ents {
			name := e.Name()
			if k, _, ok := walname.Spool(name); ok && k == walname.Segment && e.Type().IsRegular() {
				if err := syscall.Unlinkat(dfd, name); err != nil {
					if err != syscall.ENOENT { // not removable: left, not dropped
						res.OtherEntries++
					}
					continue
				}
				if res.First == "" || name < res.First {
					res.First = name
				}
				res.Last = max(res.Last, name)
				res.Removed++
				continue
			}
			if strings.HasPrefix(name, ".tmp-") && tmps < tmpMaxPerPass {
				if fi, err := e.Info(); err == nil && now.Sub(fi.ModTime()) > bklimit.SpoolTmpAge &&
					syscall.Unlinkat(dfd, name) == nil {
					tmps++
					continue
				}
			}
			res.OtherEntries++
		}
		if err == io.EOF {
			return res, nil
		}
		// What was removed is reported whatever ends the run, so that its gap is
		// recorded: a listing that fails or a stop after some removals is a
		// result, not a failure.
		if err != nil && res.Removed == 0 {
			return res, fail(CodeSpool, "listing the spool: %v", err)
		}
		if err != nil || ctx.Err() != nil {
			return res, nil
		}
	}
}
