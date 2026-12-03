package fleet

// A project's record: the rows of the set a move carries and every archive
// segment through the final one, as the lines of a fetch plan
// (jobio.WritePlan), one a key, in key order. Its hash is the SHA-256 of
// those bytes; the bundle's header and the release name it, so the record
// itself travels unsigned.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"

	"github.com/Amphoze/supapace/internal/jobio"
)

var (
	ErrRecordOrder    = errors.New("fleet: the record's rows are not in key order")
	ErrRecordTooLarge = errors.New("fleet: the record is larger than its bound")
	ErrRecordHash     = errors.New("fleet: the record is not the one its hash names")
	ErrRecordEncoding = errors.New("fleet: the record is not in its one encoding")
)

// recordLineMax is the longest line a plan's reader takes (jobio.ReadPlan): a
// row written longer would make a record no node can read.
const recordLineMax = 4096

// RecordWriter writes a record and sums it as it goes. Its first error is
// every later call's.
type RecordWriter struct {
	w     io.Writer
	h     hash.Hash
	line  bytes.Buffer
	bw    *bufio.Writer // over line: jobio.WritePlan writes through it, no buffer of its own
	last  string
	rows  int
	bytes int64
	err   error
}

func NewRecordWriter(w io.Writer) *RecordWriter {
	rw := &RecordWriter{w: w, h: sha256.New()}
	rw.bw = bufio.NewWriter(&rw.line)
	return rw
}

// Add writes one row; its key must sort after the previous row's.
func (rw *RecordWriter) Add(r jobio.PlanRow) error {
	if rw.err != nil {
		return rw.err
	}
	rw.line.Reset()
	b := &rw.line
	switch err := jobio.WritePlan(rw.bw, []jobio.PlanRow{r}); {
	case err != nil:
		rw.err = err
	case b.Len() > recordLineMax:
		rw.err = fmt.Errorf("fleet: the record's row %.64q is longer than a reader takes", r.Key)
	case rw.rows > 0 && r.Key <= rw.last:
		rw.err = fmt.Errorf("%w: %q after %q", ErrRecordOrder, r.Key, rw.last)
	case rw.rows >= MaxRecordRows || rw.bytes+int64(b.Len()) > MaxRecord:
		rw.err = ErrRecordTooLarge
	default:
		if _, err := rw.w.Write(b.Bytes()); err != nil {
			rw.err = err
			return err
		}
		rw.h.Write(b.Bytes())
		rw.last, rw.rows, rw.bytes = r.Key, rw.rows+1, rw.bytes+int64(b.Len())
	}
	return rw.err
}

// Sum answers the hash and the row count of what was written.
func (rw *RecordWriter) Sum() (Hash, int) {
	var h Hash
	rw.h.Sum(h[:0])
	return h, rw.rows
}

// ReadRecord reads a record, checks its bounds, its hash against want, its
// order and its encoding, and only then calls fn for each row: fn never sees
// a row of a record that is refused.
func ReadRecord(r io.Reader, want Hash, fn func(jobio.PlanRow) error) (rows int, err error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxRecord+1))
	if err != nil {
		return 0, err
	}
	if len(b) > MaxRecord {
		return 0, ErrRecordTooLarge
	}
	if Hash(sha256.Sum256(b)) != want {
		return 0, ErrRecordHash
	}
	// Each row is written again: the writer's order and bounds, and the
	// bytes must be the ones it writes (one encoding a record). Only then a
	// second pass hands the rows on; no row is kept between the two.
	again := NewRecordWriter(io.Discard)
	if err := jobio.ReadPlan(bytes.NewReader(b), again.Add); err != nil {
		return 0, err
	}
	if h, _ := again.Sum(); h != want {
		return 0, ErrRecordEncoding
	}
	err = jobio.ReadPlan(bytes.NewReader(b), func(p jobio.PlanRow) error {
		if err := fn(p); err != nil {
			return err
		}
		rows++
		return nil
	})
	if err != nil {
		return rows, err
	}
	return rows, nil
}
