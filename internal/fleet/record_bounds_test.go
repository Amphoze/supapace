package fleet

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/jobio"
)

// recordReadNone reads b under its own hash (or want) and fails if fn saw a row.
func recordReadNone(t *testing.T, name string, b []byte, want *Hash) error {
	t.Helper()
	h := Hash(sha256.Sum256(b))
	if want != nil {
		h = *want
	}
	seen := 0
	n, err := ReadRecord(bytes.NewReader(b), h, func(jobio.PlanRow) error { seen++; return nil })
	if err == nil {
		t.Errorf("%s: read (%d rows)", name, n)
	}
	if seen != 0 || n != 0 {
		t.Errorf("%s: fn saw %d rows of a refused record (n=%d)", name, seen, n)
	}
	return err
}

func TestRecord_EveryFlipAndTruncationRefused(t *testing.T) {
	b, h := recordWrite(t, recordTestRows(4))
	byteMutants(b, func(desc string, m []byte) {
		if bytes.Equal(m, b) {
			return
		}
		recordReadNone(t, desc, m, &h)
	})
}

func TestRecord_NonCanonicalUnderOwnHash(t *testing.T) {
	sha := strings.Repeat("ab", 32)
	for name, s := range map[string]string{
		"out of order":       "b\t-\t-\t0\na\t-\t-\t0\n",
		"duplicate":          "a\t-\t-\t0\na\t-\t-\t0\n",
		"duplicate, differs": "a\tv1\t-\t0\na\tv2\t-\t0\n",
		"leading zero size":  "a\t-\t-\t00\n",
		"upper sha":          "a\t-\t" + strings.ToUpper(sha) + "\t0\n",
		"no final newline":   "a\t-\t-\t0",
		"crlf":               "a\t-\t-\t0\r\n",
		"blank line":         "a\t-\t-\t0\n\n",
		"empty version":      "a\t\t-\t0\n",
		"five fields":        "a\t-\t-\t0\tx\n",
		"negative size":      "a\t-\t-\t-1\n",
		"plus size":          "a\t-\t-\t+1\n",
		"size over int64":    "a\t-\t-\t9999999999999999999\n",
		"valid then bad":     "a\t-\t-\t0\nb\t-\t-\t0\na\t-\t-\t0\n",
	} {
		recordReadNone(t, name, []byte(s), nil)
	}
	// Control: the canonical form of the same rows reads.
	ok := []byte("a\t-\t-\t0\nb\tv1\t" + sha + "\t7\n")
	if n, err := ReadRecord(bytes.NewReader(ok), sha256.Sum256(ok), func(jobio.PlanRow) error { return nil }); err != nil || n != 2 {
		t.Fatalf("control: %d, %v", n, err)
	}
	// Key order is byte order: "B" < "a".
	if _, err := ReadRecord(bytes.NewReader([]byte("B\t-\t-\t0\na\t-\t-\t0\n")),
		sha256.Sum256([]byte("B\t-\t-\t0\na\t-\t-\t0\n")), func(jobio.PlanRow) error { return nil }); err != nil {
		t.Errorf("byte order: %v", err)
	}
}

func TestRecord_HashOfAnotherRecord(t *testing.T) {
	bA, hA := recordWrite(t, recordTestRows(3))
	bB, hB := recordWrite(t, recordTestRows(4))
	recordReadNone(t, "B under A's hash", bB, &hA)
	recordReadNone(t, "A under B's hash", bA, &hB)
	recordReadNone(t, "A under zero hash", bA, &Hash{})
	// A prefix of A (whole rows) under A's hash.
	i := bytes.LastIndexByte(bA[:len(bA)-1], '\n') + 1
	if err := recordReadNone(t, "A's prefix", bA[:i], &hA); !errors.Is(err, ErrRecordHash) {
		t.Errorf("prefix: %v", err)
	}
}

type failingWriter struct {
	n   int
	err error
}

func (w *failingWriter) Write(p []byte) (int, error) {
	if w.n == 0 {
		return 0, w.err
	}
	w.n--
	return len(p), nil
}

func TestRecordWriter_Sticky(t *testing.T) {
	rows := recordTestRows(4)
	boom := errors.New("disk full")
	fw := &failingWriter{n: 1, err: boom}
	w := NewRecordWriter(fw)
	if err := w.Add(rows[0]); err != nil {
		t.Fatal(err)
	}
	h1, _ := w.Sum()
	if err := w.Add(rows[1]); !errors.Is(err, boom) {
		t.Fatalf("write error: %v", err)
	}
	fw.n = 100 // the writer recovers; the record writer must not.
	for _, r := range rows[2:] {
		if err := w.Add(r); !errors.Is(err, boom) {
			t.Errorf("after the error: %v", err)
		}
	}
	if h, n := w.Sum(); n != 1 || h != h1 {
		t.Errorf("Sum after the error counts the refused rows: %d", n)
	}
	// A malformed row is sticky too, and nothing after it is written.
	var buf bytes.Buffer
	w = NewRecordWriter(&buf)
	if err := w.Add(jobio.PlanRow{Key: "a\tb"}); err == nil {
		t.Fatal("a key with a tab was written")
	}
	if err := w.Add(rows[0]); err == nil || buf.Len() != 0 {
		t.Errorf("after a malformed row: %v, %d bytes", err, buf.Len())
	}
	// Refusals leave nothing in the output: an order refusal writes nothing.
	buf.Reset()
	w = NewRecordWriter(&buf)
	w.Add(rows[1])
	l := buf.Len()
	w.Add(rows[0])
	if buf.Len() != l {
		t.Error("a refused row was written")
	}
	// Sum is idempotent.
	a, _ := w.Sum()
	if b, _ := w.Sum(); a != b {
		t.Error("Sum changes")
	}
}

// Every row the writer accepts, the reader reads: a record the source writes
// must load on the target.
func TestRecord_WriterAcceptsOnlyWhatReaderReads(t *testing.T) {
	for _, n := range []int{1000, 1024, 4000, 4089, 4090, 5000} {
		row := jobio.PlanRow{Key: strings.Repeat("k", n)}
		var buf bytes.Buffer
		w := NewRecordWriter(&buf)
		if err := w.Add(row); err != nil {
			continue // refused by the writer: fine
		}
		h, _ := w.Sum()
		if _, err := ReadRecord(bytes.NewReader(buf.Bytes()), h, func(jobio.PlanRow) error { return nil }); err != nil {
			t.Errorf("key of %d bytes: the writer wrote it, the reader refuses: %v", n, err)
		}
	}
}

// The byte bound: a record of exactly MaxRecord bytes is written and read; one
// more byte is refused by both.
func TestRecord_ByteBound(t *testing.T) {
	if testing.Short() {
		t.Skip("writes ~96 MiB")
	}
	const L = 400 // bytes a line: key + "\t-\t-\t0\n"
	full := MaxRecord / L
	last := MaxRecord - full*L
	key := func(i, width int) string {
		s := fmt.Sprintf("k/%08d/", i)
		return s + strings.Repeat("x", width-len(s))
	}
	var buf bytes.Buffer
	buf.Grow(MaxRecord + L)
	w := NewRecordWriter(&buf)
	for i := 0; i < full; i++ {
		if err := w.Add(jobio.PlanRow{Key: key(i, L-7)}); err != nil {
			t.Fatalf("row %d: %v", i, err)
		}
	}
	lastRow := jobio.PlanRow{Key: key(99999999, last-7)}
	if err := w.Add(lastRow); err != nil {
		t.Fatalf("the row reaching the bound: %v", err)
	}
	if buf.Len() != MaxRecord {
		t.Fatalf("built %d bytes, want %d", buf.Len(), MaxRecord)
	}
	h, n := w.Sum()
	if err := w.Add(jobio.PlanRow{Key: "z"}); !errors.Is(err, ErrRecordTooLarge) {
		t.Errorf("writer, one line over: %v", err)
	}
	got, err := ReadRecord(bytes.NewReader(buf.Bytes()), h, func(jobio.PlanRow) error { return nil })
	if err != nil || got != n {
		t.Errorf("reader at the bound: %d, %v", got, err)
	}
	// One byte over: the last key one byte longer.
	b := buf.Bytes()
	cut := bytes.LastIndexByte(b[:len(b)-1], '\n') + 1
	over := append(bytes.Clone(b[:cut]), (key(99999999, last-6) + "\t-\t-\t0\n")...)
	if len(over) != MaxRecord+1 {
		t.Fatalf("over: %d", len(over))
	}
	oh := Hash(sha256.Sum256(over))
	if err := recordReadNone(t, "one byte over", over, &oh); !errors.Is(err, ErrRecordTooLarge) {
		t.Errorf("reader, one byte over: %v", err)
	}
	// One under: drop one byte from the last key.
	under := append(bytes.Clone(b[:cut]), (key(99999999, last-8) + "\t-\t-\t0\n")...)
	if _, err := ReadRecord(bytes.NewReader(under), sha256.Sum256(under), func(jobio.PlanRow) error { return nil }); err != nil {
		t.Errorf("one byte under: %v", err)
	}
}

func TestRecord_RowBoundCallbackSeesNone(t *testing.T) {
	if testing.Short() {
		t.Skip("writes MaxRecordRows rows")
	}
	var buf bytes.Buffer
	rows := recordTestRows(MaxRecordRows + 1)
	if err := jobio.WritePlan(&buf, rows); err != nil {
		t.Fatal(err)
	}
	recordReadNone(t, "rows over the bound", buf.Bytes(), nil)
}

type countingReader struct{ n, left int64 }

func (r *countingReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		return 0, io.EOF
	}
	k := min(int64(len(p)), r.left)
	clear(p[:k])
	r.left -= k
	r.n += k
	return int(k), nil
}

// An oversized record is not read past its bound.
func TestRecord_ReadsNoMoreThanBound(t *testing.T) {
	if testing.Short() {
		t.Skip("reads ~96 MiB")
	}
	r := &countingReader{left: MaxRecord + 1<<20}
	if _, err := ReadRecord(r, Hash{}, func(jobio.PlanRow) error { t.Error("fn called"); return nil }); !errors.Is(err, ErrRecordTooLarge) {
		t.Errorf("%v", err)
	}
	if r.n > MaxRecord+1 {
		t.Errorf("read %d bytes, the bound is %d", r.n, MaxRecord)
	}
}
