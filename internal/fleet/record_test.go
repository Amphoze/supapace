package fleet

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Amphoze/supapace/internal/jobio"
)

func recordTestRows(n int) []jobio.PlanRow {
	rows := make([]jobio.PlanRow, n)
	for i := range rows {
		rows[i] = jobio.PlanRow{Key: fmt.Sprintf("archive/p/%08d", i), VersionID: "v1",
			SHA256: strings.Repeat("ab", 32), Size: int64(i)}
	}
	rows[0].VersionID, rows[0].SHA256 = "", "" // an unversioned location's row
	return rows
}

func recordWrite(t testing.TB, rows []jobio.PlanRow) ([]byte, Hash) {
	t.Helper()
	var b bytes.Buffer
	w := NewRecordWriter(&b)
	for _, r := range rows {
		if err := w.Add(r); err != nil {
			t.Fatal(err)
		}
	}
	h, n := w.Sum()
	if n != len(rows) {
		t.Fatalf("Sum rows = %d, want %d", n, len(rows))
	}
	return b.Bytes(), h
}

func recordRead(b []byte, want Hash) ([]jobio.PlanRow, int, error) {
	var got []jobio.PlanRow
	n, err := ReadRecord(bytes.NewReader(b), want, func(r jobio.PlanRow) error { got = append(got, r); return nil })
	return got, n, err
}

func TestRecord_RoundTrip(t *testing.T) {
	rows := recordTestRows(5)
	b, h := recordWrite(t, rows)
	if h != Hash(sha256.Sum256(b)) {
		t.Fatal("the hash is not of the bytes written")
	}
	// The record is exactly the lines of a fetch plan.
	var plan bytes.Buffer
	if err := jobio.WritePlan(&plan, rows); err != nil || !bytes.Equal(plan.Bytes(), b) {
		t.Fatalf("not a plan: %v", err)
	}
	got, n, err := recordRead(b, h)
	if err != nil || n != len(rows) || fmt.Sprint(got) != fmt.Sprint(rows) {
		t.Fatalf("ReadRecord = %v, %d, %v", got, n, err)
	}
	// An empty record sums to the hash of nothing.
	eb, eh := recordWrite(t, nil)
	if _, n, err := recordRead(eb, eh); err != nil || n != 0 || eh != Hash(sha256.Sum256(nil)) {
		t.Fatalf("empty: %d, %v", n, err)
	}
}

func TestRecord_Refusals(t *testing.T) {
	rows := recordTestRows(3)
	b, h := recordWrite(t, rows)
	if _, _, err := recordRead(b, h); err != nil {
		t.Fatalf("control: %v", err)
	}

	// Out of key order: the writer refuses the row, the reader the record,
	// even under its own hash; fn sees none of it.
	w := NewRecordWriter(&bytes.Buffer{})
	w.Add(rows[1])
	if err := w.Add(rows[0]); !errors.Is(err, ErrRecordOrder) {
		t.Errorf("writer, out of order: %v", err)
	}
	if err := w.Add(rows[2]); !errors.Is(err, ErrRecordOrder) {
		t.Errorf("writer, after its error: %v", err)
	}
	w = NewRecordWriter(&bytes.Buffer{})
	w.Add(rows[1])
	if err := w.Add(rows[1]); !errors.Is(err, ErrRecordOrder) {
		t.Errorf("writer, a key twice: %v", err)
	}
	var swapped bytes.Buffer
	jobio.WritePlan(&swapped, []jobio.PlanRow{rows[0], rows[2], rows[1]})
	if got, _, err := recordRead(swapped.Bytes(), sha256.Sum256(swapped.Bytes())); !errors.Is(err, ErrRecordOrder) || got != nil {
		t.Errorf("reader, out of order: %v, %v", got, err)
	}

	// The hash is not want: refused before fn sees a row.
	other := h
	other[0] ^= 1
	if got, _, err := recordRead(b, other); !errors.Is(err, ErrRecordHash) || got != nil {
		t.Errorf("another hash: %v, %v", got, err)
	}
	changed := bytes.Replace(b, []byte("\t1\n"), []byte("\t7\n"), 1)
	if got, _, err := recordRead(changed, h); !errors.Is(err, ErrRecordHash) || got != nil {
		t.Errorf("a byte changed: %v, %v", got, err)
	}

	// A malformed line under its own hash.
	bad := append(bytes.Clone(b), "x\n"...)
	if got, _, err := recordRead(bad, sha256.Sum256(bad)); err == nil || got != nil {
		t.Errorf("malformed: %v, %v", got, err)
	}

	// A row not in its one encoding (a size with a leading zero), under its
	// own hash; the control, the same row written by the writer, reads.
	odd := []byte("k\t-\t-\t07\n")
	if got, _, err := recordRead(odd, sha256.Sum256(odd)); !errors.Is(err, ErrRecordEncoding) || got != nil {
		t.Errorf("not in its encoding: %v, %v", got, err)
	}
	even, eh := recordWrite(t, []jobio.PlanRow{{Key: "k", Size: 7}})
	if _, n, err := recordRead(even, eh); err != nil || n != 1 {
		t.Errorf("its encoding: %d, %v", n, err)
	}

	// Over MaxRecordRows: the row at the bound is taken, the next refused.
	many := recordTestRows(MaxRecordRows + 1)
	var big bytes.Buffer
	w = NewRecordWriter(&big)
	for i, r := range many {
		err := w.Add(r)
		if i < MaxRecordRows && err != nil {
			t.Fatalf("row %d: %v", i, err)
		}
		if i == MaxRecordRows && !errors.Is(err, ErrRecordTooLarge) {
			t.Errorf("writer, a row over the bound: %v", err)
		}
	}
	full, _ := w.Sum()
	if _, n, err := recordRead(big.Bytes(), full); err != nil || n != MaxRecordRows {
		t.Errorf("at the bound: %d, %v", n, err)
	}
	jobio.WritePlan(&big, many[MaxRecordRows:])
	if _, _, err := recordRead(big.Bytes(), sha256.Sum256(big.Bytes())); !errors.Is(err, ErrRecordTooLarge) {
		t.Errorf("reader, a row over the bound: %v", err)
	}

	// Over MaxRecord bytes: refused before it is hashed.
	huge := make([]byte, MaxRecord+1)
	if _, _, err := recordRead(huge, sha256.Sum256(huge)); !errors.Is(err, ErrRecordTooLarge) {
		t.Errorf("over the byte bound: %v", err)
	}

	// fn's error ends the read with the rows it took.
	stop := errors.New("stop")
	n, err := ReadRecord(bytes.NewReader(b), h, func(r jobio.PlanRow) error {
		if r.Key == rows[1].Key {
			return stop
		}
		return nil
	})
	if !errors.Is(err, stop) || n != 1 {
		t.Errorf("fn's error: %d, %v", n, err)
	}
}

func FuzzReadRecord(f *testing.F) {
	var seed bytes.Buffer
	jobio.WritePlan(&seed, recordTestRows(3))
	f.Add(seed.Bytes())
	f.Add([]byte("a\t-\t-\t0\nb\t-\t-\t1\n"))
	f.Add([]byte("b\t-\t-\t0\na\t-\t-\t1\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		var got []jobio.PlanRow
		_, err := ReadRecord(bytes.NewReader(b), sha256.Sum256(b), func(r jobio.PlanRow) error {
			got = append(got, r)
			return nil
		})
		if err != nil {
			return
		}
		// What is read, written again, is the same bytes and hash.
		var out bytes.Buffer
		w := NewRecordWriter(&out)
		for _, r := range got {
			if err := w.Add(r); err != nil {
				t.Fatalf("a row read is not written: %v", err)
			}
		}
		if h, _ := w.Sum(); h != Hash(sha256.Sum256(b)) || !bytes.Equal(out.Bytes(), b) {
			t.Fatalf("read and written differ: %q", b)
		}
	})
}

// A row the writer takes is one a reader takes: the longest line reads back,
// one byte more is refused when written, not found unreadable on another
// node.
func TestRecord_WrittenRowsRead(t *testing.T) {
	row := func(n int) jobio.PlanRow { // a line of n bytes: key, "\t-\t-\t0\n"
		return jobio.PlanRow{Key: strings.Repeat("k", n-len("\t-\t-\t0\n"))}
	}
	b, h := recordWrite(t, []jobio.PlanRow{row(recordLineMax)})
	if len(b) != recordLineMax {
		t.Fatalf("the line is %d bytes", len(b))
	}
	if _, n, err := recordRead(b, h); err != nil || n != 1 {
		t.Errorf("the longest line: %d, %v", n, err)
	}
	if err := NewRecordWriter(&bytes.Buffer{}).Add(row(recordLineMax + 1)); err == nil {
		// Without the writer's bound this record is written and no reader takes it.
		var plan bytes.Buffer
		jobio.WritePlan(&plan, []jobio.PlanRow{row(recordLineMax + 1)})
		_, _, rerr := recordRead(plan.Bytes(), sha256.Sum256(plan.Bytes()))
		t.Errorf("a line over the reader's bound was written; read back: %v", rerr)
	}
}
