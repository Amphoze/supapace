package agent

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/pgsock"
	"github.com/Amphoze/supapace/internal/poolcfg"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgproto3"
)

// fakeRegistry is a server on a Unix socket that speaks enough of the wire
// protocol for the registry read: it records the start-up parameters and
// every statement, and answers the read with rows.
type fakeRegistry struct {
	dir string

	mu      sync.Mutex
	startup []map[string]string
	stmts   []string
	rows    [][][]byte        // the read's rows, one value per column (nil: NULL)
	refuse  map[string]string // statement prefix → SQLSTATE answered in its place
	stall   bool              // the read is never answered
	colName string            // the name the third column is described with ("": its own)
	failAt  int               // above zero: an error in place of the row of that number
	cutAt   int               // above zero: the connection ends in place of the row of that number
	ended   int               // sessions that have ended
}

func newFakeRegistry(t *testing.T) *fakeRegistry {
	t.Helper()
	// A short path: a socket address holds about a hundred bytes.
	dir, err := os.MkdirTemp("", "reg")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, ".s.PGSQL.5432"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	f := &fakeRegistry{dir: dir, refuse: map[string]string{}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return f
}

func (f *fakeRegistry) serve(c net.Conn) {
	defer func() {
		c.Close()
		f.mu.Lock()
		f.ended++
		f.mu.Unlock()
	}()
	b := pgproto3.NewBackend(c, c)
	m, err := b.ReceiveStartupMessage()
	if err != nil {
		return
	}
	sm, ok := m.(*pgproto3.StartupMessage)
	if !ok {
		return
	}
	f.mu.Lock()
	f.startup = append(f.startup, sm.Parameters)
	f.mu.Unlock()
	b.Send(&pgproto3.AuthenticationOk{})
	b.Send(&pgproto3.ParameterStatus{Name: "client_encoding", Value: "UTF8"})
	b.Send(&pgproto3.ParameterStatus{Name: "standard_conforming_strings", Value: "on"})
	b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if b.Flush() != nil {
		return
	}
	for {
		m, err := b.Receive()
		if err != nil {
			return
		}
		q, ok := m.(*pgproto3.Query)
		if !ok {
			return // Terminate, or anything that is not the simple protocol
		}
		f.mu.Lock()
		f.stmts = append(f.stmts, q.String)
		rows, stall, colName, failAt, cutAt := f.rows, f.stall, f.colName, f.failAt, f.cutAt
		code := ""
		for p, c := range f.refuse {
			if strings.HasPrefix(q.String, p) {
				code = c
			}
		}
		f.mu.Unlock()
		switch {
		case code != "":
			b.Send(&pgproto3.ErrorResponse{Severity: "ERROR", Code: code, Message: "refused\nforged line"})
		case strings.HasPrefix(q.String, "select"):
			if stall {
				b.Receive() // until the client gives up and closes
				return
			}
			fields := registryFields()
			if colName != "" {
				fields[2].Name = []byte(colName)
			}
			b.Send(&pgproto3.RowDescription{Fields: fields})
			failed := false
			for i, r := range rows {
				if i+1 == cutAt {
					b.Flush()
					return
				}
				if i+1 == failAt {
					b.Send(&pgproto3.ErrorResponse{Severity: "ERROR", Code: "57014", Message: "canceled\nforged line"})
					failed = true
					break
				}
				b.Send(&pgproto3.DataRow{Values: r})
			}
			if failed {
				break
			}
			b.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT " + strconv.Itoa(len(rows)))})
		default:
			b.Send(&pgproto3.CommandComplete{CommandTag: []byte("SET")})
		}
		b.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
		if b.Flush() != nil {
			return
		}
	}
}

// registryFields are the ten columns as the pinned registry types them
// (text format): varchar, integer, varchar[] and boolean.
func registryFields() []pgproto3.FieldDescription {
	var out []pgproto3.FieldDescription
	for _, c := range []struct {
		name string
		oid  uint32
	}{{"external_id", 1043}, {"db_host", 1043}, {"db_port", 23}, {"auth_query", 1043}, {"sni_hostname", 1043},
		{"default_pool_size", 23}, {"default_max_clients", 23}, {"allow_list", 1015}, {"require_user", 16}, {"enforce_ssl", 16}} {
		out = append(out, pgproto3.FieldDescription{Name: []byte(c.name), DataTypeOID: c.oid, DataTypeSize: -1, TypeModifier: -1})
	}
	return out
}

func registryRow(ref string) [][]byte {
	return [][]byte{[]byte(ref), []byte("10.212.0.6"), []byte("24101"), []byte(poolcfg.AuthQuery), nil, []byte("5"), []byte("100"),
		[]byte("{0.0.0.0/0,203.0.113.0/24}"), []byte("f"), []byte("t")}
}

func (f *fakeRegistry) set(fn func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn()
}

func (f *fakeRegistry) statements() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.stmts)
}

// TestReadRegistry_SessionShapeAndRows: the registry read is one session of
// the registry role to the registry database with the platform's start-up
// list (the search path among them); it sends its one statement and nothing
// else; a row comes back member for member, a NULL query or name as the
// empty string.
func TestReadRegistry_SessionShapeAndRows(t *testing.T) {
	f := newFakeRegistry(t)
	f.rows = [][][]byte{registryRow(strings.Repeat("a", 20))}
	nulls := registryRow(strings.Repeat("b", 20))
	nulls[3] = nil
	f.rows = append(f.rows, nulls)
	rows, err := readRegistry(context.Background(), f.dir)
	if err != nil {
		t.Fatal(err)
	}
	want := PoolerTenantRow{Ref: strings.Repeat("a", 20), DBHost: "10.212.0.6", AuthQuery: poolcfg.AuthQuery, DBPort: 24101,
		PoolSize: 5, MaxClients: 100, AllowList: []string{"0.0.0.0/0", "203.0.113.0/24"}, EnforceSSL: true}
	if len(rows) != 2 || !rows[0].Equal(want) || rows[1].AuthQuery != "" || rows[1].SNI != "" {
		t.Fatalf("rows %+v", rows)
	}
	f.mu.Lock()
	p := f.startup[0]
	f.mu.Unlock()
	if p["database"] != poolcfg.RegistryDB {
		t.Fatalf("the session is to %q", p["database"])
	}
	if got := f.statements(); p["user"] != poolcfg.RegistryRole || !slices.Equal(got, []string{registryStmt}) {
		t.Fatalf("login %q, statements %q", p["user"], got)
	}
	for k, v := range pgsock.StartupParams(false) {
		if p[k] != v {
			t.Fatalf("start-up parameter %s is %q, want %q", k, p[k], v)
		}
	}
}

// TestReadRegistry_MoreRowsThanTheBoundIsAnError: 4,096 rows are returned;
// one more is an error and no row, never a cut list.
func TestReadRegistry_MoreRowsThanTheBoundIsAnError(t *testing.T) {
	f := newFakeRegistry(t)
	var all [][][]byte
	for i := range registryMaxRows {
		all = append(all, registryRow("r"+strconv.Itoa(1000000000000000000+i)))
	}
	f.set(func() { f.rows = all })
	rows, err := readRegistry(context.Background(), f.dir)
	if err != nil || len(rows) != registryMaxRows {
		t.Fatalf("control, %d rows: %d returned, %v", registryMaxRows, len(rows), err)
	}
	f.set(func() { f.rows = append(all, registryRow(strings.Repeat("z", 20))) })
	rows, err = readRegistry(context.Background(), f.dir)
	if err == nil || rows != nil || !strings.Contains(err.Error(), strconv.Itoa(registryMaxRows)) {
		t.Fatalf("%d rows: %d returned, %v", registryMaxRows+1, len(rows), err)
	}
}

// TestReadRegistry_RefusalsAndBadRowsAreCleanErrors: a refused read, a value
// that is not of its column's type and a NULL where none may be are errors
// without a row, their text on one line; a read that is never answered ends
// with the caller's context.
func TestReadRegistry_RefusalsAndBadRowsAreCleanErrors(t *testing.T) {
	f := newFakeRegistry(t)
	ctx := context.Background()
	rows, err := readRegistry(ctx, f.dir)
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	f.set(func() { f.refuse["select"] = "42P01" })
	if rows, err = readRegistry(ctx, f.dir); err == nil || rows != nil || strings.Contains(err.Error(), "\n") {
		t.Fatalf("refused read: %v %v", rows, err)
	}
	f.set(func() { delete(f.refuse, "select") })
	for name, change := range map[string]func(r [][]byte){
		"port":      func(r [][]byte) { r[2] = []byte("5432\nx") },
		"null ref":  func(r [][]byte) { r[0] = nil },
		"null list": func(r [][]byte) { r[7] = []byte("{NULL}") },
		"flag":      func(r [][]byte) { r[9] = []byte("maybe") },
	} {
		bad := registryRow(strings.Repeat("a", 20))
		change(bad)
		f.set(func() { f.rows = [][][]byte{registryRow(strings.Repeat("c", 20)), bad} })
		if rows, err = readRegistry(ctx, f.dir); err == nil || rows != nil || strings.Contains(err.Error(), "\n") {
			t.Fatalf("%s: %v %v", name, rows, err)
		}
	}
	f.set(func() { f.rows, f.stall = nil, true })
	short, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err = readRegistry(short, f.dir); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Fatalf("stalled read: %v after %v", err, time.Since(start))
	}
}

// TestReadRegistry_ACutOrFailedReadIsNeverAShortList: an error after some
// rows, and a connection that ends after some rows, are errors without a
// row; a column described under a name with a line break does not put the
// break into the error; with a connection setting in the environment the
// read does not start.
func TestReadRegistry_ACutOrFailedReadIsNeverAShortList(t *testing.T) {
	f := newFakeRegistry(t)
	ctx := context.Background()
	three := [][][]byte{registryRow(strings.Repeat("a", 20)), registryRow(strings.Repeat("b", 20)), registryRow(strings.Repeat("c", 20))}
	f.set(func() { f.rows = three })
	if rows, err := readRegistry(ctx, f.dir); err != nil || len(rows) != 3 {
		t.Fatalf("control: %v %v", rows, err)
	}
	f.set(func() { f.failAt = 3 })
	rows, err := readRegistry(ctx, f.dir)
	var se *pgsock.ServerError
	if err == nil || rows != nil || !errors.As(err, &se) || se.Code != "57014" || strings.Contains(err.Error(), "\n") {
		t.Fatalf("an error in place of the third row: %v %v", rows, err)
	}
	f.set(func() { f.failAt, f.cutAt = 0, 3 })
	if rows, err = readRegistry(ctx, f.dir); err == nil || rows != nil {
		t.Fatalf("a connection cut in place of the third row: %v %v", rows, err)
	}
	bad := registryRow(strings.Repeat("d", 20))
	bad[2] = []byte("not a number")
	f.set(func() { f.cutAt, f.colName, f.rows = 0, "db_port\nforged line", [][][]byte{bad} })
	if rows, err = readRegistry(ctx, f.dir); err == nil || rows != nil || strings.Contains(err.Error(), "\n") {
		t.Fatalf("a column name with a line break: %v %q", rows, err)
	}
	f.set(func() { f.colName, f.rows, f.startup = "", three, nil })
	t.Setenv("PGOPTIONS", "-c role=postgres")
	if rows, err = readRegistry(ctx, f.dir); !errors.Is(err, pgsock.ErrEnvironment) || rows != nil {
		t.Fatalf("with a connection setting in the environment: %v %v", rows, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.startup) != 0 {
		t.Fatal("the read connected with a connection setting in the environment")
	}
}

// TestSessions_EverySessionIsClosed: each of the five calls ends its session,
// after a success and after an error alike.
func TestSessions_EverySessionIsClosed(t *testing.T) {
	a, fh, s, _, _ := sessSetup(t, nil)
	f := newFakeRegistry(t)
	opened := 0
	t.Cleanup(swap(&pgDial, func(ctx context.Context, tg pgsock.Target) (*pgx.Conn, error) {
		cfg, err := pgx.ParseConfig("")
		if err != nil {
			return nil, err
		}
		cfg.Host, cfg.Port, cfg.Database, cfg.User = f.dir, 5432, "postgres", tg.User
		cfg.TLSConfig, cfg.Fallbacks = nil, nil
		opened++
		return pgx.ConnectConfig(ctx, cfg)
	}))
	ended := func() int {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.ended
	}
	wait := func(what string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); ended() != opened; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: %d sessions opened, %d ended", what, opened, ended())
			}
		}
	}
	for _, c := range sessionCalls(a, s) {
		if err := c.call(context.Background()); err != nil {
			t.Fatalf("%s: %v", c.stmt, err)
		}
		wait(c.stmt)
	}
	for _, c := range sessionCalls(a, s) {
		sessFakes(t, fh, map[string]error{c.stmt: errors.New("statement failed")})
		if err := c.call(context.Background()); err == nil {
			t.Fatalf("%s: no error", c.stmt)
		}
		wait(c.stmt + " failing")
	}
	if opened != 10 {
		t.Fatalf("%d sessions for ten calls", opened)
	}
}

// TestReadRegistry_AnOversizeRowIsRefused: the registry's rows are small (a
// name, an address, a query and at most 32 short list entries); a row of
// megabytes is refused, not taken into memory 4,096 times.
func TestReadRegistry_AnOversizeRowIsRefused(t *testing.T) {
	f := newFakeRegistry(t)
	big := registryRow(strings.Repeat("a", 20))
	big[3] = []byte(strings.Repeat("q", 2<<20))
	f.set(func() { f.rows = [][][]byte{registryRow(strings.Repeat("b", 20)), big} })
	rows, err := readRegistry(context.Background(), f.dir)
	if err == nil || rows != nil {
		t.Fatalf("a row of 2 MiB was read: %d rows, %v", len(rows), err)
	}
	if len(err.Error()) > 1024 {
		t.Fatalf("the error is %d bytes long", len(err.Error()))
	}
}
