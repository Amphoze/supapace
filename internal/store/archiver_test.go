package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Amphoze/supapace/internal/nodecfg"
)

// archivingDB starts a throw-away server that archives with a command which
// fails until ok() is called, and returns a store on it. The container stops
// itself after ten minutes whatever happens to the test.
func archivingDB(t *testing.T) (s *Store, ok func()) {
	t.Helper()
	if noDocker != "" {
		t.Skip(noDocker)
	}
	im, err := nodecfg.LockedImages()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "sp-store-arch-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o777); err != nil { // the server (uid 70) creates its socket here
		t.Fatal(err)
	}
	b := make([]byte, 6)
	rand.Read(b)
	name := "sp-test-store-arch-" + hex.EncodeToString(b)
	t.Cleanup(func() { exec.Command("docker", "rm", "-f", "-v", name).Run() })
	out, err := exec.Command("docker", "run", "-d", "--rm", "--name", name, "--label", "supapace.test=1",
		"--network", "none", "--user", "70:70", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only",
		"--tmpfs", "/tmp", "--tmpfs", "/var/lib/postgresql/data:uid=70,gid=70,mode=0700", "-v", dir+":/var/run/postgresql",
		"-e", "POSTGRES_USER=supapaced", "-e", "POSTGRES_DB=supapaced", "-e", "POSTGRES_PASSWORD="+hex.EncodeToString(b),
		"--entrypoint", "timeout", im.ControlPlane, "-s", "INT", "600",
		"docker-entrypoint.sh", "postgres", "-c", "listen_addresses=", "-c", "fsync=off",
		"-c", "archive_mode=on", "-c", "archive_command=test -e /tmp/archive-ok").CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v: %s", err, bytes.TrimSpace(out))
	}
	for end := time.Now().Add(90 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		// The entrypoint's temporary server listens on the socket too: wait for the real one.
		logs, _ := exec.Command("docker", "logs", name).CombinedOutput()
		if bytes.Contains(logs, []byte("PostgreSQL init process complete")) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			s, err = Open(ctx, dir)
			cancel()
			if err == nil {
				break
			}
		}
		if time.Now().After(end) {
			t.Fatalf("archiving test database not ready: %v", err)
		}
	}
	t.Cleanup(s.Close)
	return s, func() {
		if out, err := exec.Command("docker", "exec", name, "touch", "/tmp/archive-ok").CombinedOutput(); err != nil {
			t.Fatalf("docker exec: %v: %s", err, out)
		}
	}
}

// switchWAL completes a segment, which wakes the archiver.
func switchWAL(t *testing.T, s *Store, n int) {
	t.Helper()
	if _, err := s.pool.Exec(context.Background(), "select pg_logical_emit_message(true, 'test', $1), pg_switch_wal()", hex.EncodeToString([]byte{byte(n)})); err != nil {
		t.Fatal(err)
	}
}

func TestArchiveFailing_ANewerFailureIsFailing_ASuccessAfterItIsNot(t *testing.T) {
	ctx := context.Background()
	// Control: a server that has never archived and never failed is not failing.
	if f, err := newStore(t, testConfig()).ArchiveFailing(ctx); f || err != nil {
		t.Fatalf("a server without archiving: failing %v, %v", f, err)
	}
	s, ok := archivingDB(t)
	read := func(want bool) {
		t.Helper()
		for i, end := 0, time.Now().Add(120*time.Second); ; i++ {
			switchWAL(t, s, i)
			f, err := s.ArchiveFailing(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if f == want {
				return
			}
			if time.Now().After(end) {
				t.Fatalf("failing stayed %v", f)
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	read(true) // the command fails: a failure and no success
	ok()
	read(false) // the same segments archived: the success is the newer
}

func TestArchiveFailing_BoundedAndAnErrorIsNeverFailing(t *testing.T) {
	if archiveFailingMax != 5*time.Second {
		t.Fatalf("the bound is %v, want 5s", archiveFailingMax)
	}
	s := newStore(t, testConfig())
	// Every connection of the pool is held: the read cannot start.
	var held []*pgxpool.Conn
	defer func() {
		for _, c := range held {
			c.Release()
		}
	}()
	for range maxConns {
		c, err := s.pool.Acquire(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	// The caller's own bound is far later: the method's must end the read.
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	start := time.Now()
	f, err := s.ArchiveFailing(ctx)
	if err == nil || f {
		t.Fatalf("with no connection: failing %v, err %v; want not failing and an error", f, err)
	}
	if d := time.Since(start); d < 4*time.Second || d > 30*time.Second {
		t.Fatalf("returned after %v, want the 5 s bound", d)
	}
}
