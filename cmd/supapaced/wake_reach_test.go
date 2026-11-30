//go:build reach

package main

// The wake socket against the node's own Docker, as root: a container of
// the gateway's image, at the gateway's uid, reaches the socket through a
// read-only bind of its directory — and at another uid it is answered
// nothing.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Amphoze/supapace/internal/agent"
	"github.com/Amphoze/supapace/internal/testdocker"
	"github.com/Amphoze/supapace/internal/wakesock"
)

const wakeClientEnv = "SP_WAKE_CLIENT"

// TestWakeSocket_Client is the client run inside the container: one wake
// of the ref in the environment; exit 0 when answered woken.
func TestWakeSocket_Client(t *testing.T) {
	ref := os.Getenv(wakeClientEnv)
	if ref == "" {
		t.Skip("the in-container client of TestWakeSocket_ConnectsOnReadOnlyMount")
	}
	if err := wakesock.NewClient("/run/wake/"+wakesock.SocketName).Wake(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
}

type countingHandler struct{ wakes atomic.Int32 }

func (h *countingHandler) Wake(context.Context, string) error { h.wakes.Add(1); return nil }
func (h *countingHandler) Idle(context.Context, []string)     {}

func TestWakeSocket_ConnectsOnReadOnlyMount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Fatal("needs root: the socket's owner is set only by root")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("/var/lib", "sp-test-wake-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h := &countingHandler{}
	done := make(chan error, 1)
	sock := filepath.Join(dir, wakesock.SocketName)
	go func() { done <- wakesock.Serve(ctx, sock, agent.GatewayUID, h) }()
	t.Cleanup(func() { cancel(); <-done })
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if fi, err := os.Lstat(sock); err == nil && fi.Mode().Perm() == 0o660 {
			st := fi.Sys().(*syscall.Stat_t)
			if st.Uid != 0 || st.Gid != agent.GatewayUID {
				t.Fatalf("socket %d:%d, want 0:%d", st.Uid, st.Gid, agent.GatewayUID)
			}
			break
		}
		if time.Now().After(end) {
			t.Fatal("no socket within 5 s")
		}
	}
	image := strings.TrimSpace(dockerOut(t, "container", "inspect", "-f", "{{.Config.Image}}", gatewayContainer))
	client := func(user string) (string, error) {
		args := append([]string{"run", "--rm", "--name", "sp-test-wake-client"}, testdocker.Labels(t)...)
		args = append(args, "--network", "none", "--read-only", "--cap-drop", "ALL",
			"--user", user, "-e", wakeClientEnv+"=aaaaaaaaaaaaaaaaaaaa",
			"-v", dir+":/run/wake:ro", "-v", self+":/wake.test:ro", "--entrypoint", "/wake.test",
			image, "-test.run", "^TestWakeSocket_Client$", "-test.v")
		out, err := exec.Command("docker", args...).CombinedOutput()
		return string(out), err
	}
	// Control first: the gateway's uid is answered.
	if out, err := client(fmt.Sprintf("%d:%d", agent.GatewayUID, agent.GatewayUID)); err != nil || h.wakes.Load() != 1 {
		t.Fatalf("the gateway's uid through a read-only mount: %v, %d wakes:\n%s", err, h.wakes.Load(), out)
	}
	// Another uid in the socket's group: past the file's mode, closed unanswered.
	out, err := client(fmt.Sprintf("%d:%d", agent.GatewayUID+1, agent.GatewayUID))
	var ee *exec.ExitError
	if !errors.As(err, &ee) || h.wakes.Load() != 1 || !strings.Contains(out, "no answer") {
		t.Fatalf("another uid: %v, %d wakes:\n%s", err, h.wakes.Load(), out)
	}
}

func dockerOut(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %q: %v: %s", args, err, out)
	}
	return string(out)
}
