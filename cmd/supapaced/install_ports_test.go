package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// standIn writes an executable stand-in into the first PATH directory of env.
func standIn(t *testing.T, env []string, name, body string) {
	t.Helper()
	dir := ""
	for _, e := range env { // the last PATH wins, as in exec
		if p, ok := strings.CutPrefix(e, "PATH="); ok {
			dir, _, _ = strings.Cut(p, ":")
		}
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// The gateway publishes host ports 443 and 80: the install refuses, before it
// writes anything, when another process listens on either; a free pair
// proceeds; a rerun where the node's own gateway holds them proceeds.
func TestInstallNode_GatewayPorts(t *testing.T) {
	script := installScript(t)
	// ss answers for the port in its filter; $LISTEN names "port:process".
	ss := `case $* in *"sport = :$LISTEN_PORT"*) echo "LISTEN 0 511 0.0.0.0:$LISTEN_PORT 0.0.0.0:* users:((\"nginx\",pid=7,fd=6))" ;; esac
`
	t.Run("free", func(t *testing.T) {
		_, _, env := installEnv(t, goodMount)
		standIn(t, env, "ss", ss)
		env = append(env, "LISTEN_PORT=9")
		if code, out := runInstall(t, script, env); code != 0 {
			t.Fatalf("exit %d: %s", code, out)
		}
	})
	t.Run("taken", func(t *testing.T) {
		root, calls, env := installEnv(t, goodMount)
		standIn(t, env, "ss", ss)
		env = append(env, "LISTEN_PORT=443")
		code, out := runInstall(t, script, env)
		if code == 0 || !strings.Contains(out, "port 443") || !strings.Contains(out, "nginx") {
			t.Fatalf("exit %d: %s", code, out)
		}
		if _, err := os.Stat(filepath.Join(root, "etc/sysctl.d/90-supapace.conf")); err == nil {
			t.Error("a file was written before the refusal")
		}
		if b, _ := os.ReadFile(calls); len(b) != 0 {
			t.Errorf("commands ran before the refusal:\n%s", b)
		}
	})
	// ss's filter is exact: listeners on 4430, 8080 and 8443 are not refused.
	// The stand-in keeps its filter's semantics: without one it lists them all.
	t.Run("near ports", func(t *testing.T) {
		_, _, env := installEnv(t, goodMount)
		standIn(t, env, "ss", `for p in $LISTEN; do
	case $* in *"sport = :"*) case $* in *"sport = :$p") ;; *) continue ;; esac ;; esac
	echo "LISTEN 0 511 0.0.0.0:$p 0.0.0.0:* users:((\"nginx\",pid=7,fd=6))"
done
`)
		env = append(env, "LISTEN=4430 8080 8443")
		if code, out := runInstall(t, script, env); code != 0 {
			t.Fatalf("exit %d: %s", code, out)
		}
	})
	t.Run("own gateway", func(t *testing.T) {
		_, _, env := installEnv(t, goodMount)
		standIn(t, env, "ss", ss)
		standIn(t, env, "docker", `[ "$1 $2 $3" = "container inspect sp-gateway" ]`+"\n")
		env = append(env, "LISTEN_PORT=443")
		if code, out := runInstall(t, script, env); code != 0 {
			t.Fatalf("exit %d: %s", code, out)
		}
	})
}
