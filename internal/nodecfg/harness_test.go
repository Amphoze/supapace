package nodecfg

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// makeN is what make would run for target with vars, joined into one text.
func makeN(t *testing.T, target string, vars ...string) string {
	t.Helper()
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("no make")
	}
	cmd := exec.Command("make", append([]string{"-n", target, "NODE=sp-t", "IMAGE_CACHE=/nonexistent/cache"}, vars...)...)
	cmd.Dir = "../.."
	// The Makefile takes these from the environment too.
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); !slices.Contains([]string{"DASH", "POOLER", "LIMITS", "NODE_MEM", "OUT_SUBNET", "S3_SLOT", "SP_OFFSITE", "PULL_ONLY", "MAKEFLAGS", "MAKELEVEL"}, k) {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n %s %v: %v\n%s", target, vars, err, out)
	}
	return string(out)
}

// A public address inside any network of the node is refused, whichever
// network it is; the address beside each is accepted.
func TestValidate_PublicAddrInsideEachNodeNetwork(t *testing.T) {
	set := valid()
	set.EgressSubnet = "10.212.12.0/24"
	for name, c := range map[string]struct {
		cfg    Config
		inside string
	}{
		"project block":         {valid(), "10.213.255.254"},
		"platform subnet":       {valid(), "10.212.7.255"},
		"ingress subnet":        {valid(), "10.212.8.200"},
		"docker pool":           {valid(), "10.214.200.1"},
		"backup subnet":         {valid(), "10.212.9.77"},
		"default egress subnet": {valid(), "10.212.10.77"},
		"egress subnet as set":  {set, "10.212.12.77"},
	} {
		c.cfg.PublicAddrs = []string{c.inside}
		if err := c.cfg.Validate(); err == nil || !strings.Contains(err.Error(), "public_addrs: "+c.inside) {
			t.Errorf("%s: %s: %v, want it refused", name, c.inside, err)
		}
	}
	// Control on the same path: addresses beside the networks, and the
	// default egress subnet once another is set.
	set.PublicAddrs = []string{"10.212.10.77", "10.212.11.1", "10.215.0.1", "192.0.2.1"}
	if err := set.Validate(); err != nil {
		t.Errorf("control: %v", err)
	}
}

// The node sizes and what a pooler node is given, as make would run them.
func TestMakefile_PoolerNodeSizesLabAndRemoval(t *testing.T) {
	for _, c := range []struct {
		target string
		vars   []string
		mem    string
		pooler bool
	}{
		{"node-up", nil, "--memory 4g", false},
		{"node-up", []string{"DASH=1"}, "--memory 6g", false},
		{"node-up", []string{"POOLER=1"}, "--memory 6g", true},
		{"node-up", []string{"DASH=1", "POOLER=1"}, "--memory 8g", true},
		{"node-bare", []string{"POOLER=1"}, "--memory 6g", true},
		{"node-up", []string{"POOLER=1", "NODE_MEM=5"}, "--memory 5g", true},
	} {
		out := makeN(t, c.target, c.vars...)
		if !strings.Contains(out, c.mem+" ") {
			t.Errorf("%s %v: no %q", c.target, c.vars, c.mem)
		}
		for _, s := range []string{"-e POOLER=1 -e SP_POOLER_LABEL=db", "docker network create --label supapace.test=1 --internal",
			"sp-t-out", "--name sp-t-client --label supapace.test=1", "/var/lib/sp/outside"} {
			if strings.Contains(out, s) != c.pooler {
				t.Errorf("%s %v: %q present = %v, want %v", c.target, c.vars, s, !c.pooler, c.pooler)
			}
		}
	}
	// The default subnet is a /28 of the documentation range, the node at its
	// base + 8 and the client at base + 9; OUT_SUBNET replaces it.
	out := makeN(t, "node-up", "POOLER=1", "S3_SLOT=29")
	if !strings.Contains(out, "'198.51.100.240/28'") {
		t.Errorf("slot 29: not 198.51.100.240/28:\n%s", out)
	}
	out = makeN(t, "node-up", "POOLER=1", "OUT_SUBNET=203.0.113.32/28")
	for _, s := range []string{"--subnet '203.0.113.32/28'", "echo '203.0.113.32/28'"} {
		if !strings.Contains(out, s) {
			t.Errorf("OUT_SUBNET: no %q", s)
		}
	}
	// node-down removes the lab by its exact names, whatever the variables.
	for _, vars := range [][]string{nil, {"POOLER=1"}} {
		out := makeN(t, "node-down", vars...)
		for _, s := range []string{"docker network disconnect -f sp-t-out sp-t ", "docker rm -f -v sp-t-client ", "docker network rm sp-t-out "} {
			if !strings.Contains(out, s) {
				t.Errorf("node-down %v: no %q", vars, s)
			}
		}
		if strings.Contains(out, "--filter") || strings.Contains(out, "prune") {
			t.Errorf("node-down %v removes by a filter:\n%s", vars, out)
		}
	}
	// make reach asks the node for both facts; make images hands SP_POOLER on.
	for _, target := range []string{"reach", "reach-dash"} {
		out := makeN(t, target)
		for _, s := range []string{`grep -qs '"pooler_label"' /etc/supapace/node.json && echo --env SUPAPACE_POOLER=1`,
			"test -e /var/lib/sp/outside && echo --env SUPAPACE_OUTSIDE=1"} {
			if !strings.Contains(out, s) {
				t.Errorf("%s: no %q", target, s)
			}
		}
	}
	mk := readText(t, "../../Makefile")
	if !strings.Contains(mk, "ifneq ($(POOLER),)\nexport SP_POOLER := 1\nendif\n") {
		t.Error("the Makefile does not export SP_POOLER with POOLER=1")
	}
	if out := makeN(t, "images", "POOLER=1", "PULL_ONLY=1"); !strings.Contains(out, "deploy/pgcap/Dockerfile") || strings.Contains(out, "supapace-pgcap.tar") {
		t.Errorf("images POOLER=1 PULL_ONLY=1: the proxy's image is built and not saved:\n%s", out)
	}
	if out := makeN(t, "images"); strings.Contains(out, "deploy/pgcap/Dockerfile") {
		t.Errorf("images without DASH or POOLER names the proxy's image:\n%s", out)
	}
}

// node-init.sh in a node: the module list is written and nothing is loaded,
// and init is given the label only through the guard.
func TestNodeInit_ModuleListAndLabelText(t *testing.T) {
	ni := readText(t, "../../test/harness/node/node-init.sh")
	for _, s := range []string{
		`printf 'nf_conntrack_bridge\nnft_connlimit\nnft_reject_inet\n' >/etc/modules-load.d/supapace.conf`,
		`${label:+--pooler-label "$label"}`,
		`"$BIN/supapaced" init -h 2>&1 | grep -q -- '-pooler-label'`,
	} {
		if !strings.Contains(ni, s) {
			t.Errorf("node-init.sh: no %q", s)
		}
	}
	for i, l := range strings.Split(ni, "\n") {
		if s := strings.TrimSpace(l); !strings.HasPrefix(s, "#") && (strings.Contains(s, "modprobe") || strings.Contains(s, "insmod")) {
			t.Errorf("node-init.sh line %d loads a module: %s", i+1, s)
		}
	}
}

// An archive that holds the index under another image's name is not the
// row's: it is saved again.
func TestCacheScript_AnArchiveNamingAnotherImageIsReplaced(t *testing.T) {
	e := supavisorRow(t)
	dir, d := t.TempDir(), t.TempDir()
	idx := `{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"` + e.Digest +
		`","size":1,"annotations":{"io.containerd.image.name":"example.com/other/image:1"}}]}`
	if err := os.WriteFile(filepath.Join(d, "index.json"), []byte(idx), 0o644); err != nil {
		t.Fatal(err)
	}
	tar := filepath.Join(dir, "pool", "supavisor-"+e.Digest[7:19]+".tar")
	os.MkdirAll(filepath.Dir(tar), 0o755)
	if b, err := exec.Command("tar", "-cf", tar, "-C", d, "index.json").CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, b)
	}
	code, out, calls := cacheRun(t, []string{"SP_POOLER=1"}, dir)
	if code != 0 || !strings.Contains(calls, "save -o "+tar+".tmp supabase/supavisor@"+e.Digest) {
		t.Fatalf("exit %d\n%s\n%s", code, out, calls)
	}
	if idx := archiveIndex(t, tar); !strings.Contains(idx, `"io.containerd.image.name":"example.com/supabase/supavisor@`+e.Digest+`"`) {
		t.Errorf("not replaced: %s", idx)
	}
}

// make images POOLER=1 saves the wire proxy's archive beside the dashboard's;
// a pooler node without a studio domain must load that one archive too, or
// the proxy's image is not in the node.
func TestNodeInit_PoolerNodeLoadsTheProxyArchive(t *testing.T) {
	ni := readText(t, "../../test/harness/node/node-init.sh")
	if !regexp.MustCompile(`\$\{pooler:\+[^}]*/images/dash/supapace-pgcap\.tar[^}]*\}`).MatchString(ni) {
		t.Error("node-init.sh does not load /images/dash/supapace-pgcap.tar in a node started with POOLER=1")
	}
}

// Every script of the harness and the installation starts with its
// interpreter line and is executable: a line that slips in front of it passes
// a syntax check and every test that names the interpreter itself.
func TestScripts_StartWithTheirInterpreterLine(t *testing.T) {
	for rel, first := range map[string]string{
		"test/harness/node/node-init.sh":       "#!/bin/sh\n",
		"scripts/install-node.sh":              "#!/bin/sh\n",
		"scripts/cache-images.sh":              "#!/usr/bin/env bash\n",
		"test/harness/experiments/pool-lab.sh": "#!/usr/bin/env bash\n",
	} {
		p := filepath.Join("../..", rel)
		if s := readText(t, p); !strings.HasPrefix(s, first) {
			t.Errorf("%s does not start with %q", rel, first)
		}
		if fi, err := os.Stat(p); err != nil || fi.Mode()&0o111 == 0 {
			t.Errorf("%s is not executable: %v", rel, err)
		}
	}
}

// makeMacro is the text of a variable of the Makefile, its continuation lines joined.
func makeMacro(t *testing.T, name string) string {
	t.Helper()
	_, rest, ok := strings.Cut("\n"+readText(t, "../../Makefile"), "\n"+name+" = ")
	if !ok {
		t.Fatalf("the Makefile defines no %s", name)
	}
	var b strings.Builder
	for _, l := range strings.Split(rest, "\n") {
		b.WriteString(strings.TrimSuffix(l, `\`))
		if !strings.HasSuffix(l, `\`) {
			break
		}
	}
	return b.String()
}

// The suite's reset empties the limit table's two sets, after it has loaded
// the tables (the table is there from then on), and a flush that fails fails
// the reset.
func TestReset_FlushesTheLimitSets(t *testing.T) {
	reset := makeMacro(t, "reset")
	load := strings.Index(reset, "$(1) nft load || exit 1;")
	if load < 0 {
		t.Fatalf("the reset does not reload the tables:\n%s", reset)
	}
	for _, set := range []string{"pool_src4", "egress_src4"} {
		flush := "nft flush set inet supapace_limit " + set + " || s=1;"
		if n := strings.Count(reset, flush); n != 1 {
			t.Errorf("%q stands %d times in the reset, want once", flush, n)
		} else if strings.Index(reset, flush) < load {
			t.Errorf("%q stands before the reload of the tables", flush)
		}
	}
	// s is the reset's status: set by every failed step, returned at the end.
	if !strings.HasPrefix(reset, "s=0;") || !strings.HasSuffix(strings.TrimSpace(reset), "exit $$s") || strings.Contains(reset, "s=0; exit") {
		t.Errorf("the reset does not end with the status its steps set:\n%s", reset)
	}
	if strings.Contains(reset, "flush ruleset") || strings.Contains(reset, "delete table") {
		t.Errorf("the reset flushes more than the two sets:\n%s", reset)
	}
	// Every run of the suite is bracketed by it.
	for _, target := range []string{"reach", "reach-dash", "reach-reboot", "reach-host"} {
		if out := makeN(t, target); strings.Count(out, "nft flush set inet supapace_limit pool_src4") < 2 {
			t.Errorf("%s does not reset before and after its run", target)
		}
	}
}

// The reset also removes every alert sink a killed run left, with its log,
// and asks the outside helper to close what it holds — only where the node
// has the lab file, with the lab's token; each failure fails the reset.
func TestReset_RemovesTheSinksAndAsksTheHelper(t *testing.T) {
	reset := makeMacro(t, "reset")
	for _, s := range []string{
		`{ pkill -x -f "$(NODE_BIN)/sp-probe sink .*"; [ $$? -le 1 ]; } || s=1;`,
		`rm -f /run/sp-sink-*.log || s=1;`,
		`[ ! -e /var/lib/sp/outside ] || wget -q -O /dev/null -T 40 --header "X-Outside-Token: $$(cat /var/lib/sp/outside.token)"`,
		`--post-data "{\"probe\":\"reset\"}" "http://$$(cat /var/lib/sp/outside):7071/" || s=1;`,
	} {
		if strings.Count(reset, s) != 1 {
			t.Errorf("the reset does not hold, once, %q:\n%s", s, reset)
		}
	}
	// The macro runs inside sh -c '…': it holds no single quote.
	if strings.Contains(reset, "'") {
		t.Errorf("a single quote in the reset:\n%s", reset)
	}
	// The lab line starts the client with the helper, bound read-only, and hands
	// the token to both.
	out := makeN(t, "node-up", "POOLER=1")
	for _, s := range []string{"-o bin/sp-outside ./test/harness/outside/cmd/sp-outside", `/sp-outside:ro"`, `:/token:ro"`,
		"--entrypoint /sp-outside", "--token-file /token", "ip addr add", "cat >/var/lib/sp/outside.token"} {
		if !strings.Contains(out, s) {
			t.Errorf("the lab line holds no %q", s)
		}
	}
}

// The node's container sees its host's /sys/module and not its /lib/modules:
// the running kernel's list of built-in modules is bound into it, read-only,
// only when it is a regular file on the host — by --mount, since -v would
// create a missing source there as a directory.
func TestMakefile_BindsTheBuiltInListOnlyWhenItExists(t *testing.T) {
	for _, target := range []string{"node-up", "node-bare"} {
		out := makeN(t, target, "SP_OFFSITE=0")
		_, run, ok := strings.Cut(out, "docker run -d --privileged ")
		if !ok {
			t.Fatalf("%s: no docker run of the node:\n%s", target, out)
		}
		run = strings.ReplaceAll(run, "\\\n", " ")
		run, _, _ = strings.Cut(run, "\n")
		const bind = `$(f=/lib/modules/$(cat /proc/sys/kernel/osrelease)/modules.builtin; test -f "$f" && echo "--mount type=bind,src=$f,dst=$f,readonly")`
		if strings.Count(run, bind) != 1 {
			t.Errorf("%s: the node's docker run does not bind the list of built-in modules, guarded and read-only:\n%s", target, run)
		}
		rest := strings.Replace(run, bind, "", 1)
		if strings.Contains(rest, "/lib/modules") || strings.Contains(rest, "modules.builtin") {
			t.Errorf("%s: the node's docker run names /lib/modules outside the guarded bind:\n%s", target, rest)
		}
		if regexp.MustCompile(`(-v|--volume)[ =]"?/lib`).MatchString(run) {
			t.Errorf("%s: a -v names /lib/modules:\n%s", target, run)
		}
	}
}

// Every node's tables need three kernel modules. A full-mode node loads the
// tables at its boot, so node-up stops on a host without one of them, by one
// line naming every missing one and the single command, before anything is
// built or started; node-bare loads no table and starts without the check. Nothing of
// the harness loads a module.
func TestMakefile_FullNodeNeedsTheLimitModuleAndLoadsNone(t *testing.T) {
	const check = `miss=; for m in nf_conntrack_bridge nft_connlimit nft_reject_inet; do test -e /sys/module/$m || ` +
		`grep -qsE "(^|/)$(echo $m | sed 's/_/[_-]/g')\.ko\$" "/lib/modules/$(cat /proc/sys/kernel/osrelease)/modules.builtin" || miss="$miss $m"; done; ` +
		`[ -z "$miss" ] || { echo "node: kernel module not loaded on this machine:$miss (a full-mode node's tables need them); its operator runs: sudo modprobe -a$miss; or, for a node without the flow-limit table, add LIMITS=0" >&2; exit 1; }`
	for _, vars := range [][]string{nil, {"POOLER=1"}, {"DASH=1"}, {"DASH=1", "POOLER=1"}} {
		out := makeN(t, "node-up", vars...)
		at := strings.Index(out, check)
		if at < 0 {
			t.Fatalf("node-up %v does not check the host for the modules:\n%s", vars, out)
		}
		for _, later := range []string{"docker build", "docker run", "MemAvailable"} {
			if i := strings.Index(out, later); i >= 0 && i < at {
				t.Errorf("node-up %v: %q comes before the module's check", vars, later)
			}
		}
		if out := makeN(t, "node-bare", vars...); strings.Contains(out, "nft_connlimit") || strings.Contains(out, "modprobe") {
			t.Errorf("node-bare %v checks for the modules:\n%s", vars, out)
		}
	}
	// The check as a command: the two tests under a scratch root, as init makes them.
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh")
	}
	run := func(root string) (int, string) {
		c := strings.NewReplacer("/sys/module/", root+"/sys/module/", "/lib/modules/", root+"/lib/modules/", "/proc/sys/kernel/osrelease", root+"/proc/sys/kernel/osrelease").Replace(check)
		out, err := exec.Command("sh", "-c", c).CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return code, string(out)
	}
	fixture := func(loaded []string, release string, builtin string) string {
		root := t.TempDir()
		os.MkdirAll(filepath.Join(root, "sys/module/nf_tables"), 0o755)
		for _, m := range loaded {
			os.MkdirAll(filepath.Join(root, "sys/module", m), 0o755)
		}
		os.MkdirAll(filepath.Join(root, "proc/sys/kernel"), 0o755)
		os.WriteFile(filepath.Join(root, "proc/sys/kernel/osrelease"), []byte(release+"\n"), 0o644)
		if builtin != "" {
			os.MkdirAll(filepath.Join(root, "lib/modules/6.8.0-test"), 0o755)
			os.WriteFile(filepath.Join(root, "lib/modules/6.8.0-test/modules.builtin"), []byte("kernel/net/netfilter/nf_tables.ko\n"+builtin+"\n"), 0o644)
		}
		return root
	}
	all := []string{"nf_conntrack_bridge", "nft_connlimit", "nft_reject_inet"}
	const rel, count, reset = "6.8.0-test", "kernel/net/netfilter/nft_connlimit.ko", "kernel/net/netfilter/nft_reject_inet.ko"
	for _, c := range []struct {
		name    string
		root    string
		missing string // as the line names them; empty: the check passes
	}{
		{"all three loaded", fixture(all, rel, ""), ""},
		{"one loaded, two built in", fixture(all[:1], rel, count+"\n"+reset), ""},
		{"built in, with a hyphen", fixture(all[:1], rel, "kernel/net/netfilter/nft-connlimit.ko\nkernel/net/netfilter/nft-reject-inet.ko"), ""},
		{"the count's module missing", fixture([]string{all[0], all[2]}, rel, "kernel/net/netfilter/nft_limit.ko"), " nft_connlimit"},
		{"the reset's module missing", fixture(all[:2], rel, ""), " nft_reject_inet"},
		{"bridge connection tracking missing", fixture(all[1:], rel, ""), " nf_conntrack_bridge"},
		{"two missing", fixture(all[:1], rel, ""), " nft_connlimit nft_reject_inet"},
		{"none there", fixture(nil, rel, ""), " nf_conntrack_bridge nft_connlimit nft_reject_inet"},
		{"a list of another release", fixture(all[:1], "6.9.0-other", count+"\n"+reset), " nft_connlimit nft_reject_inet"},
		{"names that only end in the same letters", fixture(all[:1], rel, "kernel/net/netfilter/xnft_connlimit.ko\nkernel/net/nft_connlimit.ko.zst\nkernel/net/netfilter/nft_reject.ko"), " nft_connlimit nft_reject_inet"},
	} {
		code, out := run(c.root)
		if c.missing == "" && (code != 0 || out != "") {
			t.Errorf("%s: exit %d, %q; want the check to pass silently", c.name, code, out)
		}
		want := "node: kernel module not loaded on this machine:" + c.missing + " (a full-mode node's tables need them); its operator runs: sudo modprobe -a" + c.missing + "; or, for a node without the flow-limit table, add LIMITS=0\n"
		if c.missing != "" && (code != 1 || out != want) {
			t.Errorf("%s: exit %d, %q; want exit 1 and the one line %q", c.name, code, out, want)
		}
	}
	// No recipe line and no harness script loads a module.
	for _, rel := range []string{"Makefile", "test/harness/node/node-init.sh", "test/harness/harness-test.sh", "scripts/cache-images.sh"} {
		for i, l := range strings.Split(readText(t, "../../"+rel), "\n") {
			s := strings.TrimSpace(l)
			if strings.HasPrefix(s, "#") || strings.Contains(s, "echo ") {
				continue
			}
			if regexp.MustCompile(`\b(modprobe|insmod)\b`).MatchString(s) {
				t.Errorf("%s line %d loads a module: %s", rel, i+1, s)
			}
		}
	}
}

// LIMITS=0 makes a test node without the flow-limit table: the make line asks
// this machine for the one module every node needs, tells the node, and the
// suite's reset leaves the limit table's sets alone; the node's init script
// passes the setting to init and lists the one module. Nothing is detected:
// without the variable everything is as it was.
func TestMakefile_LimitsOffIsAVariableAndNothingIsDetected(t *testing.T) {
	up := makeN(t, "node-up", "LIMITS=0")
	if !strings.Contains(up, "for m in nf_conntrack_bridge; do") || strings.Contains(up, "nft_connlimit") || strings.Contains(up, "nft_reject_inet") {
		t.Errorf("node-up LIMITS=0 does not ask for nf_conntrack_bridge alone:\n%s", up)
	}
	if !strings.Contains(up, " -e SP_LIMITS=0 ") {
		t.Errorf("node-up LIMITS=0 does not tell the node:\n%s", up)
	}
	for _, target := range []string{"reach", "reach-reboot"} {
		if out := makeN(t, target, "LIMITS=0"); strings.Contains(out, "supapace_limit") || strings.Count(out, "nft load || exit 1;") < 2 {
			t.Errorf("%s LIMITS=0 touches the limit table, or does not reload the tables before and after its run:\n%s", target, out)
		}
	}
	// Without the variable, and with any other value: the three modules, no word to the node, the sets flushed.
	for _, vars := range [][]string{nil, {"LIMITS=1"}, {"LIMITS="}} {
		up := makeN(t, "node-up", vars...)
		if !strings.Contains(up, "for m in nf_conntrack_bridge nft_connlimit nft_reject_inet; do") || strings.Contains(up, "SP_LIMITS") ||
			!strings.Contains(up, "or, for a node without the flow-limit table, add LIMITS=0") {
			t.Errorf("node-up %v:\n%s", vars, up)
		}
		if out := makeN(t, "reach", vars...); strings.Count(out, "nft flush set inet supapace_limit pool_src4") < 2 {
			t.Errorf("reach %v does not flush the limit table's sets", vars)
		}
	}
	init := readText(t, "../../test/harness/node/node-init.sh")
	for _, want := range []string{
		`if [ "${SP_LIMITS:-}" = 0 ]; then`,
		`${nolimits:+--flow-limits off}`,
		`printf 'nf_conntrack_bridge\n' >/etc/modules-load.d/supapace.conf`,
		`printf 'nf_conntrack_bridge\nnft_connlimit\nnft_reject_inet\n' >/etc/modules-load.d/supapace.conf`,
	} {
		if !strings.Contains(init, want) {
			t.Errorf("the node's init script lacks %q", want)
		}
	}
	// No file of the harness looks at the kernel to decide it.
	for _, rel := range []string{"Makefile", "test/harness/node/node-init.sh"} {
		for i, l := range strings.Split(readText(t, "../../"+rel), "\n") {
			if strings.Contains(l, "LIMITS") && (strings.Contains(l, "/sys/module") || strings.Contains(l, "modules.builtin")) {
				t.Errorf("%s line %d decides the setting from the kernel: %s", rel, i+1, l)
			}
		}
	}
}
