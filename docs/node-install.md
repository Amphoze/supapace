# Installing a node

A node is one Linux host that runs `supapaced`, the shared platform containers and the
projects. This page covers a real host. For a disposable node in a container, see the quick
start in the [README](../README.md); everything there runs the same daemon in development
mode.

> Do not host real data yet: this release has **no backups**.

## A node is dedicated

The node's firewall tables and checks assume nothing else runs on the host:

- **The uplink is not a bridge.** Every interface recorded in `node.json` (`uplinks`, taken at
  init from the interfaces that carry a default route) and every interface that carries a
  default route now must exist and must not be of kind `bridge` (node-check row `uplinks`).
  No macvlan or ipvlan interface may exist besides the uplinks.
- **No other Docker networks.** Only the platform's networks (`platform`, `ingress`,
  `proj-<ref>`) and Docker's defaults (`bridge`, `host`, `none`) may exist, with the drivers
  `bridge`, `host` or `null` (row `docker-networks`); no network may turn inter-container
  traffic off.
- **No other containers that run in the host's network namespace or share the network
  namespace of a platform or project container** unless they drop every capability and add
  none; otherwise every tenant start is refused.
- **Other bridges stop working.** The bridge table drops frames on every bridge it does not
  name, so virtual machines, other container runtimes or anything else that uses a Linux
  bridge cannot talk across it while the tables are loaded.
- **`br_netfilter` must never be loaded.** The install blocks it from loading; if it is
  already loaded, reboot after the install.

## Prerequisites

- Linux on amd64 or arm64, with systemd. Developed and tested with cgroup v2 only.
- nftables (`nft`) with kernel support for the `inet` and `bridge` families and bridge
  connection tracking. The facts the ruleset rests on were established with nftables 1.1 and
  Docker 29 in the test node; re-run the network experiments (`test/harness/experiments`,
  see `AGENTS.md`) after a kernel, nftables or Docker change.
- Docker Engine 26.1.3 or later, with seccomp (`docker info` lists `name=seccomp` with a
  profile other than `unconfined`) and `live-restore` off. Docker's own
  `/etc/docker/daemon.json` must be empty or absent: init writes it (see below) and refuses
  one that holds any other key.
- Host settings checked by `node check`:
  - `kernel.yama.ptrace_scope` at least 1 (row `ptrace_scope`);
  - `fs.file-max` at least 1073741824 (row `file-max`); set it in `/etc/sysctl.d/` if your
    kernel's default is lower;
  - `kernel.core_pattern` not a pipe to a helper (row `core_pattern`; the install sets
    `core`);
  - `br_netfilter` not loaded and a modprobe line `install br_netfilter /bin/false` present
    (row `br_netfilter`; the install writes it).
- **The kernel modules `nf_conntrack_bridge`, `nft_connlimit` and `nft_reject_inet`**, loaded
  before the tables' unit: the containment tables need bridge connection tracking, the
  connection limits and the reset that refuses a connection over its limit. The install lists
  them in `/etc/modules-load.d/supapace.conf`, which the host's boot reads before the tables'
  unit, and loads none: no program of the platform asks the kernel for a module. **Load them
  before the install**, as root: `modprobe -a nf_conntrack_bridge nft_connlimit
  nft_reject_inet` — `supapaced init` refuses a host where one of them is neither loaded nor
  built into the kernel, and names it. A test node (`make node-up`) has its host's kernel and
  writes the same list inside the node, so on a development workstation the workstation's
  operator runs that command once (`ls -d /sys/module/nft_connlimit
  /sys/module/nft_reject_inet` shows the modules are there) before starting a full-mode test
  node; a bare node (`make node-bare`) loads no table and needs none.
  To see which are loaded: `lsmod | grep -E '^(nf_conntrack_bridge|nft_connlimit|nft_reject_inet) '`
  (a module built into the kernel is not in `lsmod`; it is in
  `/lib/modules/$(uname -r)/modules.builtin`, and counts as present). To have them loaded at
  every boot, as root (the install writes the same file):
  `printf 'nf_conntrack_bridge\nnft_connlimit\nnft_reject_inet\n' >/etc/modules-load.d/supapace.conf`.
  On an installed node `supapace node check` names a missing one in its row `kernel-modules`
  (`kernel module "<name>" of /etc/modules-load.d/supapace.conf is not loaded`); the row is
  informational. The tables' load (`supapaced nft load`, the daemon's start) refuses with
  `kernel module not loaded: <names> (modprobe -a <names>; …)`, and the row `nft` then reports
  the limit table absent. `make node-up` stops with one line naming the missing module.
  A node installed before these modules were required: add the missing names to
  `/etc/modules-load.d/supapace.conf`, load them, and restart the daemon before the node's
  next reboot — the daemon's start writes the limit table's rules file and loads it; without
  that file the tables' unit fails at boot, and Docker, which requires it, does not start.

  **A node without the flow limits.** `nft_connlimit` and `nft_reject_inet` are needed by one
  table only: the flow-limit table, which counts flows per source address and enforces the
  connection limits (64 concurrent connections of one source to the pooler's ports, 4096
  tracked flows of one cluster with outbound network). A host whose kernel has not those two
  modules can still be a node: pass `--flow-limits off` to the install (it reaches
  `supapaced init`, which writes `no_flow_limits` into `/etc/supapace/node.json`). Such a node
  has every containment table, rule and check exactly as any other; it has **no flow limits**:
  nothing bounds the connections one source opens to the pooler or the flows one cluster
  opens outward. One source can then occupy the pooler before any login, and one cluster
  with outbound network can fill the host's connection-tracking table, which every
  project's traffic needs. That is not recommended for hosting projects you do not trust.
  The module list then names `nf_conntrack_bridge` alone, `supapace node check` carries the row
  `flow-limits` with a warning (it never fails the check), and the daemon logs one line at
  every start. A control plane recovered on such a host takes the flag as well: `supapaced
  recover --flow-limits off` (it reads no node file, so the flag is its only input), then
  `supapaced init --flow-limits off`, as its last line says. Run that init, with the same
  flag, straight after recover and before anything else: until it has run the node does not
  know the limits are off, `supapaced nft check` reports the limit table absent (exit 3), and
  the host must not be rebooted. To turn the limits on later, load the two modules and run the install (or
  `supapaced init`) with `--flow-limits on`, then restart the daemon; a run without the flag
  keeps what the node file holds. Turning them off on a node that had them removes the limit
  table and its rules file at the daemon's next start. Restart the daemon right after either
  change (the install does): a running daemon keeps the setting it started with, and until
  its restart the tables' check fails, tenant starts are refused and each drift check reloads.
- **The projects filesystem:** XFS mounted at `/var/lib/supapace/projects` with user-quota
  enforcement and project-quota accounting, and nothing mounted over it. For example:

  ```sh
  mkfs.xfs /dev/DEVICE
  mkdir -p /var/lib/supapace/projects
  echo '/dev/DEVICE /var/lib/supapace/projects xfs defaults,usrquota,prjquota 0 0' >>/etc/fstab
  mount /var/lib/supapace/projects
  grep ' /var/lib/supapace/projects ' /proc/mounts   # must show xfs and usrquota,prjquota
  ```

  A project's disk limit is the XFS user quota of its uid: blocks and an inode limit of
  `max(65536, 256 × MiB)`.
- **The repository filesystem:** before installing, create a second XFS filesystem for the
  backup repositories, separate from the projects filesystem (not a bind mount of it), and
  mount it at `/var/lib/supapace/repo` with `usrquota,nosuid,nodev,noexec` (fstab:
  `<dev> /var/lib/supapace/repo xfs defaults,usrquota,nosuid,nodev,noexec 0 0`). The install
  script refuses to run without it.
- **Address space.** These ranges are fixed in this release and must not be used or routed by
  anything else on the host:
  - `10.212.0.0/21` the platform network (gateway `10.212.0.2`, PostgREST containers from
    `10.212.0.16`, Docker's dynamic range `10.212.6.0/23`);
  - `10.212.8.0/24` the ingress network (gateway `10.212.8.2`);
  - `10.213.0.0/16` the project networks, one `/26` per project;
  - `10.214.0.0/16` Docker's default address pool (`/26` networks), written to
    `daemon.json`.
- **Ids.** Project uids and gids are taken from `700000` to `765535`; none of them may appear
  in `/etc/passwd`, `/etc/group`, `/etc/subuid` or `/etc/subgid`.
- **Memory.** Each project reserves 768 MiB (512 MiB cluster, 256 MiB PostgREST) against an
  admission ceiling of 75 % of the host's memory (or of the daemon's cgroup limit, if lower);
  the platform containers come on top (gateway limit 1 GiB, control-plane database
  256 MiB). A 4 GiB host admits 4 projects.
- **Connections.** Admission also counts each project's share of the node's connection proxy:
  72 connections at the default `max_connections` (120), more above it (`max_connections`
  − 48), against a node ceiling of 2,144 (28 × 72 and 128 for the proxy's own terms). So a node admits at most 28 projects at the default
  connection settings, and fewer when projects raise `max_connections` (5 at 400), whatever
  its memory. A create beyond that is refused with `409 node_full` and a message such as
  "admission ceiling reached: 28 projects hold 2016 of the node's 2144 connections through
  the proxy; a project needs 72". The ceiling is the node file's `proxy_max_conns` (2,144 when
  it gives none); the daemon writes it into its store at every start. On a node with a pooler
  label the proxy's memory limit (464 MiB) holds about 2,190 connections: above that figure
  the setting admits projects whose create then fails at the proxy's step, so do not raise it
  past 2,190.
- Go 1.25 and make to build the binaries (`make build`), or the binaries from a release.

## Install

A node is installed from source (a checkout, built on the host) or from a release (built once
on a build machine; the host builds nothing). The install script is the same.

### From source

As root, from a checkout with `bin/` built (`make build`) and the images in the host's Docker
(`make images PULL_ONLY=1`: the pinned images pulled by digest, the gateway and worker images
built):

```sh
scripts/install-node.sh --domain example.test --tls-cert /path/cert.pem --tls-key /path/key.pem
# or, for a development node with its own CA:
scripts/install-node.sh --domain example.test --dev
```

The script, which is safe to rerun:

1. checks for root, `bin/supapaced`, `bin/supapace-arch`, `systemctl`, `dockerd` and `nft`,
   that `/var/lib/supapace/projects` is the topmost mount, XFS with `usrquota` and `prjquota`
   (or `pqnoenforce`), and that `/var/lib/supapace/repo` is the topmost mount, XFS of its own
   with `usrquota`, `nosuid`, `nodev` and `noexec`;
2. makes `/var/lib/supapace` root 0700;
3. writes `/etc/modprobe.d/supapace.conf` (`install br_netfilter /bin/false`),
   `/etc/modules-load.d/supapace.conf` (`nf_conntrack_bridge`, `nft_connlimit`,
   `nft_reject_inet`; it prints the `modprobe` command when one is not loaded, and runs
   none) and
   `/etc/sysctl.d/90-supapace.conf` (`kernel.core_pattern = core` and
   `fs.protected_hardlinks = 1`; do not override that setting in a later sysctl file) and
   applies the latter;
   it warns when `br_netfilter` is already loaded (reboot to unload it);
4. installs `supapaced`, `supapace-arch` (from BIN_DIR, built by `make build`) and `supapace`
   to `/usr/local/bin`;
5. runs `supapaced init` with your arguments (below);
6. reloads systemd, enables `supapace-nft.service` and `supapaced.service`, restarts Docker;
7. runs `supapaced nft check`.

`--no-systemd` is refused by the script. Then wait until the daemon serves and check the node:

```sh
until test -S /run/supapace/admin.sock; do sleep 1; done
supapace node check          # exit 0, every row "ok": true
```

### From a release

A release is one tar file, `supapace-<version>-linux-<arch>.tar` (`-dash.tar` with the
dashboard, `-pooler.tar` with the pooler alone), for the build machine's
architecture. It holds the node's binaries (`bin/supapaced`, `bin/supapace`,
`bin/supapace-arch`), the install script and the image-cache script it calls, `images.lock`,
the archives of the images built from this repository (`images/`: the gateway, the backup
worker, and for a dashboard the wire proxy and Studio), this page, the operations page, the
licence, and `SHA256SUMS`, sha256sum's list of every other file. The upstream images are not in
it: the host pulls them by the digests of `images.lock`, as a source install does.

**On the build machine** (Linux, the architecture of the hosts, Docker with the containerd image
store as `make images` requires; Go and make), from a clean checkout of the version to release:

```sh
make build images                  # a release without the dashboard
make studio && make build images DASH=1   # or: with the dashboard (Studio: many minutes, 10 GiB)
make dist                          # or: make dist DASH=1 (POOLER=1 for a pooler without it)
```

`make dist` builds nothing: it packs what those targets left and refuses, in one line naming
each missing file, when one is not there, and refuses image archives that `make images` did
not build from this version (it stamps the image cache with the version). The version is
`git describe --tags --always --dirty`; a tree with uncommitted changes is refused unless
`ALLOW_DIRTY=1`. The file is written to `dist/`; two runs over the same inputs give the same
bytes (members in name order, owner 0/0, the last commit's time). Sizes, roughly: 50 MB
without the dashboard (the binaries and the gateway and worker archives), 200 MB with it (the
Studio archive alone is about 160 MB); on the host, add the pulled images (about 500 MB, more
with a dashboard or a pooler).

A release without the dashboard has no Studio and no wire-proxy archive: do not give a node
installed from it `--studio-domain` (it has no `supapace-studio:local` to run), and give it
`--pooler-label` only from a release made with `DASH=1` or `POOLER=1` (the wire proxy).

**Copy** the file to the host by any means. `SHA256SUMS` is inside the file, so it detects
damage, not substitution: get the release from a build machine you trust, over a channel you
trust (compare the tar file's own `sha256sum` on both machines).

**Unpack** it as root with plain `tar -xf` into a new, empty directory that only root can
write, under a path that only root can write (such as `/root`): the check reads each file by
its name, and the install then runs and copies the files by name, so anyone who could write in
the tree could swap a file after it was checked:

```sh
mkdir -m 0700 /root/supapace-rel
tar -xf supapace-<version>-linux-<arch>.tar -C /root/supapace-rel
```

GNU tar refuses members whose names hold `..` and strips a leading `/`; everything else is
checked by the install. Until its checksum has matched, nothing in the tree is trusted.

**Install**, as root, with the same arguments as from source:

```sh
/root/supapace-rel/scripts/install-node.sh --domain example.test --tls-cert /path/cert.pem \
    --tls-key /path/key.pem
```

Run from a release (`SHA256SUMS` at the top of the tree that holds the script), the script:

1. checks the release before it changes anything: the daemon binary against its own line of
   `SHA256SUMS`, then the whole tree with that daemon (`supapaced images verify DIR`).
   `SHA256SUMS` may name only plain relative paths (no `/` at the start, no `.` or `..`
   segment, at most 128 bytes, at most 256 entries); the tree must hold exactly the files it
   lists, each with its digest, as regular files: a missing, extra or altered file, a link, a
   device or any other special file, or an empty directory is refused, by one line naming it;
2. takes the binaries from the release's `bin/` (`BIN_DIR` is ignored);
3. after the host checks of the source install, loads the release's image archives and gives
   each image the name the daemon runs it by (`supapaced images load DIR`: the same check
   again, then `docker load` and `docker tag`), and pulls the pinned images by digest
   (`scripts/cache-images.sh --pull-only`; postgres-meta only with `--studio-domain`, the
   pooler only with `--pooler-label`, or when the node file already names them);
4. goes on as from source (step 3 of the list above onward).

Docker must be running when the script starts on a release. Each `docker load` has 60 s; one
that runs out (a slow disk) fails the install before it writes any file of the host: run it again.

### The units

- `supapace-nft.service` (oneshot) runs `supapaced nft load` before Docker starts and again
  whenever the distribution's `nftables.service` is restarted or reloaded (that service
  replaces the whole ruleset); after a stop and start of that service the daemon's drift check
  reloads the tables within 10 s. It has no stop action: stopping it leaves the tables in place.
- `/etc/systemd/system/docker.service.d/10-supapace.conf` makes Docker require the tables
  unit and pull in the daemon.
- `supapaced.service` runs `supapaced serve` as root with `UMask=0077`, restarts it one
  second after any exit, is part of Docker's lifecycle and keeps `/run/supapace` (0700)
  across daemon restarts. Its binary path `/usr/local/bin/supapaced` is fixed. The daemon
  logs to the journal: `journalctl -u supapaced`.

### `supapaced init`

```
supapaced init --domain D [--dev] [--no-systemd] [--ack-escrow] [--tls-cert F --tls-key F]
```

Runs as root without Docker or a database, checks every input before writing, and changes
nothing on a second run with the same inputs. It writes:

- `/etc/supapace/` (0700): `node.json`, `nftables.nft`, `kek` (0400), `kek.escrowed`, and
  with `--dev` the marker `dev-mode`; `tls/cert.pem` and `tls/key.pem`; with `--dev`
  `ca/ca.key` (0400) and `ca/ca.pem` (0644, in the 0700 directory);
- `/etc/docker/daemon.json`: the address pool, `"ipv6": false` and the `local` log driver
  (`max-size` 10m, `max-file` 3). It refuses a file holding any other key and prints the
  merged document to apply by hand; an empty file or a subset is rewritten;
- the three unit files, unless `--no-systemd`.

The domain and development mode are fixed at the first init: a later run with another domain,
or with `--dev` added or dropped, is refused before anything is written.

`--public-addr A`, once for each address, declares every IPv4 address under which the outside
sees the node: what its names resolve to, and every source address the provider gives its
outbound traffic. A node whose outbound address cannot be named declares none. The flags of one
run replace the stored list (`public_addrs` in `node.json`); a run without the flag keeps it. To
return to declaring none, remove `public_addrs` from the node file; it takes effect at the
daemon's next start.

**The key-encryption key.** The first init generates the node's key-encryption key, which
protects every project's secrets, and prints it as hex:

```
Key-encryption key of this node. Store it offline now; it is shown until acknowledged, then never again:

<64 hex digits>

Type "escrowed" once it is stored:
```

Store it offline, then type `escrowed`. Until you do (or pass `--ack-escrow`, which is
refused when standard output is the null device), every init run shows the same key again
and writes no `kek.escrowed` marker. The key is never replaced: if the key file is damaged
after the acknowledgement, init refuses and asks for the escrowed key. To put it back, write
the 32 bytes as a root-owned regular file of mode 0400 (in bash; `xxd` is in the vim package
on some distributions):

```sh
read -rs HEX            # paste the 64 hex digits; not echoed, not in history
(umask 077; printf '%s' "$HEX" | xxd -r -p >/etc/supapace/kek); chmod 0400 /etc/supapace/kek
unset HEX
```

Without the key, no project secret on the node can be read.

### TLS and DNS

- **DNS:** a wildcard record `*.<domain>` pointing at the node's public IPv4 address. Project
  hosts are `<ref>.<domain>`; the gateway answers IPv4 only (its ports are published on
  `0.0.0.0`) and refuses a request whose TLS server name is not its `Host`.
- **The base domain is dedicated to project hosts.** Put no operator interface and no other
  site under it, and register it as a public suffix before you serve cookie-based surfaces or
  real users from it: projects are sibling hosts, and the gateway's response filter
  (no domain cookies, `Content-Security-Policy: sandbox` on every response) is what keeps one
  project's answers from acting on another's host in a browser. Active content belongs on
  other hosts.
- **Operator certificate:** `--tls-cert`/`--tls-key` (PEM) must match, cover a project host
  of the domain (a `*.<domain>` name), be valid now, and, if it lists extended key usages,
  include serverAuth. To renew, run init again with the new pair; the gateway is re-created
  with the new certificate at the daemon's next repair round (within 60 s; in-flight requests
  are cut).
- **Development CA (`--dev`):** init issues a CA name-constrained to the domain and the
  gateway's ingress address, and a server certificate for `*.<domain>` valid 825 days,
  re-issued from the same CA when it cannot be loaded or expires within 30 days. Clients trust
  `/etc/supapace/ca/ca.pem` (`project keys` prints its path as `ca_cert`). The `dev-mode`
  marker makes the host-global rows `core_pattern`, `br_netfilter` and `file-max`
  informational; every other row stays blocking.
- **Resolvers of the function runtimes:** a project's function runtime resolves names through
  the node file's `functions_dns` (one to three public IPv4 addresses), never through the
  host's resolvers, and with no search domain. Without the member the runtimes use two
  public resolvers: `1.1.1.1` (Cloudflare) and `9.9.9.9` (Quad9). An address in a private,
  shared, loopback, link-local or multicast block, or in one of the node's own networks, is
  refused wherever the node file is validated (`supapaced init`, the daemon's start). The
  runtimes reach them over UDP port 53 (and TCP) through the functions network's way out,
  which admits a runtime's new flows only as TCP to public IPv4 addresses and as UDP to port
  53 of these resolvers: other UDP, other protocols and IPv6 are dropped. A
  function cannot resolve another project's runtime from its ref (runtime containers carry
  names derived from a node key).
- **Resolvers of clusters with outbound network:** `outbound_dns` (one to three public IPv4
  addresses, refused as `functions_dns` is when it is not public or lies in one of the node's
  networks). A project restarted with `--outbound on` gets them as its cluster's resolvers;
  its lookups leave from the cluster's own network to these addresses only, over UDP port 53,
  and count among its flows. Without the member there is no default: such a cluster reaches
  public addresses over TCP and resolves no names, and `node check` says so (row
  `outbound-dns`). A change reaches a cluster when it is next started.

## The reboot check

After the install, and after any kernel, Docker or nftables change, reboot once and check:

```sh
systemctl is-active supapace-nft supapaced docker   # active, three times
supapaced nft check                                   # "nft: tables verified", exit 0
supapace node check                                   # exit 0
cat /run/supapace/boot.json
# {"started_at":"…","nft_ok":true,"tenants_running_at_start":[]}
supapace project list --state active                  # then a request to each project
```

`nft_ok` true means the tables were in place when the daemon first started in this boot;
`tenants_running_at_start` lists tenant containers that were already running at that moment
and must be empty after a reboot (tenant containers have no restart policy: only the daemon
starts them, behind the start gate). Every active project is served again within seconds of
the daemon's start.

## Drift after an nftables upgrade

`supapaced nft check` compares the installed tables with what the last `nft load` recorded:
a hash of the ruleset file and of `nft -s list table` of both tables. A new `nft` that lists
the same rules differently therefore reads as drift (exit 4). If nothing else touched the
tables:

```sh
supapaced nft load      # loads the file again and records the new listing
supapaced nft check     # exit 0
```

The running daemon does the same on its own: its drift check reloads once and checks again
every 10 s, and logs `drift: tables restored by the reload`. If the check still fails after a
load, something else is changing the tables: find it before going on; meanwhile the node is
`containment_failed` (see [operations](operations.md#containment_failed)). Exit codes of
`nft load` and `nft check`: 0 verified, 1 failure, 2 usage, 3 a table is absent, 4 drift,
5 a bridge-netfilter switch is on, 6 not verified (`nft` could not run, failed or timed out).

## Upgrading

Build the new binaries, put them in place and restart the daemon:

```sh
install -m 0755 bin/supapaced bin/supapace /usr/local/bin/
systemctl restart supapaced
```

Do not rerun `scripts/install-node.sh` for an upgrade: it restarts Docker, which stops every
container on the node (the daemon then starts the projects again). A daemon restart does not restart
projects: running tenant containers are adopted. The daemon re-renders the ruleset at start
and loads it when the installed file differs. An upgrade that changes a container's
arguments, rendered files or seccomp profile restarts that container once, cleanly.

### Upgrading from a release

Unpack the new release into a new, empty directory as for an install (`/root/supapace-new`
below), then, as root, stop the daemon, load the images, put the binaries in place and start it:

```sh
R=/root/supapace-new
(cd $R && grep '  bin/supapaced$' SHA256SUMS | sha256sum -c)   # the new daemon, before it runs
systemctl stop supapaced           # the containers keep running
$R/bin/supapaced images load $R    # checks the whole tree, then loads and names the images
SP_DASH=1 SP_POOLER=1 $R/scripts/cache-images.sh --pull-only   # see below
install -m 0755 $R/bin/supapaced $R/bin/supapace $R/bin/supapace-arch /usr/local/bin/
systemctl start supapaced
```

- `images load` refuses the release, and changes nothing, on any fault `SHA256SUMS` reveals
  (the list of the install above); it loads the archives only once the whole tree has matched.
  The images keep their names (`supapace-gateway:local` and the others): the name moves to the
  new image, and the old one stays in Docker's store, unnamed, until it is removed.
- The pinned images: run the image-cache script of the new release with `SP_DASH=1` on a
  node with a studio domain and `SP_POOLER=1` on a node with a pooler label (leave out what
  the node has not). It pulls by the digests of the new `images.lock`; layers already present
  are not downloaded again.
- Stop the daemon first: a running daemon checks its platform containers every 60 s and would
  re-create them on the new images before its own binary is replaced. While it is stopped
  the projects keep serving through the running gateway, but no `supapace` command answers
  and nothing the daemon does on its rounds happens until it starts again.
- At its start the daemon compares each platform container (the gateway, the control-plane
  database, and on a node that has them Studio, postgres-meta, the wire proxy and the pooler)
  with what it would create: the image's id (or, for a pinned image, its digest) is part of
  that comparison, so a container whose image changed is re-created once (the daemon logs
  that its configuration changed; in-flight requests through the gateway are cut). A backup
  or replication job started after the upgrade runs the new worker image. Project containers
  are treated as above.
- Keep the release a node runs: its `images/supapace-worker.tar` is the archive that
  `supapaced recover --worker-image-archive` needs when the escrow document records that
  worker image.
- `supapace-arch` is installed with the daemon: projects take it from beside the daemon.
