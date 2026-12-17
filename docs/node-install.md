# Installing a node

A node is one Linux host that runs `supapaced`, the shared platform containers and the
projects. This page covers a real host. For a disposable node in a container, see the quick
start in the [README](../README.md); everything there runs the same daemon in development
mode.

> Do not host real data yet. Every project is backed up, and so is the node's own
> control-plane database, but the backups are new and not proven in service.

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
- Host settings checked by `node check`. The install sets every one of them, persistently
  (`/etc/sysctl.d/90-supapace.conf`, `/etc/modprobe.d/supapace.conf`,
  `/etc/modules-load.d/supapace.conf`), except the last, which is the operator's:
  - `kernel.yama.ptrace_scope` at least 1 (row `ptrace_scope`): the install sets 1 where the
    host has 0 and leaves a higher value alone; it refuses a kernel without Yama;
  - `fs.file-max` at least 1073741824 (row `file-max`): the install sets the largest value,
    9223372036854775807, as systemd itself does;
  - `kernel.core_pattern` not a pipe to a helper (row `core_pattern`; the install sets
    `core`). A service that rewrites it after the boot has read the sysctl files makes the row
    fail after every reboot, and the node starts `containment_failed`. Ubuntu's crash reporter
    `apport` is one: where it is installed, the install stops, disables and masks
    `apport.service` and says so (a rerun leaves a masked one alone). Any other such service
    is yours to disable: `systemctl disable --now <service>; sysctl -p
    /etc/sysctl.d/90-supapace.conf`. `systemd-coredump` sets its pipe from a sysctl file,
    which the install's file overrides at boot. A development node shows the row as
    informational, so only a production node meets this;
  - `fs.protected_hardlinks` 1 (row `protected-hardlinks`);
  - `br_netfilter` not loaded and a modprobe line `install br_netfilter /bin/false` present
    (row `br_netfilter`);
  - the kernel modules below listed and loaded (row `kernel-modules`);
  - on a node with a pooler label only: the host's `/proc` mounted with `hidepid=2` (or
    `invisible`), so that no other account reads the pooler's command line (row
    `process-visibility`, reported but never blocking). The install does not change the
    `/proc` mount: set it in `/etc/fstab` yourself if you want the row to pass.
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
  echo "UUID=$(blkid -s UUID -o value /dev/DEVICE) /var/lib/supapace/projects xfs defaults,usrquota,prjquota,nofail 0 0" >>/etc/fstab
  mount /var/lib/supapace/projects
  grep ' /var/lib/supapace/projects ' /proc/mounts   # must show xfs and usrquota,prjquota
  ```

  A project's disk limit is the XFS user quota of its uid: blocks and an inode limit of
  `max(65536, 256 × MiB)`.
- **The repository filesystem:** before installing, create a second XFS filesystem for the
  backup repositories, separate from the projects filesystem, and mount it at
  `/var/lib/supapace/repo` with `usrquota,nosuid,nodev,noexec` (fstab:
  `UUID=<uuid> /var/lib/supapace/repo xfs defaults,usrquota,nosuid,nodev,noexec,nofail 0 0`).
  The install script refuses to run without it. "Separate" means another device number: the
  install compares the two mounts' sources and the row `repo-filesystem` their devices, so two
  partitions of one disk are two filesystems and pass; a bind mount or a directory of the
  projects filesystem does not.
- **`nofail` on both lines**, so that a data volume missing at boot does not hold the host in
  emergency mode. The daemon's unit and Docker's drop-in carry
  `RequiresMountsFor=/var/lib/supapace/projects /var/lib/supapace/repo`: at every boot they
  start after both mounts, and when a volume is missing the boot goes on but Docker and the
  daemon are not started at all (`systemctl status supapaced` shows the failed dependency),
  so no container restarts on an empty directory. Attach the volume, then `systemctl start
  docker.service`, which mounts both and pulls in the daemon. On a host where a path is no
  mount point of its own (a development node on one filesystem) the directive requires only
  the mounts above it, and the units start as before. With a volume missing the boot waits
  for its device first (systemd's default is about 90 seconds). The same tie works the other
  way: unmounting either filesystem stops Docker and the daemon, and with them every project,
  so plan a volume's resize or replacement as downtime.
- **Address space.** These ranges are fixed in this release and must not be used or routed by
  anything else on the host:
  - `10.212.0.0/21` the platform network (gateway `10.212.0.2`, PostgREST containers from
    `10.212.0.16`, Docker's dynamic range `10.212.6.0/23`);
  - `10.212.8.0/24` the ingress network (gateway `10.212.8.2`);
  - `10.213.0.0/16` the project networks, one `/26` per project;
  - `10.214.0.0/16` Docker's default address pool (`/26` networks), written to
    `daemon.json`;
  - `10.212.9.0/24` the backup network (`backup_subnet`);
  - `10.212.10.0/24` the outbound network of clusters given the outbound option
    (`egress_subnet`);
  - `10.212.16.0/21` the functions network (`edge_subnet`);
  - `10.212.24.0/21` the Auth servers' network (`auth_subnet`).

  The last three can be moved in the node file before the first start (see
  [the node file](#the-node-file-nodejson)); every one of these networks must be disjoint from
  the others and from the host's own routes.
- **Ids.** Project uids and gids are taken from `700000` to `765535`; none of them may appear
  in `/etc/passwd`, `/etc/group`, `/etc/subuid` or `/etc/subgid`.
- **Memory.** Each project reserves 768 MiB (512 MiB cluster, 256 MiB PostgREST) against an
  admission ceiling of 75 % of the host's memory (or of the daemon's cgroup limit, if lower);
  the platform containers come on top (gateway limit 1 GiB, control-plane database
  256 MiB), and so do the backup jobs, which admission does not count: at most four job
  containers run at once (two lanes of two), each limited to 512 MiB, most for seconds. A
  4 GiB host admits 4 projects; for N projects plan N × 768 MiB ÷ 0.75, plus 1.3 GiB for the
  platform and 2 GiB for the jobs.
- **Disk.** Each project has, on the projects filesystem, its disk quota (default 8 GiB),
  which also holds its WAL spool (the segments not yet pushed: normally one or two, more while
  pushes fail); and, on the repository filesystem, a repository quota of `repo_quota_factor`
  (default 2) times its disk quota. Size the repository filesystem for the sum of the
  projects' repository quotas, plus the control plane's (32 GiB), plus twice the largest
  project's (a fetch; `repo-capacity` calls it `replicator`): N projects at the defaults need
  N × 16 GiB + 32 GiB + 32 GiB. Less is
  allowed (`node check`, row `repo-capacity`, then says `overcommitted`): a repository holds
  what the project's data and its changes need, not its quota (docs/measurements.md has the
  sizes for 1 GiB of data), but a full repository filesystem fails every project's pushes at
  once. Worked example, five projects at the defaults: the projects filesystem holds
  5 × 8 GiB of project quotas plus the control plane's 32 GiB (`cp_disk_quota_mb`; 4 GiB more
  with a dashboard), 76 GiB; the repository filesystem 5 × 16 + 32 + 32 = 144 GiB. One project
  alone already needs 16 + 32 + 32 = 80 GiB of repository: a smaller one reads
  `overcommitted`, and `real-data-ready` says `repository filesystem overcommitted`. A
  filesystem is a little smaller than its partition; compare with `df -m`. Both can be grown
  later, online (`xfs_growfs`).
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

### Sizing

What is known, and what is not. Figures that were measured are in
[measurements](measurements.md), on a test node of 4 GiB and 24 cores.

- **Memory** is what admission counts, above: 768 MiB a project against 75 % of the host's
  memory, the platform containers on top. Measured at rest: the gateway 11 MiB, the
  control-plane database 114 MiB, the daemon 21 MiB resident, one idle cluster 64 MiB, one
  PostgREST 6 MiB; one cluster under 72 sessions fills its 512 MiB limit with page cache, its
  own memory peaking at 131 MiB. The test harness gives a node 4 GiB, 6 GiB with a dashboard
  or a pooler, 8 GiB with both, and 4 GiB more with the three services: use these as a floor
  for a node with those features. The working set of a node with 28 projects and every
  service on is **not measured** (the shared-tier rows of the measurements page are open),
  and neither is the gateway's memory at its connection limits, nor the backup jobs' (at
  most four at once, each limited to 512 MiB).
- **CPU:** **not measured**; no minimum is stated. Each cluster container is limited to one
  CPU.
- **Root disk:** **not measured**. What it holds: the binaries and, on a release install,
  the unpacked release, the pulled images (more with a dashboard, a pooler or the services),
  the old images an upgrade leaves unnamed until removed, and Docker's container logs.
- **Logs:** each container's Docker log is bounded at 30 MiB (the `local` driver, 10 MiB ×
  3, written to `daemon.json`); the daemon logs to the journal, which the platform does not
  bound: the host's journald settings do. A minimum log disk is **not measured**.
- **Data:** a project's disk quota (default 8 GiB) on the projects filesystem; the
  repository filesystem holds the backup repositories (the control plane's on every node,
  default quota 32 GiB, `cp_repo_quota_mb`) and each project's, of `repo_quota_factor` × its
  disk quota. Measured for about 1 GiB of table data: a full set of 300 MiB, a differential
  after every tenth row was rewritten of 328 MiB, the WAL of the load 373 MiB; a project that
  rewrites most of its pages daily keeps 2.5 GiB or more at the defaults
  ([measurements](measurements.md)).

## Install

A node is installed from source (a checkout, built on the host) or from a release (built once
on a build machine; the host builds nothing). The install script is the same.

### From source

The host builds: besides the prerequisites above it needs Go 1.25 or later (`go.mod`), GNU
make, bash, git, curl and coreutils (`make images` fetches the backup worker's source and
checks it against `images.lock`), and with a dashboard `flock` and 10 GiB of available memory
for the Studio build. As root, from a checkout:

```sh
make build                                  # bin/
make images PULL_ONLY=1                     # pinned images by digest; gateway and worker built
# with a dashboard (--studio-domain), instead of the line above:
make studio                                 # Studio image: many minutes, 10 GiB of memory
make images PULL_ONLY=1 DASH=1              # also postgres-meta and the wire proxy
# add SVC=1 to the make images line for Realtime and Edge Functions (below),
# POOLER=1 for a node with --pooler-label
```

Then:

```sh
scripts/install-node.sh --domain example.test --tls-cert /path/cert.pem --tls-key /path/key.pem
# or, for a development node with its own CA (it can never become a production node:
# see "The domain and development mode are fixed" below):
scripts/install-node.sh --domain example.test --dev
```

A dashboard node adds `--studio-domain S --studio-tls-cert F --studio-tls-key F`. Over a
session without a terminal, add `--ack-escrow` and capture the key as
[`supapaced init`](#supapaced-init) says (the key-encryption key).

The script, which is safe to rerun:

1. checks for root, `bin/supapaced`, `bin/supapace-arch`, `systemctl`, `dockerd`, `nft` and
   `kernel.yama.ptrace_scope` (a kernel without Yama is refused), that `/var/lib/supapace/projects` is the topmost mount, XFS with `usrquota` and `prjquota`
   (or `pqnoenforce`), and that `/var/lib/supapace/repo` is the topmost mount, XFS of its own
   with `usrquota`, `nosuid`, `nodev` and `noexec`;
2. makes `/var/lib/supapace` root 0700;
3. writes `/etc/modprobe.d/supapace.conf` (`install br_netfilter /bin/false`),
   `/etc/modules-load.d/supapace.conf` (`nf_conntrack_bridge`, `nft_connlimit`,
   `nft_reject_inet`; it prints the `modprobe` command when one is not loaded, and runs
   none) and
   `/etc/sysctl.d/90-supapace.conf` (`kernel.core_pattern = core`,
   `fs.protected_hardlinks = 1`, `fs.file-max = 9223372036854775807`, and
   `kernel.yama.ptrace_scope = 1` where the host had 0; do not override these in a later
   sysctl file) and applies the latter;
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
licence, the licences of the fonts the gateway serves (`internal/gateway/fonts/OFL-inter.txt`,
`OFL-manrope.txt`, `OFL-source-code-pro.txt`),
and `SHA256SUMS`, sha256sum's list of every other file. The upstream images are not in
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
   pooler only with `--pooler-label`, or when the node file already names them; the three
   services' only when the script runs with `SP_SVC=1`, below);
4. goes on as from source (step 3 of the list above onward).

Docker must be running when the script starts on a release. Each `docker load` has 60 s; one
that runs out (a slow disk) fails the install before it writes any file of the host: run it again.

### The services' images

Realtime, Edge Functions and Auth (`supapace service enable REF realtime|functions|auth`, on a node
with a studio domain) run pinned upstream images that a node does not fetch unless asked: a
node without the services pulls nothing for them. Storage has an entry in the lock, pulled
with the others, but is not built in this release (its enable ends `not_built`). The daemon
does not pull them:
`service enable` on a node without them fails. They are the `realtime`, `storage`,
`edge_runtime` and `auth` entries of `internal/nodecfg/images.lock`, pulled by their digests (Docker
checks every pulled layer against the digest):

- from a release, at install: run the script with `SP_SVC=1`,
  `SP_SVC=1 /root/supapace-rel/scripts/install-node.sh --domain …`;
- from a release, on a node already installed (and at every upgrade of such a node, below):
  `SP_SVC=1 /root/supapace-rel/scripts/cache-images.sh --pull-only`, from the unpacked
  release the node runs;
- from source: `make images PULL_ONLY=1 SVC=1` (with `DASH=1` for the dashboard's).

Check: `docker image inspect public.ecr.aws/supabase/realtime@sha256:…` (the digest of the
lock) answers for each of them.

Auth also sends mail. A node may have one default mailer for the projects that name no mail
server of their own (`supapace node smtp set --host … --port 465|587 --user … --password-file …
--from …`, see [the node's mailer](operations.md#the-nodes-mailer)); without one, and without
its own, a project's Auth sends no mail, confirms no address and has sign-up closed.

### The units

- `supapace-nft.service` (oneshot) runs `supapaced nft load` before Docker starts and again
  whenever the distribution's `nftables.service` is restarted or reloaded (that service
  replaces the whole ruleset); after a stop and start of that service the daemon's drift check
  reloads the tables within 10 s. It has no stop action: stopping it leaves the tables in place.
- `/etc/systemd/system/docker.service.d/10-supapace.conf` makes Docker require the tables
  unit and both data mounts, and pull in the daemon.
- `supapaced.service` requires both data mounts, runs `supapaced serve` as root with `UMask=0077`, restarts it one
  second after any exit, is part of Docker's lifecycle and keeps `/run/supapace` (0700)
  across daemon restarts. Its binary path `/usr/local/bin/supapaced` is fixed. The daemon
  logs to the journal: `journalctl -u supapaced`.

### `supapaced init`

```
supapaced init --domain D [--dev] [--no-systemd] [--ack-escrow] [--tls-cert F --tls-key F]
    [--studio-domain S [--studio-tls-cert F --studio-tls-key F]]
    [--pooler-label L [--pooler-tls-cert F --pooler-tls-key F]]
    [--flow-limits on|off] [--public-addr A]...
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
or with `--dev` added or dropped, is refused before anything is written (`this node was
initialised with --dev; run init with --dev`). A development node therefore never becomes a
production one. To move a host from `--dev` to operator certificates, or to another domain:
remove the node ([Removing a node](#removing-a-node), steps 1 to 9; keep the images), re-make
both data filesystems (`umount`, `mkfs.xfs -f`, update the UUIDs in `/etc/fstab`, `mkdir -p` the two mount
points, which step 9 removed, mount) or
empty them, then install again without `--dev`. Nothing carries over: the new node has a new
key-encryption key, control plane and projects. Do not reinstall on filesystems that still
hold the old node's files: a fresh install whose projects filesystem holds a control-plane
database starts that database again.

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
and writes no `kek.escrowed` marker. The prompt reads standard input: in a session without a
terminal (a remote command, automation) it reads nothing, init stops with `key escrow not
acknowledged; run init again to see the key`, and so does the install script.

`--ack-escrow` prints the key and acknowledges it at once, without a prompt: use it there,
and send standard output to a file only root can read, since the key is in it. The install
script passes the flag to init and writes its own progress to standard error:

```sh
(umask 077; scripts/install-node.sh --domain example.test … --ack-escrow >/root/sp-install.out)
grep -A2 '^Key-encryption key' /root/sp-install.out   # the 64 hex digits
# copy them offline (not to another file on this host), then:
shred -u /root/sp-install.out
```

The acknowledgement is final: init never shows the key again, and its only copy on the node
is `/etc/supapace/kek` (see also [the escrow set](operations.md#the-escrow-set)).

The key is never replaced: if the key file is damaged
after the acknowledgement, init refuses and asks for the escrowed key. To put it back, write
the 32 bytes as a root-owned regular file of mode 0400 (in bash; `xxd` is in the vim package
on some distributions):

```sh
read -rs HEX            # paste the 64 hex digits; not echoed, not in history
(umask 077; printf '%s' "$HEX" | xxd -r -p >/etc/supapace/kek); chmod 0400 /etc/supapace/kek
unset HEX
```

Without the key, no project secret on the node can be read: a node that loses its key file
with no offline copy has lost them.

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
  include serverAuth. A wildcard certificate is issued by DNS validation: the gateway answers
  port 80 with a redirect to HTTPS and serves no other path there. To renew, see
  [renewing certificates](#renewing-certificates).
- **Development CA (`--dev`):** init issues a CA name-constrained to the domain and the
  gateway's ingress address, and a server certificate for `*.<domain>` valid 825 days,
  re-issued from the same CA when it cannot be loaded or expires within 30 days. Clients trust
  `/etc/supapace/ca/ca.pem` (`project keys` prints its path as `ca_cert`). The `dev-mode`
  marker makes the host-global rows `core_pattern`, `br_netfilter`, `file-max`,
  `protected-hardlinks`, `kernel-modules` and `process-visibility` informational; every
  other row stays as it is.
- **Pooler hosts (a node with `--pooler-label L`):** a project's pooled connections go to
  `<ref>.<L>.<domain>` on TCP ports 5432 (session mode) and 6543 (transaction mode), which
  the pooler publishes on every IPv4 address of the node; open both. Those names are two
  labels below the base domain, so the operator certificate's `*.<domain>` does not cover
  them: the pooler has its own pair, `--pooler-tls-cert`/`--pooler-tls-key`, whose
  certificate must name `*.<L>.<domain>` and nothing else (no other name, no IP address),
  required with `--pooler-label` except on a development node, whose CA issues it. Point
  `*.<L>.<domain>` at the node's public IPv4 address (a `*.<domain>` record covers it only
  where your DNS service extends a wildcard over several labels and no record exists at
  `<L>.<domain>`). Clients connect with `sslmode=verify-full` against that name: `supapace
  project connection REF --role owner` prints the connection string. To renew, see
  [renewing certificates](#renewing-certificates).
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

### Ports and firewalls

Inbound, from clients, to the node's public IPv4 address:

- TCP 443: the gateway (project APIs, and the dashboard on a node with a studio domain);
- TCP 80: optional; the gateway answers every request there with a `308` redirect to the same
  URL over HTTPS, and nothing else;
- TCP 5432 and 6543: only on a node with a pooler label (above);
- your own SSH. The install refuses, before it changes anything, when another process already
  listens on TCP 443 or 80 (a rerun on a node whose own gateway holds them is not refused).
  Nothing else of the platform listens on the host's addresses: clusters,
  PostgREST and the control-plane database have no published port.

Outbound, from the host: the image registries at install and upgrade; the issuer's token
endpoint ([code flow](#dashboard-sign-in)); the off-site store and the alert destination where
declared; and, from function runtimes and clusters with the outbound option, the public
addresses and resolvers above. The node never fetches an issuer's keys. From the projects' Auth
servers: public IPv4 addresses only, TCP 443 (external sign-in providers), 465 and 587 (mail
servers), and name resolution as the function runtimes have it; never port 25. A firewall in
front of the node must let those leave for Auth to send mail and to sign in through a provider.
The Auth servers' network is the node file's `auth_subnet` (a default when absent: a node made
before Auth gets it at the daemon's next start, without a new `init`).

The node's tables are not a host firewall: they filter what enters and leaves the platform's
bridges, open nothing and close nothing else, and leave every other table alone. Published
ports reach the gateway as routed (forwarded) traffic, through Docker's own rules, not
through the host's input chain. A firewall of your own, on the host or in front of it (the
provider's network firewall), must therefore admit the ports above, and on the host must not drop
forwarded traffic to them. With Docker's iptables backend (row `docker-firewall-backend`)
Docker puts its chains at the head of the `FORWARD` chain, ahead of any final reject rule
already there; a rule placed before them, or a drop in another table
at the forward hook, refuses clients. `supapace node check` reads the
node's own tables and Docker, never another firewall: a closed port is no failing row. Test
from another machine after the install and after each reboot (`curl -sI
http://<ref>.<domain>/` → `308`, and the REST request of the
[smoke test](#smoke-test-after-install) → `200`).

### Renewing certificates

The node renews nothing: the operator pair (and the studio and pooler pairs) are yours to
renew before they expire, by DNS validation for the wildcards. `supapace node check` warns 30
days ahead: its row `certificates` fails, without blocking, naming the file and the days left. A
development node's own server certificate is the exception: `supapaced init` re-issues it
when run within 30 days of its expiry (above).

To load a renewed pair, run `supapaced init` again (not the install script, which restarts
Docker), as root, with the same `--domain` and the pairs that changed:

```sh
supapaced init --domain example.test --tls-cert new-cert.pem --tls-key new-key.pem \
    [--studio-domain studio.example.test --studio-tls-cert F --studio-tls-key F] \
    [--pooler-label L --pooler-tls-cert F --pooler-tls-key F]
```

Init checks each pair as at the install and changes nothing else. The gateway is re-created
with the new project and studio certificates at the daemon's next repair round, within 60 s;
requests in flight at that moment are cut, so there is no reload without that short break.
The pooler's pair is copied into place at the same round and served without re-creating the
pooler. Check what each port serves: `openssl s_client -connect <ref>.<domain>:443 -servername
<ref>.<domain> </dev/null 2>/dev/null | openssl x509 -noout -enddate`, and for the pooler
`openssl s_client -starttls postgres -connect <ref>.<L>.<domain>:5432 </dev/null 2>/dev/null |
openssl x509 -noout -enddate`.

## The node file (`node.json`)

`/etc/supapace/node.json` (root, 0600 in a 0700 directory) is written by the first
`supapaced init` and read at every daemon start and by the `supapaced` commands `init`,
`alert`, `escrow` and `offsite check`. It is loaded strictly: an unknown key, a value of the
wrong type or one that fails validation makes the daemon exit before any containment step,
and systemd restarts it every second (`journalctl -u supapaced` names the key). Back the file up before you edit
it, then `systemctl restart supapaced`; a key is in force from the daemon's next start. A later
`supapaced init` keeps every value but those its flags set (`no_flow_limits`, `public_addrs`,
`studio_domain` and `pooler_label` once). Two commands write the file, `supapaced init` and
`supapaced images upgrade`, each by rename and each holding a lock on `/etc/supapace` for its
whole run: one started while the other runs refuses and writes nothing. The daemon never
writes it.

"Fixed" below means: written by the first init, never to be edited on a node that has
started. Every key the daemon reads:

| Key | Type | Default | What it does |
|---|---|---|---|
| `node_id` | string | `local` | The node's name in alert documents, dashboard tokens and the services' derived secrets. Fixed. |
| `domain` | string | `--domain` | The base domain; project hosts are `<ref>.<domain>`. Fixed: init refuses another. |
| `project_block` | IPv4 network | `10.213.0.0/16` | The project networks. Fixed. |
| `slice_prefix` | integer | `26` | Each project network's prefix length. Fixed. |
| `platform_subnet` | IPv4 network | `10.212.0.0/21` | The `platform` network. Fixed. |
| `platform_ip_range` | IPv4 network | `10.212.6.0/23` | Docker's dynamic range inside it. Fixed. |
| `gateway_ip` | IPv4 address | `10.212.0.2` | The gateway on `platform`. Fixed. |
| `ingress_subnet` | IPv4 network | `10.212.8.0/24` | The `ingress` network. Fixed. |
| `gateway_ingress_ip` | IPv4 address | `10.212.8.2` | The gateway on `ingress`. Fixed. |
| `docker_pool` | IPv4 network | `10.214.0.0/16` | Docker's default address pool, written to `daemon.json`. Fixed. |
| `docker_pool_size` | integer | `26` | The pool's network size. Fixed. |
| `uid_base` | integer | `700000` | The first project uid and gid. Fixed. |
| `uid_count` | integer | `65536` | How many uids and gids projects may take. Fixed. |
| `mem_alloc_mb` | integer | 75 % of memory at the first init | The admission memory ceiling, MiB; written into the store at every start. Not recomputed by a later init: edit it when the host's memory changes. |
| `pids_alloc` | integer | 75 % of `kernel.pid_max` at the first init | The admission ceiling of processes, as `mem_alloc_mb`. |
| `retention` | duration | `168h` | The backup recovery window ([the schedule](operations.md#backups-the-schedule)). |
| `retention_full` | integer | unset | Full sets kept, 1 to 99, in place of the count from `retention`. |
| `dev_schedule_day` | duration | unset | Development nodes only: the schedule's day, `1m` to `24h`. Ignored elsewhere. |
| `repo_quota_factor` | integer | `2` | A project's repository quota as a multiple of its disk quota, 1 to 8. |
| `uplinks` | list of strings | interfaces with a default route at the first init | The uplinks the `uplinks` and `docker-networks` rows check. Edit when the host's uplink changes. |
| `images` | object | `images.lock` at the first init | `postgres`, `postgrest`, `control_plane` (pinned by digest), `gateway` and `worker` (always `supapace-gateway:local` and `supapace-worker:local`). Kept by a later init; moved to the running build's lock only by `supapaced images upgrade` ([upgrading](#upgrading)). Every other pinned image comes from the running build's `images.lock`. |
| `backup_subnet` | IPv4 network | `10.212.9.0/24` | The backup network. Fixed. |
| `cp_disk_quota_mb` | integer | 32768 (2048 on a development node) | The control-plane database's disk quota, MiB. |
| `cp_repo_quota_mb` | integer | 32768 (2048 on a development node) | The control plane's repository quota, MiB. |
| `studio_domain` | string | unset | The dashboard's domain (`--studio-domain`); unset: no dashboard and no services. Set once. |
| `dashboard_mcp` | boolean | `false` | The node's switch for the project MCP endpoint (see `docs/operations.md`, "The project MCP endpoint"); it needs `studio_domain`. A project also needs its `mcp` service enabled. |
| `pooler_label` | string | unset | The pooler zone `<label>.<domain>` (`--pooler-label`). Set once. |
| `public_addrs` | list of IPv4 addresses | unset | The addresses the outside sees the node under (`--public-addr`, at most 32). Validated and kept; no feature of this release acts on it. |
| `no_flow_limits` | boolean | `false` | `true`: the node has no flow-limit table (`--flow-limits off`). |
| `egress_subnet` | IPv4 network | `10.212.10.0/24` | The outbound network of clusters given the outbound option: private, at least a `/27`. Set it before any project uses the option. |
| `proxy_max_conns` | integer | `2144` | The node's connection ceiling (admission); 200 to 2190 on a node with a pooler label. |
| `rest_idle_stop_s` | integer | `0` | Seconds without a request after which a project's PostgREST is stopped, woken by the next request; 0 to 86400, `0`: never. |
| `offsite_window_s` | integer | unset | Read by no step of this release; init refuses it on a node that is not a development node. |
| `rekey_settle_s` | integer | unset | Development nodes only; init refuses it on any other node. |
| `fn_idle_stop_s` | integer | unset | Development nodes only: a function runtime's idle period. Ignored elsewhere. |
| `edge_subnet` | IPv4 network | `10.212.16.0/21` | The functions network: private, large enough for a runtime per project. Set it before any project enables functions. |
| `auth_subnet` | IPv4 network | `10.212.24.0/21` | The Auth servers' network: private, large enough for a server per project. A node file without it takes the default at the next start; set it there when another network of the node overlaps the default, before any project enables Auth. |
| `storage_quota_mb` | integer | `20480` | Accepted and validated (not negative); no step of this release applies it. |
| `functions_dns` | list of IPv4 addresses | `1.1.1.1`, `9.9.9.9` | The function runtimes' resolvers, one to three public addresses ([TLS and DNS](#tls-and-dns)). |
| `outbound_dns` | list of IPv4 addresses | unset | The resolvers of clusters with the outbound option, one to three public addresses. |

Every network above must be disjoint from the others; validation refuses an overlap. The
dashboard and the services have no switch of their own here: both need `studio_domain`, and a
service is turned on per project with `supapace service enable`.

## Dashboard sign-in

A node with a studio domain (`--studio-domain`, from a release made with `DASH=1`) serves the
dashboard. **The platform bundles no sign-in service of its own**, for the dashboard or for
projects: people sign in at an OpenID Connect issuer you run or rent, and the gateway checks
the ID token it returns. Until an issuer is set, every sign-in answers `503`.

**DNS and TLS.** The studio domain is its own name, neither under the base domain nor above
it. Point both `<studio-domain>` and `*.<studio-domain>` at the node's public IPv4 address
(the gateway, ports 443 and 80). The hosts are:

- `sign-in.<studio-domain>` — the sign-in host: the issuer's callback; `/`, the signed-in
  person's projects; and, for a dashboard admin, `/team`, the node's people and invitations,
  where the admin invites an e-mail address and changes or removes anyone's access (`sign-in`
  is reserved: no ref can take it);
- `<ref>.<studio-domain>` — one project's dashboard;
- `<studio-domain>` itself — redirects `/` to the sign-in host and answers nothing else.

The studio certificate pair (`--studio-tls-cert`, `--studio-tls-key`) names
`<studio-domain>` and `*.<studio-domain>`. Each host sends HSTS for itself only.

**At the issuer**, register one client for the dashboard. The gateway speaks two flows; pick
the one the issuer offers and name it when you register the issuer on the node (`--flow`).

- Redirect URI, exactly, for both: `https://sign-in.<studio-domain>/-/auth/callback`.
- `--flow implicit` (the default): `response_type=id_token`, `response_mode=form_post`,
  `scope=openid`, with `nonce` and `state` — an implicit-flow client that posts the ID token to
  the redirect URI as a form. No client secret is used and the node calls nothing at the
  issuer.
- `--flow code`: the authorization-code flow, for an issuer that offers `response_type=code`
  only. The gateway sends `response_type=code`, `response_mode=query`, `scope=openid`, `nonce`,
  `state` and a PKCE challenge (`code_challenge_method=S256`); the issuer redirects the browser
  back with `code` and `state` in the query. The node daemon then redeems the code at the
  issuer's token endpoint (`--token-url`): one `POST` of `grant_type=authorization_code`,
  `code`, `redirect_uri` and `code_verifier`, and reads `id_token` from the JSON answer. The
  client is either **public** (no secret: the form carries `client_id`, and PKCE is what binds
  the code) or **confidential** (`--client-secret-file`: the client id and the secret as HTTP
  Basic, `client_secret_basic`). The issuer must therefore accept PKCE with S256, return an
  `id_token` from the token endpoint with the `nonce` of the authorization request, and, for a
  public client, allow the code grant without a secret. An access token or refresh token in
  the answer is ignored; no userinfo endpoint is called.
- After a log-out on a dashboard host the next sign-in there sends `max_age`: the issuer must
  honour it and return `auth_time`, or that browser cannot sign in on that host again until
  its marker (a cookie of 30 days) is gone. This holds for both flows.
- The ID token, whichever way it arrives: signed RS256 by an RSA key of 2048 to 4096 bits; `iss`
  exactly the issuer you register below; `aud` the client id (or an array holding it, with
  `azp` equal to the client id when the array has more than one member; a present `azp` must
  equal it); `exp` and `iat`, with 60 s of leeway and `iat` at most 600 s old; `nbf`, when
  present, at most 60 s ahead; `nonce`; `sub` of 1 to 255 printable ASCII characters; at most
  8 KiB. `name`, when present, is shown as the person's name. `email`, when present, is the
  person's address: a label and a way to name them, never the key (see Members, below); it is
  taken only when `email_verified` is absent, `true` or `"true"`. No other claim is read: no role
  or group claim maps to anything.
- The gateway asks for `scope=openid` and no other scope. For people to have an address, set the
  issuer's client so that its ID token carries `email` (and `email_verified`, when the issuer
  issues it) for that scope: a claim mapping or a default scope of the client, in the issuer's
  terms. Without it everything works by `sub`: the pages show it, the `--email` forms find nobody
  and an invitation is never taken up.

**On the node**, register the issuer (stored in the control plane; the gateway applies it
from its dashboard file):

```sh
# an issuer of the implicit flow
supapace dashboard issuer set --issuer https://issuer.example.test --client-id CLIENT_ID \
    --authorize-url https://issuer.example.test/authorize --jwks issuer-jwks.json \
    [--end-session-url https://issuer.example.test/logout] [--session-hours 8]

# an issuer of the authorization-code flow
supapace dashboard issuer set --issuer https://issuer.example.test --client-id CLIENT_ID \
    --authorize-url https://issuer.example.test/authorize --jwks issuer-jwks.json \
    --flow code --token-url https://issuer.example.test/token \
    [--client-secret-file client-secret.txt] [--token-ca issuer-ca.pem] \
    [--end-session-url https://issuer.example.test/logout] [--session-hours 8]

supapace dashboard issuer show   # flow, token_url, client_secret "set" or "none"; never the secret
supapace dashboard show          # exit 0 once in_force is true
```

The values come from the issuer's discovery document (`/.well-known/openid-configuration`):
`issuer`, `authorization_endpoint`, `token_endpoint`, and the document at `jwks_uri` saved as
the `--jwks` file. The node reads none of them by itself. `end_session_endpoint` is optional:
an issuer without one is registered without `--end-session-url`.

`issuer set` replaces the whole registration: give every flag again when you change one, the
secret file included (a registration set without `--client-secret-file` has no secret).

`--jwks` is a file: the node never fetches the issuer's keys, so after the issuer rotates
them, run `dashboard issuer set` again with the new set (1 to 16 RSA signing keys: a set
with more is refused). `--end-session-url` only adds a link to
the issuer's log-out on the signed-out page; nothing is sent to it.

**One provider for the dashboard and for projects.** A key set that holds a project's anon or
service_role key is always refused. A key set that holds a key some project trusts as its
*issuer* key — the usual case when one provider, signing all its clients with one key, serves
both the dashboard and a project's users — is refused unless you add
`--shared-with-projects`. With it you assert that the dashboard and those projects do use the
same provider, and you accept the consequence: whoever controls that key can sign anyone in to
the dashboard as any member. The answer names the projects (`shared_projects`),
`dashboard issuer show` reports the acceptance (`shared_with_projects`), and it is not
inherited: every later `dashboard issuer set` — a key rotation, a change of flow — needs the
flag again for as long as a project holds the key; the refusal says so. The projects are not
asked: `project create` and `project issuer set` take the dashboard issuer's key as they take
any other.

What keeps the two apart when they share a key is the audience, checked in both directions:

- an application's ID token at the dashboard is refused by the dashboard's own check — `aud`
  must be the dashboard's client id (and `azp`, when present, too), and the token must carry
  the `nonce` of a sign-in this browser began;
- the dashboard's ID token on a project's API is refused **only by that project's audience
  list** (`supapace project settings REF --set aud=APP_CLIENT_ID`). A `default_role` is
  therefore refused without an audience list, and the gateway gives the role to no token of a
  project whose list is empty. Give every project that shares the provider an audience list
  that names its own application's client and not the dashboard's.

**The token endpoint call** (`--flow code` only) is the one request the node makes to the
issuer. The gateway cannot make it — nothing is routed out of its networks, and that is
unchanged, as is the firewall — so it hands the code and its PKCE verifier to the node daemon
over the daemon's local socket, and the daemon calls `--token-url` from the host:

- the address is the one you registered; nothing a browser or a token sends can change it, and
  the request carries only the code, the verifier, the redirect URI above and the client. Any
  https address is taken, a private or loopback one included: an issuer on the node's own
  network is a registration like another, and the address is the operator's alone to set;
- `https` only; no proxy; a redirect is not followed; TLS 1.2 or later, verified against the
  host's certificate authorities, or against `--token-ca` alone when given (PEM; for an issuer
  whose certificate a private authority signed);
- one attempt, 5 s at most, an answer of at most 64 KiB of `application/json`; at most four
  calls at a time — a sign-in that finds four under way waits up to 2 s for its turn — and,
  however many sign-ins are attempted, five a second (after a burst of twenty); a sign-in
  beyond either bound is told to try again. One address (an IPv4 address, an IPv6
  /64) is held to one a second after a burst of ten, so that one address cannot use up the
  rest; many addresses at once still can, and members are then told to try again;
- a code is sent once: the gateway refuses a second presentation without asking the issuer.
  It remembers the codes it sent for twenty minutes, 4,096 at most, and not across its own
  restart; beyond that the issuer's own rule, that a code is redeemed once, is what holds;
- the secret of `--client-secret-file` (1 to 255 printable ASCII characters; a final newline
  is ignored; a file that others can read is refused) is stored sealed with the node key, is
  opened only for this call, and is never printed or logged. Delete the file once the command
  has succeeded. It is sent as HTTP Basic, the client id and the secret each form-encoded
  first, as the OAuth specification says. An issuer that compares the raw value instead refuses
  a secret holding characters outside `A-Z a-z 0-9 - . _ ~`: sign-ins then count
  `exchange_refused` and the daemon's log says `HTTP 401`; give that client a secret of those
  characters. Sending the secret in the form (`client_secret_post`) is not offered;
- the daemon must be running. While it is stopped or restarting (during an upgrade, for one),
  or while its database does not answer, or while the gateway cannot reach the daemon's wake
  socket (`supapace node check`, row `wake-socket`), a new sign-in ends on "Sign-in is not
  available at the moment. Try again shortly." (a `503` page that can be reloaded safely; its
  Try again link starts a new sign-in) and is counted `exchange_unavailable`; members already
  signed in are not affected. With the implicit flow a sign-in asks the daemon nothing;
- a sign-in whose code cannot be redeemed ends on a fixed page; what the issuer answered is
  never shown to the browser. The daemon's log names the reason at most once a minute
  (`journalctl -u supapaced | grep 'code was not redeemed'`), and the gateway's sign-in line
  counts `exchange_refused`, `exchange_unavailable` and `code_replayed`.

The node must be able to resolve the issuer's host name and reach its port from the host
itself; a host firewall of your own must allow that outbound connection. The browser, not the
node, reaches the authorize and end-session addresses.

**When a sign-in fails.** What the browser shows, and where the cause is named. The gateway
counts every sign-in answer by cause, one line a minute (`supapace node logs --container
gateway --tail 1000 2>&1 >/dev/null | grep 'dashboard sign-in'`: the lines are on standard
error); the code flow's redemption is in the
daemon's log (`journalctl -u supapaced | grep 'code was not redeemed'`).

| The browser shows | Cause counted | Usual cause |
|---|---|---|
| `503` on every sign-in | — | no issuer in force: `supapace dashboard show` |
| an error page of the issuer, no return | — | redirect URI or client id not as registered at the issuer |
| "Sign-in did not complete." | `issuer_error`, `state`, `token_form` | the issuer returned an error (the person is not allowed this client, consent refused), or the callback was malformed |
| "Sign-in could not be completed." | `exchange_refused` | the token endpoint refused the code: wrong secret (`HTTP 401` in the daemon's log), public client without PKCE or code grant at the issuer |
| the same | `token_key`, `token_signature` | the `--jwks` file lacks the key the issuer signs with: save it again, `issuer set` again |
| the same | `token_claim`, `token_time` | `--issuer` or `--client-id` not exactly the token's `iss` and `aud`; the host's clock |
| "Sign-in is not available at the moment. Try again shortly." | `exchange_unavailable` | the daemon is down, the token endpoint unreachable from the host (resolver, outbound firewall, `--token-ca`), the bounds above, or row `wake-socket` |
| "… the sign-in service did not confirm a new authentication …" | `token_auth_time` | after a log-out, an issuer that ignores `max_age` or sends no `auth_time` |
| "This browser did not keep the sign-in cookie." (or "Sign-in could not be completed." when it sent another sign-in cookie) | `binding` | cookies blocked for the studio domain |
| "No project is shared with … yet." (or "You are signed in, but you are not a member of any project.") | `ok` | sign-in works: invite the person (below) |

**Members.** Access is per project and per person, kept on the node: a member is an issuer
and a `sub` with a role, `owner`, `developer` or `read_only` (`supapace member add REF
--subject SUB --role ROLE`; `--issuer` defaults to the dashboard issuer). Only the dashboard
issuer's ID tokens sign anyone in, so a member stored under another issuer is not admitted
to the dashboard while that issuer is not the dashboard's (a token of the
[project MCP endpoint](operations.md#the-project-mcp-endpoint) issued for such a member is
taken all the same: revoke it or remove the member). A session lasts `--session-hours` (1 to 8) on the
host it was made for; `supapace dashboard revoke ISSUER SUB` ends every session of a person
on the node. What a removal or a lowered role rotates is in `supapace member remove --help`.
A `read_only` member reads every table of the project's database through SQL, the `auth` schema included
(sessions' refresh tokens, password hashes): on a project with [Auth](operations.md#auth) a read-only member
can therefore act as any of its end users. Give the role accordingly.

The member is matched on the token's `iss` and `sub` alone; an e-mail address is a label and a
way to name a person, never the key. The gateway takes the token's `email` claim, when it is
printable ASCII and `email_verified` is absent, `true` or `"true"`, in one form (letters
lowered), keeps it in the session and
reports each such sign-in to the daemon, which records which `sub` last signed in with which
address. The report is best effort: it delays a sign-in by four seconds at most and never fails
it; a daemon that does not answer in that time is counted `seen_unavailable`, and a sign-in
while four reports are in flight sends none and is counted `seen_skipped`. A sign-in not
recorded takes up its invitations at the person's next sign-in, not at a reload.

**The first admin.** The operator names one from the node once that person has signed in at
the sign-in host (so the node knows their address): `supapace dashboard admin add --email E`
(an address no one has signed in with yet is refused; if it is refused after the person signed
in, their token carried no address the gateway takes, see the ID token above, or the sign-in
was not recorded and they sign in again); `--subject 'SUB'` names one by `sub`. `--email` names
whoever the gateway last reported with that address, `--subject` the person itself
([what the address is worth](operations.md#dashboard-e-mail-addresses-and-invitations)).

**Adding people.** A dashboard admin opens **Team** on the sign-in host, **Invite member**,
and gives a role, a project and the person's e-mail address. An address someone has already
signed in with is granted at once; any other becomes an invitation, valid seven days, that the
daemon applies when a person signs in with that address. No mail is sent: tell the person to
sign in. Until then the invitation is listed on the Team page, where it can be cancelled; the
person's own page says that nothing is shared with their address yet, to reload a few
seconds after being invited and, if nothing is shared then, to log out and sign in again. The operator can do the same from the node (`supapace member add
REF --email E --role ROLE`, or `--subject 'SUB'` for a `sub` known otherwise; quote it for the
shell: a `sub` is any printable ASCII, up to 255 bytes).

A person whose token carries no e-mail still sees their own `sub` at the foot of the projects
page and, when they open a project they are not a member of, on that refusal page,
exactly as the verified token carried it; no other page and no log line before the person is a
member shows it (a dashboard admin's changes are logged with the admin's own `sub`, member or
not). On the Team page a member whose e-mail is not known is shown by `sub`, with a note that
they have not signed in since e-mails are recorded.

Removing a member does not end a session that is already open. A member added back within the
session lifetime finds the old session valid again. `supapace dashboard revoke ISSUER SUB`
ends every session of that person on the node; the person can sign in again afterwards.

Log out ends, on the server, every dashboard session the browser it ran in holds on this node:
a copy of those session cookies is refused for every new request from the moment the log-out
page answers (within a second, as the dashboard file arrives, in the rare case that the
gateway's memory of 4,096 log-outs is full), on every project host and the sign-in host, also on projects the log-out did not
visit (past 16); a live-update socket opened with a copy closes within 15 s. The sessions of a
browser are those made since it kept its sign-in cookie (`__Host-sp-browser`, on the sign-in
host, 30 days): a browser that dropped that cookie between two sign-ins has sessions the
log-out does not reach on the server, though the chain still clears them in the browser.

What a log-out does not end:

- the same person's sessions in other browsers: they stay valid (a ninth browser within the life
  of a log-out ends every browser's sessions of that person);
- the person's MCP tokens;
- anything for a person who, when logging out, is a member of no project and no dashboard admin
  (removed from every project, or from the admin list, before logging out): nothing is recorded,
  and if the person is added back within the session lifetime, a copied cookie works again. Pair
  such a removal with `supapace dashboard revoke` when a copy is feared. A dashboard admin's
  log-out is recorded whether or not the admin is a member of a project.

The gateway refuses the copy at once and asks the daemon to record the log-out; the daemon
stores it and writes it into the dashboard file, so it holds across a restart of the gateway.
If the daemon is down (or busy past 2 s), the gateway keeps the log-out in memory and sends it
again every 5 s until the daemon has it; the signed-out page says at that moment that the node
has not recorded it yet. A restart or re-creation of the gateway before then forgets it, and an
upgrade that changes the gateway re-creates it: such a log-out is then lost, and a copy of that
browser's cookies works again until it expires. `supapace dashboard revoke ISSUER SUB` covers
that case: it ends every session of that person in every browser, and the person's MCP tokens
made before it, and survives every restart. When the node cannot record it at all (no room, or
the person is no longer a member), the page says so, and that a copy keeps working until the
session ends. The page says any of this only to the browser that logged out, within a minute, on
a proof the gateway signed; opened any other way it says only that the sign-in page's session is
ended. `supapace dashboard show` counts the log-outs in
force (`log_outs`; text: `browser log-outs in force: N`); a log-out lives as long as the
longest session, then goes. The gateway's sign-in line counts `log_out`, `log_out_pending`
(not recorded yet when the page answered), `log_out_folded` (a ninth browser of one person:
the record then covers every browser of that person) and `log_out_full` (no room).

**The project page** (`/`) and **the Team page** (`/team`) have the look of the dashboard the
projects open in: a top bar with the signed-in person's e-mail (else their name, else their
`sub`) and Log out, and a sidebar, Projects and, for an admin, Team, that folds to its icons
(the choice is kept in the browser). Their fonts are the dashboard's body, heading and code
fonts (Inter, Manrope, Source Code Pro), files the sign-in host serves to anyone
(`/-/font/inter.woff2`, `/-/font/manrope.woff2`, `/-/font/source-code-pro.woff2`, public files
under the SIL Open Font License); the pages load nothing from any other origin, and work with
scripting off. `/` has no form for anyone. The Team page lists one row per person over every
project, with their access, and the pending invitations; **Manage access** opens a sheet with
one role per project of the node, each saved on its own, and what lowering or removing a role
replaces and what stays valid (an owner's or a developer's database password stays valid; an
owner changes it with "Reset database password" under Database Settings). A change by `sub` takes none with a space at either end: such a paste would name a
person who never signs in.

**Dashboard admins.** An admin's change from the page is the change `supapace member add`,
`set-role` or `remove` makes with its defaults, made by the daemon, which checks again that the
person is an admin.
The gateway makes one change at a time and logs one line per change (`dashboard member change
by ISS SUB: ref REF issuer ISS subject SUB role ROLE: OUTCOME`, or `ref REF e-mail E role ROLE:
OUTCOME` for a change by e-mail, role `""` for a removal or a cancelled invitation); its
sign-in line counts `admin_change`, and the refused posts `admin_token` (a form that is not of
the session's page) and `admin_not_admin`.

**Trying it without a real issuer.** The repository's stand-in, `cmd/sp-dashstub issuer`, has
no discovery document: register it with `--flow code`, `--authorize-url https://HOST/authorize`
and `--token-url https://HOST/token`, plus `--token-ca` for its certificate. Its flags:
`--listen ADDR --cert FILE --key FILE --signing-key FILE --issuer ISS --client-id ID
--subject-file FILE [--client-secret-file FILE]`. The signing key is a PKCS #8 RSA key in
DER form, not PEM and not the PKCS #1 form some `openssl genpkey -outform DER` builds write:
`openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 | openssl pkcs8 -topk8 -nocrypt
-outform DER -out signing.der`.
Nothing prints its key set: write `{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":K,
"n":N,"e":"AQAB"}]}` yourself, with `kid` the RFC 7638 thumbprint of the public key (base64url
of the SHA-256 of `{"e":"AQAB","kty":"RSA","n":"N"}`), which is the `kid` the stand-in signs with.
The subject file says who signs in: its first line is the `sub`, a second line, when there is
one, the token's `name`. It is read again at every request, so editing it switches the person.
Its modification time is when the stand-in's own session began: a sign-in that asks for an
authentication newer than that (after a log-out, `max_age`) shows the stand-in's page with a
Continue button instead of submitting itself. `--cert` and `--key` are a TLS certificate and key
for HOST from a certificate authority of your choice; give that authority's PEM as `--token-ca`,
and have the browser trust it too, since the browser opens HOST's authorize page.

## Smoke test after install

As root on the node, after the install and `supapace node check` (exit 0). `D` is the base
domain; on a development node add `--cacert /etc/supapace/ca/ca.pem` to each `curl`. Use a
scratch project: the restore below replaces its data. The commands need `jq`.

`issuer.jwks` is the public key set of the issuer of your users' tokens (the document at its
`jwks_uri`). The steps below sign no user token, so before an issuer is chosen a throwaway
set does (`openssl` and `xxd`):

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out smoke.key
N=$(openssl rsa -in smoke.key -noout -modulus | cut -d= -f2 | xxd -r -p | base64 -w0 | tr '+/' '-_' | tr -d '=')
printf '{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"smoke","n":"%s","e":"AQAB"}]}\n' "$N" >issuer.jwks
```

```sh
supapace project create --name smoke --issuer-jwks issuer.jwks   # exit 0, state "done"
REF=…; supapace project keys $REF >keys.json; ANON=$(jq -r .anon_key keys.json)
```

The create waits for its first full backup, a minute or two; meanwhile it prints a line on
standard error at each step (`operation N: running, after step 4a`). With `--no-wait` it
returns at once and `supapace op show N` follows it.

- REST: `curl -s -o /dev/null -w '%{http_code}\n' -H "apikey: $ANON" https://$REF.$D/rest/v1/`
  → `200`; without the header → `401` (`no_apikey`).
- Backup made: `supapace project backups $REF | jq '.sets | length'` → at least `1` (the
  create takes the first full set); with an off-site store, `supapaced offsite check` exits 0
  and the set's `replicated` turns `true`.
- Restore refused: `supapace project restore $REF --to 2000-01-01T00:00:00Z` → exit 1,
  `out_of_window` with the window's bounds.
- Restore accepted: `supapace project restore $REF --to latest` → exit 0, state `done`; the
  REST request above answers `200` again.
- Realtime (`supapace service enable $REF realtime` first; a node with a studio domain):
  `curl -s -o /dev/null -w '%{http_code}\n' --max-time 5 --http1.1 -H 'Connection: Upgrade'
  -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key:
  dGhlIHNhbXBsZSBub25jZQ==' "https://$REF.$D/realtime/v1/websocket?apikey=$ANON&vsn=1.0.0"`
  → `101` (curl then stops at its time limit); with Realtime off → `404`.
- Functions (`supapace service enable $REF functions`, then a bundle deployed as in
  [Edge Functions](functions.md)): `curl -s -X POST -H "apikey: $ANON"
  https://$REF.$D/functions/v1/hello` → the function's own answer; a name not deployed →
  `404` (`not_found`).
- Pooler (a node with a pooler label): `supapace project connection $REF --role owner
  >conn.json`, then `PGPASSWORD=$(jq -r .password conn.json) psql "$(jq -r .uri conn.json)"
  -c 'select 1'` → one row. `verify-full` needs a root certificate: set `PGSSLROOTCERT` to the
  document's `ca_cert` when that is not null, else (a certificate of your own, from a public
  CA) to `system` (libpq 16 or later) or to the host's CA bundle; without one psql refuses
  to connect.
- Storage: not built in this release; nothing to test.
- Wake socket (the gateway's only way to the daemon: a code-flow sign-in, the wake of a
  sleeping project): `supapace node check | jq '.checks[] | select(.name == "wake-socket")'`
  → `"ok": true`; on a node with `--flow code`, also sign in to the dashboard once
  ([Dashboard sign-in](#dashboard-sign-in)) → the list of your projects, not "Sign-in is not
  available at the moment".

Then `supapace project delete $REF` and `supapace project purge $REF`, and remove `keys.json`,
`conn.json` and, if you made them, `smoke.key` and `issuer.jwks`: they hold the project's
keys and its database password.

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

A `node check` that fails only after the reboot is usually a host setting that something at boot
rewrote; `core_pattern` is the usual one ([prerequisites](#prerequisites)). Once the row
passes, the daemon's drift check clears `containment_failed` within 10 s; a `node check` run
in between can still answer `"ok": false, "containment_failed": true` (exit 1) with every row
passing: run it again.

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

Build the new binaries, stop the daemon, make the images, put the binaries in place and start
the daemon:

```sh
make build
systemctl stop supapaced           # the containers keep running
make images PULL_ONLY=1            # the new lock's images, by digest (DASH=1, POOLER=1, SVC=1 as the node has them)
install -m 0755 bin/supapaced bin/supapace /usr/local/bin/
supapaced images upgrade           # the node file's images to the new lock; see below
systemctl start supapaced
```

Stop the daemon before the images are made: a running daemon checks its platform containers
every 60 s and would re-create the gateway on the new image while the old daemon still runs,
and a release's daemon and gateway go together. Auth needs both of this release: an older
gateway serves no `/auth/v1/` path and refuses a project's Auth tokens, and an older daemon
writes no Auth member into the route. Upgrade them together, as above, before the first
`service enable REF auth`; with `SVC=1` (`SP_SVC=1` from a release) the Auth image is pulled. What stops answering meanwhile is listed
under [upgrading from a release](#upgrading-from-a-release).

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
SP_DASH=1 SP_POOLER=1 SP_SVC=1 $R/scripts/cache-images.sh --pull-only   # see below
install -m 0755 $R/bin/supapaced $R/bin/supapace $R/bin/supapace-arch /usr/local/bin/
supapaced images upgrade --dry-run # what moves; then without --dry-run
supapaced images upgrade
systemctl start supapaced
```

- `images load` refuses the release, and changes nothing, on any fault `SHA256SUMS` reveals
  (the list of the install above); it loads the archives only once the whole tree has matched.
  The images keep their names (`supapace-gateway:local` and the others): the name moves to the
  new image, and the old one stays in Docker's store, unnamed, until it is removed.
- `supapaced images upgrade [--dry-run]` moves the node file's `postgres`, `postgrest` and
  `control_plane` images to the installed build's `images.lock`; every other pinned image
  is taken from the build's lock anyway. It writes the node file only and restarts
  nothing: the daemon takes the images at its next start, re-creating the control-plane
  database and restarting each running project's cluster and REST service once (a stopped
  or sleeping one starts on the new image). It refuses, writing nothing: a new image that is
  not in Docker yet (pull first); a node file image the build's lock does not name, whose
  version is therefore not known — it is either older than the oldest release this build
  upgrades from (upgrade through a release between them first), or a newer build's (going
  back is not supported: run that build again), or no release's image (put back the node
  file of the last release that ran here); a version below the node's; and a major version
  change of `postgres` or `control_plane` — a data directory is written in its major
  version's format, and a server of another major does not start on it. Run again, it says
  `the node file already names this build's images`. Afterwards `supapace node check`'s row
  `images` names every running container still on an older image (`supapace project
  restart REF` moves one that stays); when the control-plane image moved, store the escrow
  set's new rest part and run `supapaced escrow ack`
  ([the escrow set](operations.md#the-escrow-set)).
- **The oldest release an upgrade is supported from** is `UpgradeFrom` in
  `internal/nodecfg/images.go` (`v0.1.0` in this release). A node of that release or a later
  one upgrades in one step; a node of an older one upgrades through a release in between
  first. The build's lock names every image of `postgres`, `postgrest` and `control_plane`
  that the lock of any release from `UpgradeFrom` on named, as the key's row or a history
  row `<key>@<version>`, so the upgrade can name the node's image and tell its version. The
  unit tests check it against the release tags (in CI, which fetches them); a release that
  drops such a row, or changes the major version of `postgres` or `control_plane`, must raise
  `UpgradeFrom` past every release that named the old one. A history row of `postgrest` or
  `control_plane` is never of a higher version than its key's row.
- The pinned images: run the image-cache script of the new release with `SP_DASH=1` on a
  node with a studio domain, `SP_POOLER=1` on a node with a pooler label and `SP_SVC=1` on a
  node that runs the services (leave out what the node has not). It pulls by the digests of
  the new `images.lock`; layers already present are not downloaded again.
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
- Dashboard sessions made by an older build are refused once the new gateway runs: every
  person signs in once more (one redirect while the issuer's own session lives). A sign-in or
  a log-out in progress at that moment starts again.
- Log-outs made while the daemon is stopped are kept only by the running gateway, which the
  upgrade re-creates when it changes: they are lost then (see the dashboard's Log out, above).
  The signed-out page said so at the time; `supapace dashboard revoke ISSUER SUB` ends such a
  person's sessions.
- While the old daemon still runs beside a new gateway, log-outs are kept by the gateway and
  recorded once the new daemon answers; an old gateway never asks the daemon to record one.
- A changed default: removing an owner or a developer, or lowering their role, no longer
  changes the shared `postgres` password (an older build changed it unless
  `--keep-db-password` was given). A script or a runbook that removed a member to end their
  database access must now add `--rotate-db-password` (`rotate_db_password` in the admin
  API); without it the answer's `db_still_valid` says that the password the member knew
  stays valid. A read-only member's removal changes the read-only login's password as before.

### Going back to an older build

Not supported. No downgrade is tested, and two things refuse one outright:

- the control-plane store: a build stamps the store with its schema version at its first
  start, and an older build refuses a store newer than it knows (`store: schema version N, this
  build knows M`); the daemon retries for three minutes, then exits, and systemd restarts it;
- the node file: an older build refuses a key it does not know, before any containment step.

Never put an older gateway back alone while browser log-outs are in force
(`supapace dashboard show`, `log_outs`) or, for a gateway from before dashboard admins, while an
admin is listed (`supapace dashboard admin list`): it refuses the dashboard file that carries them and
keeps serving its last good table, so no later change of members or revocation reaches it.
The same holds for e-mails and invitations: a gateway from before them refuses a dashboard file
that carries them, so a node's daemon and gateway are upgraded together, in one release.

The one move this release documents both ways is the control-plane database's
([going back](operations.md#the-control-plane-databases-move-and-going-back-to-an-older-build)),
and only between builds of the same store schema. When an upgrade goes wrong, go forward:
put the new release's binaries back (keep the release a node runs, above). A node that cannot
be brought back is recovered from its escrow and the control plane's backup
([recovery](operations.md#recovery)): that restores the node's own state, and the projects
from their off-site copies where an off-site store was declared; without one, the projects' data
is lost with the node.

## Several nodes

A node is a whole, independent installation: its own control plane, its own projects, its own
gateway, keys and escrow. There is no cluster, no shared state, no failover and no moving of a
project between nodes. Several nodes are several separate installations: install each one
as above, with its own base domain (and studio domain), its own DNS records and certificates,
its own alert destination. Every node the install script sets up has the `node_id` `local`
(the script starts the daemon, and the key is fixed from the first start: init has no flag
for it), so tell the nodes apart by the alert destination: give each its own path or query.
Projects, members and dashboard issuers are registered on each node separately; a client
must be pointed at the node that holds its project.

## Removing a node

Removal is final: the node's key is destroyed (step 8), and every project's data and the
backups on the node (the repository filesystem) are left only on the two data filesystems,
which you re-make (step 9). Copies in a declared off-site store stay: nothing is deleted off-site, so remove
the bucket's objects yourself when they must not be kept. Copy out first whatever you keep (each project's database,
through `docker exec` on its cluster). Then, as root:

1. Take the platform out of Docker's start, first: remove Docker's drop-in,
   `/etc/systemd/system/docker.service.d/10-supapace.conf`, then `systemctl daemon-reload`.
   While the drop-in is in place Docker requires the tables unit and starts the daemon:
   stopping the tables unit stops Docker, and any start of Docker (a `docker` command is
   enough where Docker is started by its socket) starts both units again, disabled or not.
2. Stop the daemon and the tables unit, so that nothing re-creates a container:
   `systemctl disable --now supapaced.service supapace-nft.service`.
3. Remove the platform's containers, every one of which carries the label `supapace.role`:
   `docker ps -aq --filter label=supapace.role | xargs -r docker rm -fv` (`-v` also removes
   the anonymous volumes an image declares, as the daemon does; data is on the host's
   filesystems, not in volumes).
4. Remove its networks: `platform`, `ingress`, `backup`, `tenant-egress`, `edge` and every
   `proj-*` network (`docker network rm NAME`).
5. Remove the two units, then reload systemd: `/etc/systemd/system/supapaced.service`,
   `/etc/systemd/system/supapace-nft.service`; `systemctl daemon-reload`.
6. Delete the firewall tables: `nft delete table inet supapace`, `nft delete table bridge
   supapace` and, on a node with flow limits, `nft delete table inet supapace_limit`.
7. Remove the host files the install wrote: `/etc/modprobe.d/supapace.conf`,
   `/etc/modules-load.d/supapace.conf`, `/etc/sysctl.d/90-supapace.conf` (the values stay in
   force until the next boot), and the binaries `/usr/local/bin/supapaced`,
   `/usr/local/bin/supapace-arch` and `/usr/local/bin/supapace`. Where the install masked
   apport, unmask it: `systemctl unmask apport.service`, then `systemctl enable --now
   apport.service` if you want it back (it pipes `kernel.core_pattern` to itself again).
8. Remove what init wrote: `/etc/supapace` (the node's keys: destroy it, and the escrow
   parts you hold, if the node's data must not be recoverable), and from
   `/etc/docker/daemon.json` the four keys init set (`default-address-pools`, `ipv6`,
   `log-driver`, `log-opts`): delete the file when it holds nothing else, keep whatever you
   merged into it yourself. Then restart Docker.
9. Unmount the two data filesystems, then remove the state, `/var/lib/supapace`, and
   `/run/supapace`. The filesystems are yours, and still hold the node's control-plane
   database, every project's data directory and the backup repositories: re-make them
   (`mkfs.xfs -f`) before any reuse, a new node's install included
   ([`supapaced init`](#supapaced-init)), and remove their `/etc/fstab` lines if they go.
10. Remove the images if you want the disk back: `docker image ls` lists the pinned and local
   ones (`supapace-gateway:local`, `supapace-worker:local` and the others).

No user or group was created: project uids and gids are numbers only. What stays: the
sysctl values until the next boot, the data filesystems and their `/etc/fstab` lines, the
images unless removed, keys of your own in `daemon.json`, and anything you set yourself (a
firewall rule, a service you disabled). The node's own firewall rules are its three tables
and the rules Docker made for its containers and networks, gone with them. A clean host
answers:

```sh
systemctl list-unit-files 'supapace*'                   # 0 unit files listed
nft list tables | grep supapace                         # nothing
docker ps -aq --filter label=supapace.role              # nothing
docker network ls --format '{{.Name}}'                  # bridge, host, none
ls -d /etc/supapace /var/lib/supapace /run/supapace     # No such file or directory, three times
```
