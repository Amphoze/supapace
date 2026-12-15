# supapace — agent notes

## Overview

Control plane, gateway and provisioning model for running many isolated Supabase-compatible
projects on one shared stack, across multiple instances and clouds. Upstream Supabase
components are consumed as containers and are not vendored, except for a patch series
against Studio. GoTrue is deliberately absent; identity comes from an external OIDC issuer.

## Conventions

- Go for the control plane, node agent, gateway and CLI. No Python anywhere in the runtime.
  Rust only where a measured hot path justifies it.
- `master` is the production branch. Feature work happens on short-lived branches and is
  deleted after merge. Releases are tagged.
- Containers use minimal base images. Upstream images are pinned by digest, never `latest`.
- Shared services are shared **per node**, not globally: no single global point of failure,
  and a project's shared services sit next to its database.
- This repository is public. No hostnames, IP addresses, credentials, customer names or
  other operator-identifying detail may be committed. Deployment specifics live in the
  operator's private spec tree, not here.
- Design specs, plans and runbooks live outside this repository; this repo carries product
  documentation only.

## Change log

### 2026-11-17 — repository created

Skeleton only: licence, readme, agent notes, Go module. Architecture under design; the
decisions that gate it (shared Realtime/Storage/pg-meta/edge-runtime viability, Studio
patch surface, backup model) were verified against upstream source first.

### 2026-11-17 — scaffolding, shared types, public gate

- Public-content gate: `cmd/check-public` (Go, stdlib only), run through
  `scripts/check-public.sh`. Modes: `--staged`, `--tree`, `--message FILE`,
  `--range <rev-list args>`, `--tag OBJECT`. It refuses e-mail addresses, home-directory
  paths, addresses outside the platform and documentation ranges, non-test host names and
  every pattern of the operator's deny-list (`SUPAPACE_DENYLIST`, kept outside the
  repository). It scans blobs as bytes (binary files, invalid UTF-8, UTF-16, CRLF and
  symlink targets included), path names, whole commit messages and commit identities, and
  fails closed on a missing, unreadable, empty or non-compiling deny-list and on any git
  error. Findings show file, line and rule only. Exact exceptions live in
  `scripts/public-allow.txt`, each with a reason; the file is read from the index.
  What a pattern gate cannot catch is listed in the package comment.
- `make setup` installs the hooks: `pre-commit`, `commit-msg`, `pre-merge-commit` and
  `pre-push` (the last scans exactly what is being pushed: every commit's identities,
  headers, message and introduced blobs, tags and ref names). Commits are made with
  `TZ=UTC` under a noreply identity; anything else is refused at commit (cherry-pick and
  rebase run no commit hook) and at push.
- `scripts/test-check-public.sh` runs the gate's end-to-end cases (`make gate-test`, part
  of `make unit`).
- `internal/nodecfg`: `node.json` type, fixed defaults and validation (overlapping networks,
  uid range, domain), slice and platform-address arithmetic, every on-disk path (`Paths`,
  rootable for tests), and `images.lock` (upstream images pinned by multi-platform digest,
  embedded).
- `internal/routes`: the gateway route-file type with strict parse and marshal. Unknown
  fields, trailing data, an empty domain and a generation below 1 are rejected. Case-variant
  and duplicate JSON keys stay accepted (the file is written by a trusted local component).
- `go.mod` pins `github.com/jackc/pgx/v5`, the only dependency; `internal/store/doc.go` keeps
  the requirement until the store package lands.
- `Makefile`: `setup build images unit gate-test node-up node-bare node-down reach
  reach-reboot reach-host measure public-check`; reach runs are bracketed by a suite reset
  whose failure fails the target.

### 2026-11-17 — `internal/dockerx`

- Drives the `docker` CLI by argv only (no shell): `Run`, `RunInput`, `InspectContainer`,
  `InspectNetwork`, `ListContainers`, `ServerVersion`. 60 s default timeout (an earlier
  caller deadline wins); on timeout or cancel the whole process group is killed.
- An inspect returns `nil, nil` only when docker itself reports the object as absent, in its
  own wording at the start of stderr. An unreachable daemon, a missing binary or any other
  failure is an error: "does not exist" and "could not ask" are never confused.
- Object names are passed after `--`. Errors name only the docker verb and carry at most
  64 KiB of stderr, never later arguments or environment values.

### 2026-11-17 — `internal/secrets`

- Envelope encryption: a node key-encryption key (KEK) in a 0400 file, one data key per
  project wrapped by the KEK with the project ref bound, project secrets sealed under the data
  key with `(ref, name)` bound. AES-256-GCM, random 12-byte nonces. Every authentication
  failure returns the same error; no error carries key, plaintext or ciphertext bytes.
- `ref` must be 20 lower-case alphanumerics and `name` non-empty in all four seal/wrap calls.
- `GenerateKEK` writes a temporary file, syncs it and hard-links it into place: an existing
  file is never modified. If the directory sync fails, the new key is removed again so a
  retry starts clean. `LoadKEK` refuses anything but a regular 0400 file of the right size
  and owner, opened without following a final symlink and without blocking.
- The key directory must be root-owned; the caller removes `.<name>.tmp-*` leftovers of a
  crashed run before generating.

### 2026-11-17 — `internal/jwtx`

- RS256 tokens only; the verifier fixes the algorithm. `Verify(token, keys, now)` checks, in
  order: size (8 KiB) and alphabet, three unpadded base64url segments, strict JSON with
  duplicate members refused at any depth (depth limit 64), `alg`, no `crit`, exactly one
  supplied key with the token's `kid`, the signature, then `exp`, `nbf` (30 s leeway), `role`
  and `sub`. Numeric dates are integers. It reads no clock and starts no goroutine.
- `CheckRole` binds the verifying key's class to the claimed role: the anon key may claim
  only `anon`, the service key only `service_role`, an issuer key only `authenticated` or a
  role the project lists — never a reserved or platform role, even if listed. Callers must
  call it after every `Verify`.
- `ParseJWKS` (64 KiB cap) keeps RSA signature keys of 2048–4096 bits with `e = 65537` and
  skips other entries; it refuses the set when no usable key remains, when a usable key is
  malformed or shares a kid, or when any entry carries private or symmetric key material.
  Key ids are RFC 7638 thumbprints.

### 2026-11-17 — `internal/store`

- Control-plane database layer on pgx over a unix socket: schema and one-shot migration
  (serialised by an advisory lock), node row, projects, placement, the operation queue,
  per-ref advisory locks, wrapped data keys, sealed secrets and project keys.
- Placement: a per-node monotonic uid counter (a uid is never reused), the lowest free
  network slice (released only at purge or abort), admission against the node's memory and
  pids ceilings counting `provisioning`, `active`, `restarting` and `deleting` projects.
  `EnsureNode` refuses changed address or uid ranges and applies changed ceilings.
- Operations: `restart` and `delete` are accepted only for an `active` project with no open
  operation; `RetryOperation` has the same guard. Step, failure and finish writes succeed
  only in the states that allow them, so a worker that lost a race with an abort gets
  `ErrConflict`. `MarkAborted` works from `provisioning`, and from `active` while the create
  is aborting. A project ref is never reused.
- `SetProjectState` has no transition rules: reaching `purged` or `aborted` goes through
  `MarkPurged` / `MarkAborted`, which release the slice. Each held or waiting `LockRef` pins
  one of the pool's 8 connections.
- Tests run against a throw-away `postgres` container (`--network none`, unix socket,
  removed by a detached watchdog) and are skipped without Docker.

### 2026-11-18 — `internal/nodefs`

- Root-side filesystem work of a node: `CreateProjectDir` (project directory with `data/`
  and `sock/`, owned by the project's uid and gid, outer chown last so an interrupted
  creation is resumed, a finished one is never touched again), `SetQuota`,
  `RemoveEmptyProjectDir` (one non-recursive `unlinkat`), `WriteFile` (atomic rendering of
  root-owned files below the render roots only) and `CheckRange` (the platform's id range
  against passwd, group, subuid and subgid).
- Everything below a project directory is reached by descriptor (`O_NOFOLLOW`, `fstat`
  before acting) and only while the directory is still root-owned; root makes no path-based
  call on a name a tenant can replace.
- The disk limit is the XFS **user quota** on the project's uid: a block limit and an inode
  limit of `max(65536, 256 × MiB)`. The project id and inherit flag are set for usage
  accounting only and **no project limit is set** — a file's owner can tag files with any
  project id, so a project limit could be spent by another tenant. `SetQuota` refuses to set
  a limit unless user-quota accounting and enforcement are on, runs `xfs_quota` with
  `LC_ALL=C`, treats any stderr output as failure (the tool exits 0 on errors) and reads the
  limits back. `SetQuota(p, uid, 0)` clears.
- Project ids must lie in [65536, 2^31−1]. `WriteFile` creates no directories, always
  replaces its target and may leave `.<name>.tmp-*` after a crash. The ioctl constants are
  for amd64 and arm64; the package does not build elsewhere.
- Tests that need root and XFS skip on a workstation and run as root on the node; the
  `reach`-tagged file holds the quota tests.

### 2026-11-18 — node harness and `sp-probe`

- `make node-up` / `node-bare` run the node as a privileged Docker-in-Docker container
  (`NODE ?= sp-node`, 4 GiB, stop timeout 60 s): loop-backed XFS with user and project
  quotas, then init → rules load → dockerd → cached image archives → supervisor loop; `bare`
  stops after the filesystem and a bare dockerd. Set `NODE` to run several side by side.
  A corrupt image archive fails the boot; the node reclaims its own cgroup's file cache and
  never touches host-wide settings. Host side effects: the `xfs` module, one loop device
  per running node, the shared node image tag and the image cache directory.
- Image archives are re-tagged in their `index.json`, so digest references resolve after
  `docker load` (containerd image store).
- `sp-probe tcp|udp|dns` prints one verdict line — `connected`, `answered`,
  `refused <errno>`, `unreachable <errno>`, `timeout`, `negative <rcode>`, `error …` — and
  exits 0 / 1 / 2 / 3 for reached / refused or negative / timeout / usage or internal
  error. An internal failure is never 1. **A caller must require the line and the exit code
  to agree**: through `nsenter`, a bad namespace path also exits 1 and a missing binary 127.
  UDP probes carry a nonce; a unicast target must answer from the probed address, multicast
  and broadcast targets from any. `dns` exits 0 only for NOERROR with an address of the
  queried type.
- `sp-probe listen` binds exactly one address family and echoes UDP from the address the
  datagram was sent to. `sp-probe fakepg` logs every byte a client sends as records
  `conn N LEN` + LEN bytes, prints `listening` once bound and logging, and leaves no
  record for a connection that sends nothing (clients need their own timeout). Its modes
  and socket rule are in the `sp-probe sys` entry below.

### 2026-11-18 — reach suite: helpers and path tests

- `test/reach` is the end-to-end suite that runs as root on a node (`make reach`). It is
  written ahead of the system under test: until the daemon and CLI exist the tagged binary
  stops in `TestMain` naming what is missing. `helpers_test.go` is untagged, so
  `go test ./...` runs the golden JSON-shape test and the helper self-tests
  (`helpers_self_test.go`, `!reach`); the suite itself is in files tagged `reach`.
- Rules the helpers enforce, which later tests must keep:
  - a refusal by the gateway is asserted by its error body (`invalid_apikey`,
    `invalid_token`, `no_apikey`, `body_too_large`) and fails on any `PGRST` code — the
    upstream refuses the same tokens, so a status code alone proves nothing about the
    gateway;
  - every refusal is preceded by an accepted twin on the same path; "not reached" from
    `postgrestDirect` or a failed dial is never a refusal without a control that reaches;
  - `probe` requires the verdict line and the exit code of `sp-probe` to agree and fails
    the test on a bad namespace, a missing binary or an `error` verdict;
  - failure text is redacted (no query, token, key or password in test output);
  - every created object carries `supapace.test=1`; every external command has a
    deadline and is killed with its process group; cleanups are idempotent.
- Fixture projects A and B persist between runs (so a reboot test has tenants that existed
  before it) and are rebuilt when the daemon binary changes; `fixtureScratch` holds one
  extra project at a time and removes it whatever state it is in.
- The suite reset (in `TestMain` and in the Makefile, before and after the binary) removes
  the drift hold and the failpoint file, reloads the rules and removes labelled objects.
- Tests so far: signature and project separation (01), key class and role, including the
  bearer defects only the gateway refuses (02), `auth.uid()` (08), gateway headers (12),
  GraphQL (15), gateway limits (17). The defective bearers come from one helper,
  `gatewayOnlyBearers`, checked by a self-test to carry exactly one defect each.
- The suite needs from the system: the CLI's JSON documents, the admin socket, the dev CA,
  the rendered key-set file of each project's PostgREST, and a unique nft `comment` on
  every rule a control deletes.

### 2026-11-18 — network experiments (`test/harness/experiments/e01, e02, e03, e10, e11`)

- Scripts that reproduce, inside a bare node, the kernel and Docker facts the network design
  rests on. Each prints `VERDICT ENN: confirmed|fallback|unknown — …`; run with
  `docker exec -i <node> sh -s < test/harness/experiments/eNN.sh`. Re-run them when the
  kernel, nftables or the node's Docker version changes. Every "blocked" result in them has
  a control that connects when one rule is removed.
- Facts established (Docker 29.10 in the node, nftables 1.1):
  - bridge-family conntrack, the bridge-name wildcard and the masked address match work in
    a nested network namespace; open connections survive a conntrack flush or table reload;
  - `iifkind`/`oifkind "bridge"` match named and unnamed bridges; a macvlan child or a plain
    veth is treated like an uplink;
  - Docker's isolated gateway mode keeps the embedded resolver, gives the bridge no IPv4
    address, and the bridge still has an IPv6 link-local address; `network inspect` reports
    the gateway as an invalid address;
  - with the **userland proxy on** (the default) dockerd never loads `br_netfilter` and
    never touches the bridge-nf switches; with the proxy off it loads the module and turns
    `bridge-nf-call-iptables` back on at every network create, which diverts bridged frames
    into the routed chains. Published ports need an explicit IPv4 bind
    (`-p 0.0.0.0:443:8443`), otherwise the proxy also serves IPv6 clients and the container
    sees them all with the bridge address;
  - a static address outside the network's `--ip-range` is accepted and stable; dynamic
    members never leave the range; Docker does not reserve a stopped member's address, and
    `network connect --ip` succeeds even while a running container holds the address (only
    the start fails);
  - a bridge member with Docker's default capabilities can take over a neighbour's address
    with one ARP frame; with all capabilities dropped it cannot.
- `e10.sh` loads no kernel module in its default run; the proxy-off demonstration needs
  `E10_LOAD_MODULE=1` and leaves `br_netfilter` loaded until reboot.

### 2026-11-18 — cluster-image experiments, fixtures and baseline

- `test/harness/experiments/e06, e07, e12, e13, e15`: scripts for a bare node about the
  pinned Postgres images. Facts established:
  - the two-phase first boot of the cluster image works at an arbitrary project uid under
    the full hardening (read-only root, no capabilities, no-new-privileges): phase A with the
    platform's `conf.d`, phase B with the platform's `pg_hba`; the entrypoint neither
    re-initialises nor rewrites mounted files; the image needs a rendered `passwd` entry for
    the uid;
  - the control-plane database starts read-only at uid 70 with no network, peer
    authentication over the mounted socket for root and uid 70 only;
  - `postgres -C <setting>` in a throw-away container validates a candidate configuration
    without touching the running cluster, but checks syntax and range only — it does not
    validate settings of preloaded libraries, nor cross-setting rules;
  - the database-level session defaults of a project database apply to every role's
    sessions. `e15.sh` holds the list of settings a platform session sends as startup
    parameters, shows for each entry that it wins over a database-level value, and prints
    the **residual** — the settings a database owner can still change for such a session.
    Re-run it when the image pin changes. `event_triggers=off` is accepted only from a
    superuser session.
- `internal/bootstrap/baseline_17.6.1.166.json`: roles, memberships, role settings, schemas
  and event triggers of a fresh, un-bootstrapped cluster of the pinned image.
- `internal/pgconf/testdata/image/`: `passwd`, `group`, `supautils.conf` and `conf.d/*`
  copied unmodified out of the pinned image (the allow file carries four exact tokens for
  the `passwd` fixture).

### 2026-11-18 — PostgREST, socket and quota experiments (`e04, e05, e08, e09, e14`)

- Scripts for a bare node (`cat lib-rest.sh eNN.sh | docker exec -i <node> sh -s`; `e14.sh`
  runs on the workstation with the node name); `e08` and `e09` need their Go helpers built
  into `bin/`. Facts established:
  - **PostgREST 16.5** starts one runtime worker per CPU and dies at a pids limit of 64 on a
    many-core host; with `GHCRTS=-N2` it idles at about 9 threads and peaks near 23. It
    selects the key by `kid` from a multi-key set and re-reads its whole configuration on
    `SIGUSR2` **and on `NOTIFY pgrst, 'reload config'` from any database session**; only
    `SIGUSR1` / `'reload schema'` rebuild the schema cache. `db-config = false` makes it
    ignore `pgrst.*` role settings. Without an admin port there is no readiness endpoint
    (`GET /` answers). It logs no token and no database password.
  - **A key file that is not a valid key set is used as a shared HS256 secret**, and a set
    containing a symmetric key enables HS256: whatever renders that file must build it only
    from validated public keys and replace it atomically.
  - Token strictness is the gateway's job, not the upstream's: a token with no `kid`, no
    `exp`, no `role`, an unknown `crit` header, `role = authenticator` or a duplicate
    `role` must be refused before it is forwarded.
  - `SO_PEERCRED` on a cluster's socket reports the process that called `listen()` — the
    container's init — stably across forks, reloads and crash recovery; a listener planted
    at the same path by another process of the same uid reports its own pid, so the pid and
    start time are the check, not the uid.
  - a Unix socket can be dialled as `/proc/self/fd/<n>` for an `O_PATH` descriptor of the
    checked socket inode, which keeps working when the name is swapped afterwards; dialling
    by name follows the swap.
  - XFS: the user quota (blocks and inodes) holds wherever the uid writes; a file's owner
    can move it to any project id.
  - a node restart re-attaches exactly one loop device, keeps quota limits and loads no
    image again.

### 2026-11-18 — image fixture: `postgresql.conf`

- `internal/pgconf/testdata/image/postgresql.conf` is the pinned cluster image's main
  configuration file, unmodified (its preload lists and `include` lines are what the
  command-line pins and the restart check are built from).

### 2026-11-18 — gateway (`internal/gateway`, `cmd/gateway`, `deploy/gateway`)

- The node's public entry point. Per request: health (`/-/health`, any host) → route table →
  host → TLS server name must equal the host → draining → upgrade refusal → `apikey` (header
  or query, they must agree) verified with the project's anon or service key → optional
  bearer verified with the project's keys → key class bound to the claimed role
  (`jwtx.CheckRole` after every `Verify`) → in-flight caps → body cap → proxy to the
  project's PostgREST with exactly one `Authorization` header set by the gateway and
  client-supplied forwarding headers replaced.
- Refusals are JSON `{"code": …}`: `no_apikey`, `invalid_apikey`, `invalid_token` (401),
  `not_found` (404), `body_too_large` (413), `misdirected` (421), `too_many_requests` (429,
  per project), `unavailable` (503, gateway-wide or an empty table), `project_restarting` (503,
  a draining project), `bad_request` and `upgrade_not_supported` (400), `upstream_unavailable` (502),
  `upstream_timeout` (504), `http_version_not_supported` (505). The gateway refuses tokens
  without `kid`,
  `exp` or `role`, with an unknown `crit`, a duplicate `role`, or `role = authenticator`.
- Limits (constants next to each other in `server.go` / `limit.go`, pinned by tests):
  2,048 connections and 64 per source (an IPv6 /64 is one source); 2,048 proxied requests in
  flight and 128 per project (also the upstream connections per project); request headers
  32 KiB, body 8 MiB; upstream response headers 32 KiB; HTTP/2: 8 streams per connection,
  16 KiB frames, 128 KiB receive windows; kernel socket buffers fixed at 32 KiB on client
  and upstream sockets; timeouts header 10 s, read 60 s, write 60 s, idle 120 s, upstream
  dial 5 s and response header 30 s; at most 8 informational responses relayed per request.
  The request header is released when the handler returns.
- Memory: the image sets `GOMEMLIMIT=460MiB` and is sized for a **768 MiB** container; at
  the limits above the measured peak is about 630 MiB. Socket buffers are outside the Go
  heap, which is why they are fixed in code. With 32 KiB buffers an 8 MiB upload takes about
  20 s at 100 ms round trip and about 45 s at 200 ms.
- Upstream responses are filtered on the final header, on 1xx responses and on trailers:
  `Server`, `Set-Cookie2`, `Clear-Site-Data` and every `Set-Cookie` with a `Domain`
  attribute are dropped; `X-Content-Type-Options: nosniff` and
  `Content-Security-Policy: sandbox` are set on every upstream response and on the
  gateway's own refusals. Projects are sibling hosts under one parent domain: nothing one
  project answers may act on another project's host in a browser.
- The route file is re-read on a changed inode, size or mtime; a bad file keeps the last
  good table; an empty or draining table answers 503, never another project's upstream. It
  must be replaced by rename and must hold only keys the token package accepts.
- The image is `scratch` with the static binary, numeric user 65531; without TLS files the
  process exits 1; a second termination signal ends the 10 s grace period at once. Publish
  its ports with an explicit IPv4 bind.
- The health answer and the plain-HTTP redirect carry the two sandbox headers as well.

### 2026-11-18 — `internal/dockerx`: bounded output

- Captured stdout is capped at 4 MiB while the child writes: a call that would exceed it
  kills the child's process group and returns an error matching `ErrOutputTooLarge`, with no
  partial output. Captured stderr keeps its **first** 64 KiB (the "absent" detection reads the
  start) and never fails the call by itself. Once the cap is hit that error wins over a
  time-out. The default time-out is still 60 s and a longer caller deadline does not extend
  it: long-running containers are started detached and polled.
- Known limit, unchanged: when a child exits while a descendant still holds its output pipe
  open, the call returns an error after the 2 s wait delay and the descendant is left running.

### 2026-11-18 — `internal/pgconf`

- Pure functions (no filesystem, network or process access; a test checks the imports)
  that render what a project's cluster and PostgREST containers start with:
  - `Overrides(gucs, memMB)` — the platform's override file: defaults merged with settings
    from `GUCAllowList` (`max_connections` 16–400, `shared_buffers` 16 MB to 40 % of
    `memMB`, `effective_cache_size` between `shared_buffers` and `memMB`,
    `cron.max_running_jobs` 1–32, `archive_timeout` 30–3600 s, `work_mem`,
    `maintenance_work_mem`). `memMB` is the cluster container's memory limit; the defaults
    need at least 384. Values are 1–64 bytes of `[A-Za-z0-9.]`; **a number starting with
    `0` followed by a digit or letter is refused** — the server reads such values as octal
    or hex. Names are case-sensitive.
  - `OverrideFile` (`zz-supapace.conf`) is the name the override file is written under: the
    server reads the image's include directory in byte order and a later file wins, so the
    platform's file must sort last. **Call `SortsLast` on the directory's file names before
    rendering.**
  - `CommandLine(imageConf)` — the `-c name=value` pairs that pin `hba_file`, `ident_file`
    and the three preload lists on the command line, read from the image's main file; a
    file in the include directory cannot move them. (`pg_settings.source` shows `override`
    for the two files and `command line` for the lists.)
  - `HBA(slice)`, `Ident()` — no `trust` line; the platform's roles cannot connect over
    TCP; the one `peer` line is the socket-only backup role.
  - `Supautils(image, outbound)` — the image's file with the backup role added to the
    reserved roles and, unless outbound access is enabled, the network-capable extensions
    removed from the privileged list. This is a product default, not a boundary. A test
    pins the image's full extension list so that an image bump forces a look.
  - `Passwd`, `Group` — the image's files with the `postgres` entry moved to the project's
    ids (the image needs an entry for the uid it runs as).
  - `PostgREST(c)` — its configuration; the password is percent-encoded byte by byte (the
    pinned PostgREST's parser treats `$` specially) and the connection string carries
    `require_auth=scram-sha-256`, which the pinned version honours: it sends no password
    to a server that asks for cleartext.
- Checked on the pinned images: every accepted boundary value passes `postgres -C`; a start
  with only rendered files takes all settings from the platform's file even with
  conflicting values planted in an image file. `postgres -C` validates one setting per run
  (several `-C` flags print nothing and still exit 0) and does not validate settings of
  preloaded libraries.
- The PostgREST container's command is `/bin/postgrest <config file>` (the image has no
  entrypoint).

### 2026-11-18 — `internal/nft`

- Renders, loads and checks the node's two nftables tables, keeps the bridge-netfilter
  switches off, and carries the systemd units.
  - `Render(cfg)` — the ruleset file; its only input is the gateway's platform address.
  - `Load(ctx, paths)` — one `nft -f` transaction that replaces only `inet supapace` and
    `bridge supapace`, then writes the checksum file, then turns the bridge-netfilter
    switches off (an error there is returned after the tables are in).
  - `Check(ctx, paths)` — `ErrAbsent` (a table is missing), `ErrDrift` (file or loaded
    tables differ from what was loaded), `ErrBridgeNF` (a switch is on), `ErrUnverified`
    (`nft` could not be run, failed or timed out). **Any non-nil error means the node is
    not verified.**
  - `EnsureBridgeNF()`, `Units()`.
- Rules, each findable by its comment (the label):
  - `inet` input: I1 replies to the host from the ingress bridge; I2 drop everything a
    bridge member sends to the host.
  - `inet` forward: F1 gateway replies; F2 drop everything routed out of a bridge; F3
    clients to the gateway's published ports; F4 drop everything routed into a bridge.
  - `bridge` forward (policy drop): B1, B2, B3 project bridges (ARP, replies, new
    connections to the cluster's port only); B4 platform ARP; B8 on the platform bridge
    only the gateway opens connections; B6 the rest of the platform bridge; **B9 a final
    explicit `drop`**.
  - B9 is not redundant with the policy: while a reload installs the chain, a few packets
    were seen to pass on the policy alone (1–4 of 50,000 connects under continuous
    reloads; none with B9). The `inet` table has no such window (its denials are rules).
  - There is no B5 or B7.
- The bridge chain drops on **every** bridge in the network namespace, also ones the
  ruleset does not name (other software's, Docker's default bridge): their members cannot
  reach each other while the tables are loaded.
- I2 alone keeps a bridge member off the host: a socket bound to the member's interface
  needs no route. Tests of host-input drops set `rp_filter` to 0 for their duration.
- Units: the tables unit runs before Docker, is reloaded with the distribution's nftables
  service and has no stop action (stopping leaves the tables); the daemon unit is tied to
  Docker's lifecycle and runs with `UMask=0077`, so **every file the daemon creates for a
  container needs an explicit mode**. The binary path `/usr/local/bin/supapaced` is fixed.
  The units are checked statically here; a node with systemd exercises them later.
- `internal/nft` tests tagged `reach` need a bare node and root
  (`go test -c -tags reach ./internal/nft`, copy the binary into the node). They take about
  6 minutes. **A killed run leaves the node dirty** (tables, scratch containers and
  networks, `rp_filter`); recreate the node rather than rerun.
- A caller that restarts with a newer binary must render again and compare with the
  installed file: `Load` loads the file as it is.

### 2026-11-18 — `internal/pgsock`

- The only way the daemon talks to a project's database server: the cluster container's
  Unix socket, opened by descriptor without following links, after checking that the peer
  is the container's init process the platform recorded (uid, pid and start time).
  **The database server is treated as untrusted.**
- API: `Dial(ctx, Target) (*pgx.Conn, error)`; `Target` (project directory, ref, uid,
  recorded process, role, password, `ScramSalt`, `AllowTrust`, `Superuser`, `Budget`);
  `Budget`/`DefaultBudget` (connect 5 s, statement 10 s, session 60 s, 4 MiB read in total,
  1 MiB per message, 64 parameter-status and 256 notice messages); `Stmt(ctx, budget)`;
  `IsBudget(err)`; `Clean(err)` and `*ServerError{Code, Message}`; `Sanitize`;
  `CheckEnv()`; `StartupParams(superuser)`; `ProcStart(pid)`; `ScramSalt(dek, ref, role)`
  and `ScramVerifier(password, salt)`. Sentinels: `ErrNotSocket`, `ErrPeer`,
  `ErrCleartextRequested`, `ErrNotScram`, `ErrScramParams`, `ErrBudget`, `ErrEnvironment`.
- Authentication: only SCRAM-SHA-256 with the salt and iteration count the platform fixed
  for that role (`ScramSalt` derives the salt; roles are created with `ScramVerifier`).
  A server that asks for a cleartext or MD5 password, or presents other SCRAM parameters,
  receives nothing derived from the password. `AllowTrust` is for the first boot only.
- Every session sends the fixed startup parameters of `StartupParams` (search path, role,
  timeouts, encodings and so on) — the single definition of that list.
- Bounds are enforced below the client library, on the 5-byte message header: a message
  over the cap is refused before its body is read. A statement is bounded in pipeline
  mode too.
- **Callers must**
  - build every `Target` with the role's salt from `ScramSalt` and handle its error;
  - start the daemon with no `PG*` variable in its environment and call `CheckEnv()` at
    start-up — `Dial` refuses to run while any is set;
  - run each statement under a context from `Stmt`, and test errors with `IsBudget`; after
    a budget error the session is finished: close it and retry the step with a new `Dial`;
  - pass every error from a statement, a rows iteration or a scan through `Clean` before
    logging, storing or returning it; the text of a `*ServerError` (`errors.As`) is the
    only server text available;
  - close the connection when the step ends, and after any error;
  - send plain, schema-qualified SQL, pass values as parameters, and treat every result
    (values, column names, command tags) as untrusted input.
- **Callers must not**
  - log, format or encode `conn.Config()` — it holds the password;
  - encode a `Target` with `encoding/gob` or `encoding/xml`, read its `Password` or
    `ScramSalt` in a template or log line, embed it in another struct, or hold it in an
    unexported field of a value that is formatted or logged (only fmt, slog and
    `encoding/json` are redacted);
  - keep, pool or reuse a connection across steps, share it between goroutines, hold it
    past the session budget, or rely on `IsClosed()` (it can stay false after a budget
    error);
  - use COPY, replication, function calls or `WaitForNotification`;
  - open any other connection to the cluster (`pgconn.Connect`, a pool,
    `pgx.ConnectConfig(conn.Config())`, a cancel request) or write through
    `PgConn().Conn()`;
  - take a successful `Exec` as proof that the statement ran: confirm effects with a typed
    read where it matters.
- Tests: `go test ./internal/pgsock/` runs without root; two tests need root and two need
  Docker (they start the pinned cluster image) and skip otherwise. A full pass takes about
  16 s, about 55 s with `-race`.

### 2026-11-18 — `sp-probe sys`, `--device`, hostile `fakepg` modes

- **`sp-probe sys`** prints `seccomp 0|1|2`, `nonewprivs 0|1`, `capeff <16 hex>`,
  `capbnd <16 hex>` (this process's status), then one line per call in a fixed order:
  getpid, unshare-user, keyctl, add_key, request_key, mount, bpf, perf_event_open,
  userfaultfd, io_uring_setup, kexec_load, init_module, open_by_handle_at, clock_settime,
  syslog, socket-icmp, socket-raw. Each call runs in its own short-lived, non-dumpable
  child with arguments that change nothing when allowed. Each line is `sys NAME VERDICT`:
  - `ok` — the call succeeded, or failed only in its own argument checks: it passed any
    seccomp filter and the capability checks made before those. For mount, bpf,
    perf_event_open, userfaultfd, io_uring_setup, open_by_handle_at and clock_settime this
    means "passed the filter", not "would succeed".
  - `errno 1 EPERM` — refused by a seccomp errno action or a missing capability;
    `errno 13 EACCES` for socket-icmp (`net.ipv4.ping_group_range`). An LSM refusal also
    reads as its errno.
  - `signal 31 SIGSYS` — refused by a seccomp kill-process action.
  - `unknown host SWITCH` — EPERM that a host-wide setting alone explains:
    `io_uring_disabled`; `unprivileged_bpf_disabled` (kernels before 6.5);
    `unprivileged_userfaultfd` (before 5.11); `unprivileged_userns_clone` — each counts when
    set and not overridden by a capability held, and as not set when unreadable. Only while
    CAP_SYS_BOOT or CAP_SYS_MODULE is held: `kexec_load_disabled`,
    `kexec_load_limit_reboot`, `lockdown`, `modules_disabled` — these count as set when
    unreadable (a container never sees the lockdown state).
  - `unknown …` — anything else: another errno, another signal, a child failure, or no
    answer within 2 s. A seccomp kill-thread action (`SCMP_ACT_KILL` in a Docker profile)
    reads `unknown timeout`.
  - A verdict holds for the probed arguments only; unshare-user probes
    `clone(CLONE_NEWUSER)`. Exit 0 once every line is printed; exit 3 with one `error …`
    line on a usage error or an unreadable status file.
- **Consumers of `sys`:**
  - "nothing but getpid succeeds" means every other line is not `ok`;
  - "refused by the sandbox" may be claimed only for `errno …` and `signal 31 SIGSYS`;
    `unknown host …` says nothing about the sandbox;
  - lines required to differ between a confined run and its unconfined control must read
    `errno 1 EPERM` or `signal 31 SIGSYS` confined and `ok` in the control; any `unknown …`
    there fails the test, with the line as the diagnosis.
- **`sp-probe tcp|udp HOST:PORT --device IFACE`** binds the socket to IFACE
  (`SO_BINDTODEVICE`) before it connects or sends, also for multicast and broadcast
  targets, so the probe leaves by that interface whatever the routes say. Usage error
  (exit 3) when the name is empty or longer than 15 bytes, or with any other subcommand.
  A failing setsockopt (no such device; a missing CAP_NET_RAW only before Linux 5.7) reads
  `error … SO_BINDTODEVICE IFACE: setsockopt: …`, exit 3. From a member of a bridge the
  node has no route back to, a bound probe to a node address times out whatever the
  firewall does: such a probe needs a control on the same path to mean anything.
- **`sp-probe fakepg --socket PATH --log FILE [--mode MODE] [--password-file F --salt HEX]`**
  — a fake, untrusted Postgres backend on a Unix socket.
  - Before it binds: a stale socket at PATH (a connect to it is refused) is removed. A live
    socket (a connect succeeds; that server sees one connection that sends nothing), any
    other file, or a socket that cannot be tried makes it fail with exit 3. **Start one
    fake per path at a time.**
  - `conn N` numbers accepted connections, and a connection that sends nothing leaves no
    record: count connections by records and read the log by `LEN`.
  - On SIGTERM or SIGINT it exits 0 and removes its socket only if PATH still holds the
    socket it bound. It reaps nothing, so it can run as a container's init.
  - It declines SSL and GSS encryption requests and never closes a connection first. What a
    mode streams stops after 1 GiB per connection; the connection is then held.
  - Modes before authentication (a client never authenticates): `sasl` (default, the
    request then nothing), `cleartext`, `md5`, `authok` (AuthenticationOk without any
    exchange; queries get no answer), `sasl-iter` (a server-first message with the `--salt`
    salt, which it requires, and ten million iterations), `huge` (a header announcing 1 GiB,
    then its body),
    `flood` (ParameterStatus and NoticeResponse without end), `stall` (nothing), `trickle`
    (the SASL request, one byte per second).
  - Post-authentication modes need `--password-file` and `--salt`; `sasl-iter` needs `--salt`
    alone; both flags are refused for every other mode. The post-authentication modes
    complete a real SCRAM-SHA-256 exchange with that password, that salt and
    4096 iterations, then answer a simple Query, or the Sync of an extended batch:
    `row-huge` (a DataRow announcing 64 MiB), `rows-endless` (1 KiB DataRows without end),
    `stall-auth` (no reply), `escapes` (notices and an error whose message, detail and hint
    carry terminal escape sequences, control bytes and invalid UTF-8; every such field
    starts with `fake-marker`).
  - Put the fake's log on a size-limited tmpfs in tests that run the endless modes.
- A plain client library, pointed at these modes without the bounds of `internal/pgsock`,
  sends the password on `cleartext`, logs in on `authok`, allocates the announced size on
  `huge` and `row-huge`, and otherwise waits for its own timeout.
- `go test ./cmd/sp-probe/` installs seccomp filters in its own children; one case uses a
  kill-process action. The test first checks that the child is non-dumpable and stops
  before installing any filter if it is not, so a regression cannot run the host's crash
  handler. One `--device` test row needs IPv6 on the host.

### 2026-11-18 — reach suite: containment tests

- New tests in `test/reach` (tagged `reach`): cluster egress (03), unknown bridges (04),
  boot, restart and reload (05, with `TestReach05_AfterReboot`), container posture and the
  search for secrets (06), the platform bridge (16) and upstream responses (17). The
  gateway-limits test (17) now expects the gateway's 60 s read timeout.
- Helpers that need no daemon are in the untagged `imagectr_test.go` with self-tests, so
  `go test ./...` covers them.
- Running: `make build`, then `make reach` on a node from `make node-up`
  (`REACH_ARGS='-test.run …'` to select); `make reach-reboot` after the node has run the
  suite once, so that the fixture projects predate the boot — it passes
  `SUPAPACE_REBOOT=1`, under which the after-reboot test fails instead of skipping;
  `make reach-host` on a host prepared by `scripts/install-node.sh`. `node_reach` in the
  Makefile takes extra `docker exec` options as its second parameter.
- **Every negative has a control on the same path:**
  - a rule is shown to be the barrier by deleting it by its comment (`withRuleDeleted`) on
    a scratch bridge of the same class that has the route or host address the real one
    lacks; routed paths need both forward drops deleted before anything connects;
  - unknown bridges: the tables are deleted, with a receive counter in the routed
    neighbour's namespace, so a one-way leak fails;
  - the platform bridge: its one drop rule deleted;
  - posture: scratch containers of the real image with the real flags minus one (seccomp
    unconfined; uid 0 with default capabilities; no ping sysctl; health check kept; host
    IPC).
- Topology is asserted before any sweep: each container's networks and addresses must be
  exactly the expected set, and the sweep's expected verdicts come from that set.
- The search for secrets covers every bind and tmpfs mount resolved through the
  container's own links (each root must yield a file; a walk error fails), the environment
  and command line of every process in the container, and the configured command,
  environment and labels — for the cluster and the PostgREST container. Its control is
  finding the project's own key.
- Posture by `sp-probe sys`: getpid must be `ok`; every other call refused or
  `unknown host …`, never another `unknown`; in the unconfined control the compared calls
  must flip to `ok`. IPv6 must be disabled in the cluster and PostgREST containers.
- **Drift hold:** every section that creates a scratch network, a bridge member or a
  foreign member of the platform bridge takes the hold before the first object exists and
  releases it after the last is removed. No test writes `rp_filter`.
- **Reset** (Makefile, before and after every run, and `TestMain`): removes the failpoint,
  reloads the tables, removes labelled containers with their volumes and labelled
  networks, kills left-over listeners started from the suite's binary directory, deletes
  the neighbour link and the second source address, and drops the drift hold **last**.
  It is safe to run twice and on a clean node. After a timeout or a kill, the hold stays
  until this reset.
- Checked so far only against a stand-in (a bare node with the real ruleset, images and
  container flags): tests 03, 04 (the half without the daemon), 06 and 16. Everything that
  needs the daemon, the CLI, the gateway or a real project is unexercised until those
  exist.

### 2026-11-18 — `supapaced init`, `supapaced nft`, `scripts/install-node.sh`

- CLI: `supapaced init --domain D [--dev] [--no-systemd] [--ack-escrow]
  [--tls-cert F --tls-key F]`; `supapaced nft load|check`. `cmd/supapaced/main.go` holds
  only the command map and the dispatcher; each subcommand registers itself from its own
  file, so a new subcommand is a new file.
- Exit codes: 0 success, 1 failure, 2 usage; `nft load|check` also 3 (a table is absent),
  4 (drift: the file or the installed tables differ from the last load), 5 (a
  bridge-netfilter switch is on), 6 (not verified: `nft` could not run, failed or timed
  out). Errors are one line on stderr.
- `init` runs as root and offline (no Docker, no database). It checks every input before
  writing, writes atomically and skips unchanged files: a second run changes nothing. It
  refuses an invalid domain; a `node.json` that does not load or names another domain; ids
  of the reserved range in passwd, group, subuid or subgid; a `daemon.json` holding any
  other key or value (it prints the merged document to apply by hand); a link at a unit
  path (a masked unit); an `/etc/supapace`, `tls/` or `ca/` that is not a root-owned 0700
  directory; an operator certificate that does not match its key, does not cover a project
  host of the domain, has expired, is not yet valid, or has an extended key usage without
  serverAuth. An empty or subset `daemon.json`, or one not root 0644, is rewritten with
  exactly init's settings.
- Files: `/etc/supapace` (0700) with `node.json`, `nftables.nft`, `nft.sha256` (written by
  `nft load`), `kek.escrowed`, `dev-mode` (all 0600) and `kek` (0400); `tls/cert.pem`,
  `tls/key.pem` (0600); with `--dev`, `ca/ca.key` (0400) and `ca/ca.pem` (0644);
  `/etc/docker/daemon.json` (address pool, `ipv6: false`, the `local` log driver; **no**
  `userland-proxy`, `icc` or `live-restore` key); unless `--no-systemd`, the three unit
  files of `internal/nft`. Temporary files left by an interrupted write are removed at the
  start of the next run, by exact name pattern; a link is unlinked, never followed.
- **Escrow rule.** The key-encryption key is generated once and never replaced. Its text is
  shown on every run until the marker `kek.escrowed` exists — decided by the marker, never
  by the key file. The marker is written only after the text was written to standard
  output and acknowledged, by the typed word or by `--ack-escrow`. `--ack-escrow` is
  refused when standard output is the null device (a closed standard output counts). A
  failed write ends with exit 1 and no marker; the next run shows the same key. With the
  marker present the key file must be a regular file, 0400, 32 bytes, root-owned;
  otherwise init refuses and never makes a new key.
- **Development mode** is fixed at the first init, like the domain: `--dev` on a node set
  up without it, and a run without `--dev` on a development node, are refused before any
  write. `--dev` refuses the TLS flags and issues a CA that is name-constrained (critical)
  to the node's domain and the gateway's ingress address, plus a server certificate for
  `*.<domain>` and that address, valid 825 days and issued again from the same CA whenever
  the pair cannot be loaded or expires within 30 days. The `dev-mode` marker makes
  host-global node checks informational.
- `scripts/install-node.sh --domain D (--dev | --tls-cert F --tls-key F) [--ack-escrow]`,
  as root: requires systemd, Docker and `nft`, and the projects filesystem mounted (the
  topmost mount) at `/var/lib/supapace/projects` as XFS with user-quota enforcement
  (`usrquota` in `/proc/mounts`) and project accounting (`prjquota` or `pqnoenforce`). It
  writes the modprobe block that keeps `br_netfilter` from loading and
  `kernel.core_pattern = core`, installs the binaries to `/usr/local/bin`, runs `init`,
  enables the units, restarts Docker and ends with `supapaced nft check`. It is safe to
  rerun and refuses the no-systemd flag. **Do not run it on a host before the daemon binary
  provides `serve`**: the daemon unit is pulled in by Docker's drop-in.
- Not verified until a host with systemd: unit ordering on boot and on a Docker restart,
  reload propagation from the distribution's nftables service, the modprobe block and
  `core_pattern` across a reboot, socket activation of Docker, the typed acknowledgement
  from a terminal, and exit code 5 end to end. The script's tests run it against a scratch
  root with stand-ins for `supapaced`, `systemctl`, `sysctl`, `dockerd` and `nft`.

### 2026-11-18 — `internal/adminapi` and `cmd/supapace`

- The node's admin API: JSON over HTTP, to be served by the daemon on its root-only Unix
  socket. `New(st *store.Store, kek secrets.KEK, ops Ops) http.Handler`; `NewRef()` returns
  20 characters of `[a-z0-9]` from `crypto/rand`. **This package owns ref generation and
  the output contract.**
- Routes: `POST /v1/projects` (the API inserts the project and its `create` operation
  itself), `GET /v1/projects`, `GET /v1/projects/{ref}`, `GET /v1/projects/{ref}/keys`,
  `POST /v1/projects/{ref}/check`, `POST /v1/projects/{ref}/restart`,
  `DELETE /v1/projects/{ref}`, `POST /v1/projects/{ref}/purge`,
  `POST /v1/projects/{ref}/abort`, `GET /v1/operations[?ref=REF]`,
  `GET /v1/operations/{id}`, `POST /v1/operations/{id}/retry`, `GET /v1/node/check`. Any
  other path, or a path that is not clean, answers a JSON `not_found`.
- A mutation answers 202 `{"ref","operation_id"}`; reads answer 200. Every body is one JSON
  document and a newline; timestamps are RFC 3339 UTC to the second; lists are `[]`, never
  `null`. While `Ops.ContainmentOK()` is false every mutation answers 503
  `containment_failed`; reads, `check` included, are served.
- Codes: `bad_request` (400; 413 for an oversized body), `bad_ref` (400), `ref_exists`
  (409), `not_found` (404), `conflict` (409, with the reason), `containment_failed` (503),
  `internal` (500, always the fixed message `internal error`; the error itself is logged
  once with `log/slog`, sanitised and capped — the daemon must set the default handler).
- Requests: at most 128 KiB, decoded strictly (one JSON object, no unknown members, no
  trailing data); routes that take no body refuse one.
- Limits: name `^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`; issuer key set parsed by
  `jwtx.ParseJWKS`, 1 to 16 usable keys; user roles at most 16, not
  `jwtx.ForbiddenUserRole`, default `authenticated`; `disk_quota_mb` 1024 to 16777216,
  default 8192; cluster memory fixed at 512 MiB. Text from elsewhere is sanitised with
  `pgsock.Sanitize`: `message` and `last_error` at most 1 KiB, drift and node-check
  `detail` 256 bytes, at most 64 drift rows.
- `check` is served only for `active` or `restarting` projects (`conflict` otherwise) and
  answers `{"ok":true,"drift":[]}` or `{"ok":false,"code":"peer|timeout|internal",
  "message":…,"drift":[{"name","detail"}]}`.
- **Operation parameters the worker must honour:**
  - `create`: `{"issuer_jwks":{"keys":[…]}}` in `jwtx.MarshalJWKS` form, already validated;
    the project row carries the configuration and the user roles.
  - `restart`: `{"base_generation": N, "config": {"disk_quota_mb","mem_mb","guc"}}` —
    `config` is the complete target configuration, validated with `pgconf.Overrides`, and
    N is the project generation it was merged onto. A restart whose `base_generation` is
    no longer the project's generation when it is admitted must be refused with a
    conflict, so two restarts merged from the same base cannot drop each other's settings.
  - `delete`: no parameters. Purge: the API calls `store.SetPurgeNow` and answers with the
    id of the ref's single purge operation.
- `Ops` (implemented by the daemon; a fake in the tests): `Submit(ctx, kind, ref, params)`
  for `restart` and `delete` — a wrapped `store.ErrConflict` is shown as `conflict` with
  its reason, anything unexpected as `internal`, so its errors must carry no secrets;
  `Abort(ctx, ref)` returns the create operation's id and is idempotent while aborting;
  `VerifyProject(ctx, ref)` returns a code (`""`, `peer`, `timeout`, `internal`), a message
  and the findings; `NodeCheck(ctx)`; `ContainmentOK()`.
- `supapace` (the operator's client) parses arguments, makes one call on the admin socket
  and, for a mutation, polls its operation every 500 ms until it is `done`, `failed` or
  `aborted`, unless `--no-wait`. Commands: `project create|list|show|keys|check|restart|
  delete|purge|abort`, `op list|show|retry`, `node check`; flags may come before or after
  the positional argument; `help`, `-h`, `--help` print the usage (stdout, exit 0).
  - **stdout holds exactly one JSON document — the body of the last API response received,
    byte for byte — or nothing.** Progress, summaries and hints go to stderr.
  - Exit status: 0 success; 1 an API error, an operation that ended `failed` or `aborted`
    (for `project abort`, `aborted` is the success), a check with `"ok": false`, or an
    unreachable daemon; 2 usage; 130 interrupted.
  - Polling tolerates an unreachable daemon for 2 minutes, then prints the last body and
    says that the operation continues. Mutations handle SIGINT and SIGTERM from their
    first request on: before the answer, stdout is empty and stderr says the request may
    already have been accepted; while polling, the newest body is printed. Reads keep the
    default signal behaviour.
- Tests in both packages start a throw-away control-plane database with Docker and skip
  without it. The limits quoted in the usage text and in the API's messages are pinned by
  tests against `jwtx` and `pgconf`.

### 2026-11-18 — `internal/bootstrap`

- Prepares a project's cluster once, at its first boot, and later reports where a running
  cluster differs from what the platform expects. **The database server is treated as
  untrusted**: what the checks report is drift for that project, never a guarantee, and every
  value read from the server is bounded and sanitised before it reaches a finding.
- API: `LoadBaseline() (Baseline, error)` (the embedded, strictly parsed baseline of the pinned
  image); `Run(ctx, conn, Secrets) error`; `Assert(ctx, conn, Baseline, renderedConf []byte)
  ([]nodecfg.CheckResult, error)`; `AssertHBA(ctx, conn, renderedHBA []byte)
  ([]nodecfg.CheckResult, error)`; `ErrAssertion`. `Secrets` holds the three platform passwords,
  the pgsodium root key and `ScramSalts` (role → salt from `pgsock.ScramSalt`).
- `Run`, in order, each step idempotent (a run cut short is repeated on a new session):
  1. the passwords of `supabase_admin`, `postgres` and `authenticator` (three distinct values)
     are set as SCRAM-SHA-256 verifiers computed here with the role's salt and 4096
     iterations — no password reaches the server;
  2. `supabase_realtime_admin` (NOLOGIN NOINHERIT) and `supapace_backup` (LOGIN, no other
     attribute, NOINHERIT) are created if absent; `supapace_backup` gets
     `pg_read_all_settings` and EXECUTE on the four backup functions;
  3. as `supabase_auth_admin`, `auth.uid()`, `auth.role()`, `auth.email()` and `auth.jwt()`
     are defined: plain SQL, stable, no SET clause, not security definer, every function,
     type and operator written `pg_catalog.`-qualified and no construct that looks an operator
     up by name, so a caller's search path cannot change the result and the planner still
     inlines them. Each reads the per-claim setting first, then the JSON claims. The session
     role is reset afterwards, also after an error.
- `Assert` and `AssertHBA` read with plain, schema-qualified SQL only. Each returns one
  `OK:false` row per difference — `Name` from a frozen set, `Detail` sanitised and at most 256
  bytes, at most 32 rows per check plus one "further findings omitted" — and nothing when the
  cluster matches. The error is reserved for a failed session or query.

  - `presence`: a required role or one of the schemas `auth`, `extensions`, `realtime`,
    `storage` is absent
  - `superuser`: the set of roles with the superuser attribute differs from the baseline
  - `attributes`: one of the seven compared attributes of a baseline role (except `postgres`)
    or of a platform role differs
  - `memberships-reserved`: a membership held by a platform role differs from the baseline
    (plus the one bootstrap grants)
  - `memberships-dangerous`: a membership in a platform role or a server-file role is not
    in the baseline
  - `role-settings`: the settings of a platform role differ from the baseline (compared as
    sets), or one has per-database settings
  - `schema-acl`: `auth`, `storage` or `realtime`: absent, other owner, a baseline entry
    missing or changed, or an extra entry granted by the baseline owner or a platform role
  - `event-triggers`: the event triggers owned by a superuser, other than extension members,
    differ from the baseline
  - `auth-functions`: an auth helper function is absent, has another owner or body, is
    security definer, or `authenticated` may not execute it
  - `configuration`: a setting of the platform's override file is not in force from that
    file at its line, is not a setting of the cluster, or a line of the file is not a setting
  - `source-file`: a setting is in force from, or written in, a file outside the image's and
    the platform's files (one finding per setting and file), or the command-line settings
    or the pinned `hba_file`/`ident_file` differ
  - `hba`: the rules in force differ from the rendered `pg_hba.conf`, or a rule has an error
  - `service-passwords`: one of the six service roles has a password

- Not reported, by design: access entries on those schemas granted by any other role (a
  role holding a grant option); event triggers owned by a role without the superuser
  attribute; per-database and per-role setting values; the project's own roles, schemas and
  extensions.
- The grantor of an access entry is read by parsing the entry from its start as the server
  writes it (quoted names, doubled quotes, an empty grantee for PUBLIC); text not in that form
  has no grantor.
- **Callers must**
  - call `Run` only in the first-boot phase, before any project credential exists, on a
    session from `pgsock.Dial` as `supabase_admin`, and close the session afterwards;
  - treat findings as blocking only at create; afterwards they are a drift list;
  - pass the platform's rendered override file and `pg_hba.conf` bytes exactly as written;
  - follow the caller rules of `internal/pgsock` (one session per step, close after any
    error, every error through `pgsock.Clean`, `IsBudget` for bounds).
- **Callers must not** rely on any finding — or on its absence — as a security property of
  the project.
- Every statement is a constant run under `pgsock.Stmt`; values travel as parameters. The one
  exception, a password statement completed with a checked verifier, is enforced by
  `verifierStatement` (only the package's three password statements, only a well-formed
  verifier) and a static test.
- Known limits: a check reads every line of every configuration file through
  `pg_file_settings`. An include of a FIFO makes the check end in the budget error and leaves
  one server process of that project waiting for each check. An include of a very large file
  can exhaust that project's server memory and end the check in a session error. Both affect
  only the project whose files they are; run the drift check at a bounded rate.
- Tests: the Docker-backed tests start the pinned cluster image (skipped without Docker or the
  image); about 50 s with `-race`. As root they run the server at an unprivileged project uid.
  `TestAssert_NamesAreFrozen` fixes the check names; `TestAssert_AllowListMatchesImageFixture`
  ties the source-file allow-list to the image fixture.

### 2026-11-18 — reach suite: cluster and saga tests

- New tests in `test/reach/cluster_test.go` (tagged `reach`): the image's own refusals and
  the platform's drift report (07, `7a_image_parity`, `7b_bootstrap`); socket and loopback
  rules, a planted link, a fake backend in the container and a container whose init is a
  fake backend (09, `socket_replaced`), and per-project secrets (09); outbound extensions
  off by default (10); refs (11); disk and inode quota with a log flood (13); resumable
  creates, queueing, retention, identity release, purge of a hostile tree and a restart
  against an include of a FIFO (14); the route and adoption half of test 16.
- Helpers that need no daemon are in the untagged `clusterhelp_test.go` (self-tests in
  `clusterhelp_self_test.go`, `!reach`): the check document and drift names, the fake
  backend's log read by its LEN fields, the messages a client sent it, the expected
  verdict of each fake mode, the user quota report, the agent's state file, a log bound
  and tail, a tree count by descriptor, and background steps (`repeatWhile`,
  `inBackground`). `sqlAs` reaches the administrative role over the socket (its loopback
  line rejects).
- Rules for later tests:
  - Results are read as the CLI's JSON documents and codes, and drift by its check name.
  - Quota verdicts come from `xfs_quota`'s report, never from shell text. Fills run in a
    separate container of the cluster image at the project's uid.
  - A log bound is checked as configured (under 31 MiB) as well as stored. Rotated files
    are compressed. Docker's data root is read from `docker info`.
  - The fake backend is started one per socket path, and the test waits for `listening`.
    "No connection" means "received no bytes".
  - Anything placed in a project (fake, password file, canaries, fills) is removed in
    cleanup. Every command has a deadline.
  - A step run beside the test (`inBackground`) is waited for on every exit path, within
    a bound longer than its own deadline.
  - A container of A or B that a test stops is brought back with `project restart`, never
    `docker start`, in cleanup and at the start of test 16.
  - A's settings that a test changes are reset at the start as well as in cleanup.
- Fixture setup: before removing a scratch project an earlier run left `restarting`, the
  setup removes the include of a FIFO from its `postgresql.auto.conf`, through a
  container of the cluster image at the project's uid (`dropFifoInclude`). The restart can
  then be retried and the project deleted and purged. The suite reset is unchanged.
- Exercised so far only against stand-ins in a bare node (a cluster container of the
  pinned image with the platform's flags and rendered files, quota on the node's XFS, a
  check made with `pgsock` and `bootstrap`): 07, 09 (socket rules and the three fakes'
  verdicts), 10, 13 (fills and flood) and the hostile tree of 14. Everything that needs
  the daemon is unexercised until it exists: creates, restarts, purge, failpoints, the
  gateway, and tests 11 and 16. The log-line half of 14's control-character check waits
  for the harness to keep the daemon's output.
- Found while proving the hostile tree of 14: the shell tools of the cluster image walk by
  path and cannot remove a tree nested deeper than a path can name. The purge and wipe
  tasks therefore must not rely on them; the test stays red until they remove by
  descriptor.

### 2026-11-18 — `internal/agent`: core, start gate, platform objects, node check

- `Spec` is a project's desired state as the agent applies it: ref, epoch, generation, uid/gid,
  subnet index, quota, memory, pids, settings, user roles, secrets, keys and `HealthWait` (zero:
  120 s; negative: do not wait). Its `String` prints no secrets.
- `State` is `state.json`: root 0600, written atomically. It must be exactly one state with
  phase `A-done` or `B` in at most 4096 bytes; null, an unknown field or phase, trailing data, a
  larger file or a link is an error, and an unknown phase is refused on write. `checkState`
  returns `ErrEpochDivergence` for another epoch and `ErrStaleGeneration` for an older
  generation in the same epoch.
- `Agent`: `New`, `SetContainmentFailed`/`ContainmentFailed`, `EnsureImageFiles`,
  `EnsurePlatformNetworks`, `EnsureControlPlaneDB`, `EnsureGateway`, `NodeCheck`, `EnsureDir`,
  `SetQuota`, `EnsureNetwork`, `RemoveNetwork`, `RemoveRender`, `CheckContainment`,
  `CheckAdopted`, `StopAllTenants`. Errors: `ErrContainment`, `ErrStaleGeneration`,
  `ErrEpochDivergence`. All idempotent.
- Every Docker, `ip`, nft and root-side file call goes through a package-level function value in
  `agent.go`: `dockerRun`, `dockerRunInput`, `dockerInspectContainer`, `dockerInspectNetwork`,
  `dockerListContainers`, `dockerServerVersion`, `nftCheck`, `ensureBridgeNF`, `runIP`,
  `createProjectDir`, `setQuota`, `writeFile`, `chown`.
  - `agent_test.go` replaces them all with the recording fake `fakeDocker(t)`. It logs every
    call and keeps a small model of containers (network mode included, `container:<x>` recorded
    by full id), networks (IPv6 flag included) and images.
  - Like Docker, it resolves a full id before a name and refuses: removing a running container
    without `-f`, removing a network with running members, connecting twice or to an absent
    network, killing a stopped container, starting a second running holder of an address.
  - Unmodelled verbs and formats are test errors; script them with `onRun`. Fail a call with
    `failVerb`/`failInspect`; read the log with `calls`/`argv`/`mutations`.
  - Fixtures: `newTestAgent`, `healthy`, `tenants`, `gateRefuses`, `goodNode`, `rows`,
    `writeTLS`, `writeSeccomp`.
  - `TestMain` (umask 0077) lives there; no other test file may define one.
- **Start gate** (`CheckContainment`, called immediately before every run or start of a tenant
  container). It refuses with `ErrContainment` unless:
  1. the bridge-nf switches are off and `nft.Check` passes;
  2. `proj-<ref>` is internal, has IPv6 off, sits on bridge `spp<i>` with the slice as subnet
     and isolated gateway mode, and the interface itself is a bridge holding no address but IPv6
     link-local ones;
  3. `platform` is internal, has IPv6 off, sits on `spl0`, isolated, with its interface as in 2;
     and no running container but `postgrest-<ref>` holds `PlatformAddr(i)`, which that
     container, if attached, holds exactly;
  4. neither tenant container has a restart policy or uses the host's or another container's
     network namespace;
  5. the node is not containment-failed;
  6. every member of the project, platform and ingress networks, both tenant containers, and
     every container sharing the network namespace of one of them (in turn) or of the host is
     unprivileged, drops every capability and adds none.

  Members are read by their endpoint ids and every configuration by id, never by name. Only
  host-side facts are read: Docker's record of container configuration (`docker container
  inspect --format`, bounded and strictly parsed), network membership, interfaces and the
  firewall state; never a tenant process or a database answer. Every error is a refusal. A
  member that disappears between listing and reading is skipped. `CheckAdopted` is conditions 2
  to 6, for a running container being adopted.
- A container start that fails with "Address already in use" is a containment refusal, never a
  transient error. Docker frees a stopped holder's address and refuses a second running holder,
  so the gate judges running holders.
- **Node requirements:**
  - no container on the node runs in host network mode, or shares another container's network
    namespace, unless it drops every capability and adds none; otherwise every tenant start is
    refused, even while that container is stopped;
  - the projects file system is XFS with user-quota enforcement and project-quota accounting;
  - `br_netfilter` is blocked from loading.
- **Node check rows** (blocking unless marked):
  - `nft`;
  - `docker-version` ≥ 26.1.3;
  - `daemon.json`: our address pool, `ipv6:false`, the `local` log driver with size limits, no
    `userland-proxy` or `icc` key, no network with inter-container traffic off;
  - `live-restore` off;
  - `docker-seccomp`;
  - `docker-networks`: only the platform's networks and Docker's defaults; drivers bridge, host
    or null; no macvlan or ipvlan interface besides the uplinks;
  - `uplinks`: exist and are not bridges;
  - `quota-accounting`;
  - `quota-enforcement`: live XFS state of the projects mount;
  - `ptrace_scope` ≥ 1;
  - `kek`: root, 0400, 32 bytes;
  - `platform-members`: members read by id; only the gateway at its address and each project's
    PostgREST at its own platform address, each dropping every capability and adding none;
  - `core_pattern`, `br_netfilter`, `file-max` ≥ 2^30: informational on a node carrying the
    development marker;
  - informational always: `docker-firewall-backend` and `drift-hold` (with its age).
- **Platform objects:**
  - `platform` (internal, isolated, Docker allocating only from the platform range) and
    `ingress`, both with IPv6 off; an existing network with other options is a refusal;
  - `sp-cp-db`: no network, uid 70, read-only, peer authentication over the mounted socket,
    access files rendered root 0444 through the shared atomic writer;
  - `sp-gateway`: uid 65531, read-only, 768 MiB, 256 pids, explicit IPv4 publications, fixed
    addresses on both networks, TLS key copy 0400 owned by 65531, the development CA never
    copied;
  - both run with `--cap-drop ALL`, no-new-privileges, `core=0` and the embedded seccomp profile
    (Docker's default profile for the pinned release, with its NOTICE; written 0444 at every
    `EnsureImageFiles`, which must run first);
  - **configuration label.** Each carries `supapace.config`, a SHA-256 over its arguments and
    what it takes at create or start, as now on disk or in the image store: the seccomp profile
    (both), the control-plane access files, and the gateway's certificate (never the key) and
    the image id its tag names. No secret is included.
    - A missing or different label means re-creation: a running control-plane database is first
      stopped with the server's grace period, and its data stays in the mounted directory.
    - An unreadable input is an error, never an adoption;
  - the cluster image's `passwd`, `group`, `supautils.conf`, `conf.d` and `postgresql.conf` are
    taken once per image digest, through a container that is created, never started: regular
    files only, 1 MiB each, no duplicates.
- `StopAllTenants` disconnects every running cluster and PostgREST container from its networks
  and kills it, all in parallel, waiting on no tenant.
- `ip` output is bounded (16 MiB; a larger answer is killed and refused).
- **Caller rules:**
  - no Docker call between the gate and the start it guards;
  - map "Address already in use" at start to a containment refusal;
  - run `EnsureImageFiles` before `EnsureControlPlaneDB` and `EnsureGateway`.

- Known limits: a platform container that is found stopped is removed with `rm -f`, and the
  gateway is re-created with `rm -f` (in-flight requests are cut); a re-creation that fails
  leaves the platform container absent until the next ensure, with the control-plane data
  intact.

### 2026-11-18 — `internal/agent`: PostgREST container and route file

- PostgREST and the route file (`postgrest.go`, `route.go`):
  - API: `EnsurePostgREST(ctx, spec)`, `StopPostgREST(ctx, ref)` (stop -t 10, rm; nil when
    absent), `RouteFor(spec, state)`, `SetRoute(ctx, ref, *routes.Project) (generation)` (nil
    removes), `DrainAllRoutes(ctx) (generation)`, `GatewayGeneration(ctx)`,
    `ProbeREST(ctx, ref, anonToken)`.
  - Rendered files in `platform/projects/<ref>/postgrest/` (root 0755): `jwks.json` (root 0444;
    only keys `jwtx.KeyFromJWK` accepts, a nil key or modulus refused; serialised with
    `MarshalJWKS`, parsed back and compared key by key and byte for byte before the rename) and
    `postgrest.conf` (0400, uid 65532; the only place the authenticator password is written).
    Both are replaced by rename inside a directory mount, so a running container sees each new
    file at its next reload; every file is valid the instant it is renamed.
  - Container: `docker create --name postgrest-<ref> --user 65532:65532 --cap-drop ALL
    --security-opt no-new-privileges --security-opt seccomp=<platform>/seccomp.json --read-only
    --memory 256m --memory-swap 256m --pids-limit 64 --ulimit core=0 --ulimit nofile=65536:65536
    --no-healthcheck --ipc private --sysctl net.ipv4.ping_group_range="1 0"
    --sysctl net.ipv6.conf.all.disable_ipv6=1 -e GHCRTS=-N2 --network proj-<ref>
    --ip <slice base+3> -v <render>/postgrest:/etc/postgrest:ro <labels> -- <image>
    /bin/postgrest /etc/postgrest/postgrest.conf`, then `docker network connect --ip
    <PlatformAddr(index)> -- platform postgrest-<ref>`, the start gate, `docker start`. No restart
    policy; nothing secret in argv or environment. The pids limit must stay at least `db-pool` + 15.
  - When the gate refuses after create and connect, or the start fails with Docker's `Address
    already in use` (`ErrContainment`, never a transient error), the created container is removed
    with `rm -f` on a fresh bounded context; a removal error is joined to the refusal, which stays
    matchable.
  - Labels: `supapace.role=postgrest`, `.ref`, `.generation`, `.epoch`, `.image` (the configured
    image reference, `name@sha256:<digest>`) and `supapace.config`: the platform containers' hash
    over the create arguments (without this label), `--`, image and command, then
    `postgrest.conf sha256=<hash of postgrest.conf as written>` and the digest of the seccomp
    profile as on disk. `jwks.json` is not covered. An unreadable profile is an error before any
    Docker change.
  - Adoption: a running container whose labels all equal the desired values, attached to exactly
    two networks, at `PlatformAddr(index)` on `platform` and base+3 on its project network, is
    adopted after `CheckAdopted`; when that fails it is stopped and removed. Anything else under
    the name (stopped, created only, other labels, arguments, configuration, profile, addresses,
    networks, or another generation older or newer) is removed with `rm -f` and created again.
  - Addresses are computed from the subnet index (`nodecfg.PlatformAddr`), never read from Docker.
  - Route file `platform/gateway/routes.json` (root 0444), written by `nodefs.WriteFile` under an
    in-process lock shared by `SetRoute` and `DrainAllRoutes`. Every write increments the
    generation. When there is no parsable previous file the counter starts from the larger of the
    wall clock in milliseconds and the last generation this process wrote, so it stays above
    values handed out before a loss, also when the clock stepped back or the file was lost twice
    within a millisecond. `SetRoute` refuses a state other than active/draining, an upstream that
    is not `http://<a platform address>:3000` or that another entry already uses, a key
    `KeyFromJWK` refuses or whose kty is not RSA, a duplicate kid within the entry, and anything
    `routes.Marshal` refuses; a refused call leaves the file as it was. A file that does not parse
    is never overwritten by `SetRoute`; `DrainAllRoutes` replaces such a file with an empty table
    (every entry is rebuilt from the store). A route file that exists but cannot be read for
    another reason (not a regular file, an I/O error) fails both.
  - Activation: before taking the lock, `SetRoute` with state `active` reads `proj-<ref>` from
    Docker, takes the slice index from its bridge name, checks the network's options and subnet,
    and requires `rest` to be exactly `http://<PlatformAddr(index)>:3000`; a failed read or a
    mismatch is a plain error. Draining and removal read nothing. Under the lock, an `active`
    entry is refused with `ErrContainment` while the node is containment_failed; the flag is read
    under the same lock as the drain, so "set the flag, then drain" cannot be undone by a
    concurrent activation.
  - Probes dial only `gateway_ingress_ip:8443` and trust exactly the leaf certificate in
    `gateway/tls/cert.pem` (byte comparison, no chain check); the gateway is re-created when that
    certificate changes, so the pinned file and the served certificate agree. No redirects,
    response headers at most 64 KiB, 10 s per probe, no connection reuse. `ProbeREST` sends
    `GET /rest/v1/` with host and TLS server name `<ref>.<domain>` and the token as `apikey`, and
    reads the status line only (200 is success). `GatewayGeneration` reads `/-/health` (200, at
    most 4 KiB, strict JSON with a generation).
  - Caller rules: give `SetRoute` `RouteFor(spec, state)`; set the containment flag before
    `DrainAllRoutes`; run `EnsureCluster` (which refuses a stale generation) before
    `EnsurePostgREST`; never run two ensures for the same ref at once (the worker is single and
    boot try-locks each ref); after a write, wait until `GatewayGeneration` reaches the returned
    value.
  - Known limits: after a daemon restart the generation seed is the wall clock alone, so a clock
    stepped back across a restart and a file loss can make it go down; a crash can leave
    `.<name>.tmp-*` files behind; a stopped container keeps its configured platform address but is
    invisible to another project's gate (two projects never share a slice: Docker refuses a second
    network with the same bridge name or an overlapping subnet); the lock and the last generation
    are per process and the flag per `Agent` (one `Agent` per daemon); a key change within one
    generation is not signalled to a running PostgREST.

### 2026-11-18 — `internal/rmtree` and `supapaced rmtree`

- `rmtree.Remove(root string) error` removes a directory tree; `rmtree.Empty(root string) error`
  removes everything below root and keeps root (inode, owner, attributes; a mode without owner
  rwx is left 0700). root must be absolute, clean and not `/`; uid 0 is refused. An absent root
  is success for `Remove` and an error for `Empty`; a root that is not a directory (a symbolic
  link to one included) or that is a mount point is refused.
- Only descriptor-relative calls below the root's parent. Entries are classified with
  `fstatat(AT_SYMLINK_NOFOLLOW)`; only directories are opened (`O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK`)
  and checked by device and inode; everything else is unlinked. Links are never followed and
  another file system inside the tree is an error. A directory without owner access is opened
  `O_PATH|O_NOFOLLOW`, checked, and given 0700 through `/proc/self/fd/N`, so the helper needs
  procfs at `/proc` (always present under Docker).
- The walk keeps a stack of the directories it is in (descriptor, name, read position, 8 KiB
  buffer) and never opens `..`: it acts only in directories it opened from the root downwards.
  It enters at most 8 levels below the root (at most 2303 bytes of path below it), because
  Docker's default AppArmor profile refuses full paths near 8 KiB even for descriptor-relative
  calls. A deeper directory is renamed into the root as `.rmtree-N` (`renameat2`
  `RENAME_NOREPLACE`; taken names are skipped and removed like any entry), and the root is read
  again until a whole read lists nothing. At most 11 descriptors and 72 KiB of buffers, whatever
  the shape; cost is linear in the number of entries on XFS.
- Precondition: nothing else changes the tree while it runs (the project's processes are
  stopped). If something does, the removal may fail (for example a directory that gained an
  entry after it was read), but it does not act outside the directories it opened.
- Callers: clear the owner's quota limits before running it. Each move into the root may need a
  free directory block, so at a full block quota (or a full file system) a tree deeper than 8
  levels fails on every attempt. A directory the caller cannot regain access to (not its own) or
  an entry under a sticky bit makes the removal fail. Moves need `RENAME_NOREPLACE` (XFS, ext4,
  tmpfs).
- `supapaced rmtree [--keep-root] PATH...`: each PATH in order with `Remove`, or `Empty` under
  `--keep-root`; reads no configuration (it runs as the only platform file inside a task
  container at the project's uid). Every PATH is checked (absolute, clean, not `/`) before the
  first is touched. Exit 0 with no output; 1 on the first failure or as uid 0; 2 on a usage
  error. Errors are one line on stderr, names quoted and shortened.

### 2026-11-18 — gateway tests: the raw HTTP/2 client has one writer

- `h2open` (`internal/gateway/wire_test.go`) reads the server's first SETTINGS and
  acknowledges them before it returns; its reader goroutine never writes. A frame written
  from a second goroutine could land between HEADERS and its CONTINUATION, which the server
  rightly answers with GOAWAY PROTOCOL_ERROR; under CPU load that made
  `TestHTTP2_HeaderBlockAcrossContinuation` fail about once in a few hundred runs and could
  let its over-limit steps pass for the wrong reason. The gateway is unchanged.
- Rule for tests that drive a connection frame by frame: one goroutine writes.

### 2026-11-18 — `internal/agent`: cluster and task containers

- API: `EnsureCluster(ctx, Spec)`, `CheckCluster(ctx, Spec) ([]nodecfg.CheckResult, error)`,
  `VerifyCluster(ctx, Spec)`, `StopCluster(ctx, ref)`, `Prevalidate(ctx, Spec)`,
  `PromoteCandidate(ctx, ref)`, `PurgeDir(ctx, Spec)`; all idempotent. `Spec.FirstBoot`
  marks a create; `Spec.HealthWait` bounds health waits.
- **State file** `<platform>/projects/<ref>/state.json` (root 0600): `epoch`,
  `generation`, `phase` (`A-done` or `B`), `pm_pid`, `pm_start` (the container init's
  pid and start time); listener fields 0. Only the agent writes it; a file that is not
  exactly one such record is an error.
- **One phase per `EnsureCluster` call:**
  - no state file and `FirstBoot`: first boot. Any `pg-<ref>` is removed, the platform
    files are rendered, `data/` is emptied at the project's uid, and the cluster starts
    with `--network none`, the image's own `pg_hba` and a random throwaway
    `POSTGRES_PASSWORD`. A trust session over the socket (peer = the container's init)
    runs bootstrap and the blocking catalog check; the container is stopped and removed;
    only then is `A-done` written.
  - no state file without `FirstBoot`: an error; nothing is touched (no first boot
    outside a create, so a lost state file never empties a database).
  - `A-done`: any `pg-<ref>` is removed (never adopted); the first networked start
    always waits for a SCRAM login (120 s when `HealthWait` ≤ 0) and runs the blocking
    check including `pg_hba`; then `B` with the init's pid and start time.
  - `B`: adoption, or re-creation without bootstrap or check.
- **Every start** is `docker create`, the start gate, `docker start`, with no Docker call
  between the gate and the start. A refused start (the gate, or the cluster's address
  held by another container: a containment error) removes the created container on a
  fresh bounded context, with the error joined. Any other failed start keeps the
  container for its logs until the next ensure.
- **Cluster container:** `--user uid:gid --cap-drop ALL --security-opt no-new-privileges
  --security-opt seccomp=<platform>/seccomp.json --read-only --tmpfs /tmp
  --memory/--memory-swap <MemMB>m --cpus 1 --pids-limit <Pids> --shm-size 64m
  --ulimit core=0 --ulimit nofile=65536:65536 --no-healthcheck --ipc private
  --stop-timeout 45`, no restart policy.
  - Mounts: `data/` and `sock/` read-write; passwd, group, pgsodium key, `conf.d`,
    supautils and tools read-only.
  - Networked starts add `--network proj-<ref> --ip <slice base+2>`, the IPv6-off and
    no-ping sysctls, and read-only `pg_hba`/`pg_ident`.
  - Command: `postgres -D /etc/postgresql` plus the image's pinned `-c` settings.
  - Logs are bounded by the daemon-wide `local` log driver.
- **Labels:** `supapace.role=cluster`, `.ref`, `.generation`, `.epoch`, `.phase`
  (`A`/`B`). Networked starts add `.image` (the configured reference) and `.config`:
  SHA-256 over the create arguments (options, image and command; no secret), the
  rendered files (`zz-supapace.conf`, supautils, `pg_hba`, `pg_ident`, passwd, group),
  the image's `postgresql.conf` and the seccomp profile, as on disk.
- **Adoption:** a running container is adopted only when every label equals the desired
  one (`.config` recomputed now), `state.json` records phase `B` at the desired epoch
  and generation, and its init's pid and start time equal `pm_pid`/`pm_start`.
  - It is then gated by `CheckAdopted`; on failure it is removed at once (no grace
    period) and the containment error returned.
  - A running networked container that is not adoptable is stopped (45 s grace) and
    re-created; anything else is removed at once.
  - A restart of the same daemon binary adopts every healthy cluster. An upgrade that
    changes the cluster's arguments, rendered files or seccomp profile restarts every
    cluster once, cleanly, at its next ensure.
- `HealthWait`: 0 means wait up to 120 s for a SCRAM login after a networked start or
  adoption; negative means no wait and no session (except the first networked start).
- `CheckCluster`: one session to the recorded process; returns at once after a failed
  statement. Its error is the operational verdict (login within the bounds,
  `pg_stat_archiver.failed_count = 0`); its rows are drift. `VerifyCluster` logs the
  drift at WARN and fails on the operational facts only.
- `StopCluster`: `docker stop -t 45`, then `docker rm -v`; nil when absent.
- **Task containers** `task-<ref>-wipe|prevalidate|purge`: the cluster image at the
  project's uid, `--network none`, the same hardening, `--memory 128m --memory-swap 128m
  --pids-limit 64`. They are not gated and have no restart policy or healthcheck.
  - Lifecycle: run detached after removing a leftover of the same name, polled every
    second, bounded at 300 s or the caller's earlier deadline, removed by name on a
    fresh context.
  - Output: stdout and stderr (read with `dockerx.RunOutput`), each sanitised and
    capped at 64 KiB.
  - Wipe: `supapaced rmtree --keep-root /p/data`. Purge: `supapaced rmtree /p/data
    /p/sock`. Both mount the daemon's own executable read-only and `<projects>/<ref>`
    at `/p`; the helper works by descriptor and refuses uid 0. The wipe needs the
    project directory and launches nothing without it.
  - Purge refuses while `pg-<ref>` or `postgrest-<ref>` exists in any state (a failed
    read is an error). It then clears the uid's quota limits, runs the task, and the
    daemon removes the empty project directory (non-recursive). An absent directory
    launches nothing.
  - Prevalidate: `postgres -C max_connections` against `<render>/candidate/conf.d`, with
    an empty tmpfs at the data path and no tenant data or key. The value must appear on
    stdout; a refusal reports stderr. `PromoteCandidate` removes the live `conf.d` and
    renames the candidate over it; it can be resumed.
- `dockerx.RunOutput(ctx, args...) (stdout, stderr string, err error)`: `Run`'s bounds
  (60 s, 4 MiB stdout, first 64 KiB of stderr), with stderr returned on success too.
- **Callers must:**
  - run one `EnsureCluster` per project at a time (hold the project's lock);
  - set `FirstBoot` only in a create's cluster steps;
  - expect a resumed first-boot step to perform the first networked start, the next
    call then adopting;
  - stop the cluster before `PromoteCandidate`;
  - stop and remove both tenant containers before `PurgeDir` (`StopCluster`,
    `StopPostgREST`); `PurgeDir` checks this and refuses otherwise;
  - install `supapaced` as a static binary executable by every uid (task containers
    run it);
  - treat an adoption's `ErrContainment` as "container removed";
  - never edit `state.json`.
- **Known limits:**
  - The log bound depends on the node's Docker configuration.
  - `PromoteCandidate` is a remove plus rename, not one atomic step.
  - A purge task that fails leaves the uid without quota limits until the purge
    completes (no tenant container exists by then).
  - A failed first boot leaves its network-less container until the next attempt.

### 2026-11-18 — `internal/saga` and store changes

`internal/saga` is the node's operation worker and the only writer of a project's lifecycle. It
carries create, restart, delete and purge operations through fixed step tables against `store`
and the node agent, one operation at a time, under the project's ref lock.

API
- `saga.New(st, ag, kek, cfg, paths)`. `Run(ctx)` is the worker; a second `Run` on the same
  runner waits for the first.
- `Submit(ctx, kind, ref, params)` queues a `restart` or `delete` of an `active` project. Creates
  are inserted by the admin API (`store.CreateProject`) and picked up by `Run`.
- `Abort(ctx, ref)` marks the ref's create `aborting` and returns its id (the same id while it is
  aborting). Only a `provisioning` project can be aborted.
- `ResumeAll(ctx)` logs the operations a previous worker left `running` or `aborting`; it changes
  nothing (`Run` takes them like pending ones).
- `SpecFor(ctx, ref)` is the desired state at `project.generation`, secrets and SCRAM salts
  unwrapped; it never sets `FirstBoot`.
- `saga.Agent` is the subset of `*agent.Agent` the steps call.

Step ids (`operation.step` is the last step completed)
- Create: `1` (admin API), then `2 3 4a 4 6 7 9 11 12`. Only steps 4a and 4 set `Spec.FirstBoot`.
  Step 12 is one store transaction (`FinishCreate`).
- Restart: `R0` (merge-base check), `R1` pre-validation, `R2` bump and drain, `R3` stop, quota,
  start, `R4` health, `R5` resume.
- Delete: `D1`-`D5`; `D5` queues the purge at now + retention. Purge: `P1`-`P5`.
- Compensation of an aborted create: `C1`-`C7` (route, PostgREST, cluster, keys, render tree,
  network and project tree, then the slice). Never written to `operation.step`.
- Keys are destroyed before any tree is removed; the slice is freed last; uids are never reused.

Parameters
- Restart input: `{"base_generation": N, "config": {...}}`. Stored: `base_generation`, `prev`,
  `next`, plus `rollback_gen` and `rollback_error` after a failed health check.
- Create: `{"issuer_jwks": ...}`.
- Added by the worker: `requeued` (attempts given back for containment refusals) and
  `compensating: true` once a create's compensation has started. Such a create never runs a
  forward step again; any pick of it, also after `op retry`, resumes the compensation from `C1`.

Failure policy
- A failed step is retried with back-off 2 s, 5 s, 15 s, 30 s; the fifth failure ends the
  operation `failed` at its step, nothing undone (`op retry` continues it; `project abort`
  compensates a create). Attempts are also counted when started: an operation interrupted five
  times before finishing a step is failed.
- Not retried: `node_full` (straight to compensation); `containment_failed` (requeued after 10 s
  and not counted while the agent's containment flag is set; `Run` takes nothing while it is set);
  `assertion`; `epoch_divergence`; `bad_request` (issuer kid equal to a platform kid);
  `conflict`.
- Restart conflicts: on every pick the project must still be at the merge base, or carry this
  operation's own bump (target generation, `restarting`, the target configuration; from R5 on
  also `active` at the target). Anything else - another restart's bump or a newer generation -
  is `conflict`, before any agent call.
- The disk quota is applied at R3 with the cluster stopped. A failed health check at R4 rolls
  forward once to generation g+2 with `prev` (its quota included); a second failure leaves the
  project `restarting` with its route draining.
- A probe that fails at 11 or R5 sets the route back to draining.
- A failing compensation backs off and is parked `failed` after 8 runs; `project abort` re-arms
  it. A transient error while resuming a compensation backs off.
- Deadlines: 300 s per step, 900 s per attempt (a roll-forward included); store bookkeeping runs
  outside them, `FinishCreate` under the step deadline.
- `last_error` is "<code>: <message>" through `pgsock.Sanitize`, at most 1 KiB. Log lines carry
  ref and operation id, never secrets or specs.

What `serve` must do
- At start: `pgsock.CheckEnv()`, `EnsureImageFiles` (the cluster steps need the image files),
  store `Migrate` and `EnsureNode`, then `ResumeAll` and exactly one `Run` per node, on one
  runner.
- `Ops.Submit` and `Ops.Abort` go to the runner. The admin API validates a restart's merged
  configuration before `Submit` (the runner does not) and passes the generation it read as
  `base_generation`.
- Failpoint, for crash tests only: `/run/supapace/failpoint` holding `<kind>:<step>` (compensation
  entries `create:C<n>`) is honoured only when the `dev-mode` marker is a regular file beside
  `node.json`. Neither file is followed through a link; on a match the file is removed, then the
  process exits with status 137.

Store additions
- `SubmitOperation(ctx, ref, kind, params, base, notBefore)` refuses (`ErrConflict`) unless the
  project is still at generation `base`.
- `NextOperation` orders ready operations by `updated_at, id` (least recently run first).
- `FailAttempt` on an aborting create counts the run. `ParkAbort` ends an aborting create
  `failed` after 8 runs.
- `RequestAbort` accepts only a `provisioning` project, resets `attempts` on every move to
  aborting and re-arms a parked create. `MarkAborted` only from `provisioning`.
- `FinishCreate(ctx, id)`: the operation `done` at step 12 and the project `active` at its
  generation in one transaction, only for a running create of a provisioning project; it locks
  the project row before the operation row, as `RequestAbort` does.
- `BeginRestart(ctx, ref, target, cfg)`: generation, configuration and `restarting` in one
  statement, from `active` or `restarting`; repeating it is a no-op only with the same
  configuration.
- `TryLockRef`: the ref lock without waiting.
- `LockRefChecked`: the ref lock plus `held`, one round trip on the lock's connection. The worker
  calls it before every record and ends an attempt with nothing recorded when the lock is gone.

Known limits
- Between the lock check and the write it guards there is one round trip in which a dying
  connection goes unnoticed.

### 2026-11-18 — `supapaced serve`

- `supapaced serve` takes no arguments. It runs until SIGTERM or SIGINT; a second signal during
  the bounded shutdown ends the process. Exit 0 after a signal (also during start-up), 1 when
  start-up fails (the supervisor starts it again after 1 s), 2 on usage.
- Start-up order:
  1. `pgsock.CheckEnv`, `node.json`, the key-encryption key.
  2. The run directory `/run/supapace` (created 0700 when absent; must be a real directory
     owned by the daemon's uid, no group or other bits), an exclusive `flock` on
     `serve.lock` there for the life of the process, and the admin socket path (anything but
     a socket there is refused). A second daemon, or a bad path, exits 1 here, before
     anything on the node is touched.
  3. Remove the drift hold. Render the ruleset; when the installed file differs, write it
     (0600) and load it. Bridge-nf switches off, `nft.Check`, on failure one load and a
     second check.
  4. `EnsurePlatformNetworks`, `EnsureImageFiles`, `EnsureControlPlaneDB`, then the store
     (open, migrate, node row), retried for up to 3 minutes.
  5. `DrainAllRoutes`; the boot record (`boot.json`, once per boot, before any tenant is
     started); `NodeCheck`.
  6. The pending-adoption set is marked for a refill and filled with every `active`
     project (a failed listing is retried by the adoption loop).
  7. `EnsureGateway`, `Runner.ResumeAll`, the admin socket, the drift timer and
     `Runner.Run`; then the adoption loop in the background.
- Containment at start: the first failure of the firewall check (any error, an
  unverifiable result included), of the platform networks, of the drain or of a node-check
  row sets the flag, drains every route and stops every tenant at once, before any step
  that can fail or wait. A signal during start-up is not a finding.
- Adoption (one round at start, on each signal of the drift timer, every 60 s; never two
  rounds at once; none while the flag is set):
  - projects in ref order, at most 4 at a time, each within 180 s, the ref lock only tried
    (`TryLockRefChecked`): a held lock defers the project and frees its slot at once;
  - under the lock the row is read again: a project no longer `active` leaves the set; one
    with a pending, running or aborting operation is left to that operation;
  - `SpecFor`, `EnsureCluster` with a negative health wait (no cluster session, never a
    first boot), `EnsurePostgREST`, a check that the lock is still held, then the route
    `active`. Only host-side facts restore a route;
  - then an advisory `CheckCluster` with no slot and no lock (repeated every 2 s for up to
    90 s while the cluster does not answer yet); its result is only logged;
  - a failure is logged with its ref, leaves the route draining and the project pending.
- Pending set: filled at start and at every containment failure. Until a listing has
  succeeded every project counts as pending. A project leaves the set when its adoption
  succeeds, unless a refill happened meanwhile. `restart` and `delete` of a pending
  project answer `conflict` "not yet adopted". A project created after start never enters
  it; one whose own operation re-activates its route leaves it at the next round.
- Drift timer (10 s, own goroutine, waits on no adoption and no cluster):
  - a hold file younger than 15 minutes skips the tick with a WARN carrying its age; an
    older one, or one dated in the future, is ignored;
  - bridge-nf switches, `nft.Check`; an unverifiable result acts on the third in a row,
    anything else at once; one reload and a second check;
  - still failing and not yet flagged: flag, drain every route, stop every tenant, refill
    the pending set (bounded to 5 s, retried by the adoption loop);
  - while flagged, every tick that does not clear the flag stops the tenants again; the
    first tick on which the firewall check and every blocking node-check row pass clears
    the flag and signals the adoption loop without waiting for it.
- Admin API operations: `Submit` (restart, delete) through the worker, refused for pending
  projects; `Abort` through the worker; `VerifyProject` = `SpecFor` + `CheckCluster` within
  75 s, codes `peer` (`pgsock.ErrPeer`), `timeout` (`pgsock.IsBudget` or a deadline),
  `internal` otherwise, message sanitised to 1 KiB; `NodeCheck` within 75 s;
  `ContainmentOK` is the flag cleared.
- Socket `/run/supapace/admin.sock`, 0600; a stale socket is removed, a live one refused.
  HTTP limits: header read 5 s, read 30 s, write 90 s, idle 60 s, headers 64 KiB. At
  shutdown requests get 10 s and are then cut; the worker, the drift timer and the
  adoption loop are stopped and waited for; the store is closed last. Tenant and platform
  containers are left running.
- Logs: one text handler on stderr; text from Docker or a cluster is sanitised (control
  characters removed) and capped at 1 KiB; no spec, key or session target is logged.
- Related changes:
  - `internal/agent`: when a fact of a running cluster's adoption check cannot be read,
    the check is read once more after 1 s; a refusal, a second failure or a node already
    marked not contained still removes the cluster at once.
  - `internal/store`: `TryLockRefChecked(ctx, ref) (unlock, held, ok, err)`; `TryLockRef`
    wraps it.
  - `supapaced.service`: `RuntimeDirectory=supapace`, mode 0700, kept across daemon
    restarts (the boot record is once per boot; a reboot empties `/run`).
  - Test node: the daemon's output also goes to `/var/log/supapaced.log`, emptied at node
    start and cut to its last 4 MiB above 8 MiB before each daemon start.
- Known limits:
  - a `node.json` or key that does not load exits 1 before any containment step: running
    tenants and active routes stay as they were while the daemon restarts every second,
    as with the daemon stopped;
  - the node check at start runs after the store is reachable, and the drift timer runs it
    only while the flag is set;
  - an adoption that ends after the flag was set can leave a started container for at most
    one tick;
  - in the test node a killed log pipe ends the daemon at its next log line (it is started
    again after 1 s).

### 2026-11-18 — operator surface: where to connect, early admission, clearer messages

- `project show`, each element of `project list` and `project keys` carry `url`
  (`https://<ref>.<domain>`, the domain the daemon loaded at start) and `ca_cert` (the path
  of the node CA's certificate when that CA signed the gateway's certificate, else null;
  checked at each request). No field was renamed or removed.
- `adminapi.New(st, kek, ops, domain, paths)`: the daemon passes its node domain and paths;
  the API reads no node configuration itself.
- `POST /v1/projects` checks, in this order: request fields, a chosen ref's form
  (400 `bad_ref`), a chosen ref that exists or existed (409 `ref_exists`), then admission:
  409 `node_full` "admission ceiling reached: N projects hold X of the node's Y MiB; a
  project needs Z MiB" (or the process ceiling, likewise) before any row is written, so a
  refused create burns no ref. Creates through the API pass these checks and the insert
  one at a time; a create waiting its turn gives up when its request ends.
- `store.CheckAdmission` applies `Place`'s rule but also counts projects not placed yet;
  it is advisory and `Place` stays the authority (its `node_full` last_error now carries the
  same figures). Without a node row it refuses with a conflict: the node is not initialised.
- `GET /v1/projects?state=S` (repeatable; an unknown state or any other parameter is 400);
  `supapace project list --state S`. The default listing still includes tombstones.
- Conflicts name the open operation: "operation N (KIND) of the project is STATE; wait for
  it to end" (submit and retry). Abort on a project that is not provisioning says abort
  applies only to a create in progress, pointing at delete (active) or purge (deleted).
  A setting refused for its form names the accepted form; one that cannot be set points at
  `project restart --help`. A reserved user role says which names are reserved and why.
- Outside text (check messages, last_error, error bodies) passes the sanitiser and cap,
  then `tidy`: whole ": "-separated parts that are platform package names, and a part that
  repeats the one before it, are dropped. It only removes parts, keeps their order, never
  removes the leading code of last_error, and keeps the stored last_error unchanged.
- CLI: `<command> --help` prints that command alone; a usage error prints the error, that
  command's usage and a pointer to `--help`. Help says what each key is for, how user
  tokens are signed (RS256 with an issuer key; header `kid`; claims `role`, integer `exp`,
  optional `sub` and `nbf`; at most 8 KiB) and how to open psql as postgres
  (`docker exec -it pg-REF psql -h 127.0.0.1 -U postgres`, which prompts). A create adds
  stderr notes (where to find url, keys and CA; with --no-wait, the operation to follow;
  the --user-role roles the developer must create and grant to authenticator). stdout is
  still exactly one JSON document. An operation with no step reads "before its first step".
- Limits: the create serialisation is in-process (one daemon per node); the pre-check is
  advisory and counts creates not placed yet, so it can refuse slightly earlier than `Place`.

### 2026-11-18 — gateway: slow or broken client bodies; refusal messages

- A request body that fails to arrive (the 60 s read timeout, broken chunked framing, a
  reset) or a client that goes away now ends the request without a response: HTTP/1.1
  closes the connection, HTTP/2 resets the stream. Nothing is logged and the upstream is
  not blamed. Before: `502 upstream_unavailable` when the upstream had given up on the
  slow body first, otherwise `400 bad_request` written after the write deadline (over TLS
  a broken record). `bad_request` no longer covers request bodies.
- When the upstream round trip fails after the upstream began receiving the body (it
  closed or reset mid-upload), the gateway reads the rest of the body, within the read
  timeout and the 8 MiB cap and keeping the request's slots, then answers `502`
  or `504`: a body that ends in time makes it the upstream's fault. A client that gives
  up during that read ends it at once. When the upstream was never reached (connection
  refused, dial timeout), the gateway answers at once without reading the body, so an
  `Expect: 100-continue` client gets no `100 Continue` and uploads nothing.
- `invalid_apikey` and `invalid_token` refusals (401) now carry a fixed message:
  `{"code":…,"message":…}`. This supersedes "Refusals are JSON `{"code": …}`" in the
  gateway entry for those two codes; `no_apikey` and every other refusal stay `{"code":…}`.
  The closed list:
  - `token is malformed`
  - `token has a duplicate member name`
  - `token algorithm is not RS256`
  - `token has no kid`
  - `token kid is not a key of this project`
  - `token signature is invalid`
  - `token is expired or has no exp`
  - `token is not yet valid`
  - `token has no role`
  - `token role is not allowed for its key`
  - `token is invalid` (any other token error)
  - `more than one apikey`
  - `apikey header and query parameter differ`
  - `apikey is not an anon or service_role key`
  - `Authorization is not "Bearer <token>"`
  - `more than one Authorization header`
  Nothing of the token, the keys or the upstream is echoed. Before the signature check a
  caller learns only whether its kid is one of the project's (key ids are public in every
  key and token); the claim messages need a validly signed token.
- Callers: assert gateway refusals by `code`; message texts may change.
- Known limits:
  - an oversized request header block gets the standard library's plain-text `431`
    (HTTP/1.1) or a stream reset (HTTP/2); there is no hook short of a custom parser;
  - a body declared over 8 MiB is refused `413` unread and the connection closed; a client
    still sending may see a reset instead, and `Expect: 100-continue` gets the 413
    reliably;
  - upstream response bodies, 5xx included, pass through byte for byte, so the upstream's
    connection-error details can show the project cluster's private address;
  - an upstream that answers before reading the body while the client stalls its body
    cannot be relayed before the read timeout; the client then sees the connection close.

### 2026-11-18 — Operation worker: restart retries, drain wait, rolled-back outcome, logs

- Restart resumed after R3 (a daemon restart, a back-off, `op retry`, also in the
  roll-forward): R3 runs again (stop, quota, promote, start) before R4, so R4 only
  waits on a cluster this attempt started. A server that never answered is no
  longer adopted again; a healthy one gets one extra clean stop and start. The
  ownership check still runs first, before any agent call.
- R2 waits for the gateway to serve the draining route file (same helper and step
  deadline as create 11 and D1) before PostgREST is stopped, in both passes.
  Clients see `503 project_restarting`, not 502. A gateway that does not catch up
  fails R2; after five attempts the restart is `failed` with the project
  `restarting` and PostgREST running; `op retry` continues it.
- A restart rolled back after a failed health check ends `aborted` (was `done`),
  step R5, `last_error` "rolled_back: the project runs its previous
  configuration at generation N; the restart to generation M was rolled back
  because its health check failed: <code>: <message>" (sanitised, 1 KiB).
  `generation` stays M. The CLI exits 1 with no retry hint; `op retry` answers
  409 conflict "operation is aborted; only a failed operation can be retried".
  It is not open: the next restart or delete is accepted. A `done` operation
  never carries `last_error`. `rollback_gen`/`rollback_error` stay in params.
- Store: `FinishOperation` also moves a running restart to `aborted`; every other
  kind reaches `aborted` only from `aborting`. `RetryOperation` refusal text now
  ends "; only a failed operation can be retried".
- Logs: `step failed` carries `final` (and `retry_in` when retried); a final
  failure is logged once recorded. One `operation finished` line per ending (op,
  ref, kind, outcome done|failed|aborted|rolled_back, step, attempts, duration
  since created_at); no error text, no parameters. The old `aborted` line is gone.
- Known limits: a parked abort that is re-armed logs two summary lines; duration
  includes back-off and a purge's retention; with the gateway slow in both passes
  an attempt can reach its 900 s deadline and resume on the next one.

### 2026-11-18 — `supapaced serve`: repair round, graceful containment stop, truthful checks

- Supersedes, in the entry "`supapaced serve`": start-up step order 4-5, "Adoption" (now the
  round below), the drift-timer hold rule (now shared with the round) and the known limit "the
  node check at start runs after the store is reachable". In the agent core entry: the
  `StopAllTenants` line and the node-check row list. In the PostgREST entry: `postgrest.conf`
  gains one key.
- Start-up: the boot record and `NodeCheck` now run right after `EnsurePlatformNetworks`,
  before `EnsureImageFiles`, `EnsureControlPlaneDB` and the store wait, so a failing blocking
  row stops tenants even when the store never comes up. `DrainAllRoutes` stays before any
  tenant is started.
- The round (at start, on each drift-timer signal, every 60 s; never two at once; none while
  `containment_failed`): `EnsureControlPlaneDB` and `EnsureGateway` first, then the pending
  adoptions, then a repair of every other `active` project whose cluster or PostgREST
  container is not running or absent, or whose route a failed repair drained. Same 4 slots,
  180 s budget per project, ref lock only tried, row re-read under the lock, no repair while
  the project has a pending, running or aborting operation. A repair never enters the pending
  set, so restart and delete stay accepted. A repair is the adoption's host-side ensure
  (`EnsureCluster` with no health wait, `EnsurePostgREST`, lock still held); it never stops a
  running container and never re-checks a running one (pid, labels, networks).
- Cost: a healthy round is two container listings plus the platform ensures' inspects, none
  per healthy project; a healthy container is never bounced.
- Routes: a failed repair drains the route once (503 `project_restarting` instead of gateway
  timeouts); the next successful repair restores it. A repair whose ref lock was lost writes
  no route. A repair that succeeds without a prior drain leaves the route as it is.
- Drift hold (`/run/supapace/drift-hold`, root only; removed at every daemon start): honoured
  when present, not dated in the future and younger than 15 minutes. It skips the drift tick
  (WARN each tick) and pauses the round's project repairs (INFO `repair: drift hold present
  (age Ns); project repairs paused this round`); the platform ensures and pending adoptions
  still run, and no route is drained or restored for a paused repair.
- Logs: INFO `repair: started` with `ref` and `containers`, or `container=sp-gateway|sp-cp-db`;
  WARN `repair failed; route draining, retried at the next round` (ref, step, err), at most
  once per round per ref (`repair failed; retried at the next round` when the ref lock was
  lost: no route is written then); WARN `repair: ensure failed; retried at the next round` with
  `container` for a platform container; INFO
  `re-creating sp-gateway: its configuration changed|its addresses changed` or `re-creating
  sp-cp-db: its configuration changed` with `was=running|stopped`, before a platform
  container is re-created (a gateway re-creation cuts its in-flight requests).
- Advisory check after an adoption, or after a repair that started the cluster: repeated every
  2 s for up to 90 s while the cluster is not ready (`pgsock.ErrPeer`, `ErrNotSocket`,
  `ErrConnect`, SQLSTATE 57P03); a cluster container that is no longer running ends the wait
  at once with a WARN and is started again by the next round. Its result changes no route.
- `node check`: rows `control-plane-db` and `gateway` (running, configuration label, the
  gateway's two addresses) fail without blocking (`agent.Blocking` is false for them): the
  document reads `ok:false`, `containment_failed:false`, and the CLI exits 1; no tenant is
  stopped. `drift-hold` (informational) reads `present, age Ns: drift check and project
  repairs paused`, or `stale, ignored: age Ns, honoured below 900s`.
- `project check`: rows `cluster-container`, `rest-container` and `route` (`agent.CheckHost`:
  exists, running, adoptable, expected networks; route active) are read before and
  independent of the cluster session. Failing rows come first in `drift`; when the session
  passes, a failing row gives code `internal` with message `host-side: <name>: <detail>`.
  Existing check names and codes are unchanged.
- `StopAllTenants` (containment failure only): every network disconnect of every running
  cluster and PostgREST container first, in parallel, all returned before any stop; then, in
  parallel, clusters `docker stop -t 45` (clean shutdown, no crash recovery at the next start)
  and PostgREST containers `docker kill`; a container whose disconnect failed is killed too.
  Each kill has its own 10 s bound that survives the caller's cancellation; the call is
  bounded at 60 s plus that. Callers' flag → drain → stop order is unchanged; a drift tick
  that finds nothing running stays fast.
- PostgREST: `postgrest.conf` sets `openapi-server-proxy-uri = "https://<ref>.<domain>/rest/v1"`,
  so the OpenAPI root advertises the public URL. The configuration hash changes: every
  PostgREST container is re-created once at its next ensure after an upgrade (503 for 1-2 s).
- `internal/pgsock`: `ErrConnect` marks a failed connect to the checked socket (before any
  byte from the server); a connect that ran out of budget is `ErrBudget`, not `ErrConnect`.
  The error text is unchanged; `Clean` keeps the sentinel.
- `internal/saga` worker: while the operation queue cannot be read, ERROR `operation queue`
  is logged at the first failure, then at most every 30 s with `failures` and `since`; INFO
  `operation queue readable again` with `down_for` on recovery.
- Test node (`node-init.sh`): the supervisor loop says `supapaced serve ended (status N|signal
  N)` instead of a bare `Killed`; `supapaced init`'s output (it shows the key escrow) goes to
  `/var/lib/sp/init.out`, root 0600, not to the node's log; shutdown matches the daemon by its
  full command line.
- Caller rules: a test or operator that stops or replaces a tenant container on purpose while
  the daemon runs takes the drift hold first and refreshes it within 15 minutes; otherwise the
  next round starts the container again.
- Known limits: a running container that is not adoptable or is off its network is handled
  only at the next daemon start or containment clear (`project check` shows it); a route left
  draining by a failed operation of an `active` project is not restored by the round; a
  cluster that exits at every start is re-created once per round (one INFO and one WARN per
  minute); when the store is unreachable a dead container's route stays active; a hold that is
  refreshed forever pauses project repairs forever; a daemon stopped during the disconnect
  phase of `StopAllTenants` kills every tenant (crash recovery at the next start).

### 2026-11-19 — Documentation, CI workflow, measurement script, Makefile entry points

- README.md (what exists and what does not yet: no backups; quick start on the test node;
  contributing rules), docs/architecture.md, docs/node-install.md, docs/operations.md and
  docs/measurements.md describe the system as built. They document today's behaviour where it
  is a known limit: a restart to a disk quota below usage, or whose new cluster does not start,
  leaves the project `restarting` (the former with no command out); `--user-role` replaces
  `authenticated`; a blocking node-check row that fails while the daemon runs is acted on only
  at the next start. Change those passages together with the code.
- .github/workflows/ci.yml: push to master and tags, pull requests. `public` (content gate over
  the tree, the pushed or proposed range — whole history for a new ref or force push — and the
  tag object on a tag push; deny-list from the secret SUPAPACE_DENYLIST, written to
  $RUNNER_TEMP and never printed, or a stand-in that matches nothing), `unit` (gofmt, vet with
  and without the reach tag, pinned images pulled, go test -race with the skipped tests listed),
  `reach` (make images, node-up, reach) and `reach-host` (install-node.sh on the runner VM).
  Actions pinned by major tag. Job-level concurrency on the two reach jobs only.
- test/measure/cluster_mem.sh (test nodes only): memory of one cluster idle and under pgbench
  load; samples memory.current and anon every second per phase (max_cur, max_anon); memory.peak
  is printed since container start only. The client shares the cluster's network namespace, not
  its cgroup.
- Makefile: `node-up` (full mode) waits up to 60 s until `supapace node check` answers, else
  prints the daemon log tail and fails; `reach-host` installs bin/* to /opt/supapace/bin first;
  `measure` takes REF, IDLE, LOAD, CLIENTS and on Ctrl-C stops the script through
  /run/sp-measure.pid.
- Known limits: no gateway capacity script yet (docs/measurements.md lists the method). Merge by
  local fast-forward push: GitHub's merge buttons commit as an address the gate refuses.

### 2026-11-19 — Image cache: store check and pull-only mode; CI on a hosted runner

- `scripts/cache-images.sh DIR` refuses to run unless Docker on this machine uses the
  containerd image store, and says how to enable it: the classic store saves a re-made
  manifest whose digest is not the pinned one, so the archive could not be named by digest.
- `scripts/cache-images.sh --pull-only` (`make images PULL_ONLY=1`) pulls every pinned image
  by digest and saves no archive: for a host install, where this machine's Docker is the
  node's; it works with either store. `make images` creates the cache directory itself.
- CI: the `reach` job switches the runner's Docker to the containerd image store before
  `make images`; the `reach-host` job uses `PULL_ONLY=1`.
- `internal/pgsock` test `TestBudget_EndlessRows`: the byte budget ends the session; its time
  bound is now 30 s, wide enough for the race detector on a slow machine.

### 2026-11-19 — reach suite: deterministic overlaps, drift holds around stops, exact answers

- A test that stops, kills, removes or replaces a tenant container (`pg-<ref>`,
  `postgrest-<ref>`) on purpose takes `driftHold(t)` before the stop and keeps it until the
  container is back or gone; the daemon's repair round then leaves the project alone. A hold
  is honoured for 15 minutes from its last write: a long section refreshes it (the
  hostile-init test calls `driftHold` again at the top of every mode). Every daemon start
  removes the hold. Platform containers are not covered: the round always repairs them.
- Never hold across a section that needs the drift check or the repair round to act;
  release first (cleanups run last-in, first-out, so register the hold before the cleanup
  that restores the container).
- After a node boot the daemon serves its socket before its first round has started the
  tenants: the fixture setup waits until a kept project is served (`waitServed`) before
  running SQL in it.
- A control that must overlap a load runs while the load is held open, not beside it on a
  timer: the log flood marks its start with a sequence and ends only after its counted lines
  and a `setval` the test issues once the control-plane and B writes have finished. Its
  fail-safe is a bound in time (30 s), not in lines.
- Windows shorter than the gateway's 5 s upstream dial timeout are sampled by several
  pollers (`pollHost(..., workers)`); every request in flight is collected. Answers from a
  host whose PostgREST is stopped must be the gateway's own 502 `upstream_unavailable`,
  503 `project_restarting` or 504 `upstream_timeout`; the other host is polled as well.
- A request the gateway refuses by its declared length is sent with
  `Expect: 100-continue` (no body before the answer, so no reset can hide the 413); the
  control is a body exactly at the 8 MiB cap answered by whoami(). A stalled body gets no
  response at all within 60–70 s, measured from before the connection is made.
- In a project without pg_graphql, `/graphql/v1` answers 200 with exactly one error
  "pg_graphql extension is not enabled." and no data (the image's stub); a project with the
  extension is the control.
- The retry of a restart that rolled back ends `aborted`, `last_error` starting
  `rolled_back:`, CLI exit 1; the project is `active` on its previous setting at a newer
  generation than before the restart.
- A create on a full node is refused at once: exit 1, `code` `node_full`, no new row in
  `project list` (which lists tombstones).
- Known sensitivity until the agent fix is merged: while a container on the platform network
  is starting, Docker can list it under an `ep-…` key; the agent's membership check refuses
  that and removes a healthy PostgREST being adopted. Test 14's failpoints then report a
  replaced or missing PostgREST of A or B (seen in about one full run in three on a reused
  node).
- Host tests: `recoverHost` clears the Docker unit's start counter (`systemctl reset-failed`)
  before it starts Docker, so that several Docker starts within a minute do not run into the
  unit's start rate limit.

### 2026-11-19 — `internal/agent`: transient endpoint keys; incomplete adoption checks

- Before: while a container's endpoint is not yet joined to it (a start, a restart, a
  `network connect` of a running container, rarely a stop), `docker network inspect` lists it
  under `ep-<endpoint id>` instead of the container id, and the member read refused that key.
  A container starting on `platform` then failed every concurrent start gate and adoption
  check and the blocking `platform-members` row: at boot the node was marked
  containment-failed and every tenant stopped; an adoption stopped a healthy PostgREST or
  removed a healthy cluster; an operation failed as final.
- After: a member read that holds `ep-<64 hex>` keys reads the listing again, at most 5 times
  200 ms apart, until every such key of its first read is gone, and judges the container ids
  of all its reads. A key of the first read still listed after the 5th re-read is refused as
  an unidentified member (`... member key "ep-..." (endpoint name "...") is an endpoint
  without a container, still listed after 5 re-reads 200ms apart: unidentified member`); any
  other key that is not a full container id is refused at once, without a re-read. The
  decision rests on Docker's keys alone; the endpoint name is printed, never used to accept or
  resolve. A healthy listing costs one read, as before. Added per network only while keys are
  listed: at most 1 s of waiting plus 5 reads (3 networks per project check).
- `ErrCheckIncomplete` (new): a refusal whose cause is a fact that could not be read (a failed
  Docker or `ip` read, an answer that does not parse, a context that ended during the
  re-reads). It still matches `ErrContainment`: the start gate refuses on it as before. A
  completed check's findings (absent or mismatched network, foreign or capable member,
  persistent endpoint key, the node flag) never match it.
- Adoption: `EnsurePostgREST` stops and removes a running PostgREST on a refusal, and returns
  an incomplete check leaving it running. `EnsureCluster` repeats an incomplete check once
  after 1 s; still incomplete, it returns the error and leaves the cluster running; a refusal,
  or a node marked containment-failed, still removes it at once (no grace period).
- Supersedes, in the entries above:
  - core, start gate: "Members are read by their endpoint ids" -> members are read by
    Docker's member keys (full container ids), `ep-` keys re-read as above; every
    configuration by id, never by name. "Every error is a refusal" holds; a refusal from a
    fact not read also matches `ErrCheckIncomplete`.
  - PostgREST, Adoption: "when that fails it is stopped and removed" -> a refusal stops and
    removes it; an incomplete check is returned and leaves it running.
  - cluster, Adoption: "on failure it is removed at once" -> a refusal removes it at once; a
    check still incomplete after its one repeat is returned and leaves it running.
  - cluster, caller rules: "treat an adoption's `ErrContainment` as 'container removed'" ->
    ... unless it also matches `ErrCheckIncomplete` (container left as it was).
  - `supapaced serve`, related changes: "a refusal, a second failure or a node already marked
    not contained still removes the cluster at once" -> a refusal or a node already marked
    not contained removes it at once; a second failure to read leaves it running, its route
    draining, retried at the next round.
- Callers: boot adoption and the repair round log an incomplete check as a failed step; the
  route stays draining and the project is retried at the next round. No route is activated
  without a completed check. The node check's `platform-members` row still fails (and blocks
  at boot) on any error, a read failure included.
- `internal/saga`: an operation step that fails with `agent.ErrCheckIncomplete` is retried
  with the worker's usual backoff and attempt bound; only a completed containment refusal ends
  the operation as final with code `containment_failed`.
- Known limits: a persistent
  `ep-` key on `platform` blocks the node until an operator removes the endpoint
  (`docker network disconnect -f platform <endpoint name>`). A read that fails on every round
  keeps a running project unverified and unrouted, logged at each round.

### 2026-11-19 — pgconf: pinned settings and recovery settings
Provides (internal/pgconf/pins.go; Overrides and CommandLine are unchanged, so a layout-1
project is not affected in argv, files or label):
- ArchiveCommand, RestoreCommand: the archive and restore commands of every project cluster
  (the archive command keeps its trailing "# pgbackrest" marker word, which is part of the value).
- OverridesPinned(gucs, memMB): Overrides without archive_mode, archive_command, max_connections,
  superuser_reserved_connections, reserved_connections; same checks as Overrides.
- Pins(gucs): -c flags for those names plus restore_command, in this order: archive_mode,
  archive_command, restore_command, max_connections (default merged with gucs), the two
  reserved settings. Each "-c" and each "name=value" is its own element. Checks are those of
  Overrides that do not depend on memory; OverridesPinned checks the memory bounds, so render
  OverridesPinned (not Overrides) in the same start.
- PinnedNames(layout): layout 1 the two preload names, layout 2 those plus the six names of Pins;
  any other layout nil.
- RecoveryTarget{Time, LSN, Timeline} and RecoveryPins(t): flags of a recovery start.
- RecoveryExtensionPins(): pgtle.enable_clientauth=off, pgtle.enable_password_check=off,
  cron.launch_active_jobs=off, for the project recovery start only.
Order contract for the recovery start: CommandLine, Pins, RecoveryExtensionPins, RecoveryPins,
with nothing appended after RecoveryPins. The server refuses a start in which any recovery
target setting, an empty one too, follows a set one. RecoveryPins therefore empties every unused
target first, then sets inclusive=on, action=promote, the timeline, min_apply_delay=0 and empty
end and cleanup commands, and puts the chosen target last. Call RecoveryPins before any step that
destroys data: a refusal after it would leave a project without its data.
Target rules: at most one of Time and LSN; no target needs timeline "latest"; a target needs
"current" or a decimal id 1 to 4294967295 (no sign, no leading zero); Time is rendered in UTC,
truncated to microseconds, and its UTC year must be 1 to 9999; LSN is 1 to 8 hex digits, a slash,
1 to 8 hex digits, not all zero, passed through as given.
Errors: every refusal wraps ErrGUCValue (errors.Is); the text quotes each field and cuts it to
40 characters, so operator input cannot forge log lines. The package stays pure: it reads no
clock, zone database or environment (the time import is for the type only; a test enforces it).
Known limits: Pins cannot check memory-relative bounds; the end-of-archive restore takes no target;
the order contract is enforced by the callers, not by this package.

### 2026-11-19 — WAL names and the archive binary
internal/walname (standard library only): the one definition of names.
- Kind: None, Segment, History, Label (spool and archive names); Info, SetManifest,
  SetManifestCopy, SetFile, HistoryManifest (repository paths only).
- Spool(name) (Kind, tli, ok): admits <24HEX> (Segment), <8HEX>.history (History) and
  <24HEX>.<8HEX>.backup (Label); upper-case hex only, anchored at both ends, so a trailing
  newline, white space, a leading "-" or any separator is refused. tli = first 8 digits.
- Request(name): Segment or History only - what recovery may ask for.
- SegmentOf(name): the 24 digits of a Segment or Label name, else "".
- Admitted(tli, list): list == nil admits every timeline (the control plane); an empty list
  admits none. Project callers must pass a non-nil slice: zero rows read into a nil slice, or a
  JSON null, would admit everything.
- Partial(name): exactly <24HEX>.partial. Spool, Request and RepoPath refuse it.
- RepoPath(stanza, rel) (Kind, tli, label, ok) admits only, with S = stanza (exact component),
  A = [0-9]{2}-[0-9]{1,3}, L = [0-9]{8}-[0-9]{6}F:
    archive/S/archive.info[.copy], backup/S/backup.info[.copy]          Info
    archive/S/A/<8HEX>.history                                         History
    archive/S/A/<16HEX>/<24HEX>-<40 hex>.zst                           Segment
    archive/S/A/<16HEX>/<24HEX>.<8HEX>.backup                          Label
    backup/S/backup.history/<yyyy>/L.manifest.gz  (yyyy = L's year)    HistoryManifest
    backup/S/L/backup.manifest, backup/S/L/backup.manifest.copy        SetManifest(Copy)
    backup/S/L/pg_data/<p>                                             SetFile
  The 16-digit directory must equal the name's first 16 digits; <p> is 1-512 bytes of
  [A-Za-z0-9_.+/-] with no empty, "." or ".." component. tli is 0 for kinds without one;
  label is set for the set kinds and HistoryManifest. latest, .partial, differential and
  incremental sets and tablespaces are refused. The stanza must be non-empty, not "." or "..",
  without "/" or NUL.

internal/arch exports Main(args, stderr) int and GetTimeout (120 s). cmd/supapace-arch is
os.Exit(arch.Main(os.Args, os.Stderr)); it imports nothing of the platform but walname (a test
checks the dependency list) and reads no environment. Fixed paths inside the cluster: spool
/opt/supapace/spool, restore spool /opt/supapace/rspool. Built static (CGO_ENABLED=0) by
make build as bin/supapace-arch, installed read-only, run by the server as
archive_command "…/supapace-arch push %p %f" and restore_command "…/supapace-arch get %f %p".

push <path> <name> - exit 0 archived or discarded, 1 refused or failed (one stderr line), 2 usage.
- Partial(name): exit 0 before anything is opened or written. The server archives such a file
  when a recovery ends inside a segment with no archive status yet (a cluster that promotes
  itself); no restore uses it, and refusing it would stop that cluster's archiving for good.
  Nothing is kept, so the spool never shows it; the discard is silent like a success.
- Otherwise the name must pass Spool. The source is opened non-blocking and must be a regular
  file. Copy to .tmp-<name>-<16 hex> (O_CREAT|O_EXCL|O_NOFOLLOW, 0600; a taken name draws
  again, at most 8 draws), fsync, hard-link to <name> (never replaces), unlink the temporary,
  fsync the directory. If <name> exists: opened without following or blocking; a regular file
  with identical bytes is fsynced through that descriptor and is success; anything else exits 1.
  A failed write or fsync (a full quota) leaves no final name and no temporary.

get <name> <dest> - exit 0 served, 1 not in the archive, 200 timeout, 201 any other error.
- The name must pass Request, else 201. Creates req/<name> exclusively without following a link
  (an existing entry is fine), then polls every 100 ms:
  out/<name>.none present -> remove the request and the marker, exit 1;
  out/<name> a regular file (not a link, opened non-blocking, at most 16 MiB + 1 KiB) -> copy to
  .<dest>.tmp-<16 hex> beside dest, fsync, rename onto dest, remove the request then the answer,
  exit 0 (a failed removal still exits 0). A link, FIFO or directory at out/<name> is not an
  answer. After GetTimeout exit 200; a usage error, an oversize answer and every other failure
  exit 201.
- Only the explicit marker gives an exit at or below 125: the server reads such an exit as the
  end of the archive and may end recovery and promote; above 125 it stops instead.

Never: follows a link at a name it creates or answers from, blocks on a FIFO, replaces an existing
spool entry, writes outside the spool or dest's directory, reads the environment.

Known limits: temporaries left by a killed process stay in the spool and beside dest (the spool's
consumer must ignore and expire .tmp-* entries); a Go runtime fatal error, or a shell that cannot
fork, exits 2, which the server reads as "not in the archive"; whatever the cluster writes to the
spool or the restore spool is its own and is checked again by the platform's jobs.

### 2026-11-19 — internal/s3x: minimal object-store client; sp-probe s3

internal/s3x is the only client of the S3-compatible object store: signature version 4, one
bucket per client, only the calls the off-site copy needs.

- Config{Endpoint, Region, Bucket, PathStyle, AccessKey, SecretKey, CAPEM, Addrs, Timeout}.
- New(Config) (*Client, error): checks only, sends nothing. Refuses an endpoint that is not
  https://name[:port], an invalid bucket name, an empty region, access key or secret, a
  timeout <= 0, an invalid address and a CA bundle without a certificate.
- Put(ctx, key, body, meta, ifAbsent) (versionID, error): one request; ifAbsent sends
  If-None-Match: * (the conditional create).
- Head(ctx, key, versionID) (Object, error); Get(ctx, key, versionID, w, max) (Object, error):
  a body over max is an error (nothing written when the length is known, else cut at max).
- List(ctx, prefix, token): one page of current objects; next is "" on the last page.
- ListVersions(ctx, prefix, keyMarker, versionMarker): one page of versions and delete
  markers in the store's order (by key, a key's versions newest first). Never re-sort by
  Modified: some stores keep whole seconds.
- CreateMultipart, UploadPart (part 1..10000), CompleteMultipart(..., etags, ifAbsent): the
  write-once condition is evaluated at completion, never at create.
- AbortMultipart(ctx, key, uploadID): refuses an empty upload id.
- Sign(r, payloadSHA256, accessKey, secretKey, region, now): signs every header r carries and
  sets r's escaped path and query to their canonical forms.
- (*Client).HTTPClient(): a copy of the client's own HTTP client, for a request the caller
  builds and signs with Sign (a probe's delete, a wrong-digest probe).
- ErrExists (412, also a completion answered 200 with a PreconditionFailed document),
  ErrNotFound (404), ErrDenied (any 403: a refused right, a wrong signature, an unknown key
  and clock skew alike), ErrChecksum (400 BadDigest or XAmzContentSHA256Mismatch). Match
  them with errors.Is.

Callers' rules:
- A sentinel means refused, nothing created. Any other error (a 5xx, a reset, a cut answer,
  a timeout) is an unknown outcome: the object may exist. Retry the conditional create; an
  ErrExists then is settled by Head and the stored sha256 metadata, never by overwriting.
- A negative check satisfied by ErrDenied needs a positive control with the same credential.
- Put and CompleteMultipart fail (not a sentinel) when the answer has no version id or
  "null" (versioning off or suspended). Every write returns a version id to record.
- A refused or failed completion leaves the upload open: abort it. A failed abort is left to
  the bucket's abort-incomplete lifecycle rule.
- Timeout bounds one call from the dial to the last body byte. Size it from the transfer
  (a large Get needs a large Timeout), or pass a ctx.

Key rule: a key is 1-1024 bytes with no leading or trailing "/" and no empty, "." or ".."
segment; a listing prefix the same, but it may be empty or end in "/". Anything else is
refused before a request: stores rewrite such names (a//b is stored as a/b, a trailing "/"
makes a directory entry without a version), so two names could be one object.

Connection rules: TLS 1.2 or later; CAPEM replaces the system roots; the certificate must
match the endpoint name. With Addrs set, each connection tries the addresses in order and the
name is never resolved (it is the TLS server name and Host only). No proxy, whatever the
environment says. No redirect is followed; a 3xx is an error. No compressed answer is decoded.

Bounds: response headers 64 KiB; an XML document 4 MiB (read no further); an error document
64 KiB; error codes in messages are letters and digits only, at most 64. A listing entry
outside the requested prefix, a truncated page without a new token, and a version page that
hands back the markers it was asked with are errors. Paging that never ends with fresh
markers is bounded only by the caller: cap pages or pass a ctx. Every request body carries
Content-MD5 and its signed SHA-256: stores verify both when sent but need not require them.

Never: no call deletes an object or a version. The one DELETE request is AbortMultipart's,
which needs an upload id (TestNoObjectDeleteInPackage). Nothing of the keys, a signature or
an Authorization header appears in an error.

sp-probe s3 SUBCOMMAND (mkbucket, versioning, lock, lifecycle, put, get, head, rm, versions)
drives a store for the harness, path style. The grammar is the comment at the top of
cmd/sp-probe/s3.go: options, one verdict line per call, exits 0 ok, 1 refused (denied,
not-found, exists, bad-digest), 2 timeout, 3 error. rm is the only destructive verb, for
harness set-up keys; the product never runs sp-probe.

Stand-in tests: TestStandin_* start the pinned stand-in image by digest, with a certificate
made in the test, and run only with SUPAPACE_STANDIN_TEST=1. The image must already be in
the local store. A detached watchdog removes the container (sp-test-s3x-standin-*) however
the test process ends. Not to be confused with the suite's SUPAPACE_STANDIN and its
needStandin(t).

Known limits: the pinned stand-in accepts any region, refuses a key segment over 255 bytes
(500), answers a.b/./c and ../ names with 400, and its write right includes delete.

### 2026-11-19 — bootstrap: inheriting backup grant, re-key session, image-settings check

internal/bootstrap gains the re-key of a cluster started from a restored data directory, a
drift check that takes the expected command-line names, and a check of the image's settings
at first boot.

- Rekey(ctx, conn, s): one session as supabase_admin. Computes the three verifiers before it
  sends anything, then sends exactly: the password statements of supabase_admin, postgres,
  authenticator (in that order, the session's first statements, each one simple-query
  message), the backup role's existence read, its creation when absent, its two grants.
  Idempotent. A later identity is added by appending to the list verifiers() returns.
- Password statement (first boot and re-key): alter role <role> with login connection limit -1
  valid until 'infinity' password '<verifier>'. On a fresh cluster this changes nothing in
  effect; rolvaliduntil reads infinity instead of NULL afterwards.
- GrantBackup(ctx, conn): grant pg_read_all_settings to supapace_backup with inherit true; also
  turns an existing plain grant into an inheriting one.
- InRecovery(ctx, conn) (bool, error): pg_is_in_recovery(); exactly one row. The answer is the
  cluster's: use it for the recovery poll only, in a session of its own.
- ReadTimeline(ctx, conn) (int, error): first 8 hex digits of the current WAL file's name;
  exactly one row of 8 upper-case hex digits, not zero, else an error.
- ResetStatementStats(ctx, conn) (reset bool, err error): clears the statement statistics of
  supabase_admin only, through extensions.pg_stat_statements_reset. SQLSTATE 42883 or 3F000
  (function or schema not there) is reset=false, nil. Other errors expose *pgsock.ServerError
  through errors.As. The function is the cluster's: send it last, treat errors as best effort.
- AssertPins(ctx, conn, bl, conf, cmdline): Assert with the names expected to read source
  "command line" (pass pgconf.PinnedNames(layout)); an extra or missing name is a source-file
  finding. Assert is AssertPins with the two preload names, unchanged for its callers.
- The drift check reports supapace_backup's membership in pg_read_all_settings without the
  inherit option under memberships-reserved. servicePasswordRoles is the one list of service
  roles without a password: remove a role from it when the platform gives it one.
- Run's order: verifiers computed, image settings compared, passwords, realtime admin role,
  backup role, auth functions. ErrImageSettings (match with errors.Is): the preloaded
  libraries (in order) or the setting names differ from the baseline; the text names up to
  eight sanitised names, then "and N more". Nothing is changed before the comparison.
- Baseline gains "preload" (shared_preload_libraries in the file's order) and
  "session_settings" (byte-sorted names: every name with a prefix, and log_*, debug_print_*,
  track_*). The names of a library loaded only through session_preload_libraries are left out,
  so the comparison is the same whether or not a session loads that library.
- Bounds: at most 1,024 settings read (more is an error); membership reads limited to 256 rows.
- Image bump: regenerate both members with readImageSettings on a fresh cluster of the new
  image (byte-sorted), after the recovery experiments have been re-run against it.
- Known limits: a library added only to session_preload_libraries is not detected (sessions that
  send it empty do not load it). The statements after the password statements may call
  functions of the restored database (the reset's function, those the reads use); nothing
  secret is sent after the password statements.
- Tests: about 95 s with -race; the cluster tests need the pinned image and skip without it.

### 2026-11-19 — Backup paths, limits and job formats (nodecfg, bklimit, jobio, agent types)
Provides
- nodecfg constants: ReplicatorUID 65530 and ControlPlaneUID 70 (each also the gid),
  BackupBridge "spb0", BackupNetwork "backup", WorkerImage "supapace-worker:local",
  ControlPlaneSubject "cp".
- Config.BackupSubnet (default 10.212.9.0/24; Validate refuses an overlap with the other
  four networks), CPDiskQuotaMB/CPRepoQuotaMB (omitempty; 0 = unset; negative refused),
  Images.Worker (must equal WorkerImage). Load fills BackupSubnet and Images.Worker when
  absent, so a node.json written before them loads; init rewrites it with both.
- CPQuotas(c, p): a set quota as it is, else 32,768 MiB, or 2,048 when the dev-mode marker
  (a regular file beside node.json) exists. Read the quotas only through it.
- Defaults(): Default without a domain and without Validate.
- Paths: RepoRoot, RepoDir(subject), CPProjectDir, CPRestoring, ToolsDir, JobsDir,
  IndexFile(subject), OffsiteSealed, OffsiteAddrs, NftLock, CPStanzaSealed, EscrowAcked,
  OffsiteCheck. Subject is a project ref or "cp"; nothing checks it.
- bklimit: every figure that sizes a backup job, loop, budget or lag. Deadline(kind, diskMB,
  repoMB) errors on an unknown kind or a negative quota; serve has the recover deadline;
  every division rounds up. PushLoopMax, ReplLoopMax, ReplMemMB, Budgets (objects follow
  the effective byte budget, floor 7,500), FetchMargin (negative extra = 0; above 3 it
  returns WholeArchive). ResultMax 1 MiB.
- jobio, standard library only: Input/ReplInput (/job/input.json); one result type per
  kind (CheckJobResult for check and stanza-create; ReplResult for replicate and probe,
  its wire "rows" is Rows or ProbeRows by mode); RecoverResult (the runner's own, never
  parsed); Failure; IndexRow and PlanRow lines with their readers and writers.
- agent: Spec gains Layout, RepoQuotaMB, Stanza, StanzaPass (json "-"). types_backup.go
  holds JobSpec, JobResult, QuotaUse, HostState. JobSpec's String, GoString and Format
  print only ID, Subject and Kind; SecretEnv and Cred are json "-". Do not redeclare them.
Contracts and refusals
- Every JSON document is decoded strictly: member names exactly as declared and unique
  (encoding/json alone would fold case and keep the last duplicate), nesting <= 16, no
  unknown member, nothing after it. Null or missing timelines only for subject "cp" or
  kind probe; an empty list admits none.
- MarshalResult: one line plus "\n", at most ResultMax bytes before it. ParseResult(kind,
  line) takes the line with or without its newline and returns the kind's value or a
  *Failure; err means unusable: record the job crashed. Store the value re-encoded with
  MarshalResult, never the raw line. A stored document (a fetch with histories, a
  replication with counts) is not ParseResult input. There is no kind recover.
- A failure is exactly {ok,code,message}: code [a-z0-9_-]{1,64}, message <= 256 bytes,
  unsanitised (sanitise before storing). Replicate takes modes copy and rebuild, probe
  takes probe; a copy has no rows; a fetch result with histories is refused.
- Count bounds: quarantined <= 56 and newest <= 64 (also a push nested in check,
  stanza-create and backup), serve none <= 64, rebuild rows <= 4,000.
- Rows (uploaded, adopted, rows): key 1-1,024 bytes, no control byte in key or version
  id, numbers not negative, hash empty or lower-case hex. AppendIndexRow returns an error
  and dst unchanged for a row that would not read back; ParseResult rows always fit.
- Index line: key, size, ino, ctime_ns, sha256 or "-". Plan line: key, version id or "-",
  sha256 or "-", size. Tab-separated, fields non-empty, no control byte, numbers 1-19
  digits. ParseIndexRow refuses a key over 1,024 bytes; ReadPlan a line over 4 KiB and an
  unterminated last line; WritePlan a row that would not read back.
Known limits
- Not bounded by count beyond the 1 MiB line: probe rows, uploaded, adopted, notices,
  info versions. newest's keys and values, labels and segment names are not shape-checked.
- Parsing a 1 MiB replication result costs about 125 ms and 25 MB.
- A JobSpec or Spec held in an unexported field of a printed struct prints raw. Spec's
  Secrets still print under %d and in JSON; no code does either today.
- A node.json hand-edited so another network covers 10.212.9.0/24 no longer loads; set
  backup_subnet explicitly.

### 2026-11-20 — `internal/dashtok` and `jwtx.VerifyID`: dashboard tokens

- `internal/dashtok` signs and verifies three Ed25519 token formats: the principal
  assertion (`Assertion`: node, iss, sub, name, ref, role, purpose, iat, exp), the session
  token (`Session`: iss, sub, name, ref or `_`, iat, exp) and the log-out ticket (`Ticket`:
  iss, sub, refs, iat, exp). `SignAssertion`/`VerifyAssertion(k, token, node, now)`,
  `SignSession`/`VerifySession(k, token, maxSeconds, now)`, `SignTicket`/`VerifyTicket`.
- Envelope `v1.<P>.<S>`: P is the unpadded base64url of the payload JSON, S of the 64-byte
  signature over `<label><P>`. Labels `supapace-assertion-v1.`, `supapace-session-v1.`,
  `supapace-logout-v1.`, so no token verifies as another kind (`ErrSignature`).
- Verification order: size (at most 4096 bytes); envelope (prefix `v1.`, two dots, non-empty
  P, S of exactly 86 characters, base64url alphabet only, strict decoding with zero unused
  bits); signature (RFC 8032, S < L); then the payload, which must be byte for byte the
  canonical encoding of what it decodes to: listed members in order, no white space, no
  escape but `\"` and `\\`, integers in plain decimal. Then member rules, times, node.
- Member rules (signers and verifiers): iss and sub 1 to 255 bytes of printable ASCII; name
  at most 128 bytes and node 1 to 255 bytes of UTF-8 without a control character, U+2028 or
  U+2029; ref `^[a-z0-9]{20}$`; role owner, developer or read_only; purpose "" or "reveal";
  a ticket holds 1 to 16 refs, never `_`.
- Times: exp <= now is `ErrExpired`; iat > now + 5 is `ErrNotYet`; exp <= iat, or exp - iat
  above the bound, is `ErrLifetime` (60 s for assertions and tickets, maxSeconds for
  sessions; a bound <= 0 accepts nothing). Another node is `ErrNode`.
- Errors, matched with `errors.Is`: `ErrMalformed` (size, envelope, JSON syntax, white
  space), `ErrSignature` (also a public key not of 32 bytes), `ErrField` (members or
  values; signers return it too), `ErrExpired`, `ErrNotYet`, `ErrLifetime`, `ErrNode`. A
  refused verification returns the zero value.
- Key files (`GenerateKey`, `ParsePrivate`, `ParsePublic`): the 32-byte seed or public key
  as 43 base64url characters and one line end; a parser also accepts the 43 characters
  alone. Signing with a private key of the wrong size returns an error, never panics.
- `testdata/vectors.json` is shared with a second implementation: the public test key (seed
  00..1f, never a node's key), three fixed accepted tokens, the login nonce vector and the
  refused cases with the Go error name of each. Another verifier must refuse every refused
  case; the error name is informational there. Regenerate the refused cases with
  `go test ./internal/dashtok -run TestVectors_UpdateRefused -update`; the accepted tokens
  are never regenerated.
- A verifier in another language must not use a lenient base64 decoder (trailing bits,
  skipped characters, the standard alphabet) and must compare the UTF-8 bytes of its
  re-serialised payload with the payload bytes, never strings.
- `jwtx.ClassDashboard` ("dashboard") is a fourth key class. `CheckRole` refuses it for
  every role; `KeyFromJWK` and `ParseJWKS` still refuse it. Dashboard keys come only from
  `DashboardKeyFromJWK(kid, n, e)` and `ParseDashboardJWKS`, with every check of those two;
  `DashboardKeyFromJWK` takes no kty, so the caller checks it is "RSA".
- `jwtx.VerifyID(token, keys, IDCheck{Issuer, ClientID, Nonce}, now)` checks an OpenID
  Connect ID token with Verify's parser and signature code, then: key class dashboard
  (`ErrKey`); iss exact, aud the client id or an array holding it with azp, a present azp
  equal to the client id, sub 1 to 255 bytes of printable ASCII (`ErrClaim`); exp later
  than now - 60 and iat no older than 600 s, both required (`ErrExpired`); iat and nbf at
  most 60 s ahead (`ErrNotYetValid`); nonce equal, compared in constant time (`ErrNonce`);
  name a string when present. A claim of the wrong type is `ErrMalformed`. An IDCheck with
  an empty member accepts nothing. `IDClaims.Name` is untrusted and unbounded: clean and
  cut it before it goes into a session.

### 2026-11-20 — pgconf: scheduled jobs run in background workers
- Every project cluster's override file now sets `cron.use_background_workers = on` and
  `max_worker_processes = 38`; both are platform-set (not in `GUCAllowList`, refused by
  `Overrides` and `OverridesPinned`; postmaster context, so no session, role or database
  setting changes them). pg_cron jobs run in a background worker as the job's role, with
  that role's rights and no connection or password; `pg_hba.conf` is unchanged.
- Worker pool: 3 idle image workers (pg_cron launcher, pg_net worker, logical replication
  launcher) + up to 32 running jobs (`cron.max_running_jobs`, still 1-32; pg_cron refuses
  more than `max_worker_processes` - 1) + 3 spare = 38. Before, the pool was 8 and a
  `cron.max_running_jobs` above 7 silently fell back to 5. Keep the pool >= 35 + spare.
- The pool is shared with parallel query and maintenance workers and logical replication.
  `max_parallel_workers*` have user context, so a session can use up to 35 workers in one
  query (was 5); memory, CPU and pids stay bounded by the cluster container (512m, 1 CPU,
  512 pids: worst case about 457 processes). Shared memory grows by about 1 MB.
- Existing projects: adoption hashes the files as on disk, so a running cluster is still
  adopted after an upgrade and its check reports nothing; the new file is rendered when the
  container is re-created (`project restart`, a node reboot, a stopped container).
- Tests: `TestCron_JobsRunInBackgroundWorkers` (pinned image; control without the setting;
  a second role's rights); reach `TestReach07_Roles/7c_scheduled_job`.
- Known limits: a job that finds no free worker (for example while parallel queries use the
  pool) is recorded as failed and not retried; jobs run only in `cron.database_name`
  (`postgres`); jobs that exhaust the container's memory make its server restart in a loop
  until they are unscheduled (that project only).

### 2026-11-20 — Dashboard interfaces: constants, bounds, the dashboard file, socket types
internal/dashcfg — computes only; reads no clock, socket or file.
- Constants: Studio, postgres-meta and pgcap uids 65527/65528/65529 (each also the gid),
  container names sp-studio, sp-pgmeta-0/1, sp-pgcap, images, ports 3000 and 8080,
  MetaPortBase 20000, project-bridge host offsets, the three roles, the two logins, and the
  read-only secret's name.
- Addrs/For/Static: Studio, PgMeta0, PgMeta1 and Pgcap are platform subnet base + 3..6; meta
  ports MetaPortBase..+Slices()-1; RestLo/RestHi are the fixed PostgREST addresses. For refuses
  (errors.Join; plain errors) a dashboard address that is the gateway's, in the allocation range
  or outside the subnet, a port range past 65535, no room for the PostgREST range, more than
  4096 slices, and a project uid range containing 70 or 65527-65532. Static never fails or
  panics: it returns For's value with each refused member zero (ports 0-0), never a port above
  65535; when For accepts, Static equals it. For assumes nodecfg.Validate already passed (Load
  and init run it). Hand a server For's Addrs, never Static's.
- DSN/ParseDSN: postgresql://<login>:<password>@<Pgcap>:<MetaPort(i)>/postgres?sslmode=disable.
  The password escapes every byte outside A-Za-z0-9-._~ as %XX, upper-case. ParseDSN accepts
  only that exact form: a non-empty password decoding to bytes 0x20-0x7e, the exact proxy
  address, a canonical port in range, at most 512 bytes, and Addrs that have a proxy address and
  a port range. Its vectors (testdata/dsn.json) are shared with Studio's twin; add vectors,
  never remove one.
- Paths: PathsFor(nodecfg.Paths) and ten path methods (KeyDir ... DataDir).
- LimitSet/Limits: the one bounds table. Check holds the nesting rules (strict <); a renderer
  refuses a set that fails it. SliceHoldSecs (8 days) must exceed the resolve disk and memory
  lifetimes plus rows 2 and 6, compared in milliseconds. StudioJSON is SUPAPACE_LIMITS: 14
  members in fixed order, no white space, without SliceHoldSecs. Figures change here and in
  TestLimits_DefaultsPassCheck only.
- StudioEnv(a, node, l, imageEnv): sorted NAME=value. The eight fixed names, plus from the
  image label only ListenerNames (a port name must be 3000) and
  ENABLED_FEATURES_[A-Z0-9_]+=false; anything else, a fixed name included, is an error.
  FixedEnvNames lists the fixed names. Docker's HOSTNAME and the image's own ENV are outside
  its reach.
- PgMetaEnv(l): postgres-meta's environment without CRYPTO_KEY, which the agent appends from the
  key file. It holds no PG*/libpq name; keep it that way (node-postgres reads them).
- NoForwardArgs: the four --sysctl arguments for containers on two networks.
internal/dashfile — the gateway's authorization table; one writer (Marshal), one reader (Parse).
- Parse: UTF-8 only; a first token pass checks exact member names (no case folding, escapes
  decoded), each once and all present, null only for issuer, value kinds, and the caps
  (MaxProjects 4096, MaxMembers 256, MaxRevocations 65536, MaxKeys 16) before the value is
  built. Then a single-value decode (no trailing data) and validate.
- validate: generation >= 1; node non-empty; studio_domain is a domain; studio is
  http://<IPv4>:3000; issuer iss, sub and every principal are 1-255 bytes of printable ASCII;
  client_id and authorize_url non-empty; session_seconds 1-28800; keys are kty RSA with kid, n
  and e non-empty; refs are ^[a-z0-9]{20}$; roles are the three; no duplicate (iss, sub) in a
  project; not_before >= 0.
- Marshal validates and writes one canonical form (projects sorted, empty collections [] and
  {}); Marshal -> Parse -> Marshal is byte-identical. The store must refuse at insert whatever
  validate refuses, or one row blocks every write. String lengths are not capped here: the
  reader bounds the bytes it reads. Errors carry no sentinel: match with err != nil.
internal/dashsock (proto.go): ResolveAnswer, DataAPI, KeysAnswer, SigningKey (json as on the
wire; dsn_rw, dsn_ro and service_role_key are omitted when empty); HeaderAssertion; RoleClass
("rw" for owner and developer, "ro" for read_only, "" otherwise).
cmd/sp-dashstub: sub-commands register in init() as
subcommands[name] = func(args []string, stdout, stderr io.Writer) int; an unknown one exits 2.
"limits" prints SUPAPACE_LIMITS; "limits --names" prints {"fixed":[...],"listener":[...]}.

### 2026-11-20 — restart: quota below usage refused, R3 rolled back, way out of a failed restart

- Before: a restart to a disk quota below the project's usage left it `restarting` for good (the
  cluster could not create its lock file; restart and delete refused; `op retry` set the same
  quota again), and a restart whose new cluster did not start (R3) was not rolled back.
- Admin API restart: a changed `disk_quota_mb` below the usage (rounded up to MiB) plus
  `store.QuotaHeadroomMB` (256) is refused with 409 `quota_below_usage` (CLI exit 1): "disk_quota_mb
  N is below the project's usage of U MiB plus the 256 MiB a clean cluster start needs; the
  smallest accepted value is M". Checked only for an active or restarting project; a usage that
  cannot be read is 500 `internal`. 256 MiB is a clean-start floor: a cluster that stopped at its
  quota (killed, or after a failed WAL write) replays up to 1 GiB of WAL at its next start and
  needs its usage plus 1280 MiB; the CLI help and the quota runbook say so.
- Saga R1 checks a changed quota again under the ref lock (forward pass only): refused with the
  final code `quota_below_usage`, the operation ends `failed` after R0 with nothing changed. A
  rollback restores the previous quota without the check.
- R3 sets the stored quota on every pass (changed or not). A failure of R3 rolls the restart forward
  to g+2 with the previous configuration, as one of R4 does, except on the rollback pass, a
  containment refusal, an assertion, an epoch divergence or a final failure. Params gain
  `rollback_step: "R3"` (absent after R4). Outcome `aborted`, last_error "rolled_back: ... because
  its stop/start step failed: ..." (R4: "because its health check failed").
- Way out: `SubmitOperation` also accepts a restart or a delete of a project `restarting` whose
  newest restart operation is `failed` (same row lock, one open operation, base generation); the
  worker's base check accepts `restarting`. The new restart's previous configuration is the
  failed one's. A retry of a superseded restart ends in `conflict`. A failed restart that leaves
  its project restarting appends to last_error the state and the three ways out (`op retry ID`,
  `project restart REF --set KEY=VALUE`, `project delete REF`); the CLI names restart and delete
  only then. `project abort` of a restarting project points to them.
- `project show` gains `disk_used_bytes`: the user quota's charge for the project's uid
  (`nodefs.DiskUsage(ctx, paths, uid)`, `xfs_quota` in its own process group, killed with its
  children when the context ends); read within 5 s, else null; null for a project not placed,
  purged or aborted. Not in `project list`.
- New: `store.CheckQuota`, `store.ErrQuotaBelowUsage`; `adminapi.Ops.DiskUsage`; saga `Agent`
  and `agent.Agent` gain `DiskUsage(ctx, spec)`.
- CLI help: `--user-role` replaces the default `authenticated`; the postgres credential is "the
  database role postgres, for schema changes".
- Known limits: a restart to less than usage + 1280 MiB for a cluster that stopped at its quota
  can fail at R3 or R4 and roll back to the old quota, below the usage, leaving the project
  `restarting` (way out: a new restart with enough quota). A new restart after a failed one
  rolls back to that failed configuration. The quota is still set by R3 without a time bound.

### 2026-11-20 — sp-dashstub socket and pgmeta: stand-ins for the dashboard socket
cmd/sp-dashstub gains two sub-commands (register in init()); test-only, never run on a node.
- socket --listen PATH --public FILE --node ID --table FILE [--mode answer|silent|refuse:CODE]
  Serves POST /v1/resolve and /v1/keys on a Unix socket; the socket file is mode 0666 (the
  directory decides who connects; the real socket is narrower, so a test that another uid is
  refused cannot use this stub). Order: refuse:peer (403 peer, before anything is parsed
  further), then the request target exactly as received (a query string, a percent-encoded or
  absolute-form target is 404 not_found), method 405 method_not_allowed, body (chunked too) 400
  bad_request, then dashtok.VerifyAssertion (401 bad_assertion; not exactly one assertion header
  is also 401), then any other refuse:CODE, then the ref in the table (404 not_here), then
  (iss, sub, role) among the members (403 not_a_member). Every refusal is {"code":"..."}.
  Refusal codes: peer 403, bad_assertion 401, rate_limited 429, not_here 404, not_a_member 403,
  unavailable 503. Only peer answers before the assertion is checked, as on the real socket.
  Bodies are JSON with no trailing line end.
- silent: accepts, logs with status 0, never answers; holds the request until the client leaves.
- Log: one JSON line per request appended to PATH.log: path, ref, sub, role, purpose, status
  (ref/sub/role/purpose empty when the assertion failed). The path is the parsed URL path, not
  the target: a refused "/v1/keys?x" is logged as /v1/keys with its status. One write per line
  on an O_APPEND file; a restart keeps earlier lines. A stale socket at PATH is removed; other
  files are not.
- Limits applied: header block 8,192 bytes, request line and final blank line counted (8,193 is
  431; net/http's MaxHeaderBytes is set to 4 KiB because it reads 4 KiB beyond it), header read,
  whole-request read, write and idle connection 2 s each. Not applied: 64 connections, the 800 ms
  whole request, per-ref rate, the peer check itself.
- pgmeta --listen ADDR --crypto-key-file FILE [--delay-ms N] [--size BYTES] [--status CODE]
  Answers /query and /generators/typescript with [{"login","port","n"}] (n = request number,
  space-padded to --size) after --delay-ms, with --status; the delay ends when the client leaves.
  The key is the file's bytes exactly as they are (a trailing line end is part of it). It decrypts
  x-connection-encrypted: base64 of "Salted__", 8-byte salt, AES-256-CBC with PKCS#7; key and IV
  from MD5 EVP_BytesToKey (crypto-js passphrase mode; openssl enc -aes-256-cbc -md md5 makes test
  data). Unreadable, bad padding or no port: 400. Other paths: 404.
- GET /_seen (not recorded itself): the last 1,000 requests, oldest first, [{n, method, path,
  headers{name:[values]} with lower-case names, body_bytes}]. Go moves Host and Transfer-Encoding
  out of the header map, so a test of "exactly these headers" must ignore transport headers.
2026-11-20: the socket stand-in now answers refuse:peer first, compares the raw request target,
  refuses any count of assertion headers but one, writes bodies without a line end and bounds
  header (exactly 8,192 bytes), read, write and idle time.

### 2026-11-20 — `internal/nsdial`: a TCP dial from inside a container's network namespace

Provides:
- `Target{PID int; StartTicks uint64}`: a container's init process: the pid Docker's inspection
  reports, and that process's start time in clock ticks (field 22 of /proc/<pid>/stat).
- `TargetOf(pid int) (Target, error)`: the pid with its start time read from /proc. A process that
  is gone is an error wrapping ErrChanged. The one reader of a start time: build every Target, and
  every recheck's result, with it; do not parse /proc/<pid>/stat elsewhere.
- `DialTCP(ctx, t, recheck, addr netip.AddrPort) (net.Conn, error)`: one TCP connection made from
  inside t's network namespace.
- `ErrChanged`: the process behind the Target is not the one inspected (gone, or pid reused).
  Match with errors.Is; it may be wrapped with the underlying /proc error.

Order: open /proc/<pid>/ns/net; compare the pid's start time with t; call recheck (the caller
inspects the container again, usually TargetOf of a fresh inspection's pid) and require the same
Target; refuse a non-root caller; then enter. Any mismatch returns ErrChanged and makes no
connection. An error from recheck is returned as is.

The entry runs on a goroutine that locks its OS thread and never unlocks it: setns, then a dial
of an address literal (no name is resolved), then the goroutine exits and the runtime ends the
thread. No other goroutine ever runs on a thread that entered a namespace. The returned connection
keeps its namespace and may be used from any goroutine. Multipath TCP is off for this dial
whatever GODEBUG says: its first use would run process-wide probes inside the namespace.

Caller rules:
- Always pass a context with a deadline; without one a filtered port waits out the kernel's SYN
  retries.
- The peer is whatever the namespace's owner routes the address to; authenticate it if the
  namespace is not the platform's own.
- Linux amd64 and arm64, root only; elsewhere both functions return an error.

Tests: unit tests need no root. The reach-tagged tests run as root on a bare test node through
test/harness/experiments/e44.sh: own listener only, no host connection made from the namespace
under concurrent load, restart between inspection and entry detected with no connection made,
deadline inside the namespace, thread count stable after 1,000 dials.

### 2026-11-20 — Management API contract: `sp-probe mgmt` and the upstream CLI pin

- `test/harness/experiments/pins-cli.env` pins the upstream `supabase` CLI 3.0.0 by archive
  SHA-256 (amd64, arm64). `e45.sh` verifies the archive in `IMAGE_CACHE` (fetching it when
  absent or wrong), extracts `supabase-cli-3.0.0-<arch>` from it on every run, and runs
  `projects list` only inside a throw-away container: no network, the caller's uid, no
  capabilities, read-only root, the binary and a scratch directory as the only mounts. The run
  image is built FROM scratch from the host's loader and the libraries the binary names (glibc;
  read with readelf, never run on the host). Container name from `E45_NAME`; container, image,
  scratch and partial files are removed on every exit. One PASS/FAIL line per try, each with a
  named control; `RESULT` and `VERDICT` lines; exit 1 when a try failed. A pin bump: rerun
  `e45.sh` and the contract test.
- `docs/management-api.md` holds only what `e45.sh` observes: the host is set by a profile file
  (`name`, `api_url`, `dashboard_url`, `project_host`; unknown keys, a non-http(s) URL or a
  missing member refused) chosen by `--profile`, then `SUPABASE_PROFILE`, then
  `~/.supabase/profile`; `SUPABASE_API_URL` does not redirect. `GET {api_url}/v1/projects`,
  `Authorization: Bearer TOKEN`, error document `{"message":"..."}`, 401/404 -> exit 1, no
  retry. Tokens must match `^sbp_(oauth_|v0_)?[a-f0-9]{40}$`; others are refused unsent.
- `sp-probe mgmt --listen ADDR --log FILE --token FILE`: serves `GET /v1/projects` (exact target,
  no query) for one bearer token: 200 one-project array; other or no Authorization 401
  `{"message":"Unauthorized"}`; anything else 404. Per request, before answering, it appends
  `request METHOD TARGET PROTO`, `header NAME` (sorted), `auth SCHEME` (1-32 letters before a
  space, `?` otherwise, `-` absent), `answer STATUS`; a failed log write answers 500. Header
  values are never logged; the target and header names are logged as received, so never carry
  a secret in either. ReadHeaderTimeout 10 s, MaxHeaderBytes 64 KiB.
- `TestMgmtContract_ProjectsList` reads the doc's table (any row of another call fails it) and
  runs the CLI named by `SUPAPACE_CLI` per row in an empty home; without the variable it skips
  with a message. It runs the third-party binary directly: only on a disposable machine or
  inside a container.
- Known limits: only `projects list` is checked; the control plane serves no part of this API.

### 2026-11-20 — `internal/dashsock`: the dashboard socket's server

- `NewServer(pub, node, baseDomain, addrs, m, p) *Server`: pub and node are the assertion key
  and node id; addrs must be `dashcfg.For`'s (a connection string rendered from a zero address
  is refused, 503). `Server.Log` (set before `Serve`; nil uses `slog.Default`) receives the log
  lines.
- `Listen(dashcfg.Paths)`: creates `SocketDir` (owner root, group `StudioUID`, 0750; a symlink
  there is refused); at `SocketDir/dash.sock` removes a stale socket and refuses anything else
  (a symlink, a file, a directory), leaving it untouched; listens there and sets owner root,
  group `StudioUID`, mode 0660. Must run as root.
- `(*Server).Serve(l)`: pass `Listen`'s listener itself. The peer's uid is read from
  `SO_PEERCRED` of the accepted Unix connection; a listener that wraps its connections makes
  every request `403 peer`.
- Interfaces the caller provides: `Members.MemberRole(ctx, ref, iss, sub)`; `Projects.Facts`
  (returns `ErrNotHere` for a project unknown, placed elsewhere or not live), `Passwords` (ro ""
  while there is no read-only secret), `Keys`.
- Requests: `POST /v1/resolve`, `POST /v1/keys`, no body, one `X-Supapace-Assertion` header.
  Checks in order, first failure answers `{"code":"..."}`: peer is Studio's uid (403 `peer`);
  request target exactly one of the two paths (404 `not_found`); POST (405
  `method_not_allowed`); no body, chunked included (400 `bad_request`); one valid assertion for
  this node (401 `bad_assertion`); per-ref rate, 20 a second, burst 40, counted before any store
  read (429 `rate_limited`); `Facts` and a state of active, restarting or restoring (404
  `not_here`); stored role for (ref, iss, sub) equal to the asserted role (403 `not_a_member`).
- Any error from `MemberRole` is `not_a_member`, except when the request's deadline has passed.
  Any other store error, and a key without its public part, is 503 `unavailable`, logged with
  ref and step only.
- Answers: `dsn_rw` for owner and developer; `dsn_ro` for every role when the secret exists;
  each string must pass `dashcfg.ParseDSN`. `service_role_key` only for an owner under purpose
  `reveal`; otherwise the member is absent.
- Logged: each resolve (ref, iss, sub, role) and each service-key release (ref, iss, sub). Never
  a string, a key, an assertion or an error's text.
- Bounds: 64 connections; request line and header 8 KiB (8192 bytes pass, 8193 get 431); header
  within 2 s; read and write of a request within 2 s; idle connections closed after 2 s; all
  store reads of one request share an 800 ms deadline.
- 431 and malformed requests are answered by net/http as plain text, not `{"code"}`.
- `nodecfg.LockedPostgresVersion()`: the text after the colon of the lock's postgres tag.
  `pgconf.PostgRESTSchemas` and `pgconf.PostgRESTExtraSearchPath`: the values postgrest.conf
  sets; the `data_api` answer splits them on ", ".

### 2026-11-20 — reach: assertions that single out their mechanism

- Test 02 bearer cases add `duplicate_role_permitted_last` (a forbidden role first,
  `authenticated` last). With `duplicate_role` both orders of a duplicated `role` member are
  covered: a decoder that kept either member fails the test.
- Test 02 row `R1b_issuer_claims_role_outside_user_roles`: an issuer token for a role that is
  neither a user role of the project nor forbidden. Only the user-role check refuses it, and
  the gateway's own 401 `invalid_token` is required. The forbidden-list check cannot be
  reached end to end (project create refuses a forbidden user role); the internal/jwtx unit
  tests cover it.
- Test 04 gate has two rows. `only_bridge_name`: the network has the scratch project's slice,
  IPv4 only and the isolated gateway mode, so only the bridge name is wrong; the test also
  checks that the project got that slice. `foreign_subnet`: the earlier case. Both want
  `containment_failed` and no cluster container.
- Test 07: with database-level `statement_timeout=1ms` stored, a check whose statement waits
  on a lock held on `pg_event_trigger` must end with code `timeout` (the platform's own
  bound), then `ok` once the lock is released. holdLock opens its session with the neutral
  startup options.
- Test 09 planted link: the check must report code `internal` (the no-follow open); `peer`
  means the link was followed and fails the test.
- Test 09 hostile init `sasl-iter`: the fake backend gets the platform's salt, so the
  iteration count is the one parameter that differs.
- sp-probe fakepg: `sasl-iter` requires `--salt` (hex) and sends that salt;
  `--password-file` is refused for it. Other modes' flag rules are unchanged.
- Test 09 comments: cleartext and the message-cap/byte-budget pairs are each refused by two
  mechanisms; one of each pair suffices.
- Suite helper daemonPids leaves out a process whose parent is a listed daemon: a child
  between fork and exec shows the daemon's executable and command line.

### 2026-11-19 — `internal/poolcfg`: pooler constants, addresses, connection arithmetic

Provides (imports internal/nodecfg and the standard library only; reads no clock, socket or file):
- Constants: PoolerUID 65526, PlatformDBUID 65525 (each also the gid); PoolerName "sp-pooler",
  PlatformDBName "sp-platform-db"; SessionPort 5432, TxnPort 6543, AdminPort 4000; PoolPortBase
  24096 (the proxy's class "pooler": PoolPortBase + subnet index, clear of the meta range at every
  slice count the dashboard admits); ManagerRole "supapace_pooler" (also the helper schema);
  AuthQuery; RegistryDB, RegistryRole; SecretManagerPassword; DefaultPoolSize 5,
  DefaultMaxClients 100; TierReserved 50; CancelsPerProject 2; ProxyFixedConns 112;
  DefaultProxyMaxConns 2128; ScramIterMax 32768; SourceConnMax 64; EgressFlowMax 4096;
  PoolerMemMB 1024, PlatformDBMemMB 256; SliceHold 25 h.
- RestrictionsOffered (var, false, pinned by a test): network restrictions are not offered until
  the address-preserving path is proven.
- ClassValues, PoolClass: the proxy's class "pooler" as plain numbers (burst 70, one default
  allowance; refusals in flight 48).
- Addrs; For(c) (Addrs, error); Static(c) Addrs; PoolPort(i).
- ValidLabel: 1-63 of [a-z0-9-], no dash at either end, not the shape of a project ref.
  Zone "<label>.<domain>"; Host "<ref>.<label>.<domain>"; ConnString(...) =
  postgresql://<login>.<ref>@<Host>:<port>/postgres?sslmode=verify-full (never a password).
- ProxyWanted(studioDomain, poolerLabel): true when either is set.
- Allowance(m) = m - TierReserved. MaxPoolSize(a) = the largest P with 2(2P+3) <= a, else 0.
  MinMaxConnections(P) = TierReserved + 2(2P+3), saturating at both ends. Fits(m, P) is nil or
  wraps ErrBudget (match with errors.Is), naming both figures, the largest pool that fits and the
  max_connections P needs; it refuses P < 1. ProjectConns(a) = a + CancelsPerProject.
- Tenant, Tenant.Body; ValidAllowList(c, list); OpenAllowList() = [0.0.0.0/0].

Addresses: platform subnet base+7 (platform database), base+8 (pooler); ingress subnet base+3;
pool ports PoolPortBase to PoolPortBase+slices-1. For refuses, with joined plain errors, a
non-IPv4 platform or ingress subnet, an address outside its subnet, a gateway address that is
one of the three, an allocation range holding a platform member, more than 41,440 slices, and a
project uid range holding either uid. It assumes nodecfg validation passed.
Static never fails or panics. It equals For where For accepts; otherwise every member For refuses
is the zero value and a refused port range is 0-0, so it never names an address that belongs to
something else. Renderers use Static and omit what is zero; init and servers use For and do
nothing when it refuses. The ingress network has no allocation range: attach the pooler with
--ip and treat "address in use" as a refusal.

Figures: the default tier's connection budget at max_connections 120 gives allowance 70, the
largest pool 16 (MinMaxConnections 120), a project's proxy share 72, and the ceiling
28 x 72 + 112 = 2128. Tests recompute each from the budget's rows and rules.

Tenant document: Body is exactly the registration JSON with one user (the manager, transaction
mode) and no sni_hostname. It refuses a host that is not IPv4 unicast (private ranges are
accepted), a port outside 1-65535, a pool size or client count below 1, an allow list that is
empty, longer than 32 or not masked IPv4, and an empty password; no error carries the password.
Callers substitute DefaultPoolSize, DefaultMaxClients and OpenAllowList() for zero values first.
String, GoString, Format and json:"-" keep the password out of fmt, slog and JSON. %p of a value,
or a Tenant in an unexported field of a printed struct, still prints it by reflection: never
format those.
ValidAllowList takes 1 to 32 canonical IPv4 prefixes and refuses overlap with the project block,
the platform, ingress, Docker-pool and backup subnets, 0.0.0.0/8, loopback, link-local,
multicast and 240.0.0.0/4.

internal/agent: Spec embeds OpsSpec (spec_ops.go: IOLimits, APISpec, Rate, OpsSpec; standard
library imports only, pinned by a test). Nothing reads a field yet. A zero OpsSpec renders the
cluster and the REST container byte for byte as before (recorded digests); a change meant to
alter a rendering re-records them. Spec is not serialized, so no stored form changes.

### 2026-11-19 — store: schema version 2, restore operations, parking guards, new epoch

- Migrations: Migrate applies schema.sql on an empty database (cp_meta at version 1), then every
  file of `migrations` above the stored version, setting schema_ver after each, all in one
  transaction under the migration lock; a stored version above schemaVersion (or below 1) is
  refused naming both. schemaVersion = 1 + len(migrations). A new version is one embedded file
  migration_<n>.sql plus one list element; tests compare with schemaVersion and with the tables
  the files create (schemaTables), never with literal numbers. A failing file rolls back all.
- Version 2 (migration_2.sql): project state restoring; operation states waiting_job and
  superseded; operation kind restore; operation.result (jsonb); project.slot_op; the
  operation_open index covers waiting_job; tables backup_state, backup_job, backup_set,
  backup_timeline, backup_gap, backup_notice, offsite_object, offsite_info_version. Nothing
  writes a job, backup or off-site row yet.
- openStates = pending, running, waiting_job, aborting: one open operation per ref, used by the
  submit and retry check and by NextOperation's "oldest open of its ref". readyStates (no
  waiting_job) is what NextOperation picks: a parked operation owns its ref but is never run.
  cmd/supapaced/boot.go's adoption list does not yet include waiting_job (nothing parks before
  layout 2); it must before any layout-2 project exists.
- Admission (one rule, under the project row lock, for SubmitOperation and SubmitRestore):
  active takes each kind; restarting takes a restart or a delete when the newest of its restart
  and restore operations is failed (supersedes nothing); restarting or restoring takes a restore
  when the ref's newest operation is a failed restore or restart; restoring takes a delete when
  the newest is a failed restore. The last two supersede that operation in the same transaction:
  state superseded (final, never retried), slot_op null, its queued jobs failed with code
  cancelled. A restoring project whose newest operation is a failed delete takes only op retry
  of it. Refusals are ErrConflict naming the open operation, else "<kind> needs ...; it is
  <state>", followed by "; operation N (kind) failed; op retry N continues it" when the ref's
  newest operation is failed. Match ErrConflict with errors.Is, not the text.
- RetryOperation: a failed operation back to pending with attempts 0 while no other operation of
  the ref is open; a restore only while it is the ref's newest operation (its set and target
  were chosen at its submit; restores keep the generation), else ErrConflict naming the newer
  one. The check runs under the project row lock that every submit takes. It also sets
  params.job_floor to max(backup_job.id) (0 if none).
- SubmitRestore(ctx, ref, params) (id, superseded, err): kind restore, pending, the project's
  generation and epoch; the project state is not changed. SetProjectRestoring(ref, opID):
  active|restarting|restoring -> restoring while opID is an open restore of ref.
  FinishRestore(id, result): a running restore -> done with result, its restoring project
  active, slot cleared, one transaction; anything else ErrConflict and nothing written (a second
  call after a commit is ErrConflict). Generation and applied_gen are untouched by restores.
- SetSlot(ref, opID): free -> opID, same opID no-op, another -> ErrConflict; ClearSlot frees it
  only if opID holds it. Neither checks that opID exists.
- RaiseJobFloor(id, count): running only; floor and optional attempt + 1 in one statement;
  returns both; other params members kept (re-read the operation afterwards). Requeue(id,
  notBefore): running -> pending, attempts - 1, last_error kept. SetOperationResult: running
  only (ErrConflict otherwise). RequestAbort accepts a create in waiting_job.
- EnterNewEpoch(ctx, uidFloor) (epoch, err), one transaction: epoch + 1; next_uid =
  greatest(next_uid, max(uid) + 1, uidFloor); queued and running jobs failed with code
  recovered; every open operation but a purge failed with "recovered: the node was recovered
  while this operation was open" (the create of a provisioning project aborted); a running purge
  pending, other purges untouched; provisioning projects aborted with their slice released and
  backup_state.offsite_purge set where a row exists; every slot cleared. Keys, generations,
  configuration and operation params are untouched. Each call adds one to the epoch.
- WALPosition and SwitchWAL run on the control plane's own database: the insert position; then
  pg_walfile_name(lsn) and pg_switch_wal(). The segment is complete afterwards only if WAL was
  written at or after lsn (with nothing written since the last switch the server does not switch).
- WindowError{From, To}: a restore target outside the window; match with errors.As.
- admit counts restoring projects. The pool holds 16 connections. ProjectConfig gains layout,
  upload_mb_per_day and upload_objects_per_day, omitted when zero: older stored configurations
  read and write back unchanged.

### 2026-11-19 — gateway: dashboard host classes, the dashboard table, the request rules

With `dash/domain` in the gateway directory the gateway serves a second class of hosts: the studio
domain (the apex) and one label under it (a project's dashboard). Without the file nothing changes.

Provides (internal/gateway):
- LoadDashboard(dir) *Dashboard: reads dash/domain, tls-studio/{cert,key}.pem, dash/assert.key.
  No domain file: nil. Any of them failing: logged, a Dashboard that serves nothing; the project
  API is served as before, studio hosts are unknown hosts, /-/health carries
  X-Supapace-Dashboard: unavailable (ok when loaded; absent without a domain file). Restart to
  retry. The first TLS pair still stops the process.
- (*Gateway).SetDashboard(d): call before serving.
- (*Gateway).Certificate: a GetCertificate hook; the studio pair for the domain and every name
  under it, nil otherwise (the first pair answers).
- (*Dashboard).Reload / Watch(ctx, every): dashboard.json is opened once per check and re-read
  when the open file's inode, size or mtime changed. A missing file unloads the table (every
  studio host 503). A file over maxDashFile (80 MiB) is refused by its size before anything is
  allocated, and again if more arrives while it is read; otherwise it is read into one buffer of
  its size. The path is opened without blocking; anything but a regular file (a FIFO, a device,
  a directory) is refused before it is read. A bad file, another studio_domain, a key whose kty
  is not RSA or that
  jwtx.DashboardKeyFromJWK refuses: error, the last good table stays, logged once per message,
  not read again until it changes. Refusals of rules 0-4 are counted and logged once a minute
  per ref, never per request.

Order on a studio host: server name must equal the host (421) -> no table 503 -> label not a
ref of the table 404 -> rule 0 (400) -> apex or /-/auth/ (exact, raw) to the sign-in seam ->
rules 2-10 -> slots (project 429, dashboard 503, gateway-wide 503) -> the forward seam.
Rule 0 refuses a raw "#" anywhere in the request target (path or query), and, in either reading
of the path (segments decoded one by one; the path decoded whole), an empty segment, ".", "..",
a backslash, a byte outside 0x20-0x7e, a broken escape, or readings that differ. "%23" is an
ordinary character in the path and in the query. Rules 2, 3, 7 read
lower-cased segments. An API path is /api itself or anything under /api/; /api/ai and /api/mcp
are refused with or without further segments. The read_only and reveal exceptions match the
path as sent, exactly. A host with a dot in its label, capitals, a trailing dot or a
non-numeric port is not a studio host.

Seams (unexported): dashAuth, dashForward func(w, r, *dashRequest); nil answers 503.
dashRequest: Table, Ref ("_" on the apex), Path, Lower, Session, Role, Purpose, Keys (issuer
keys as dashboard keys), Dash. The forward seam runs holding all three slots; r.Body is already
capped. writeDash(w, status, code) writes a refusal with the dashboard headers and no-store.
Every serveDash answer carries nosniff, the dashboard CSP (dashCSP), COOP, CORP and
Referrer-Policy same-origin, never the sandbox; answers made before the switch (/-/health, 505,
the origin-form 400) keep the as-built headers.
Known limits: refusals of rules 5-10 are not logged yet; a request with no TLS server name passes
the 421 check (as built); a refused non-regular table file is checked again on every tick.

### 2026-11-19 — gateway: informational responses, body limit, CI failure excerpt

- Informational (1xx) responses of the upstream. Before: relayed on both protocols, filtered,
  at most 8 per request. Now:
  - HTTP/1.1: relayed, filtered as before (no `Server`, `Set-Cookie2`, `Clear-Site-Data`, no
    `Set-Cookie` with `Domain`) and capped at 8 — except to a client that sent
    `Expect: 100-continue`, which gets none;
  - HTTP/2: none relayed.
  Every upstream 1xx still counts, relayed or not: the 9th ends the request with 502
  `upstream_unavailable` and the upstream connection is not reused. A client waiting for
  `100 Continue` gets it on both protocols: the server sends its own when the body is first
  read.
- Why. Over HTTP/2 the server writes a 1xx frame from the response's header map on another
  goroutine and stops waiting for it when the client resets the stream or closes the
  connection, while the proxy changes the map: a data race that outside the race detector can
  end the process, and the gateway is shared by every project. Over HTTP/1.1 the server writes
  its own `100 Continue` from the goroutine that first reads the body; a relayed 1xx could use
  the connection's write buffer at the same moment and garble or lose the answer.
- Body limit (8 MiB), unchanged for clients: a declared length over the limit is refused with
  413 `body_too_large` before the upstream is dialled; a streamed body is cut at the limit
  with the same 413. On HTTP/1.1 the connection is then closed after the answer — sending
  side first, a short wait, then the socket — so a client that is still sending receives the
  complete 413. Inside, the limit no longer holds the server's response writer (it set a
  header from the upstream connection's writing goroutine); the handler tells the server
  about the limit.
- A client that has gone gets no response. An HTTP/1.1 client that half-closes its connection
  after sending the request counts as gone and gets none either: the server library cancels
  the request at end of input. Not new; stated because it surprises.
- Caller rule (`internal/gateway/proxy.go`): hooks given to the upstream transport — trace
  hooks, the request body's `Read` — run on the upstream connection's reading and writing
  goroutines, not on the handler's. They must never touch the server's `ResponseWriter` or
  its header map, and must never panic (a panic there ends the process). Use atomics, or
  hand the result to the handler through the round trip's error.
- Tests. `TestForward_InformationalThenClientReset`, `TestForward_InformationalThenClientCloses`
  and `TestForward_BodyLimitWhileRelaying` detect a regression only under the race detector
  (CI runs it); `TestForward_InformationalWhileExpectContinue` and
  `TestServer_BodyLimitStillSending` also without it. The burst test closes idle connection
  pools while it waits for goroutines to settle: a dial that outlives its request adds an
  idle connection later.
- CI, `unit` job: for a failing `go test -race -v` the step prints each complete race report,
  each panic or fatal error (each cut at 400 lines), and the last 400 lines of each failing
  test's own output, subtests included; with none of these, the last 100 lines of the log.
  The exit status is unchanged.
- Known limits. The upstream transport has no idle timeout yet: up to 16 idle upstream
  connections per project stay open until the upstream closes them. The wait before the
  connection is closed after a 413 is the server library's; `TestServer_BodyLimitStillSending`
  fails if it goes away.

### 2026-11-19 — agent: route stress test runs until the race was exercised

`TestSetRoute_FlagDrainStress` no longer counts rounds after a fixed window: it runs at least
PR_STRESS_SECONDS (default 2 s) and until 10 rounds were contested (an activation accepted since
the round before), failing only after that window plus 2 minutes. A fixed window let a slow
2-core race-instrumented runner finish with 9 rounds, and a run of the test alone spend the
window generating the shared RSA keys with no activation accepted. The invariant check is
unchanged. New `TestSetRoute_FlagReadUnderLock` holds the route lock, waits until an activation
is parked on it, sets the flag and requires ErrContainment: it fails if the flag is read before
the lock is taken, which the stress test does not catch. No product code changed.

### 2026-11-19 — the pooler lab (test/harness/experiments: pool-lab.sh, lib-pool.sh, e40–e43, e48)
Scripts that start the shared connection pooler (Supavisor) by digest beside three clusters inside
a bare test node, under the node's own tables, and print one line per criterion. No Go code.

Run one: `make build && make node-bare NODE=<node>`, then
  test/harness/experiments/pool-lab.sh <node> test/harness/experiments/e4N.sh
Needs about 3.5 GB of memory for the node. The pooler's archive goes into
$IMAGE_CACHE/pool/ (the node's boot never loads that directory). Environment: IMAGE_CACHE,
LAB_PREFIX (default sp-test-<node without "sp-">), OUT_SUBNET (default 192.0.2.32/27; a
documentation range, one lab per subnet on a host). `make node-down NODE=<node>` at the end.

pool-lab.sh (host side, bash):
- checks the kit's cluster flags against clusterRunArgs in internal/agent/cluster.go;
- fetches the pooler's image index by digest (pins-pool.env) and checks it. The first run writes
  both per-architecture digests into pins-pool.env; later runs refuse an index that names others;
- pulls and saves the image once, then loads it into the node and addresses it there by the manifest
  digest of the host's architecture;
- refuses to start when <prefix>-out, <prefix>-client or the kit directory in the node
  (/var/lib/sp-exp/pool) already exists;
- creates the lab bridge <prefix>-out, a client container on it (the "outside") and the node's
  connection to it, all labelled supapace.test=1;
- copies the kit and the script into the node and runs them there. A script line
  "@@outside <base64>" is run in the outside client, with the command on its standard input
  (a step that reads stdin in the foreground would eat the rest of its own command);
- on every exit path: stops the run in the node by its recorded pid (TERM, KILL after 30 s), removes
  the node's lab objects by name prefix and label, then its own objects. Each removal is guarded by
  a flag set after the create succeeded and by the test label;
- loads no kernel module and calls no sudo.
Exit codes: the script's; 2 usage, node not running, unsupported machine; 1 a refusal above or a pin
mismatch; 130/143 on a signal.

lib-pool.sh (in the node, POSIX sh) — the functions scripts and later work call:
- lab_up: node tables loaded and verified; networks spi0, spl0, spp0..spp3; clusters 0..2 in the
  agent's two phases with the manager role supapace_pooler and its helper; registry database on
  slice 3; certificates; the pooler; a node-local client; tenants 0..2 registered.
- the pooler container: uid 65526, no capabilities, read-only root, tmpfs /tmp, nofile 16384 with
  RLIMIT_NOFILE=16384, command `sh -c '/app/bin/migrate && exec /app/bin/server'`, published
  0.0.0.0:5432 and 0.0.0.0:6543 on the ingress address. Joined to the four slices (the lab has no
  wire proxy).
- register I [ALLOW|EMPTY] [EXTRA_JSON] [EXTERNAL_ID] [AUTH_QUERY]: PUT of the tenant document;
  prints the HTTP status only. POOL and MAXC set the pool size and the client cap.
- terminate REF; admin METHOD PATH [BODYFILE]: status only, the body is discarded unread.
- pq I LOGIN PORT ADDR SQL [TENANT] (node-local, verify-full) and pq_out I LOGIN PORT SQL (from
  outside): status returned, the answer on one line in PQ. Any FATAL/ERROR/timeout/refused text
  counts as a failure even with status 0.
- hold/held, backends, asadmin I (SQL on stdin as the cluster's admin), helper NAME CONDITION,
  probe_start/probe_wait (prints transactions, failed, tps, pgbench status, aborted clients),
  pooler_oom, pooler_mem_mib, pooler_cpu_ms, outside CMD (sets OUT, returns the status).
- res WORD CRITERION FIGURE with PASS/FAIL/RECORDED/UNRUN/CONTROL; control NAME OK FIGURE (a failed
  control fails the run); finish NAME (exit status 1 on any FAIL); die exits 3.
- Slices: the kit addresses 10.213.0.<index x 64>/26 and refuses an index of 4 or more. More
  clusters need the node's own slice arithmetic first.
- Secrets are random per run, root 0600 under $KIT/s, and passed by environment, file or stdin only.
  A sampler reads every process's command line in the node twice a second and adds a criterion line:
  "no lab secret on any process command line". Limits: a process living under about 0.5 s may be
  missed; only the node's process table; command lines, not environments. The release cookie is
  left out because the pinned image's start script passes it to the VM as an argument (recorded).
- EXIT trap lab_down removes the node's lab objects and the kit directory. A script with its own
  EXIT trap calls lab_down itself.

The scripts (exit 0 when no line fails, 1 on a FAIL, 3 on a lab error):
- e40.sh: the source address the pooler sees for a remote client, a node-local client and the node
  connecting to its own lab-bridge address, read from the pooler's address-not-allowed refusal; then
  an allow_list of the remote client alone. At this pin the node's connection to its own address
  shows that address, so the run fails on that line.
- e41.sh: a per-source connection limit (table inet supapace_limit, L1 to L4) beside the node's
  tables:
  - one source at its limit;
  - a reload of the main tables under 200 active connections;
  - the terse listing while the set changes;
  - a full set with and without the companion rule;
  - the spe0 count.
  Needs the kernel module nft_connlimit, which nothing here loads. Without it the wrapper says so
  and the script runs only the controls that need no limit rule, prints UNRUN for every criterion
  and exits 4. UNRUN means not measured, never a pass.
- e42.sh: the hardened pooler: identity, read-only root, both modes with verify-full, distribution
  on loopback with the image's cookie refused, nothing on a project bridge, shard listeners,
  lockouts, an oversized auth-query result and an expensive verifier (no OOM kill, a neighbour's
  probe loses nothing).
- e43.sh: recorded only: an empty allow_list as a disable; txn_mode_leak_action.
- e48.sh: recorded only: a second tenant <ref>-ro of one cluster for the read-only login.

### 2026-11-19 — pgcap: the relay of one connection and the table's types; pgwire

`internal/pgwire` — the checks of the Postgres wire protocol that the platform's guards share.
Each reads only the bytes it is given and allocates nothing from a length a peer states.
- `Header(h [5]byte) (typ, bodyLen, err)` — the stated length less 4; `ErrLength` (match with
  `errors.Is`) when the stated length is below 4.
- `AuthSubtype(body)` — the first four bytes of an authentication request; an error if it is
  shorter. Constants `AuthOK`, `AuthCleartext`, `AuthMD5`, `AuthSASL`, `AuthSASLContinue`,
  `AuthSASLFinal` (0, 3, 5, 10, 11, 12).
- `ScramIterations(serverFirst)` — exactly `r=…,s=…,i=N` in that order with nothing after it;
  N is 1 to 2^31-1 in ASCII digits, no sign, no leading zero. Extensions are refused.
- `RowFields(body)` — the first two bytes of a row description.
- `EncryptionRequest(first8) (tls, gss)`, `CancelRequest(first8)` — length and code together
  (8 with 80877103 or 80877104; 16 with 80877102).
- `StartupLength(first8) (n, ok)` — the stated length when it is 8 to 10,000.
- `TooManyConnections()` — a fresh ErrorResponse: severity FATAL, SQLSTATE 53300, message
  "too many connections".

`internal/pgcap` — the per-connection half of the wire proxy that stands between shared
services and every project's database server, and the types of its table. Nothing in it names
a class and no cap is a constant: a class is a row of the table.

The table (`class.go`)
- `Table`, `Class`, `Stream` — one JSON document: `listen`, `project_block`, `slice_prefix`,
  `max_conns`, `preamble_ms`, `classes`, and `slices` (slice index → class name → allowance).
  0 means "none" for `message_bytes`, `conns_per_peer`, `cancels_per_peer`, `wall_ms` and
  `notices_max`; `stream` is null for a class without a stream window. Window kinds:
  `WindowConnection`, `WindowResponse`, `WindowNone`.
- `ParseTable(b)` — strict; its errors are texts that start `pgcap: table:` (nothing to
  match). It accepts only `Marshal`'s own bytes: white space, a repeated member, a member in
  another case, a null, an unknown member or anything after the document is refused. Also
  refused: two classes with one name or overlapping port ranges (a class has one port for
  every slice of the block); a port past 65535; a peer or `listen` that is not IPv4; a block
  that is not a masked IPv4 network; a slice prefix not longer than the block's or past /29;
  a window kind other than the three; `window_bytes` of 0 with a window; an iteration floor
  of 0 or above the cap; a stream rate of 0, an interval outside 10 to 1,000 ms or no stream
  connections; a buffer outside 4 KiB to 1 MiB; a deadline, rate, burst or refusal pool that
  is not positive; a negative cap; a count above 2^30; a slice index that is not a plain
  number inside the block; an allowance for a class that does not exist; `max_conns` below
  the sum of `Terms()`.
- `(Table).Marshal()` — the canonical form: members in declaration order, no white space,
  classes by name, slices in ascending numeric order. Always write the file with it.
- `(Table).Terms() (conns, cancels, refusals)` — what the node-wide ceiling must cover: per
  class the lesser of its allowances summed over the slices and its per-peer cap times its
  peers (the allowances alone without a per-peer cap); the cancel allowances the same way;
  the refusal pools, summed.
- `(Class).ConnBytes()` — the worst memory of one relayed connection: two copy buffers and
  four socket buffers at twice their size.

The relay (`relay.go`, `state.go`, `stream.go`)
- `Relay(ctx, Conn) error` runs one admitted connection to its end. `Conn`: `Class` (a copy: a
  reload does not change a running connection), `Client` (the accepted socket; Relay closes
  it), `First` (every byte already read from the client, its first eight at least; sent to
  the server first), `From` and `To` (dial source and target), `Accepted` (the accept time),
  `Streams` (the slice's `*StreamSlots` for this class; the zero value is ready).
- It returns nil when a peer closed the connection, otherwise the reason as an error whose
  text is meant for the log: a breach, the authentication deadline, the wall clock,
  `dial: …`, `fault: …`, or the cause of `ctx` (`errors.Is(err, context.Canceled)` when the
  caller cancelled without a cause). The reasons are not exported values.
- Cancelling `ctx` closes both sides of that connection at once and nothing else, also while
  a paced stream is waiting. When Relay returns, its two goroutines have ended, its stream
  place is released and both sockets are closed.
- Client to server: relayed unread through one buffer of `copy_buf_bytes` (never spliced: a
  connection has two descriptors and no kernel pipe).
- Server to client: one buffer of `copy_buf_bytes`, scanned in place. A read fills it; every
  header that lies complete in it is judged, in order, before any byte of its message is
  forwarded; what was admitted is written to the client in one write before the next read. So
  the relay reads ahead at most one buffer, holds no message (a body longer than the buffer
  streams through it; a dropped one is skipped the same way), and adds no delay: nothing
  admitted waits for more bytes from the server. An authentication request and the first two
  body bytes of a row description are held until they are whole, then checked, then
  forwarded. A breach closes both sides: the client has received every message admitted
  before the refused one and no byte of it. A fault leaves the client the same.
  - A stated length below 4, above `message_bytes` (when set) or above what is left of the
    byte window is a breach. A message counts 1 + its stated length. The window is the
    connection, the response (it starts again after each ReadyForQuery; the startup counts in
    the first) or none.
  - Before authentication-ok only authentication requests, errors (relayed) and notices pass.
    Any other type is a breach, a protocol-version negotiation included: a class's client
    must ask for protocol 3.0 without protocol options. An authentication request is at most
    1,024 bytes; the requests must be SASL, SASL-continue, SASL-final and ok, each once, in
    that order, and the continue's iteration count must lie within `scram_iter_min` and
    `scram_iter_max`. Any later authentication request is a breach. Only the order is
    checked: the relay holds no secret and does not prove that the server knows the password.
  - After authentication-ok a type the relay does not know is relayed under the byte caps.
  - Count caps: parameter-status messages (`param_status_max`) and notices with
    notifications (`notices_max`, 0 for none) are counted in the startup (until the first
    ReadyForQuery), then per window — the connection, each response, each interval of the
    stream state — and with no window in the startup only. Wherever those counts apply, one
    row description of more than `row_fields_max` fields is a breach (per description, never
    a sum). With `drop_notices`, notices and notifications are counted and not forwarded.
  - A copy-both starts the stream state, which ends at the next ReadyForQuery. A class
    without `stream` is closed at that header, and so is a connection beyond
    `conns_per_project` of its slice. In the state the byte window does not count: a read
    takes at most what is left of `bytes_per_interval` in the current `interval_ms`, and with
    nothing left the relay waits for the next interval — paced, not closed. What was already
    read beyond the copy-both counts in the first interval and is paid off, one budget an
    interval, before more is read: the one burst is that read, at most one buffer. An idle
    interval leaves no credit. Each stay in the state has its own interval.
- Deadlines, all from `Accepted`: the dial within `dial_ms`; authentication-ok within
  `auth_ms`; with `wall_ms` set, the end of the connection. Nothing else times a connection:
  a class without a wall clock can be held open by either peer.
- A panic while handling a connection is recovered and ends that connection alone (`fault:`).
  The build tag `faulthook` adds `FaultMarker` ('!'): a server message of that type, of any
  length, before authentication-ok too, panics its connection's handler, to test that rule;
  the product build has no such code and treats the type like any other.

Rules for the owner of the listening sockets (admission, the reload)
1. Derive one context per slice, start every relay of the slice with it, and cancel it when
   the slice leaves the table. Release your own counters after Relay returns; never close
   `Client` yourself. The package keeps no registry of connections.
2. `Accepted` is the accept time: every clock runs from it (a zero or old value ends the
   connection at once; a later one would lengthen every clock).
3. Set the class's `sock_buf_bytes` on the listening socket (`socketBuffers` as the listen
   configuration's control function), so that accepted sockets have it from their first
   packet; Relay sets the dialled socket's, which nothing outside Relay can reach.
4. Leave Nagle's algorithm off on accepted sockets (Go's default).
5. Keep one `StreamSlots` per slice and class for as long as the slice is in the table, not
   one per reload; nil with a streaming class refuses every copy-both.
6. `First` holds everything read from the client and is never an encryption or a cancel
   request: Relay does not read the client's bytes.
7. A first eight bytes with a request code (high sixteen bits 1234) that is not exactly one
   of the three forms above is no startup packet: close the socket unanswered.
8. Compute `From` and `To` from one slice index in one function: Relay cannot tell slices
   apart. A connection without an IPv4 `From` is refused before any dial; a `From` that is
   not the proxy's fails the dial.
9. Log Relay's error text as the reason; nil is a peer's close.
10. Write and accept the table only in `Marshal`'s bytes; a file that is anything else is a
    file that does not parse.
11. A class that streams: size its rate so that the bytes buffered ahead of the client — the
    socket buffers and one copy buffer — over the rate stay under half the sender's timeout.
    The rate paces a server that stays in the stream state; outside the state nothing is
    paced, so a service's sizing against a hostile server rests on the message cap and the
    byte window, not on the rate.
12. A class's client must ask for protocol 3.0; the proof with the real client records that,
    what the client reports when the dial fails, and how many statements a connection serves.

Known limits
- A dial that fails closes the client socket with its startup packet unread, which the client
  sees as a reset.
- Before authentication-ok the size of an error or a notice is bounded only by the class's
  message cap and byte window and by the authentication deadline.
- A result of many small rows is relayed at several million rows a second per connection
  (`BenchmarkRelay_SmallRows`, loopback); a row larger than the buffer costs one read and one
  write per buffer.

Tests: `go test ./internal/pgwire ./internal/pgcap` (add `-tags faulthook` for the marker
build). Test helpers live at package level in the package's test files: new tests there must
not reuse their names. The proof against the dashboard's database client image runs on a bare
test node with that image loaded: build it with `go test -c -tags reach ./internal/pgcap` and
run `TestNode_ClientAfterWrongServerSignature` there as root; it records what that client does
after a wrong server signature. `sp-probe fakepg` gained `--listen ADDR:PORT` (TCP, in place
of `--socket`) and the mode `scram-bad-signature`.

### 2026-11-19 — nodefs: layout-2 project directory, repository directories, quotas
- CreateProjectDirL2(p, ref, uid, gid, quotaMB): CreateProjectDir plus spool/, rspool/,
  rspool/req/, rspool/out/ (all uid:gid 0700, project id with inheritance), same resume rules:
  outer dir owned by uid:gid = complete, nothing below touched (a completed layout-1 directory
  stays layout 1; its spool directories come from a task at the project uid); root-owned =
  interrupted, redone; any other owner = ErrExistsForeign. CreateProjectDir is unchanged.
- EnsureRepoDir(p, subject, uid, gid, quotaMB): subject is a ref or "cp". RepoRoot/<subject>
  root 0755, repo/ uid:gid 0750, user quota of uid on RepoRoot set on every call and, on
  creation, before repo/ is chowned (a quota error leaves repo/ root's). repo/ owned by
  uid:gid is complete and left as the project left it; root-owned is completed; any other
  owner is ErrExistsForeign. quotaMB in 1..2^30.
- EnsureFetchDir(p, subject, uid, gid): fetch/ uid:gid 2750 (files written there get group
  gid); refuses when RepoRoot/<subject> is absent and never creates it. Same owner rules.
- RemoveEmptyRepoDirs(p, subject): repo/, fetch/, then the subject; RemoveEmptyFetchDir(p,
  subject): fetch/ only, repo/ and the subject never touched. Each removal is one
  unlinkat(AT_REMOVEDIR) from a descriptor: never recursive, never follows a link; a non-empty
  directory, a non-directory or a mount point fails and is left. An absent subject, repo/ or
  fetch/ is done; an absent or untrusted RepoRoot is an error. Empty the directories first.
- SetQuotaAt(mount, id, quotaMB): SetQuota's body on any trusted XFS mount; 0 clears.
  QuotaUsage(ctx, mount, id): used KiB and block hard limit KiB of id's user quota (0, 0 = no
  record). The quota tool runs in its own process group, killed when ctx ends; the error then
  wraps ctx.Err() (match with errors.Is); an ended ctx starts nothing.
- Ids for SetQuotaAt, QuotaUsage, EnsureRepoDir and EnsureFetchDir (uid and gid): a project id
  (65536..2^31-1), exactly 70 (control plane) or exactly 65530 (replicator); 0 and every other
  id refused before anything runs. SetQuota and DiskUsage still take project ids only.
- Every path is reached by descriptor from a root-owned, non-group/other-writable root with
  O_DIRECTORY|O_NOFOLLOW; links, FIFOs, devices, files and foreign owners are refused unopened.
  Root never opens anything inside repo/ or fetch/. The project uid can create nothing in its
  subject directory.
- Known limits: no check that a subject's ids belong to it ("cp" with 70 is the caller's
  rule). Reach tests mount throwaway loop XFS images; their helper creates missing loop device
  nodes and retries the attach three times.

### 2026-11-19 — Browser harness and the model of the dashboard sign-in

What it is
- test/harness/browsers: an image with Chromium, Firefox and WebKit (the pinned upstream
  browser-automation image, digest-pinned) plus the automation package at the same release, and
  run.mjs, a step interpreter: one JSON scenario on stdin, one JSON result on stdout.
  Steps: goto, click, fill, wait (url | contains, text), eval (expr | fetch), cookies, setCookie,
  requests, reload, drive (press each page's button; for script off), newTab, pause, clearCookies.
  A scenario names its engine, its host map, an optional CA, a timeout and script on/off.
- sp-dashstub flow: a model of the dashboard's sign-in and log-out on one TLS listener: S (one
  redirect), sign-in.S, <ref>.S and an issuer host. Same endpoints, cookie names and attributes,
  state format, statuses, page headers and order of requests as the gateway; no cryptography.
- test/browser (build tag browser): the CA/secure-context check, the public-suffix control and
  the sign-in and log-out scenarios in three engines, studio domain off and on the list.

Build and run
- Build (the only step that needs the network): docker build -t supapace-browsers:local
  -f test/harness/browsers/Dockerfile test/harness/browsers. The NSS tools are pinned to an exact
  archive version (checked after install); the automation package comes from the committed
  lockfile with npm ci --ignore-scripts.
- Run, in a node started bare with the image loaded, as root:
  go test -c -tags browser -o bin/browser.test ./test/browser, then run bin/browser.test in the
  node. sp-dashstub is taken from /opt/supapace/bin (override: SP_DASHSTUB). The model listens on
  the node's 127.0.0.1:443. Each scenario runs in a fresh container: --network host,
  --cap-drop ALL, no-new-privileges, read-only root, tmpfs /tmp, --memory 2g.
- The run needs no network. Names resolve only from --add-host; /etc/resolv.conf names a server
  that does not answer; every engine uses a proxy that does not exist, bypassed for the mapped
  names, so an unmapped name can be neither resolved nor reached.
- Certificate errors are never ignored: run.mjs installs the run's CA (a fresh NSS database for
  Chromium and Firefox, the system store for WebKit), and every top-level document must report
  window.isSecureContext true.
- The second configuration uses dyndns.org (a public-suffix entry, not HSTS-preloaded); the CA
  of each run is name-constrained to the studio domain and the issuer host.

The model's test-only endpoints (on the issuer host)
- /-/count: requests to the dashboard's hosts (favicon not counted) and to /authorize since the
  last read, as JSON; reading resets both.
- /-/clock?add=N: moves the model's clock N seconds ahead.
- /-/drop-session?n=N: the next N successful sign-ins set no session cookie (a browser that
  does not present it).
- /link?to=URL: a page on another site linking to a URL under the studio domain.
- The issuer page posts itself unless the issuer host holds the cookie hold=1.

Bounds the model enforces (the gateway's tests should reuse its tables)
- state v1.<target>.<a>.<n>.<p>, at most 1,404 characters; return path at most 1,024 bytes,
  rule 0 on its path, first segment neither "-" nor "api"; a raw 0x00-0x20 or 0x7f anywhere,
  "//" or "\" refuse it to "/"; a percent-encoded space is kept.
- At most 16 login cookies (a login with 16 or more clears them first); a login cookie is
  __Host-sp-login- and exactly 11 base64url characters.
- Callback and session endpoint: id_token and state exactly once; 16 KiB body; token at most
  8 KiB of the token alphabet; other methods 405.
- Session-page mark: Referer /-/auth/session?at=<n>, n at most 60 s past and not in the future.
- Log-out ticket: 1 to 16 refs, refused from 60 s after its first issue; chain cap 16.

What the model does NOT stand for
- No signatures: the ID token is "idt." plus the nonce, the session is "s." plus the ref, the
  ticket is "<iat>.<refs>". Token claims, signed tickets, revocation and login CSRF are tested on
  the real gateway only. Rule 0 is applied to return paths, not to request paths.
- Not yet: the ticket's "more" member, /-/auth/signed-out?ended=0 and ?more=1.

Engine facts (the harness's gate runs)
- All three keep __Host- cookies one label below a listed suffix; WebKit keeps no cookie on a
  host that is itself a listed suffix.
- The relay's cross-site post with a SameSite=None login cookie works in all three.
- The session page's script navigation and its no-script refresh both send the full
  /-/auth/session?at=<n> Referer, and a reload re-sends it, in all three.
- WebKit sends no SameSite=Strict cookie on a navigation the harness types after another site:
  start a log-out from a page of the origin, as a person does.
- Firefox and WebKit apply a proxy bypass entry to its subdomains; Chromium matches it exactly.

### 2026-11-19 — internal/offsite: object-store declaration, passphrase, escrow document

- secrets.SealNode/OpenNode(k, name, b): 12-byte random nonce || AES-256-GCM with additional
  data "node\x00"+name. A file opens only under its own name; an empty name is refused.
  Nothing detects an older file of the same name put back by root (root holds the key).
- offsite.Declaration{Endpoint, Region, PathStyle, CAPEM, Projects, ControlPlane Bucket};
  Bucket{Name, Prefix, Write, Read Credential}. Credential redacts under every fmt verb,
  slog (text and JSON) and encoding/json; never encode it with gob.
- Load(p, k) → (d, State, err): no file is StateUndeclared with a nil error; both bucket
  names and all four credentials → StateDeclared; any other valid file → StatePartial (the
  file recover writes). A file that does not open or does not check is an error.
- Save(p, k, d): checks d, seals it as "offsite", writes Paths.OffsiteSealed() 0600 by rename
  through nodefs.WriteFile (directory owned by the caller, no group or other write).
- Checks: Endpoint exactly https://host[:port] — no path, query, fragment, user, port 0; the
  refusal never quotes the endpoint. Each prefix is empty, or at most 256 bytes with no
  leading or trailing "/", no empty, "." or ".." segment, no segment over 255 bytes, no
  control byte. One bucket for both uses only with disjoint prefixes (empty overlaps all).
- EnsureControlPlanePass(p, k): returns the passphrase in Paths.CPStanzaSealed() (sealed as
  "cp-stanza"); when absent creates 32 random bytes, base64url (43 characters), by temp file
  and link in a directory that is a real directory of the caller's with no group or other
  write, so racing creators, processes included, all get the winner's. A file that does not
  open is an error and is kept: nothing regenerates it (that would orphan every backup).
- Resolve(ctx, d, c): IPv4 lookup of the endpoint's host, deduplicated and sorted, with the
  endpoint's port (443 by default); the whole answer goes through CheckAddrs, then the 16
  lowest are kept. An empty answer is an error.
- CheckAddrs(c, addrs) refuses the whole set for: not IPv4 with a port; loopback; link-local
  (169.254.169.254 included); multicast; unspecified; 0.0.0.0/8; 240.0.0.0/4 (broadcast
  included); the node's project block, platform, ingress and backup subnets and Docker pool
  (from c); the subnet of any bridge (an interface with /sys/class/net/<if>/bridge), read
  from the kernel at each call. Subnets of other interfaces are accepted. An interface list
  that cannot be read refuses. An empty set passes.
- BuildEscrow(k, d, cp, worker, version, now) → all, kek, rest: JSON, 2-space indent,
  created_at RFC 3339 UTC; of d only the endpoint, region, path style, CA (null when empty)
  and the control-plane bucket, prefix and read credential; read_only is false when that
  read credential equals the write credential. kek part: version, part, kek. rest part:
  everything but kek, kek_id included. What it returns always parses.
- ParseEscrow(all) or (kek, rest) in either order: exact member set by path (unknown,
  duplicate, case-folded, missing and null members refused; only ca_pem may be null), depth
  at most 4, at most 1 MiB a part, version 1 (a newer one is named as such), kek 32 bytes of
  strict base64 matching kek_id, stanza "cp-"+incarnation (a canonical decimal string up to
  2^64-1). Errors carry a byte offset or a member path, never a value. Escrow and
  EscrowControlPlane print and marshal redacted; Escrow.Offsite.Read is a Credential.
- KEKID(k): first 16 hex digits of SHA-256("supapace-kek-id\x00" || key).
  EscrowRestHash(rest): hex SHA-256 of a valid rest part re-marshalled without created_at,
  so every print of one state hashes alike.
- supapaced offsite set|show, root only. set reads four keys files (access key, newline,
  secret key; at most 4 KiB; no blank or control bytes), runs the object-store client's
  offline checks for each bucket and credential, then Save; it makes no request. show prints
  state, location and presence flags, never a key; exit 0 when undeclared, which needs no
  key. Further sub-commands register in offsiteCommands from their own init().
- init writes cp-stanza.sealed once, after the key escrow is acknowledged; a rerun with the
  file present does not load the key and reports nothing to change.

### 2026-11-19 — store: persisted job queue
- `internal/store/job.go`: table `backup_job`; two lanes, `push` (kinds push, replicate) and
  `backup` (every other kind); at most one running job per subject (unique index
  `backup_job_slot`, the per-project slot).
- `SubmitJob(ctx, NewJob)`: queues a job no operation owns; a non-zero `OpID` is refused.
- `SubmitJobAndPark(ctx, opID, NewJob)`: one transaction: inserts the job for opID and moves the
  operation running -> waiting_job with attempts - 1. Not running: `ErrConflict`; unknown
  operation or a subject without a `backup_state` row: `ErrNotFound`.
- Both refuse a job whose lane is not its kind's lane.
- `NextJob(ctx, lane)`: one update statement makes the next job running (runs + 1, started_at).
  Each subject offers only its lowest eligible queued job. Order: subject `cp` first, then the
  subject whose last job started longest ago, then the lowest id. A subject with a running job
  is skipped; a project whose `slot_op` is set admits only that operation's jobs.
  `ok=false` means nothing was picked: an empty lane OR a clash with the other lane's pick of
  the same subject at the same moment. Ask again on the next turn; never retry in a loop.
- `FinishJob(ctx, id, state, code, message, result)`: running -> done or failed only, else
  `ErrConflict` (unknown id: `ErrNotFound`); a failure without a code is `ErrConflict` and
  writes nothing. If the job's operation is waiting_job it becomes pending, due now; a failed
  job counts one attempt and sets last_error "<code>: <message>", except for the codes
  `interrupted` and `cancelled`, which count nothing. An operation in any other state is left
  untouched. A result that is not valid JSON ends the job failed with code `crashed` (counted,
  slot freed) and the call returns an error naming the job.
- `LatestJob`, `CountJobs`, `CountInterruptedJobs`: an operation's jobs of one step with an id
  above the operation's job floor only; the last counts those that ended `interrupted`.
- `InterruptJobs`: every running job -> failed/interrupted, its operation resumed, not counted.
  Call it only after every job container is gone.
- `CancelJobs(op)`, `CancelSubjectJobs(subject)`: queued -> failed/cancelled; running jobs are
  returned untouched for the caller to kill and record with FinishJob. No operation is changed:
  cancel an operation's jobs only after it has left waiting_job.
- `LastJob(subject, kind)`: the newest by id, any state; none after pruning is normal.
- `PruneJobs(olderThan, limit)`: deletes up to limit done/failed jobs finished before olderThan,
  referenced by no backup set, whose operation is not open. Repeat while it returns limit.
- Limits: the store bounds no text size (the caller sanitises); queued jobs per subject are
  bounded by the scheduler, not here; a pick reads every job row of the lane's queued subjects,
  so its cost grows with the retained history (no index on subject).

### 2026-11-19 — store: backup state, timelines and the record of uploaded objects

- backup_state: EnsureBackupState(subject) inserts the row once. A project's incarnation is
  "1"; the control plane's ("cp") is its database system identifier as an unsigned decimal,
  read when the row is inserted and never changed. GetBackupState; MarkStanza
  (stanza_created, plus timeline 1 recorded unless "cp"); SetSeeded; SetOffsitePurge;
  PauseReplication; MarkForcedFull(day) - false when that UTC day's forced full was taken.
  An unknown subject is ErrNotFound (match with errors.Is).
- RecordPush: last_push_ok = At only when Complete; spool figures replaced; the newest
  segment kept when none is reported (a malformed one is refused by the database); the quota
  report stored with quota_at = At when not nil. Each gap (cause "quarantine" only; any
  other cause is refused) is stored cleaned and cut to 256 bytes, with a notice of that
  code. Notice(subject, code, detail) upserts: count + 1, last_at, detail (cleaned, 256
  bytes). ListGaps returns the newest 64, newest first.
- RecordUploads: one transaction under the subject's row lock. Hashes are 32 raw bytes,
  not hex. Refused whole, nothing written: more than 2,048 rows or set labels, more than 4
  info versions, a key outside 1-1,024 bytes or with a control byte, a version id with a
  control byte, a size outside 0..SetFileMax, a hash that is not 32 bytes, a malformed set
  label. First hash wins: a recorded row that has a hash never changes and raises nothing.
  A row without one (rebuilt from a listing) takes hash, inode and ctime only from a
  report under the same version id - a missing id never matches - and otherwise is left
  as it is and raises notice offsite-differs (detail: the key, cut to 256 bytes). A key
  repeated in one call: the first is kept. Info versions: one row per version id. Each
  label in SetsComplete becomes replicated and gets listed_at = At (once) when the call
  carries info versions or a backup.info / backup.info.copy version exists at or after
  the set's stop. Day counters (UTC day of At, never moved back) add every reported row
  and its bytes. last_repl_ok = At when Complete. Returns whether a non-zero budget is now
  exceeded.
- MergeListing(page, epoch): one transaction per page. ErrConflict once rebuild_epoch >=
  epoch. A row with a hash keeps everything but seen_epoch; a row without takes the
  listing's size, version id and time - the last listed for its key, i.e. its oldest
  version - so pages must be merged once, in listing order, from the stored markers. A
  listed .history of a timeline 1..2^31-1 that has no row is inserted abandoned (never
  for "cp"). The last page raises record-not-in-store with the count of rows no page
  listed, clears the markers, sets rebuild_pages to 0 and rebuild_epoch to epoch.
- Lookups by name (HasArchiveObject, SegmentReplicated, NewestRecordedSegment) match any
  archive id under archive/<stanza>/ and check each candidate with walname.RepoPath.
  SegmentReplicated also needs last_repl_ok at or after that row's uploaded_at.
  ObjectRows streams the record in byte order of the key.
- Only RecordUploads and MergeListing insert object rows, and only MarkStanza,
  BeginRecoveryAttempt and MergeListing insert timeline rows - each by one statement with
  a column list. A source test pins this.
- Timelines returns the admitted set: every row, never nil; an empty list admits none.
  "cp" has none. For a restore: BeginRecoveryAttempt(ref, stanza, op, held) before each
  recovery start returns the pending timeline, or ErrTimelineConflict with nothing
  written; it refuses "cp". ConfirmTimeline(ref, op, tli) makes that pending timeline
  recorded and sets params.t8_done in the same transaction. Anything else, including a
  second call, is ErrConflict, so re-read the operation and skip the call once t8_done is
  set.
- LagCounts(push, repl): subjects - "cp" and every active or restarting project - whose
  last complete push / replication is older than the threshold. A subject that has never
  completed one is not counted. RepoQuotaTotals: sum and maximum of disk_quota_mb over
  projects that are neither purged nor aborted.

### 2026-11-19 — nft: egress for replication jobs, the saved address set, one ruleset lock

The ruleset (`internal/nft/ruleset.tmpl`) gains set `offsite4` (`ipv4_addr . inet_service`; the
elements line is omitted when empty) and four rules. Label order is
`I1 I2 F1 F5 F7 F2 F3 F6 F4 B1 B2 B3 B4 B8 B6 B10 B9`:
- F5: a new TCP connection from the backup bridge (spb0) to an element of `offsite4` is accepted.
- F7: established/related packets from spb0 are accepted. This carries the rest of a connection F5
  accepted, also after its address left the set. Without F7 only the handshake passes.
- F6: replies routed into spb0 (established/related) are accepted.
- B10: frames between spb0 members are dropped (B9 and the policy would drop them anyway; B10 is
  the rule a test can address).
Everything else from spb0 (UDP, DNS, other ports and addresses, the host, IPv6) falls to F2/I2.

Rendering:
- `RenderWith(c, set)`: IPv4 only, port 1..65535, at most 256 elements; sorted, no duplicates,
  so one set always renders the same bytes. `Render(c)` is `RenderWith(c, nil)`.
- No rule limits where an element points. Callers pass only `offsite.Resolve`/`CheckAddrs` output.

The saved set, `Paths.OffsiteAddrs()` (`/etc/supapace/offsite.addrs`):
- One canonical `ip:port` per line (`netip.AddrPort.String()`), a final newline, empty or absent
  meaning none.
- A regular file, 0600, owned by the daemon's uid, at most 64 KiB, opened without following
  links. Anything else is refused.
- `InstallSet` is its only writer. It holds the set the loaded tables hold.

One lock for every writer and check, in every process (`Paths.NftLock()`, a regular 0600 file
created on first use, never through a link):
- `Load`, `InstallSet` and `EnsureRules` take an exclusive flock; `Check`, `SavedSet` and
  `RenderSaved` a shared one.
- It is tried without blocking every 10 ms until the caller's context ends. Not obtained: `Check`
  answers `ErrUnverified`; `Load`, `InstallSet` and `EnsureRules` return an error matching the
  context's (`errors.Is(err, context.DeadlineExceeded)`).
- `SavedSet` and `RenderSaved` take no context and wait at most 30 s, then return an error
  matching `context.DeadlineExceeded`.
- Never call an exported locking function while holding the lock in the same process: flock
  conflicts between descriptors of one process, so it waits until the deadline.

API:
- `SavedSet(p)`: the saved set; no file means none.
- `RenderSaved(c, p)`: `RenderWith(c, SavedSet(p))` under one hold of the lock.
- `InstallSet(ctx, p, c, set)`, under the lock, in this order: render; write the ruleset file if
  it differs; load; only then write the addresses file if it differs (or its mode/owner is
  wrong); then the checksum.
  - A failed load puts the previous ruleset file back, with no reload.
  - A failure after the load puts both files back and loads the previous ruleset again, on its
    own 1-minute context detached from the caller's.
  - A failed restore of the addresses file ends the put-back: files and tables stay at the new
    set under the old checksum, so `Check` reports drift and `EnsureRules` converges.
  - Load failures match `ErrUnverified` (nft could not apply the file); this is not a lock error.
- `EnsureRules(ctx, p, c, load)`: renders from the saved set and writes the ruleset file when its
  content, mode (0600) or owner differs; reports whether it wrote. With `load` it loads when the
  file changed or `Check` fails, then checks again; a check that still fails is its error. It is
  the only way the ruleset file is written outside a set change. `init` calls it without `load`.
- `Load` and `Check` are unchanged apart from the lock. `Check` now creates the lock file.

Known limits:
- The daemon's start still renders with `RenderSaved`, then writes and loads outside the lock. A
  start racing another process's `InstallSet` can load the older set (Check passes) until the next
  install.
- The drift reload loads the file as it is.
- init's removal of leftover temporary files runs outside the lock; a concurrent install then
  fails cleanly.
- A flow to an address removed from the set lives until it closes; new connections fail.

### 2026-11-19 — gateway: sign-in host, studio-domain redirect, transport security

Host classes under the studio domain S, after the TLS server-name check (421) on each:
- S itself answers one thing, with no table and no path rule: GET or HEAD of exactly "/" (any
  query) is 302 to https://sign-in.S/ with no-store; every other path or method is 404. Nothing
  of the request reaches the answer; no cookie is read or set.
- sign-in.S (dashcfg.SignInLabel, a label no ref can have) is the sign-in host: no table 503;
  rule 0; then every request goes to the sign-in seam with Ref "_", holding no slot.
- <ref>.S is a dashboard host, as before. Its /-/auth/ paths also go to the sign-in seam.

Rule 5 exception: a navigation without a valid session whose single Referer is exactly
https://<ref>.S/-/auth/session?at=<n> (S as configured, no port; n plain decimal seconds, no
sign or leading zero, not in the future, at most 60 s old by the gateway clock) is not
redirected: dashRequest.Unpresented is set and the request goes to the sign-in seam, after
rules 2-4 and before any slot. Anything else gets the 302 to /-/auth/login as before.

Every answer the gateway writes on S, sign-in.S and dashboard hosts carries
Strict-Transport-Security: max-age=31536000, never includeSubDomains (dashHeaders); project
API answers do not. A seam that writes its own answer must call dashHeaders to keep it.

### 2026-11-19 — internal/pooler: the connection pooler's admin client

- pooler.New(dial, apiSecret) *Client: each call opens one connection with dial (the caller's;
  in the daemon a dial into the pooler's network namespace, 127.0.0.1 and the admin port, made
  again for every call) and signs an HS256 token whose only claim is exp, 60 s ahead. The secret
  slice is kept, not copied: do not change it while the client is in use. An empty secret is
  refused before any dial.
- Health(ctx); PutTenant(ctx, ref, poolcfg.Tenant) — register or update, PUT
  /api/tenants/<ref> with Tenant.Body(); Terminate(ctx, ref) — GET .../terminate, nil when there
  is no tenant; Delete(ctx, ref) — Terminate, then DELETE, nil when there is no tenant, and no
  DELETE when the terminate failed (a delete alone leaves pools and sessions running);
  ClearBans(ctx, ref, addrs) — DELETE .../network_bans with {"ipv4_addresses":[...]}.
- ClearBans with no address reads the tenant's ban list and clears every entry that is an IPv4
  address in canonical form (the pinned pooler has no clear-all; its ban keys are the peer's
  IPv4 address or "undefined"). A list over the read bound (about 1,000 entries) is
  ErrTooLarge, which matches neither ErrRefused nor ErrUnavailable, and nothing is cleared: name
  the addresses. A non-IPv4 or zero address in addrs is refused before
  any dial. An absent tenant is ErrRefused (404) for ClearBans, unlike Terminate and Delete.
- ref must match ^[a-z0-9]{20}$; anything else is refused before any dial.
- Bounds per request, dial included: Health 5 s, PutTenant 30 s (registration logs in to the
  cluster), Terminate and each of Delete's two requests 75 s, each ClearBans request 30 s. The
  caller's context still applies; its end closes the connection on every path.
- Answers are hostile: at most 64 KiB is read, status line and headers included; only the status
  is used and every body but the ban list is discarded unparsed (tenant answers hold the
  manager's password in clear). 2xx is nil. 4xx is ErrRefused, the message being the status
  alone ("pooler: the call was refused: status 403"). Dial failure, deadline, 5xx, 1xx, 3xx, a
  malformed or cut answer are ErrUnavailable; no redirect is followed. Match with errors.Is; a
  dial error stays matchable under ErrUnavailable. No error carries a byte of an answer, the
  token or the secret.
- At the pinned pooler, terminate answers 200 for any ref and reports its own fan-out failures
  only in the body, which is not read: success means the call ran. Terminate and delete cut
  client sessions and stop pools but send the cluster no cancel: a statement already running on
  a pooled server connection runs to its end (and commits) before its backend goes. To end it,
  terminate the backend in the cluster (by role name: pooled backends log in as the role), or
  stop the cluster.
- The pooler's admin token is accepted by anything that verifies HS256 with the same secret:
  keep the admin secret distinct from every other secret, and leave the pooler's claim
  validators unset (a required role would refuse every call).
- pooler_reach_test.go (tag reach): one admin call per run against a running pooler through the
  namespace dial, driven by a lab script; secrets come from files named in the environment.

### 2026-11-19 — store: dashboard members, issuer, revocations; dashboard file writer; slice hold

- Schema version 3 (migration_3.sql): member, principal_revocation, dashboard_issuer,
  slice_hold, readonly_cleanup. Nothing existing changes. schemaVersion = 1 + len(migrations).
- store.AddMember: project active, restarting or restoring. ErrConflict for an existing member,
  the 257th member of a project (dashfile.MaxMembers, counted under the project row lock) and the
  16,385th member row of the node (dashfile.MaxMemberRows, counted under the node advisory lock
  Place takes; rows of deleted, purged and aborted projects are not counted).
- store.ChangeMember(ref, iss, sub, fromRole, toRole): toRole "" removes; no row is ErrNotFound;
  a stored role other than fromRole is ErrConflict. It is changeMemberTx in its own transaction;
  any other path that changes a role must call changeMemberTx.
- A change from read_only to anything else writes the clean-up record in the same transaction,
  only through oweReadOnlyCleanupTx(ctx, tx, ref): due = later of stored and now() + delay;
  due_fixed false, failures 0, next_try now(). Never insert into readonly_cleanup elsewhere.
- Converger functions: ReadOnlyCleanups(limit) lists records of active projects whose next_try
  has come, earliest first, with the database's now(). FixReadOnlyCleanupDue(ctx, ref,
  generation, seenDue) fixes due once to the later of due and generation (ms) + delay, only
  while due still equals seenDue (the due the caller read); otherwise it changes nothing and
  the next round fixes it. FailReadOnlyCleanup(ref, retry) backs off, doubling, at most an hour.
  DoneReadOnlyCleanup(ref, startedAt) deletes a fixed record due by startedAt; otherwise sets
  failures 0 and, on a fixed record only, next_try = due.
- store.Revoke: one transaction under a table lock; rows older than MaxSessionSeconds (28,800)
  are deleted first; a principal without a row when dashfile.MaxRevocations (4,096) remain is
  ErrConflict; the later of two times is kept. Callers pass now: a future time holds a place.
- store.SetDashboardIssuer: issuer 1-255 bytes of printable ASCII; client_id, authorize_url,
  end_session_url within the file's caps; session_seconds 300-28,800; at most 16 keys, each RSA
  with kid, n, e within caps and accepted by jwtx.DashboardKeyFromJWK. The stored jwks is read
  back in the same transaction and must decode to the same keys (refuses repeated members and
  members that differ only in case). Every RSA key stored becomes a sign-in key: pass only the
  keys jwtx.ParseDashboardJWKS kept. GetDashboardIssuer: ErrNotFound while unset.
- Every refusal is ErrConflict (match with errors.Is). Rule: the store refuses at insert every
  value or count the dashboard file refuses; one row that Marshal or the gateway refuses would
  stop every push, revocations included. A new column or cap must keep this.
- store.DashboardTable: one repeatable-read, read-only snapshot: issuer, revocations younger than
  MaxSessionSeconds by the database clock, live projects with their members in ref order.
- SetCleanupDelay and SetSliceHold are process-wide (package variables), zero until set; the
  daemon sets both once, before the saga runner, the clean-up converger and the admin API start.
- Slice hold: with the hold above zero, a purge writes slice_hold (node, index, now() + hold,
  later time kept) in the transaction that frees the index; Place skips held indices, drops
  passed rows, and with none free answers ErrNodeFull "no free slice; N held until <RFC 3339>".
  An abort is not held. With the hold at zero Place reads no hold row (as before).
- internal/dashpush: New(src, cfg, paths); Push renders one snapshot, compares it with the file
  on disk without its generation, and when they differ writes by rename (temp file in the same
  directory, mode 0444, file and directory synced) with generation max(disk, now ms) + 1.
  InForce compares and writes nothing. Generation 0 always means no file is in force: with no
  studio domain both return 0. New does not yet read a studio domain (node config has none);
  the change that adds one sets it in New. Keep one Pusher per process: its mutex orders the
  snapshots, and a second pusher can put an older one in place last or remove the other's
  temporary file. A push removes leftover ".dashboard.json-*" names in the directory (the
  name itself, never followed). The path is read with O_NOFOLLOW|O_NONBLOCK; anything that is
  not a regular file of at most MaxBytes that parses is replaced.

internal/dashfile — supersedes, in the entry above, "(MaxProjects 4096, MaxMembers 256,
MaxRevocations 65536, MaxKeys 16)" and "String lengths are not capped here: the reader bounds
the bytes it reads":
- Caps: MaxProjects 4096, MaxMembers 256, MaxRevocations 4096, MaxKeys 16, MaxMemberRows 16384
  (whole file). Strings, in bytes before encoding: node 255, issuer and subject 255, client_id
  255, authorize_url and end_session_url 2048, kid 255, n 1400, e 16, project name 64.
- MaxBytes = 80 MiB bounds Parse's input, Marshal's output and the gateway's read. The largest
  file the caps allow is 79,306,575 bytes (every byte escaped to six, 4,096 log-out rows included);
  TestCaps_WorstCaseFromTheConstantsFitsMaxBytes pins that figure: a cap raised fails it.
- TestDashTable_AtTheCaps_GatewayHeap (internal/gateway, run without -race) bounds the heap
  growth of one reload at the caps under 128 MiB (measured in a child process, GOGC=10); a
  reload allocates about 3.7 times the file size in short-lived garbage.

### 2026-11-19 — supapaced: the endpoint resolver; InstallSet replaces a non-regular path

Resolver (`cmd/supapaced/resolver.go`), started by the daemon's wiring:
- `newResolver(cfg, paths, kek)`; set `r.onChange` before `go r.run(ctx)`.
- `run(ctx)`: a round at once, then every 60 s, until ctx ends (it returns when the round in flight
  ends; SavedSet waits take no context, up to 30 s each).
- A round loads the off-site declaration. Undeclared means the empty set. Otherwise
  `offsite.Resolve`: IPv4 only, sorted, deduplicated, at most 16, and refused whole when any
  address fails `offsite.CheckAddrs`. Only that answer, or the empty set, is ever installed.
- A failed declaration load or a failed or refused resolve installs nothing: the last set stays.
- The set is installed with `nft.InstallSet` (on a context bounded at 50 s) when it differs from
  `nft.SavedSet`, or when the saved set cannot be read (that install rewrites a refused file).
- InstallSet errors: `nft.ErrUnverified` means a failed load (the package put the previous files
  back); a context error means the lock was not obtained. Both are logged and retried next round.
- The first round that reads the saved set checks it with `offsite.CheckAddrs` (an unreadable
  interface list refuses). On a refusal it installs the resolved answer, or the empty set when
  there is none. A refused set is never handed out, also while that install fails.
- `current()` returns (declaration, state, saved set, error). The declaration and
  `nft.SavedSet` are read at each call, never cached. A set that cannot be read (a refused file,
  the lock not obtained within 30 s) or a declaration that does not load is an error and no set:
  the caller keeps what it has. "Unknown" is never "empty".
- `onChange(set)` runs on the loop goroutine, after any install. It is called only with a set
  just read, whenever it differs from the one last handed out (a first set always differs). Keep
  it short; never call an nft locking function from it while holding the lock.
- An unreadable saved set is logged at most once a minute.

nft (`InstallSet`, change): the previous addresses file is read as `SavedSet` opens it
(`O_NOFOLLOW|O_NONBLOCK|O_NOCTTY`, at most 64 KiB):
- A link, FIFO, socket or device at the path is unlinked without being read or followed (a
  link's target is never touched), then the new file is written.
- A directory there is an error and is left as it is.
- A regular file over 64 KiB, like the kinds above, holds no set.
- A put-back after a later failure therefore leaves no addresses file (SavedSet: none). The
  ruleset file and the tables go back to the previous ruleset, so the tables may hold addresses
  no file names until the next install or start converges; the saved set never names an address
  the tables lack.

### 2026-11-19 — gateway: dashboard sign-in, log-out chain and project picker

The gateway answers the sign-in host (sign-in.S) and /-/auth/ on every dashboard host itself
(internal/gateway: dashauth.go, dashlogout.go, dashpages.go; init assigns dashAuth). Nothing
of it reaches Studio. It keeps no state, takes no slot, opens no connection and logs nothing.

Endpoints
- GET /-/auth/login?return=<path>[&retry=1] (both host kinds): makes an attempt, sets its
  cookie, 302 to the issuer's authorize_url with response_type=id_token,
  response_mode=form_post, scope=openid, client_id, nonce, state and
  redirect_uri=https://sign-in.S/-/auth/callback. A request showing 16 or more login cookies
  has every one cleared first. A parameter counts only when the query parses and holds it once.
- POST /-/auth/callback (sign-in host only): reads no cookie and verifies nothing; answers
  the relay page, which posts id_token and state unchanged to
  https://<target>/-/auth/session?at=<gateway clock>. The target is "_" (the sign-in host) or
  a ref of the table.
- POST /-/auth/session (both): checks in order — the state's form and that its target is this
  host (else the 400 page, the cookie not read); the attempt's cookie, exactly once and holding
  43 base64url characters; the token (jwtx.VerifyID with the table's keys, issuer and client
  id, nonce = SHA-256 of the cookie's value). Success: sets the session cookie and answers a
  200 page that navigates to the return path. No cookie, the cookie twice, or
  errors.Is(err, jwtx.ErrNonce): a binding failure — the retry page (200, to
  /-/auth/login?...&retry=1) for n 0, the final 401 page for n 1. Any other token error: the
  401 page at once. The cookie is cleared on every answer that read it.
- GET /-/auth/logout (both): with this host's session it clears it and redirects to the first
  of the principal's other projects (ref order, at most 16) with a signed ticket in t; without
  a session it clears the cookies it was shown and redirects to
  https://sign-in.S/-/auth/signed-out?ended=0, never an error. With t (dashboard hosts only):
  the ticket must verify, name this host first and only refs of the table; the hop clears its
  session cookie without needing one and passes on a ticket for the rest with the same iat,
  exp and more; the last hop redirects to the signed-out page, with ?more=1 when more is true.
- GET /-/auth/signed-out (sign-in host only): clears that host's session cookie and the login
  cookies shown, on every visit. more=1 and ended=0, each written exactly so and once, select a
  fixed sentence; nothing of the query is rendered.
- GET / (sign-in host): the picker — the session's principal's projects from the table, each a
  link to its origin, and a log-out link. Without a session: a navigation is 302 to
  /-/auth/login, anything else 401 login_required.
- A navigation without a session whose Referer is this host's own session address of the last
  minute (dashRequest.Unpresented; the picker tests it itself) gets a 401 page of its own
  words with a link to sign in again. Nothing follows it by itself.

Formats
- Attempt: id a = 8 random bytes (11 base64url characters), secret R = 32 random bytes (43).
  Cookie __Host-sp-login-<a>=<R>; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=None.
  nonce = unpadded base64url of SHA-256 over R's 43 characters.
- State: v1.<target>.<a>.<n>.<p>, at most 1,404 characters; target a ref or "_"; n 0 or 1; p
  the return path in strict unpadded base64url, not empty. Not signed and not secret.
- Session cookie: __Host-sp-session=<dashtok session>; Path=/; Max-Age=<session_seconds>;
  HttpOnly; Secure; SameSite=Strict. Clearing either cookie: same attributes, Max-Age=0.
- A login cookie is a name of __Host-sp-login- and exactly 11 base64url characters; no other
  name is counted, read or cleared.
- Return path (returnPath, applied at the login, in every state read and for the 401 link):
  begins with one "/", no "//", no backslash, no byte 0x00-0x20 or 0x7f, at most 1,024 bytes;
  the part before "?" or "#" passes readPath; its first segment, decoded once and lower-cased,
  is neither "-" nor "api". Anything else becomes "/". Query and fragment are kept.
- dashtok.Ticket gained More (payload {"iss","sub","refs","more","iat","exp"}); a ticket
  lives 60 s and is refused from its 60th second; the vector file holds two accepted tickets
  and the old five-member token as a refused case.
- jwtx.VerifyID needs azp only when aud is an array of more than one member; a present azp
  must be the client id.

Answers
- Pages are constant html/template pages: relay, session and retry (one template), refusal,
  signed-out, picker. The relay page and the navigating page have one constant script each;
  no other answer has a script. The only request-derived strings a page shows are the return
  path (an attribute and a refresh address), a project's name and the display name, all
  escaped.
- Every answer: the dashboard headers (dashHeaders), Cache-Control: no-store and
  Content-Security-Policy: default-src 'none'; script-src <that page's script hash, or
  'none'>; style-src <hash>; frame-ancestors 'none'; base-uri 'none'; form-action 'none' —
  on the relay page form-action is the one origin it posts to. Answers of the sign-in host add
  Origin-Agent-Cluster: ?1. A new page or script must go through signIn.page/headers.
- Refusals that are not pages (JSON code): 401 login_required, 403 cross_origin, 404
  not_found, 503 unavailable (no table, no issuer, an authorize_url that is not https with a
  host and without a fragment). Pages: 400 (state, fields, ticket, body), 401 (three
  wordings), 405 (any other method on the two posts, never a redirect).

Rules and bounds
- The two posts take application/x-www-form-urlencoded bodies of at most 16 KiB
  (dashcfg.Limits.SignInBodyBytes), id_token and state each exactly once; every other field
  is ignored, but error on the callback refuses. The query of a post is never parsed. The
  token is at most 8 KiB of its alphabet.
- The two posts are exempt from the same-origin rule and check no Origin. Every other request
  with a Sec-Fetch-Site that is neither same-origin nor none is 403, unless it is a GET
  navigation to a document. Other methods on the GET endpoints are 404.
- The handler reads the current table once per request and uses that snapshot throughout; a
  table replaced between two requests of an attempt is judged per request.
- The display name is cleaned before it is signed: invalid UTF-8, control characters, U+2028
  and U+2029 removed, cut to 128 bytes at a rune boundary.
- end_session_url is linked on the signed-out page only when it begins https://.

Tests
- internal/gateway/testdata/signin.json holds the cases that need no signature; the tests of
  sp-dashstub flow read the same file. Placeholders: {A} {B} {D} {S} {c*N} {now+N} {now-N}.
- dashauth_fuzz_test.go: FuzzReturnPath and FuzzParseState.
- TestLogin_CookieStateAndRedirect replaces crypto/rand.Reader for one request: the tests of
  this package must stay serial.

Known limits
- No count and no log line for sign-in answers: why a sign-in was refused is not visible to
  an operator yet.
- A ticket is not single use and names no browser: inside its minute it ends the sessions of
  its refs in any browser that follows it. A project that leaves the table inside that minute
  ends the chain at the next hop; the hosts not yet visited keep their sessions.
- An ID token is not single use either: what binds it is the attempt's cookie, cleared when
  read.
- The answers the host switch makes before the handler on the sign-in host (421, 503 without
  a table, the path rule's 400) carry the dashboard policy and no Origin-Agent-Cluster.
- A request showing very many login cookies gets one clearing line for each (bounded by the
  header limit of 32 KiB: about 1,200 names).
- The sp-dashstub flow model has no ended=0, no more and lists both script hashes on every
  answer; those are tested on the gateway only.

### 2026-11-19 — Harness: repository filesystem, object-store stand-in, worker image, hold

What it provides
- `/var/lib/supapace/repo` in every test node: a loop XFS (8G sparse, `state/repo.img`) mounted
  `loop,usrquota,nosuid,nodev,noexec` in bare and full mode, unmounted on stop.
- `deploy/worker/Dockerfile`: pgBackRest 2.58.0 built from source on Alpine. The base comes by
  digest (`worker_base`), the source archive by SHA-256 (`worker_source`) and is checked before it
  is unpacked. Build and runtime packages are pinned. The final stage holds `/usr/bin/pgbackrest`
  and its libraries only, names uid/gid 70 `postgres`, and has no `pgbackrest.conf`, no server
  binaries and no set-uid file. `make images` builds it, archives it as `supapace-worker.tar`
  named `supapace-worker:local` (with `PULL_ONLY=1` it stays in the local Docker), and keeps the
  source archive in `$(IMAGE_CACHE)/src/` once its checksum matches.
- `images.lock` entries `s3_standin`, `worker_base`, `worker_source`. `cache-images.sh` skips them
  (none is loaded into a node).
- `cache-images.sh --save IMAGE NAME ARCHIVE`: archives a locally built image under NAME, whatever
  its own tag. Used for the gateway and the worker, so `GATEWAY_IMAGE=`/`WORKER_IMAGE=` overrides
  still load as `…:local` in the node.
- The object-store stand-in (`test/harness/s3/setup.sh`, run by `node-up`/`node-bare` unless
  `SP_OFFSITE=0`):
  - `$(NODE)-s3` on two networks `$(NODE)-net`, `$(NODE)-net2`, created `--internal` with
    `com.docker.network.bridge.inhibit_ipv4=true`, so the workstation has no address on them;
  - the node joins both; `s3.sp.test` is set by `--add-host` at `docker run`;
  - TLS from a throw-away harness CA; data on tmpfs;
  - buckets `sp-projects` and `sp-cp`: created with the object-lock header, then versioning
    enabled, compliance lock 1 day, lifecycle (abort uploads after 1 day, noncurrent versions
    expire 1 day later);
  - identities: admin, projects-write/read (sp-projects only), cp-write/read (sp-cp only);
  - `/var/lib/sp/s3/`: `endpoint`, `addrs` (the stand-in's two addresses), `ca.pem` and
    `<role>.keys`; root, dir 0500, files 0400. The keys are random per setup;
  - a full node then declares it: `node-init.sh declare-offsite`, the same function as at boot.
    Region `us-east-1`, no prefixes, path style.
- The lab slot: `S3_SLOT` (default: the cksum of the node name mod 250, plus 1; override 0..255).
  The networks are 10.215.<slot>.0/25 and 10.215.<slot>.128/25, the stand-in at .10 and .138,
  the node at .5 and .133. `make lab NODE=…` prints them. Only the Makefile derives them;
  scripts take them from their command line or from the node's `addrs` file.
- The supervisor hold: while `/run/sp-hold` exists, node-init does not start `supapaced` (it logs
  `supapaced held` once). The daemon never reads the file. /run is fresh at every boot, and the
  suite reset removes it. To hold: create the file, then stop the daemon.
- Makefile:
  - `standin-test`: `TestStandin_*` with `SUPAPACE_STANDIN_TEST=1`; it needs the stand-in image
    pulled by `make images`;
  - `harness-test`: `test/harness/harness-test.sh` against `$(NODE)`;
  - `lab`: prints the lab slot and addresses;
  - `reach` passes `SUPAPACE_STANDIN=1` when `$(NODE)-s3` exists;
  - `node-down` removes the stand-in and exactly its two networks too.
- `install-node.sh` refuses before writing anything unless `/var/lib/supapace/repo` is the top
  mount, XFS, user quota enforced, `nosuid,nodev,noexec`, not the projects filesystem (same
  mount source), and `BIN_DIR/supapace-arch` exists. It installs `supapace-arch` and writes
  `fs.protected_hardlinks = 1` to `/etc/sysctl.d/90-supapace.conf`.

Running a node on a shared Docker host
- With the stand-in (the default):
    make node-up NODE=sp-<id> [NODE_IMAGE=… GATEWAY_IMAGE=… WORKER_IMAGE=… IMAGE_CACHE=…]
  Each node's lab slot follows its name. If two names collide, setup.sh fails with
  "the lab slot S3_SLOT=<n> is in use"; run `make node-down NODE=sp-<id>`, then repeat with
  `S3_SLOT=<another>` on every make line for that node. `make reach` then fails, rather than
  skips, a test that needs the stand-in.
- Without the stand-in: add `SP_OFFSITE=0` to `node-up`/`node-bare`. No lab networks are made;
  tests that need the stand-in skip, and `make reach` sets no `SUPAPACE_STANDIN`.
- Always end with `make node-down NODE=sp-<id>`: it removes the node, its volumes, the
  stand-in and the node's two lab networks, nothing else.

Rules and limits
- The stand-in is never archived into the image cache and never loaded into a node; harness-test
  checks both. Bump its digest in `images.lock` and in every `seaweedfs@sha256:` test pin together
  (`standin-digest`).
- The stand-in also serves non-TLS ports on its lab addresses. Only the node's root namespace
  reaches them; jobs reach the declared address and port only (the node ruleset). Assert object
  lock and identity scope through the endpoint only.
- Pinned Alpine versions fail the worker build with apk's "unable to select" once Alpine moves a
  package. Bump the pin; do not unpin.
- A bare node loads no ruleset: there, any inner container reaches the stand-in.
- Keep new test addresses out of 10.215.1.0-10.215.200.255 (the lab slots in common use).

### 2026-11-19 — admin API and CLI: backup state and restore requests

- Routes: GET /v1/projects/{ref}/backups (a read: served in every project state and while
  containment is failed; not_found, bad_ref) and POST /v1/projects/{ref}/restore (a mutation:
  containment_failed 503 first) -> 202 {"ref","operation_id"}.
- Request bodies, every route that takes one (create, restart, restore): one JSON object, no
  unknown member, no member repeated at any depth, every top-level member name in lower case,
  nothing after it; else 400 bad_request ("request body: member \"X\" is repeated or not in lower
  case"). Names inside restart's "set" (setting names) keep their case. Clients of later routes
  must comply. check, delete, purge, abort and op retry refuse any body.
- Restore body {"to", "timeline", "from"}: to is required - "latest", an RFC 3339 time with its
  offset, or a WAL position X/Y or lsn:X/Y (1-8 hex digits each); at most 64 bytes. timeline
  1..2147483647 and from "local" | "offsite" are optional. All is checked before the store is
  touched. Ops.Submit(ctx, "restore", ref, params) always gets the three members: timeline 0
  and from "" when not given (an explicit "from":"" is refused); a position as lsn:X/Y, a time
  as given (parse it with time.RFC3339; render the instant, never the text).
- Errors added: out_of_window (409) when Submit returns a *store.WindowError (match with
  errors.As); the body also has "window":{"from","to"}, null for a bound that is not known, and
  the message ends "; see 'supapace project backups REF'". Other Submit conflicts pass through
  with their reason.
- Backups document, read from the store only (nothing asks the host, a project or a job): ref,
  stanza (<ref>-<incarnation>), incarnation, layout, sets, window {from: the oldest set's stop,
  to: the last complete push}, push (as the project's last push job reported it), quota (the
  quota report of the last push, MB; null before one), replication (declared, last_ok, lags,
  paused_until, rebuilding, bytes/objects today - 0 when the stored day is not today UTC -
  budgets from bklimit.Budgets, objects recorded), info_versions, timelines, gaps, notices,
  restores. Lists are [] never null; at most 64 sets, 16 info versions, 64 gaps, 32 notices and
  16 restores (from the ref's newest 200 operations), newest first. Every stored text is cleaned
  (pgsock.Sanitize) and cut. Layout 1, or layout 2 before its backup-state row: stanza,
  incarnation, push, quota and replication null, lists empty (layout 2 still lists restores).
- Operations carry "result": the stored result, every string and member name cleaned, numbers
  kept exactly; null when there is none.
- DefaultLayout (var, 1): the layout a create gets and a restart raises a project to; a restart
  never lowers it, and a raise cannot be undone. Layout 1 is stored as 0 (the member omitted).
  "layout": 1 at create is accepted only on a development node (the dev-mode marker, a regular
  file beside node.json); any other value is bad_request. Only tests and the literal write it.
- Create and restart accept the top-level members upload_mb_per_day and
  upload_objects_per_day, each 0 (the default) to 16777216; a restart keeps them unless given.
- A create is refused (409 conflict "off-site store partly declared; run 'supapaced offsite
  set' on this node to give the projects' bucket its credentials") while the off-site
  declaration is partial. The state comes from an optional capability of Ops,
  interface{ Offsite() string }, asserted at use; absent, or an answer other than undeclared,
  partial or declared, counts as undeclared. The Ops interface itself is unchanged.
- restoring is a listed project state (project list --state restoring).
- CLI, new commands and flags:
    project backups REF
    project restore REF --to TARGET [--timeline N] [--from local|offsite] [--no-wait]
    project create ... [--upload-per-day SIZE] [--upload-objects-per-day N] [--layout N]
    project restart REF --set upload_per_day=SIZE --set upload_objects_per_day=N
  SIZE is whole MiB with an optional m, g or t suffix (case-insensitive; 0 = the default),
  sent as upload_mb_per_day; anything else exits 2 with "want whole MiB: a number with an
  optional m, g or t suffix (512m, 16g; 0 for the default)". --layout 1 is for tests on a
  development node. The restore help states that changes after the target leave the project,
  and the way back: project restore REF --to latest --timeline N, N being previous_timeline
  in the operation's result.
- A restore waits like every mutation (Ctrl-C: exit 130, the operation continues). superseded
  is a final state: exit 1 with "supapace: a later operation of the project replaced it, and
  it is not retried; see 'supapace op list REF'". A failed restore prints "supapace: retry it
  with 'supapace op retry N'" and "supapace: or restore again with other options: 'supapace
  project restore REF --to TARGET'; a project left restoring (see 'supapace project show REF')
  can also be removed: 'supapace project delete REF'". A restore that fails before the project
  stops serving leaves it as it was.
- Known limits: restores older than the ref's newest 200 operations are not listed; timelines
  are not capped; an operation's result has no size bound of its own (the daemon writes it).

### 2026-11-19 — agent: layout-2 cluster, repository directories, quota use, purges
- Layout 2 (Spec.Layout == 2) cluster, first boot and networked start alike: mounts
  P/spool -> /opt/supapace/spool and P/rspool -> /opt/supapace/rspool (rw) right after the
  tools mount; command = postgres -D /etc/postgresql + pgconf.CommandLine(image) +
  pgconf.Pins(GUC), the pins last (the last -c wins, and the command line outranks every
  configuration file); override file from pgconf.OverridesPinned. Layouts 0 and 1 render argv,
  files and label byte for byte as before; testdata/layout1.golden pins them (it changes with
  the image fixture of internal/pgconf; regenerate with -update-golden only on purpose).
- Archive binary: supapace-arch beside the daemon's executable is copied to
  <render>/tools/supapace-arch (root 0555, temporary name + rename, only when the bytes differ)
  at every layout-2 ensure, before the adoption check, and by RenderCluster. It is not in the
  configuration label: a new binary keeps a running cluster adoptable. Missing source = error,
  the running cluster untouched.
- State phases: A-done, B, R (PhaseR, a recovery start). Only state B with a matching container
  is adopted; a container labelled supapace.phase=R is never adopted and is removed first; a
  normal start after state R records B. StopCluster removes pg-<ref> whatever its phase.
- CheckCluster/VerifyCluster: the verdict is the SCRAM login only; drift rows come from
  bootstrap.AssertPins with pgconf.PinnedNames(max(layout, 1)) — advisory, the cluster's word.
  The archiver statistics are no longer read.
- EnsureDir: layout 2 -> nodefs.CreateProjectDirL2. EnsureSpoolDirs: a task at the project's
  uid (mkdir -p -m 0700 of spool, rspool, rspool/req, rspool/out; project dir mounted at /p);
  root creates nothing in the project tree; an existing directory of any owner is accepted, so
  it must run before any layout-2 start of a directory made at layout 1.
- SetQuota: disk quota, and at layout 2 the repository quota (nodefs.SetQuotaAt(RepoRoot, uid,
  RepoQuotaMB)); layout 2 with RepoQuotaMB <= 0 is refused before anything is set.
  EnsureRepoDir: nodefs.EnsureRepoDir with the spec's ref, ids and RepoQuotaMB.
- DiskUsage: layout 2 = the larger of the uid's use on the projects and the repository
  filesystem (via QuotaUse); otherwise as built. QuotaUse(ctx, uid): both quota reports, each
  tool bounded by ctx (errors.Is(err, ctx.Err())). RepoSpace(ctx): statfs of the repository
  root, size and space available to users, MiB.
- HostState: ProjectDir (a real directory, not a link), StateFile, ClusterRunning, QuotaFull
  (disk quota used within 4 KiB of a non-zero hard limit). Reads both quota reports, so it
  fails on a node without a repository filesystem.
- GrantBackupRole: state B required; one SCRAM superuser session to the recorded postmaster:
  bootstrap.GrantBackup (its error is the call's), then bootstrap.ResetStatementStats, best
  effort (WARN on error, INFO when absent). WipeData: the first boot's wipe, exported.
  RenderCluster: renders the platform files without starting anything.
- PurgeRepo: refuses while a job container of the ref (any state) or pg-<ref>/postgrest-<ref>
  exists, or the container listing fails. An absent <repo>/<ref> launches nothing: at layout
  0 or 1 it is done; at layout 2 the repository quota is still cleared through nodefs, which
  fails on an absent or untrusted repository root (an unmounted repository is not purged).
  Otherwise clears the disk and repository quotas first, empties repo/ by task
  task-<ref>-purge-repo at u:g and fetch/ by task-<ref>-purge-fetch at 65530:g (each mounts
  <repo>/<ref> at /r, rmtree --keep-root), then nodefs.RemoveEmptyRepoDirs. A non-directory
  where a repository directory belongs is an error.
- RemoveFetch: fetch/ only — the 65530:g task, then nodefs.RemoveEmptyFetchDir; repo/ and the
  subject stay; absent = done. No job refusal: callers keep it from overlapping a fetch job.
- Spec: Secrets is json:"-"; Format prints String(). Known limit: %p of a Spec value, or a Spec
  in an unexported field of a printed struct, prints raw (fmt bypasses every method there).
- Tests: the fake Docker looks an unmodelled verb or --format up in fakeVerbs (filled by a test
  file's init) before failing.

### 2026-11-19 — Studio image build pipeline (studio/)
The dashboard image is Supabase Studio (Apache-2.0) at the commit in `studio/PIN`, less the paths of
`studio/delete.txt`, plus the patch series `studio/patches/NNNN-<topic>-<slug>.patch`.

Sub-commands of `studio/build.sh`:
- `image [--variant NAME] [--cpus N] [--memory SIZE]`: the whole pipeline to
  `supapace-studio:local`, `$IMAGE_CACHE/supapace-studio.tar` and
  `supapace-studio.build-record.json` beside it (also in the image at
  `/opt/supapace/build-record.json`). `--variant NAME` adds `studio/test-patches/NNNN-NAME.patch`
  and writes only `supapace-studio:NAME`, `supapace-studio-NAME.*` and `work-NAME/`; a missing
  patch is an error. `IMAGE_CACHE` defaults to `~/.cache/supapace/images`.
- `test`: vitest files the series adds, in the build container.
- `prove [NAME]`: `bash studio/prove/X.sh supapace-studio:local` from the repository root, each
  proof or the one named; results go into the archived record's `proofs`.
- `paths`: `node studio/prove/paths.mjs SRV` with `paths.in` on stdin and `paths.json` on stdout;
  SRV is the last product build's `.output`.
- `export DIR`: a private clone's commits after the pin into `studio/patches/`.

Running a build on a shared machine:
- Host needs bash, git, docker, go and flock. The bundler only runs in containers of the pinned Node
  base, `--memory 12g --cpus 4` by default; only the dependency install has a network.
- One build at a time per host: `flock` on `/tmp/supapace-studio-build.lock` (released when the
  process ends, also on a kill). A second build refuses at once; wait and retry. A lock file you
  cannot open (another user's) also refuses.
- Memory need: `MemAvailable` of 10 GiB for `image`, `prove` and `paths`, 4 GiB for `test`, checked
  at start. Measured at 4 CPUs: peak about 8 GiB (cgroup peak up to 9.6 GiB with page cache), cold
  about 12 minutes, warm 3 to 5.
- What it leaves: under `$IMAGE_CACHE/studio`, the upstream clone (~0.6 GB), the dependency archive
  `deps-<hash>.tar` (~2.1 GB; keyed by pin, Node base, lockfile and the series' manifest changes),
  `work/` (~1.2 GB, the last product build), `work-NAME/` and `work-test/`; the image, its
  archive and record; BuildKit cache. Its containers and images carry `supapace.build=studio`;
  it removes its containers on exit. A killed build.sh can leave a running container with that
  label: remove it before the next build. Never prune others' objects; `supapace.test=1`
  clean-ups do not apply.
- Outputs are replaced together. A hard kill while they are being replaced can leave the tag on the
  new image and the archive and record on the previous one; the next `image` replaces all three.

Gates, interface for later patches:
- `bash studio/gates/NN-name.sh DIR`, run in name order on one input directory; each gate's header
  names its files, and no listed input may be empty. A failing gate names what differs.
- Seeds: `studio/gates/seeds/<gate>.<slug>.sh DIR` change a copy of DIR, and the gate must then fail
  for that reason alone. A copy for `20-apply` needs a clean work tree of its own at
  `DIR/base-commit` as `DIR/repo`. `*.patch` seeds need a build and are skipped by a selftest.
  `seeds/gen.sh CLONE OUT` writes seeds that need an upstream value into the build's temporary
  directory, never under `studio/`.
- A package that adds a way of failing adds its seed in the same commit.

Gates of this package:
- `10-delete`: a delete-list path missing at the pin.
- `20-apply`: a patch that does not apply or is misnamed; a work tree not clean or not at the base.
- `30-dotenv`: a `.env*` file in the build tree or the image; image ENV names other than PATH,
  NODE_VERSION, YARN_VERSION.
- `40-compat`: upstream's `next/*` import check fired or is no longer registered.
- `55-record`: the record's `bypass`, `mcp_chunk_importers`, `pages_with_project_data` or `listener`
  differs from `studio/record.expect.json`, or a listener variable is not in
  `sp-dashstub limits --names`.
- `80-licence`: the image lacks LICENSE, NOTICE.supapace or THIRD-PARTY-NOTICES; a server-bundle
  package has no notice; a modified file lacks its change notice (in its first three lines); or
  NOTICE.supapace does not list a changed file.

Files the gates read:
- `apps/studio/.supapace/resolved-config.json` (written by the build): `define`, `environments` (the
  define map per environment), `env` (the `import.meta.env` map) and `plugins` (names). Values are
  the replacement text, JSON-encoded.
- The build record: one member per line; 55 compares lines. `gates`, `proofs` and
  `total_seconds` are filled into the archived record only. `output_sha256` hashes `.output`
  without `nitro.json`, so two builds at one pin can be compared. Re-record
  `record.expect.json` only for an intended change.

The image:
- Node base plus `.output`, with no source maps and no `.env*`.
- Entrypoint `node apps/studio/.output/server/index.mjs`, with no shell.
- Runs as a non-root uid with a read-only root and a tmpfs `/tmp`.
- Label `supapace.studio.env`, a JSON object: `PORT` and one `ENABLED_FEATURES_<KEY>: "false"` per
  line of `studio/features-off.txt` (KEY upper-cased, other characters `_`, as upstream derives it).
- The MCP library sits in a chunk that only the MCP route loads, when it runs (patch 0003 is the one
  upstream source edit of the build topic).

The listener reads PORT, HOST, NITRO_PORT, NITRO_HOST, NITRO_SSL_CERT and NITRO_SSL_KEY;
`dashcfg.StudioEnv` refuses the TLS pair from the label.

### 2026-11-19 — Gateway: per-project rate limit, audience check, the stopped state

Route file (`internal/routes`), new members, all optional and omitted when empty, so a file
without them encodes byte for byte as before:
- `Project.Aud []string` (`aud`): at most 8, each 1-255 bytes of 0x20-0x7e. Empty or absent: no
  audience check.
- `Project.Rate *Rate` (`rate`), `type Rate struct{RPS, Burst int}` (`rps`, `burst`): RPS 1-100000,
  Burst from RPS to 10 x RPS. Absent: no bucket.
- `File.IdleStopS int` (`idle_stop_s`): >= 0; 0 means no idle project is reported. Nothing reads
  it yet.
- States `asleep` and `stopped` join `active` and `draining`; every state needs `rest`. Parse and
  Marshal refuse anything outside these bounds. The agent's writer (`checkRoute`) still accepts
  only `active` and `draining`.

Gateway request order: health, route table, host, TLS name, draining (503 project_restarting),
stopped (503 project_stopped), upgrade refusal, apikey, bearer with the audience check, rate
bucket (429 too_many_requests), route (404), declared body length (413), in-flight caps, proxy.
- Stopped: a fixed body {"code":"project_stopped","message":"the project is stopped"} and no
  Retry-After; it answers before any key is looked at. Every other 503 keeps Retry-After: 5.
- Audience: only for bearer tokens signed by an issuer-class key, and only when the entry has
  `aud`. The token's `aud` (a string, or a list whose non-string members are ignored) must hold
  one listed value, matched exactly; otherwise 401 invalid_token, "token is invalid". Tokens of
  the anon and service_role keys are never checked. Verification is unchanged and runs first.
- Rate bucket (`rate.go`, `rates` on `Gateway`, zero value ready): one per project ref, refilled
  at RPS a second, holding at most Burst; one token per request that passed the key check, so
  requests refused before it take none and an authenticated 404 or 413 takes one. The 429
  carries Retry-After: 1 (with RPS >= 1 a token is back within a second). Buckets live outside
  the route table: a reload neither refills nor resets them; new figures apply from the next
  request. A clock that steps back adds nothing. Full buckets are dropped when new ones are
  made, so memory follows the projects busy in the last Burst/RPS seconds.
  That sweep runs when the map has doubled since the last one, so no request pattern makes
  every request walk the map; the map holds at most twice the recently busy projects, plus one.
- Known limit: the bucket is per project, not per source. A holder of the project's public anon
  key can drain it for the project's other clients. Floods without a valid key are bounded only
  by the connection limits (per source, gateway-wide).
- Until the wake lands, an `asleep` entry must not be proxied (its REST service is stopped).

Upstream transport: `newTransport(idle time.Duration)`; `New` passes `upstreamIdle` (60 s), so
an idle upstream connection, which holds one of the project PostgREST's slots, is closed.

Caller rules: files added to the gateway for these features (`gatewayAdditions` in
rate_test.go) give the upstream transport no hook, wrap no request body, and start no goroutine
(`go`, `time.AfterFunc`); `TestGatewayAdditions_UseNoTransportHook` checks each listed file.

### 2026-11-19 — gateway: forwarding to Studio, the response filter, the access line

dashproxy.go assigns dashForward = forwardDash; it is reached only from serveDash, after rule 0,
rules 2-10 and the three slots.
- Methods: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS; any other is 405 method_not_allowed.
- Target: forwarded as sent (url.URL.Opaque), never re-encoded. Rule 0 refuses a raw "#" or a
  raw space anywhere in the target (an HTTP/2 path may hold a space).
- Host and X-Forwarded-Host are <ref>.<studio domain> as configured; a client's HTTP/2 host
  field is never written. X-Forwarded-Proto https; X-Forwarded-For the peer address.
- Removed: Authorization, apikey, x-connection-encrypted, Forwarded, X-Forwarded-*, X-Real-IP,
  X-Supapace-Assertion, the method-override and URL-rewrite headers, every __Host-sp-* cookie
  (any letter case), Accept-Encoding on an API path; hop-by-hop headers as ReverseProxy does.
- Added: X-Supapace-Assertion, signed per request from the verified session, the table's role
  and rule 9's purpose; 30 s lifetime. A signing failure is 503 unavailable.
- Transport of its own (newDashTransport): dial 5 s, header wait row 2, StudioConns conns,
  32 idle kept for 4 s (below Studio's 5 s keep-alive), 32 KiB response header, no compression.
- Deadlines: at entry read and write = now + row 2 + row 1; at Studio's header both = now +
  row 1. Go's own ReadTimeout does not run once an HTTP/1.1 request is read, but closes an
  HTTP/2 body at 60 s: the entry read deadline is what lets a slow upload through.
- Failures: no connection 502, no header within row 2 504, header over the bound 502, body over
  the cap 413 (told to the server from the handler; the cap's reader holds no writer), client
  gone: abort. An unsolicited 101 is 502; Upgrade never reaches Studio (rule 10).
- Response (dashfilter.go): drop Server, Clear-Site-Data, Set-Cookie2, Access-Control-*, and
  Set-Cookie with Domain or a __Host-sp- name; no-store on API paths and on any status but
  2xx/304; then dashHeaders last. Trailers filtered and may not reuse a set name. 1xx filtered,
  relayed on HTTP/1.1 only, never to an Expect client, counted (the ninth is 502).
- Access line: one per forwarded request and per refusal of rules 5-10 (the 302, the refusal
  path, the slot refusals, the forwarder's 405), via log.Print after the logger's prefix:
  {"t","ref","iss","sub","role","method","path","status","ms"}. Path without query, at most
  256 bytes; method at most 16 bytes; control characters removed; ms is 0 for a refusal.
  Never a query, cookie, token, header or body.

### 2026-11-19 — nft: the platform bridge's closed list

The bridge chain's rules for the platform bridge (spl0), in order:
- B4: ARP.
- B11: gateway -> port 3000 of the fixed PostgREST range (PlatformAddr(0)..PlatformAddr(n-1)).
- B12: gateway -> Studio's port 3000.
- B13: Studio -> port 8080 of the two postgres-meta instances.
- B14: postgres-meta -> the wire proxy's meta ports (MetaPortBase..MetaPortBase+slices-1).
- B8: drops every other new, invalid or untracked IPv4 connection, whatever its source.
- B6: accepts the rest (replies of accepted flows).
- B9: drops everything else (IPv6 and other non-IP frames included).
B11–B14 are TCP, `ct state new`, each naming a source, a destination and a port. Full label order:
`I1 I2 F1 F5 F7 F2 F3 F6 F4 B1 B2 B3 B4 B11 B12 B13 B14 B8 B6 B10 B9`.

Rendering:
- `Render`/`RenderWith` keep their signatures. The inputs now include `dashcfg.Static(c)`, which
  never fails, so the ruleset of a node without a studio domain renders as on any node. The rules
  for absent containers match nothing; the node check refuses anything at those addresses.
- A zero input renders nowhere: its define and every rule naming it are left out, and a set keeps
  its valid member (B12 needs Studio; B13 needs Studio and one postgres-meta; B14 needs the proxy,
  a port range and one postgres-meta; B11 needs both PostgREST ends, always valid for a validated
  node.json).
- A one-value range (a node of one slice) is rendered as the single address or port, since nft
  refuses `a-a`.
- Ports 3000 and 8080 are literals in the template; a test ties them to `dashcfg.StudioPort` and
  `dashcfg.PgMetaPort`. Ranges are rendered from `dashcfg.Static` without further checks; a test
  guards `Static`'s meta-port range (0-0 or 20000 <= lo <= hi <= 65535).

Caller rules and limits:
- `internal/nft` imports `internal/dashcfg`; dashcfg must never import nft.
- A new platform flow is a new row before B8, never a weakening of B8.
- The source-address rows rely on every platform member being capability-less (node check and
  start gate); the ruleset pins no address or MAC to a port.
- Bridged frames never reach the inet forward chain while bridge-nf is off; Load keeps it off and
  Check reports ErrBridgeNF.
- The saved off-site set, the lock, InstallSet and EnsureRules are unchanged.

### 2026-11-19 — the backup experiments' kit (test/harness/experiments: lib-backup.sh, bk/)
Test tooling that stands one or more layout-2 projects up inside a bare test node (no daemon),
with the platform's own code where it exists, and runs one experiment script there.
Nothing of it is built by `make build` or `make images`; bk is built into a scratch directory.

Run: make build && make images && make node-bare NODE=<node>   (SP_OFFSITE=0: no stand-in), then
  test/harness/experiments/bk/lab.sh <node> <script>
  test/harness/experiments/bk/lab.sh <node> test/harness/experiments/lib-backup-selftest.sh
The selftest prints "SELFTEST ok" (about 3 minutes): stanza, full backup, three pushes (one entry
of a timeline that is not admitted is quarantined), a copy to the stand-in and back, a time-target
restore, the re-key, the networked start with the new password, the old one refused, labels.
Exit status: 0 all lines pass, 1 a line failed, 3 a lab error, 4 a criterion not run (UNRUN: the
copy step without the stand-in); lab.sh: 2 usage or node not usable, 1 a refusal.

lab.sh (host, bash): checks CLUSTER_FLAGS and the container-side mounts of lib-backup.sh against
clusterRunArgs in internal/agent/cluster.go (flag names, literal values, mount targets and their
order; --user, --memory, --pids-limit, --network and --sysctl are not compared); builds bk; refuses
a node with a daemon, a missing node, or an existing /var/lib/sp-exp/bk; copies the kit in and
runs the script as root; on every exit path (also TERM, INT, HUP) stops the run by its recorded
pid and removes what is left: containers and networks named sp-test-bk-... with the label
supapace.test=1, the lab projects' trees and quotas, the kit directory. Nothing prunes.

lib-backup.sh (POSIX sh, in the node), REF = 20 characters, UID = the project's uid and gid:
- lab_up; project REF UID IDX; cluster REF A|B|R (first boot, networked, recovery start);
  mk REF UID IDX (all of it); stopc; sql / tsql REF SQL (SCRAM / trust session through bk);
  rekey REF GEN; wipe; restore_files REF [OPTS]; recover REF PINS-ARGS (leaves the promoted
  cluster running); serve_start / serve_stop.
- worker REF push|db|restore|serve CMD..., job REF ARGS..., pushall REF: job containers of the
  worker image at the project's ids, no network, every pgBackRest option by environment (an
  env file, root 0600, removed at teardown). Knobs: ADMIT, LLC, WARGS, WDETACH, REPOSRC,
  PROMOTE_WAIT, DISK_MB, REPO_MB.
- s3 ROLE ..., copy_out REF PREFIX [ROLE], copy_back REF PREFIX [ROLE]: sp-probe s3 with one
  role's keys; a copy at the replicator's uid with the project's group. Use a fresh PREFIX per
  run: the stand-in keeps what earlier runs wrote. copy_back fetches current objects only (no
  as-of mode; compose `s3 ROLE versions` and `get --version`).
- res WORD CRITERION FIGURE, check, control, finish NAME.

STAND-INS: the push, job, serve and copy programs are shell scripts mounted at /x, not the
platform's job programs. A result they print is not a result of the product. Re-run with the real
programs: push (spool filter, links, lock path), stanza-create/backup/check, restore and serve,
replicate and fetch (walk, allow-list, backup network, limits: the copy job here has the
node's network, 512m/256/128m). The environment names, mount targets and job flags are written by
hand and must be compared with the product's once it exists.

bk (Go, package main, imported by nothing): render (directories and quotas by nodefs, files by
pgconf, command line and PGOPTIONS), bootstrap, sql (SCRAM via pgsock, generation GEN), scram (the
re-key session in the agent's order), trust (pgx with an explicit parameter list: the platform's,
plus -set/-unset), pins (recovery start: extension pins, then the recovery pins, target last;
always with the three extension pins: not for the control plane). Passwords are lab values
(lab<gen>-<hex>) derived inside bk and never on a command line; SQL text is on one.
Limits: no control-plane set-up; no ruleset on a bare node; the restore prints unknown user and
group warnings (project ids are not in the worker's passwd); set -e does not apply inside a
function run by check.

### 2026-11-19 — bootstrap: pooler manager and helper, canary table, session statements

internal/bootstrap gains the pooler's manager role with its lookup helper, the backup canary's
table and four bounded session calls. Every statement is a package constant; the one built at
run time is still setVerifier's, through verifierStatement.

Provides
- Secrets.PoolerPassword: empty means nothing of the manager is sent or expected. Its salt is
  ScramSalts["supapace_pooler"] (pgsock.ScramSalt). It must differ from the three platform
  passwords. A shared password or a missing salt is refused by Run, Rekey and
  EnsurePoolerLogin before any statement.
- EnsurePoolerLogin(ctx, conn, s): a session as supabase_admin. Sends, in this order: create
  role supapace_pooler (SQLSTATE 42710, it exists, is success); the manager's password
  statement (login noinherit nosuperuser nocreatedb nocreaterole noreplication nobypassrls
  connection limit -1 valid until 'infinity' and the verifier: every attribute is set each
  time); schema supapace_pooler (owner supabase_admin, nothing for PUBLIC, USAGE for the
  manager); function supapace_pooler.get_auth(text), owner supabase_admin, EXECUTE for the
  manager alone; then two reads of what it made. It stops at the first statement the server
  refuses. Idempotent: the attributes, owners, body and grants it sets are set back.
- The read-back requires: the seven compared attributes; no membership that names the manager
  (as member, as granted role or as grantor); the schema's access list exactly
  {supabase_admin=UC/supabase_admin,supapace_pooler=U/supabase_admin}; the helper's owner,
  body, security definer, its one SET clause, and EXECUTE held by supabase_admin and the
  manager only. A difference is an error naming the first one. A membership, an extra entry of
  the schema or a grant of EXECUTE to another role is refused, never taken back: the call
  fails until an operator removes it as supabase_admin.
- supapace_pooler.get_auth(text) returns (username, password): the SCRAM verifier of one login
  role, for the pooler's lookup. Security definer, empty search_path, every type, relation and
  function in its body written with its schema, so nothing a calling session defines is used.
  No row for a superuser, a role without the login right, an expired role, a password that is
  not SCRAM-SHA-256, a pg_ role, or one of supabase_admin, supabase_auth_admin,
  supabase_storage_admin, supabase_realtime_admin, supabase_replication_admin,
  supabase_etl_admin, supabase_privileged_role, dashboard_user, pgbouncer, authenticator,
  supapace_backup, anon, authenticated, service_role. The manager's own row is returned: the
  pooler reads it when a project is registered. The list is reservedMembers plus
  authenticator and the three API roles, minus supabase_read_only_user; a test holds it there.
- Run: after the auth functions, the manager and helper when PoolerPassword is set, and the
  canary table always.
- Rekey: with PoolerPassword set, the manager's password statement follows the three. SQLSTATE
  42704 (no such role) on it is a skip: the re-key creates no role. This package built that
  skip: the entries whose role may be absent are a second list, sent in a loop after the three
  mandatory ones, and a later optional entry joins that list. On one of the three 42704 stays
  an error, and so does any other refusal of an optional entry. Nothing reports a skip.
- sqlPasswordReadOnly: the read-only login's password statement, in the one form of the three.
  This package owns the constant; a later package that sets that role's password uses it and
  declares no second one.
- EnsureCanary(ctx, conn): schema supapace (owner supabase_admin, set back each time, nothing
  for PUBLIC) and table supapace._backup_canary (id smallint primary key check (id = 1),
  written_at timestamptz not null) owned by supabase_admin. It reads what holds the table's
  name first: a table another role owns is dropped with everything that depends on it and
  made again; a relation of another kind is refused with an error and nothing is written.
  It requires the schema's access list to be exactly {supabase_admin=UC/supabase_admin}:
  another entry is refused with an error, never taken back.
  WriteCanary(ctx, conn) calls it, then upserts row 1 with the server's time. The row is that
  cluster's evidence about itself and gates nothing.
- RekeyLogin(ctx, conn, role, verifier) (RekeyResult, error): role is postgres or
  supabase_read_only_user; another role or a malformed verifier sends nothing. First the
  password statement (it also sets login, connection limit -1 and no expiry), then
  pg_terminate_backend for every backend the server lists under that role name, pooled
  connections and the role's background workers included. Never narrow that statement. For
  supabase_read_only_user it then removes the large objects that role owns: 10,000 a
  statement, at most 10 statements. A refused password statement or termination is the call's
  error. A failed removal is not: the call succeeds, is not repeated, and says so in the
  result. Repeating the call with the same verifier is safe.
- RekeyResult{Terminated, LargeObjects, LargeObjectsLeft, LargeObjectsError}: counts as the
  server answered them; LargeObjectsLeft when a batch was full at the end or the removal
  failed; LargeObjectsError is that failure's cause, the server's code and message, sanitised
  and at most 256 bytes, or "more than 10000 rows".
- SetReadOnlySignal(ctx, conn, on): alter database postgres set default_transaction_read_only
  = on, or reset. It reaches sessions opened afterwards only; platform sessions are not reached.
- CreateRestorePoint(ctx, conn, name) (lsn, error): exactly one row in the form X/X (upper-case
  hex), else an error. Read the timeline with ReadTimeline in the same session.
- AssertServices(ctx, conn, pooler): with pooler true, one row per difference of the read-back
  above under the check name service-logins. With false it reads nothing. The frozen set of
  check names gains service-logins.
- BaselineFor(version) (Baseline, error): the embedded baseline_<version>.json. An unknown
  version is an error naming the versions there are. LoadBaseline stays the locked image's.

Caller rules
- One fresh pgsock session as supabase_admin (the superuser startup list) per call;
  RekeyLogin and EnsurePoolerLogin first in it. After any error the session is finished.
- The statements outside function bodies rely on that session's startup search_path
  (pg_catalog first): never send them over a connection that pgsock.Dial did not open. A test
  holds that settings of the role and of the database do not reach such a session.
- Errors wrap pgsock's: test a bound with pgsock.IsBudget and a server refusal with errors.As
  to *pgsock.ServerError. Server text in errors and findings is sanitised and capped.
- Everything read back is the cluster's word: use it for that project only.

Known limits
- The schema's access list is compared as text: the same two entries in another order are a
  difference. Settings on the manager role and grants to it elsewhere are not read back.
- A function of another signature under the helper's name fails the call (SQLSTATE 42P13).
- A type that is no relation under the canary's name fails EnsureCanary (SQLSTATE 42710).
- The termination reaches the sessions the server lists when it runs.
- A batch of large objects that does not finish inside the statement bound is not removed.
- WriteCanary's owner statement waits for the table's lock; under a reader's lock it ends at
  the statement bound with a budget error.
- After RekeyLogin of supabase_read_only_user the check service-passwords reports that role
  until servicePasswordRoles no longer lists it.
- Tests: the cluster tests need the pinned image and skip without it.

### 2026-11-19 — internal/backup: job runner (lanes, scheduler, launch, push and backup records)
- `backup.New(st, ag, pr, kek, cfg, paths) *Runner`. `Agent` lists every node-agent method the
  runner calls; `Projects` gives `SpecFor(ctx, ref)` and `Adopted(ref)` (not in the pending set).
- Daemon wiring, in this order: `New`; `Start(ctx)` - `KillJobs(ctx, "")` (job containers,
  recovery clusters, job files), then, only if that succeeded, `store.InterruptJobs`; a failed
  `Start` touches no job row and is retried before anything else runs. Then hand the runner to the
  operation worker as its `saga.Jobs`, start `Run(ctx)` (two push-lane and two backup-lane
  workers and the 5 s scheduler) and the operation worker. `SetOffsite(decl, state, addrs)` is
  called by the resolver loop after each install of the address set (addrs copied); before the
  first call the state is `undeclared`. Stopping = cancelling Run's ctx: a running job is left
  `running` and the next `Start` ends it `interrupted`.
- `saga.Jobs`: `Cancel(ctx, op)` / `CancelSubject(ctx, subject)` end queued jobs `cancelled`, stop
  the running ones, re-read every second, and return once each is recorded or no longer running
  (bounded by ctx). Call `Cancel` only for an operation that has left `waiting_job`.
  `PushNow(ctx, subject, wait)`: `ok`, `incomplete`, `timeout` (a wait of 0 asks once and
  returns `timeout`), `failed`; never a second push beside a queued or running one.
  `Offsite()`: `undeclared`, `partial` or `declared`.
- Pick-time check, one function of the job row: no operation - an `active`, or `restarting`,
  project adopted here (`cp` exempt); an operation - that operation is `waiting_job`. Else
  `cancelled`, nothing launched; a check that cannot read the store: `interrupted`. While
  containment has failed nothing is picked, a picked replicate/fetch is `interrupted` and the
  tick stops running ones with `interrupted`.
- Secrets: `SecretEnv` holds only `PGBACKREST_REPO1_CIPHER_PASS`, for push, stanza-create, backup,
  check, restore and serve (the job program builds the rest of the tool's environment). replicate
  gets its bucket's write and fetch its read-only credential in `Cred`
  ("<access key>\n<secret key>", no final newline), the `SUPAPACE_S3_*` environment, the loaded
  address set and `/job/ca.pem` when declared; while not `declared` such a job ends `internal`.
  The control plane's passphrase is read from its sealed file, never created here.
- Job parameters, strict (exact unique member names, else `internal`):
  restore `{"set":"<label>","mode":"none"|"standby","target_timeline":N}` (N >= 1 with standby
  only); recover `{"target":{"time":"<RFC 3339>","lsn":"<hex>/<hex>","timeline":
  "latest"|"current"|"<decimal>"}}`, `time` and `lsn` omitted when unset.
- Results: parsed by `jobio.ParseResult`; exit 0 with ok, 1 with a failure, else `crashed`; no
  line -> `crashed`; launcher mount-source refusal -> `host_state` (matched by the error's text
  until the agent exports it); other launch errors -> `internal`; `TimedOut` -> `deadline`.
  Code rule: a job's own failure code that the runner, the store or a step assigns (deadline,
  interrupted, cancelled, crashed, host_state, record_not_rebuilt, fetch_too_large, internal,
  recovered, recovery_failed, target_not_reached, interrupted_limit) -> `crashed`. Messages are
  sanitised and cut to 256 bytes.
- Bounds, checked before any write (else `crashed`, nothing written): push (also nested in
  stanza-create, check, backup) `pushed` 0-56; counts >= 0; `spool_entries` <= 2^31-1;
  `first`/`last` empty or a spool name; `histories` <= 64 history names; quarantined names 1-255
  bytes without a control byte, reasons timeline|shape|refused-44|45|46; `newest` keys
  `^[0-9A-F]{8}$` of admitted timelines, values segments of that timeline, the highest one
  recorded. Backup label, timeline, segments and positions by pattern; restore mode; seed counts.
  A serve result is kept by its recover job only if exit 0 and every name is a request name,
  else `serve` is null. Stored is the parsed value re-encoded, never the raw line.
- Records: push -> `RecordPush` with `QuotaUse`; backup -> `RecordSet`; stanza-create ->
  `MarkStanza`; seed -> `SetSeeded`; a quarantine -> one forced full per UTC day; a push or backup
  recorded done -> a replicate (store declared, none queued or running); one lost to a daemon stop
  is queued after the next done push. `repository_quota` -> notice `repo-quota-full`, a failed
  backup -> `backup-failed`. A failed record is retried (1 s doubling to 30 s) until written,
  refused as not running, or the daemon stops.
- Recover job: `EnsureRecovery`, a serve job beside it, `RecoveryState` every 2 s until promoted
  (serve stopped, its result kept), exited (`recovery_failed`, or `target_not_reached` when the
  serve's `last_none`), an error, or the deadline (`deadline`); on every outcome but promotion the
  serve job is stopped and the recovery cluster removed first.
- Scheduler: `cp` once its stanza exists and every layout-2 project `active` (or `restarting` with
  an open restart), adopted, with its stanza: a push 60 s after the last when none is queued or
  running; 2 + 2N store calls per tick whatever the table holds; one subject's error skips only
  it. Hourly: `PruneJobs` repeated while it deletes 10,000; `cp-quota-half`, `repo-space-low`;
  `RemoveFetch` for adopted layout-2 projects without an open restore.
- Seam for the replication files (same package): `buildReplicate`, `buildFetch func(ctx,
  *Runner, store.Job, *jobio.Input, *agent.JobSpec) error` complete a spec that already holds the
  credential, environment and addresses (never replace them; refuse with `jobErr(code, msg)`);
  `recordReplicate func(ctx, *Runner, store.Job, jobio.ReplResult) (json.RawMessage, error)`,
  `recordFetch` likewise with `jobio.FetchResult`: handed the job row (its launch number
  included) and the parsed result, they return the stored document; an error -> `crashed`. While
  nil, such a job ends `internal`.
- Known limit: the backup-lane bound is ceil(k/2) x the deadline plus, per pick, the 0-2 s delay
  and the removal of a container killed at its deadline.

### 2026-11-19 — init: the studio domain and its certificate

- `supapaced init` takes `--studio-domain S`, `--studio-tls-cert F` (a PEM chain, leaf first)
  and `--studio-tls-key F`. Without them init writes exactly what it wrote before: node.json
  has no `studio_domain`, there is no tls-studio directory, and the development CA is
  constrained to the base domain alone.
- nodecfg.Config.StudioDomain (`json:"studio_domain,omitempty"`, last field); empty means the
  node has no dashboard. Validate, at init and at every Load, refuses a studio domain that is
  not lowercase LDH labels, is longer than 232 bytes (a 20-letter label under it must still
  be a name), ends in a numeric label (decimal, or 0x and hex: a browser reads it as an IPv4
  address), equals the base domain, lies under it, or has the base domain under it. The
  comparison is on label boundaries: myexample.test and example.test are disjoint. Validate
  is the one owner of this rule; the gateway and the agent do not check it again.
- Validate refuses a node_id that is empty, over 255 bytes, invalid UTF-8, or holds a Unicode
  control character, U+2028 or U+2029: what the dashboard's tokens can sign.
- init also refuses, before writing anything: a studio domain with the label `sign-in`
  (dashcfg.SignInLabel); any node with a studio domain that dashcfg.For refuses (checked on
  every run, also when the domain comes from node.json); and another value for a studio
  domain already set. The studio domain is set once: init keeps it when the flag is absent,
  and there is no supported way to change or remove it.
- Without --dev the pair is required the first time S is set, and on any run where node.json
  names S and no pair is stored. The certificate must match the key, list both S and *.S
  literally among its DNS names (the gateway's loader requires exactly this; the wildcard
  covers sign-in.S and every <ref>.S), be valid now, and allow serverAuth when it lists
  extended key usages. It is not verified against any trust store. A rerun without the pair
  flags keeps the stored pair; to renew, rerun init with the new pair.
- Both pairs (base and studio) are read through one reader: links are followed (an ACME
  client's current files work), what is opened must be a regular file of at most 1 MiB, and
  a FIFO or a device is refused at once instead of blocking. The studio pair is stored as
  /etc/supapace/tls-studio/{key,cert}.pem, root 0600 in a root 0700 directory, key first,
  by temporary name and rename, never through a link; leftover temporary files there are
  removed by the next run.
- With --dev the pair flags are refused. A new node's CA is name-constrained to both domains
  and init issues the studio pair (S and *.S, serverAuth, 825 days), reissued by any init run
  when it cannot be loaded or expires within 30 days. An existing development CA without S
  is refused with what to do: remove /etc/supapace/ca and /etc/supapace/tls and rerun
  init --dev --studio-domain S; the projects are kept and clients must trust the new ca.pem.
- dashpush.New takes the studio domain from the node file: with one, Push writes the
  dashboard file; without one it writes nothing and returns generation 0.
- For the packages that start Studio and wire the daemon: only init writes or renews
  tls-studio (the daemon never does), so the gateway's copy must be refreshed from it by
  digest at every repair round, and the gateway re-created when it changes. Nothing writes
  the gateway's dash/domain file or its tls-studio copy yet, so until those packages land a
  node with a studio domain serves the base certificate for every name and has no dashboard
  host class. A node.json edited by hand can still name S with no stored pair; the gateway's
  "dashboard unavailable" path must stay.
- Known limits: a pair replaced in place is written key first, so a crash between the two
  files leaves a mismatched pair until init is rerun with the pair; an xn-- label is
  accepted as LDH without checking its punycode.

### 2026-11-20 — test/reach: backup helpers; archive, spool, worker and quarantine tests
- Tests written ahead of the features: TestReach20_NoBackupSecret, TestReach21_ArchiveContract,
  TestReach22_Spool, TestReach23_WorkerConfinement, TestReach26_BackupRole,
  TestReach28_Quarantine (tag reach). Each starts with needBackups: at layout 1 it skips with
  "the node creates projects at layout 1; the backup tests need layout 2", or fails when
  SUPAPACE_BACKUP=1. Sub-tests that need the object-store stand-in call needStandin (skip, or
  fail when SUPAPACE_STANDIN=1, which `make reach` exports when the stand-in exists).
- Helpers (untagged, backuphelp_test.go; self-tests in backuphelp_self_test.go, no daemon):
  nodeLayout/layoutOf - `project show`'s config.layout, absent = 1, anything but 2 fails;
  backups(t, ref) - `project backups`, must answer for ref; restore(t, ref, args...) - the
  operation document and exit status; waitPush(t, ref) - returns after two complete pushes
  recorded after the call (a push running at the call may have listed the spool before it),
  5 min per push; opListing - one `op list` by id; holdDaemon(t) - writes /run/sp-hold, kills
  every `supapaced serve`, returns an idempotent release (also a cleanup) that waits for the
  admin socket; s3(t, role, args...) - sp-probe s3 with the role's keys, the role's bucket
  unless --bucket is given, only the stand-in's declared addresses; returns the whole output
  and the exit status, which must agree with the last line's verdict ("error" fails; an empty
  `versions` output is an empty listing); asProjectUID / workerRun - a worker-image container
  at a uid with no network, cap-drop ALL, no-new-privileges, read-only root, private /tmp
  (a subset of the job flags); environment values pass through the docker client's
  environment, never its argv.
- Tree readers: spool (as root, links not followed), quarantined (entries outside the archive
  pattern that are not `.tmp-` temporaries), repoFiles, archived (a segment, label or history
  of a stanza by its repository name). secretsReadableBy(uid, gid, roots, mounted, needles):
  mode bits only; host roots are traversed from `/`, mount sources (mounted=true) from the
  source down, as a container reaches them.
- The first phase's suite: phaseBMounts(layout) and writableClusterMounts(layout) add the two
  spools at layout 2; createSteps(layout) adds 5a-5d and 12a, 12b; the queue sub-test allows a
  second create to run while the first waits on a job, never both running in one listing.
- Known limits: the stalling fake server is the only hostile-server mode run; the restore-spool
  temporary-name case waits for the serve job's naming; "a link swapped in during a backup" is a
  race whose every outcome is checked; the documents' pointer members decode into values.

### 2026-11-20 — adminapi and CLI: dashboard members, issuer, revocations, rotation, audit

Routes (internal/adminapi/members.go, audit.go; registered in New). Writes answer 200 when in
force, 503 not_in_force when committed and not yet in force:
- GET /v1/projects/{ref}/members; POST …/members {issuer?,subject,role}; POST …/members/role
  {issuer?,subject,role,service_key?}; POST …/members/remove {issuer?,subject,service_key?}.
  The principal travels in the body only; issuer omitted = the stored dashboard issuer
  (conflict when none). subject and issuer: 1-255 bytes of printable ASCII. role: owner,
  developer, read_only. service_key: default (also omitted), keep, rotate.
- POST …/members/clean-jobs (no body); POST …/service-key/rotate (no body);
  GET …/audit?tail=N (1-1000, default 100).
- GET /v1/dashboard (conflict without the pusher capability); GET and PUT
  /v1/dashboard/issuer; POST /v1/dashboard/revocations.
- Every route but audit and service-key/rotate answers conflict on a node without a studio
  domain. The body rules of the API hold (unknown, repeated or upper-case member: bad_request).

Containment: while it is not verified, member add and a raised role (read_only < developer <
owner) answer 503 containment_failed before any write. Removals, lowered roles, revocations,
the issuer and rotations are served. A read_only membership that ends is committed and pushed
but its clean-up is not run in the request (jobs "not run: containment not verified", 503);
clean-jobs is refused; the round runs the owed record after its containment check.

Member document: ref, issuer, subject, role (null when removed), previous_role, service_key
("unchanged" | "rotated" | "kept"), rotation ({gateway, rest} or null), still_valid (text when
an owner's key was kept, else null), jobs ("ran" | "failed: …" | "not run: …" | null),
dashboard_generation (null when the file is not in force).

Rotation rule: an owner whose membership ends (removed or another role) rotates the project's
service_role key unless service_key is keep; rotate rotates any change; an owner who stays an
owner never rotates (service_key rotate is then bad_request: use rotate-key).

Order of a member write: every check and every needed capability first (nothing is written
when one is missing); the store change (ChangeMemberRotating when rotating, else
store.ChangeMember with the role read just before: a concurrent change is conflict); the
dashboard push; then, only if the previous role was read_only and the new one is not, the
push gave a generation above 0 and containment is verified, DropReadOnlyJobs under 20 s.

503 not_in_force: one JSON object, "code":"not_in_force", "message":"committed; not yet in
force: <step>: <cause>[; …]" with step "dashboard file", "service-key rotation" or "read-only
clean-up", then the document's members. A repeated request answers conflict or not_found:
the change is made. clean-jobs answers 503 with jobs "not run: …" or "failed: …" and a
message without "committed".

Capabilities, asserted at use on Ops (Ops is unchanged); the daemon implements them:
- StudioDomain() string; PushDashboard(ctx) (generation, error) and DashboardInForce(ctx)
  (generation, inForce, error): generation 0 means no file in force, also with a nil error;
- ChangeMemberRotating(ctx, ref, issuer, subject, fromRole, toRole) (RotationOutcome, error)
  and RotateServiceKey(ctx, ref) (RotationOutcome, error): a non-nil error means nothing was
  committed (wrap store.ErrNotFound / store.ErrConflict); a committed rotation whose later
  step failed returns RotationOutcome.Err;
- DropReadOnlyJobs(ctx, ref) error.
Every error text of a capability is shown to the operator, sanitised and capped at 1 KiB:
it must carry no secret. Keep each call bounded: the whole request must end inside the
admin server's write timeout.

Issuer (PUT): the key set is parsed with jwtx.ParseDashboardJWKS; only the keys it keeps
(RSA; use sig or none; alg RS256 or none; key_ops absent or holding "verify") are stored,
re-encoded by jwtx.MarshalJWKS. A key_ops that is not an array of strings refuses the set;
the project path (ParseJWKS) does not read key_ops. An encryption-only set is bad_request and
the stored issuer is unchanged. At most 16 keys; kid 1-255 printable ASCII. authorize_url and
a non-empty end_session_url: https, a host, no user information, no '#', printable ASCII, at
most 2048 bytes. session_seconds 300-28800 (default 28800). A key whose modulus equals a
stored project key is bad_request. Known limit: a project created later with the same public
key is not refused (it gains no private key).

Revocation: not_before is printed rounded up to the second (the time the file refuses from).
GET /v1/dashboard: in_force true only with a generation above 0; members counts live
projects.

Audit: <DataDir>/<ref>/audit.log.1 then audit.log, Studio's files and untrusted: DataDir and
<ref> opened O_DIRECTORY|O_NOFOLLOW by openat, files O_NOFOLLOW|O_NONBLOCK, fstat regular
with one link only (a link, hard link, FIFO or directory is conflict naming it; absent is an
empty list), 16 MiB together newest first, lines walked in place, at most 2 x tail records
held, lines of at most 4 KiB with exactly the record's members (sql_sha256 optional) and the
project's ref, each text sanitised; others count in skipped. truncated: bytes left unread or
records beyond tail.

CLI (cmd/supapace/members.go): member add|set-role|remove|list|clean-jobs, dashboard issuer
set|show, dashboard revoke ISSUER SUBJECT, dashboard show, project rotate-key REF --service,
project audit REF [--tail N]. stdout is the one answer document (503 included); notes go to
stderr, cleaned; exit 0 success, 1 any API error including not_in_force, 2 usage, 130
interrupted. dashboard show exits 1 unless in_force. member add always prints the revoke
hint (a removal does not end a session). A not_in_force removal or revocation says the
principal is still admitted; a failed rotation step says the old key may still pass. When
an answer is lost, the commands name where to look (call.look).

### 2026-11-20 — store: schema 4, admission terms, settings, alerts, backup-operation records

- Schema version 4 (migration_4.sql): operation kinds settings and rekey-login; job kinds
  expire, verify, drop-spool and offsite-expire; sequence backup_job_launch; node.conn_alloc
  (2128), desc_alloc (2^29), pass_at, clock_hold_until; project.conns (back-filled from the
  stored max_connections), settings, read_only_since, rekey_pending; schedule columns on
  backup_state; expired_local_at and offsite_removed_at on backup_set; sent_count and
  sent_at on backup_notice; tables restore_point, alert and issuance. Additive but for the
  two kind checks. Migrate runs before any admission; admit's two terms apply from version 4.
- Launch numbers: NextJob's pick draws one (Job.Launch; 0 while queued or for a job launched
  before version 4). offsite_object.launch and backup_timeline.launch are NOT NULL with no
  default, so every insert names the column. RecordUploads takes Uploads.Launch, MergeListing
  ListingPage.Launch, MergeUnrecorded the launch of the job id it is given; a number that is
  not above zero is ErrNoLaunch, before any write. An existing row keeps its number.
  ConfirmTimeline stamps the recorded timeline; a recorded timeline above 1 without a number
  fails a check constraint. Callers fill Launch from the store.Job whose result they record.
- Admission: Place refuses with ErrNodeFull (the figures in the message) when the counted
  projects' conns plus this one's plus poolcfg.ProxyFixedConns exceed node.conn_alloc, or
  their memory admission times 2^20 / 230 exceeds node.desc_alloc. ProjectShare(cfg) is a
  configuration's share: max_connections - 48, 72 at the default 120. At the default ceiling
  a node holds at most 28 default projects, whatever its memory. CheckAdmission(ctx, memMB,
  share) is the advisory form for the create handler; Place stays the authority. CheckConns
  and SetConns for a share change; SetNodeAllocs(conn, desc), both above zero, is the
  daemon's at start (until then the defaults stand). SetAbortSliceHold(d): an aborted
  create's slice is held for d (0, the default: not held); process-wide, set once.
- Settings: ProjectSettings with api, pooler, rate, aud and stopped; JSON snake_case
  (schemas, extra_search_path, max_rows, pool_size, max_clients, allow_list, rps, burst).
  Validate holds every bound, including the effective pool size (the default 5 when none is
  given) through poolcfg.Fits, and refuses an allow list while restrictions are not offered,
  before it reads the node's addresses. SubmitSettings needs an active project, no open
  operation and the stored document equal to base; StoreSettings writes for an open settings
  operation. Refusals are ErrConflict; match with errors.Is.
- Re-keys: SubmitRekey submits rekey-login for a free active project, else queues the login
  once (at most 16 a project; a 17th is ErrConflict). PendingRekeys lists every project's
  queue, so filter the free ones yourself; FailedRekeys lists the logins whose newest
  rekey-login failed. PromoteNextSecret moves name.next into name, takes the login off the
  queue and, for the read-only login, owes its clean-up again; with no .next it writes
  nothing.
- Alerts: RaiseAlert upserts (count + 1; an open page stays page; a lift to page or a
  re-open is pending at once); at most 64 rows a subject and 16 numeric figures. ClearAlert
  closes a row. PendingAlerts returns alert rows, cleared ones included, and backup notices
  whose count moved and whose last delivery is older than repeat. MarkAlertSent never lowers
  the count sent. OpenAlerts returns open rows only.
- Backup operations:
  - Schedule, MarkSchedule, SetFullDue.
  - ExpireAllowed: the record is rebuilt, and a complete copy was launched after every
    writer other than the expire itself.
  - MarkExpiredLocal.
  - OffsiteExpirePlan reads launch numbers only. It fails with ErrNotRebuilt, or with
    ErrClock when a job of the subject is dated after now. It returns at most max keys, with
    More set when there are others. An anchor may come with no key.
  - RecordPass and ClockHold.
  - MergeUnrecorded needs a version id on every row.
  - MarkPurgeSeen, PurgeAllowed ("state" / "wait"), SetPurgeWait (--keep; --now only while
    the purge flag is set, else ErrConflict), ClearOffsitePurge.
  - MergeUnrecorded and PruneObjects take at most 2,000 keys.
  - PruneInfoVersions keeps each name's newest and both fetch candidates of every staying
    set.
  - InfoVersionsAsOf, InfoVersionsFor, SetsListedBy, DropsSince.
- poolcfg.ValidAllowListOn: ValidAllowList, plus a refusal of any prefix holding one of the
  node's addresses (named by its position, never by its text). An empty address list is an
  error.

### 2026-11-20 — pgcap: admission, the reloadable table and the program

`cmd/pgcap TABLE` is the wire proxy's program: one argument, the path of its table. It exits 2
on a wrong argument list, 1 when the first table cannot be read or served, 0 at SIGTERM or
SIGINT. Its log is JSON lines on standard error. `deploy/pgcap/Dockerfile` puts the static
binary alone in an empty image, with a numeric user and the command `/pgcap
/etc/pgcap/pgcap.json` (a command, not an entry point: whoever starts the container passes the
whole command or none). The image needs no capability, no shell and nothing writable. Its
`GOMEMLIMIT` fits a 64 MiB container: pass another at creation for another limit.

`internal/pgcap` gains one export:
- `Run(ctx, path, logw) error` — serves the table at `path` until `ctx` ends, then closes every
  listening socket and connection and returns nil. It returns an error only when the first
  table cannot be read or served, and then leaves nothing open.

One listening socket per placed slice and class, at `listen`, port `port_base` + the slice's
index, with the class's socket buffers (accepted sockets inherit them). A slice that is not in
the table has no socket: the kernel refuses its port. The cluster of slice i is host 2 of the
slice, port 5432, and the proxy dials it from host 4; one function (`sliceAddrs`) computes
both and nothing else may.

From accept to a decision, in this order:
1. The socket's local address must be `listen` and its remote address a peer of the class,
   or it is closed at once: nothing read, nothing counted.
2. With `max_conns` units held it is closed. A kept socket holds one unit until it is closed.
3. It needs a place in its class's pool (`refusals_max`) or is closed, and keeps the place
   until it is admitted as a connection or a cancel. So every unit belongs to a connection, a
   cancel or a place: a class never holds more than its own terms, and a table whose
   `max_conns` covers `Terms()` does not reach the ceiling. No socket is exempt from the pool.
4. The first eight bytes are read within `preamble_ms` of the accept. A TLS or GSS encryption
   request is answered `N`, never forwarded, and the next eight bytes are read in its place;
   the second request of one kind closes the socket.
5. A cancel request (length 16, code 80877102) is admitted outside the connection caps, under
   `cancels_per_project` for the slice and `cancels_per_peer` for the peer (0: none); over
   either it is closed. Admitted, its other eight bytes are read, the cluster is dialled and
   exactly the sixteen bytes are written, all within `cancel_ms`; nothing is read back.
6. Any other code whose high sixteen bits are 1234 closes the socket: it is no startup.
7. Anything else is a startup, admitted against the slice's allowance, then `conns_per_peer`
   (0: none), then the slice's rate — a bucket of `conns_burst` tokens refilled at
   `conns_per_second`, full when the slice enters the table. A refusal spends no token.
   Admitted, the socket goes to `Relay` with the accept time: every clock runs from the
   accept. `Relay`'s reason is logged; a peer's close is not.
8. Refused, the rest of the startup packet is read (a stated length outside 8 to 10,000
   closes the socket) within what is left of `preamble_ms`, nothing is dialled, and the client
   reads FATAL 53300 "too many connections" and an orderly close.
Every wait above ends when the slice leaves the table, and a socket that has ended keeps no
memory, however it ended.

The table's file is looked at every second (inode, size, modification time) and read when one
changed, if it is a regular file of at most 1 MiB. A file `ParseTable` refuses keeps the table
in use. Applied from a new file: caps, rates and deadlines for sockets accepted from then on;
allowances (a lowered one is reached as connections end: none is cut); slices and classes of
slices that enter or leave. A slice's place in a class that leaves has its listening socket
closed and every socket of it closed — relayed connections, cancels and refusals — and new
listening sockets open only after those have ended. A slice whose port cannot be opened is
logged and tried again at every look until it opens. Not applied by a reload, the table's
shape: `listen`, the block, the slice prefix, `max_conns`, the set of classes and each class's
name, port base, peers, pool and two buffer sizes. A file that differs there keeps the shape
in use and has the rest applied if the result is still a valid table; a file with another
`listen`, block or prefix is kept out whole. `ParseTable` refuses the unspecified address as
`listen`.

Log lines: `{"class","index","reason"}`, at most one a second per class and index, with
`"not_printed":N` for what was held back. A reason is one of the proxy's fixed texts, at most
followed by the text of a failed read, dial or listen (addresses); nothing a peer sent is
logged. Table events are `{"table":"…"}`: `kept the table in use: …` for a file that was kept
out, a line for a file that changed the shape, and `cannot look at the table: …` once for
each change of that state (a missing file, one that is not regular or is too large).

The dashboard's defaults are in `internal/dashcfg` (`Limits.Proxy`): a ceiling of 80, a pool
of 32, a burst of 60 connections refilled at 30 a second. `Limits.Check()` requires the pool
to be at least twice the per-instance cap.

Rules for whoever writes the table and starts the container
- Write the table before the container is created, with `Marshal`, by rename.
- A class with per-peer caps gets a pool of at least `conns_per_peer` × its peers, so that
  every connection its peers may open can wait for its first bytes at once. A class without
  them cannot have that: measure its reconnect burst against its pool and rate.
- The dashboard's database client opens one connection per statement and keeps none, and a
  page's statements arrive two at a time as fast as they are answered: the rate must hold a
  page as a burst. The refill is one page's worth a second and the burst two, a page taken
  as thirty statements until a real page load is measured.
- A change of the shape needs the container re-created; a new class is one.
- Connection strings for clients behind the proxy carry no request for TLS: the proxy answers
  `N` and such a client fails.

Known limits
- A count falls when `Relay` has returned, a moment after the client's close: a client that
  runs at exactly its allowance back to back is refused now and then.
- A port that stays unavailable is logged once a second for its slice.
- A connection cut with its slice is logged as `context canceled` or not at all.
- The proof with the real client sends its page of thirty statements five at a time over two
  seconds, which the default rate cannot refuse; the two-at-a-time shape is measured where a
  real page is loaded.

Tests: `go test ./internal/pgcap ./cmd/pgcap`; the tag `nopeer` builds a test binary without
the address check (`nopeer.go`; the product build has the check on and nothing that turns it
off), the tag `faulthook` one with the marker of the relay. The unit tests give every test
proxy a loopback block 127.X.0.0/16 of its own and bind port 5432 on addresses of it: a server
on port 5432 of every address fails them. Test helpers live at package level: new tests must
not reuse their names. The proof with the real client
(`TestRelay_RealClientLibrary`, tag `reach`) runs as root on a bare test node with the
proxy's and the client's images loaded. `sp-probe fakepg` gained the modes `scram-low`,
`copy-both` and `param-flood`.

### 2026-11-20 — tests: rules for time-dependent tests
- A ceiling on elapsed time must sit well above the bound under test and well below the time the
  defect would take (the script's own end, the next timer); never just above the timeout tested.
- Replace a sleep before an assertion by a positive wait for the state needed: a received event,
  a hit counter, a refused or accepted dial. A socket file existing is not the server listening.
- Counts of goroutines and descriptors are polled until they settle (up to 10-20 s), and compared
  with `>` against the start, not `!=`.
- Every wait (receive, WaitGroup, poll) has a deadline that fails by assertion, shorter than the
  binary's timeout; a defect must end a test with a message, never with a hung binary.
- Give a test its own clock where it can: pin the model clock, give non-clock cases timeouts they
  cannot reach, and derive deadlines from the one under test.
- When two real timers decide an outcome, widen their gap or assert a property that does not
  depend on the order; add a clock seam only if neither works.

### 2026-11-21 — Operations that wait for backup jobs; create steps 5 and 12; abort C0

What it provides (internal/saga):
- Agent gains EnsureRepoDir, EnsureSpoolDirs, GrantBackupRole, PurgeRepo,
  RemoveFetch, RenderCluster, WipeData, HostState (all on *agent.Agent).
- Jobs: Cancel(op), CancelSubject(subject), PushNow(subject, wait) and
  Offsite(); *backup.Runner satisfies it. Runner.SetJobs(j) before Run.
- Recoverer: Rekey(ctx, Spec) (timeline, err). Runner.SetRecoverer before Run.
- A nil Jobs or Recoverer: the step that needs it fails final, code internal.
  No layout-1 step needs either.
- Submit("restore") answers ErrConflict: the restore table is empty for now.
- SpecFor fills Layout and RepoQuotaMB (= DiskQuotaMB) at every layout, and
  at layout 2 Stanza ("<ref>-<incarnation>") and StanzaPass (secret
  backup.cipher_pass). Each of the last two is empty while it does not exist.

Parking (worker):
- A step returns a park on a new job. SubmitJobAndPark queues it and moves
  the operation to waiting_job in one transaction. The attempt ends and the
  ref lock is released. The job's end puts the operation back to pending.
- Re-entry reads LatestJob(op, step, job_floor): done -> consume; failed or
  none -> submit again. A queued or running job seen by a running operation
  is an error (it cannot happen through the store).
- Five interrupted jobs of one step above the floor: final, code
  interrupted_limit. Cancelled jobs cost nothing.
- The start-of-attempt check ends an operation past its attempts with the
  stored last_error when there is one (the fifth failed job's own code and
  message), else with its own "interrupted too many times" text.
- A step may return later(d): Requeue, the attempt given back, last_error
  kept, one INFO line per wait.
- A step may return a rewind to an earlier step. RaiseJobFloor (counting an
  attempt unless a counted failed job caused it) comes first, then
  AdvanceStep to the step before the target, then a re-read of the
  operation. Past the limit (attempts less params.requeued above five) the
  operation fails with the cause's code.

Create at layout 2 (layout 0 and 1 run exactly the as-built steps):
- 2: the stanza passphrase (once) and cp_lsn (the control plane's WAL
  insert position, once).
- 3: EnsureRepoDir and EnsureBackupState between EnsureDir and
  EnsureNetwork.
- 5a stanza-create (skipped when stanza_created), 5b backup, 5c check:
  each waits for its job.
- 5d replicate: rebuild pages and copies with complete false and stopped
  caps repeat the step. It ends on a complete copy or a skipped result.
  Other stopped values fail final: replication_stopped. Bounds, final with
  code replication_incomplete: ReplLoopMax(Qd) counted copies, and
  RebuildMaxPages from backup_state. Rebuild pages and adoption-only copies
  are not counted (params member repl_free = {step, floor, last, n}).
- 12a: SwitchWAL(cp_lsn) into cp_segment (once), then PushNow("cp", 0).
- 12b: waits without a job (later 5 s) until SegmentReplicated("cp",
  cp_segment). It fails after 900 s from wait_started (code
  cp_not_replicated). wait_started survives op retry.
- 5d and 12b complete at once unless Offsite() is "declared".

Abort of a create:
- C0 (layout 2): Jobs.Cancel(op) before anything is removed.
- C6: RemoveNetwork, PurgeDir, PurgeRepo (every layout, placed projects),
  then SetOffsitePurge (a missing backup_state row is fine).

Caller rules:
- A code path that rewrites a whole parameter document must carry every
  member steps write (job_floor, repl_free, requeued); patchParams keeps
  them.
- Re-read the operation after any store call that changes params in SQL.

Known limits:
- A parked operation has no wait bound of its own until its job is picked.
- Until the daemon wires SetJobs, a layout-2 create fails at 5a and its
  abort at C0, both with code internal.

### 2026-11-21 — The served surface: route, environment, origin and frozen-value tables
Files of studio/ (tab-separated, # comments). A patch that changes what is served, read or
frozen changes its rows in the same commit.
- routes.tsv: KIND ID METHODS CLASS REF PHASE. Every API route, page route and server function
  of the build; class served | opt-in | deleted; phase P1 | P2 | never, - when served. A
  deleted route's file is a line of delete.txt. At this pin: api 32 served, 13 opt-in
  (/api/ai/, /api/mcp), 59 deleted; 223 pages; 1 server function.
- env.tsv: NAME set | unset, or NAME dynamic FILE. set: the process environment (the agent's
  fixed names, the image label's names, HOSTNAME, HOME, the image's ENV). unset: read by the
  server bundle, never set; the code takes its default. dynamic: FILE (hash written [hash])
  has a read that cannot be resolved; one row per name it can yield, PREFIX_*, * (hands the
  whole environment on) or - (none). A dynamic row excuses its whole file.
- public.tsv: the bundler's replacement map as built (NAME TEXT), and
  @upstream:<file>:<name> FILE rows for upstream's hosted values found in the bundles.
- origins.txt: DIGEST BUNDLE ROLE. DIGEST: first 16 hex of SHA-256 of the lower-cased
  scheme://host literal, or @upstream:<file>:<name>; BUNDLE client | server | both; ROLE
  text | request (a page or the server contacts it on load). Gate 70 prints every built
  origin with its digest and bundle on every build: review that list.
Gates (studio/gates/, run in name order by build.sh image):
- 50-routes: route tree, route registrations, server-function manifest, and the server's own
  router (one /** route to the renderer, rules only headers, the public-file middleware
  alone) against routes.tsv, both ways; ref-shaped static segments, public file names and
  function ids fail.
- 60-env: syntax-tree walk of every server-bundle file with the bundler's parser.
- 70-public: the replacement map and hosted values against public.tsv; origins of any case,
  with escaped slashes, in .js .mjs .cjs .html .css .json .svg .webmanifest.
- 90-selftest: every seed of every gate but 40 must be refused; writes gates.json,
  [{gate, seed, result}], result refused | passed | not applied | needs a build. Seeds may
  add files under DIR/output/.
Limits: the walks read the bundle as written, one file at a time; a value reaching the
process object, the environment, a handler table or an origin through an alias plus a
computed key, a non-literal module name, a reflective call, code compiled at run time, or a
URL assembled at run time is not seen (the recorded browser session finds contacted origins).
Public files are held only by their names' shape. A deleted route's path reaches the page
fallback (404 page, 406 for JSON, 307 for a trailing slash); the hard 404/405 for API paths
is the Studio request guard's, a later patch.

### 2026-11-21 — agent: the purge removes the spool trees
- `PurgeDir`'s task runs `rmtree /p/data /p/sock /p/spool /p/rspool` at every layout, with no
  layout test: an absent path is done for rmtree, and a layout-1 directory left with spool trees by
  a rolled-back switch needs it as well. Root's non-recursive removal of the project directory
  failed "directory not empty" on every layout-2 abort or purge before this.
- Every writer of `spool/` and `rspool/` is the project uid, so the task at that uid removes all of
  it; links in these tenant-writable trees are unlinked, never followed.
- `TestPurgeDir_RunsAtProjectUID` pins the four paths in order; the reach test
  `TestAgent_PurgeDirLayout2RemovesSpools` purges a filled layout-2 directory (files, a nested
  directory, a link out of the project directory) with layout-1 controls with and without spool
  trees. The unit fakes model no subdirectories: only the reach test catches a missed tree.

### 2026-11-21 — alert: the alert transport and supapaced alert
internal/alert delivers alert rows as JSON documents to one operator-declared HTTPS endpoint
and pings a dead-man address per stanza.
- Declaration{URL, CAPEM, DeadmanURL}: prints and marshals with paths and queries cut
  (Redact: scheme://host[:port]). Load/Save: Paths.AlertSealed() (/etc/supapace/alert.sealed),
  sealed under the node key with the name "alert", 0600, owned by the caller; no file is
  (zero, false, nil). Load refuses a link, a non-regular file, more than 1 MiB, a mode wider
  than 0600 and another owner.
- Save refuses: not https (http only to 127.0.0.1:<port> on a node whose dev-mode marker is a
  regular file); over 2,048 bytes; non-printable; user information; fragment; bad port; a
  dead-man template without {stanza} or outside the same rules; a CA bundle over 512 KiB or
  without certificates. No refusal quotes an address. Load re-checks against the marker.
- ReadAddressFile(path): one printable line from a regular file not reached through a link,
  at most 2,048 bytes and a final newline; the error never quotes the content.
- MarkTested(p, k, d): records a delivered test only while the file still holds d; Save
  always clears it. NotReady(): "alert destination not declared" | "dead-man address not
  declared" | "no test alert delivered to the declared destination" | "".
- NewSender(st, node, load); Run: a round at once, then every 15 s: PendingAlerts(1 h, 64),
  one POST each, marked after delivery (at least once). The first failure ends the round.
  Status(): last success and last failure times. Ping does not touch Status.
- Send: POST application/json over HTTP/1.1, 10 s, no redirect, no proxy, at most 16 KiB of
  answer header, body unread, 2xx delivered. Errors name scheme://host and a fixed reason
  only; ErrUndeclared. Ping(ctx, stanza): GET of the template with {stanza} replaced,
  stanza [a-z0-9][a-z0-9-]{0,62}; ErrNoDeadman when none is declared.
- Document members: node, subject (node|cp|ref), code, severity, count, first_at, last_at,
  figures (at most 16, names [a-z][a-z0-9_]{0,31}; {} when none). Severity(code) is the
  fixed table; a new notice code needs a row there (a test reads the store's and the
  runner's raisers). A row whose code or subject no document can carry is logged and sent
  as code unlisted-code: its subject and severity when valid (else node, page), its count
  and times, no figures.
- supapaced alert set --url-file F [--ca-file F] [--deadman-url-file F] (--url and
  --deadman-url exit 2), show, test (records the test in the sealed file), send --code C
  (no daemon or database; an unlisted code exits 2). Root only; failures exit 1.
- Known limits: a destination that refuses one document holds back the others until that
  row is raised again; alert test does not exercise the dead-man address.

### 2026-11-21 — Gateway: lazy wake; the wake socket

internal/wakesock: the wake socket, both ends. HTTP/1.1 over one Unix socket.
- SocketName "wake.sock"; WakeBound 10 s (the gateway's hold and the daemon's bound for one
  wake); Backoff 60 s (no wake asked for a project after a failed one); MaxIdleRefs 1024.
- POST /v1/wake/<ref>, no body: 204 woken, 409 busy, 504 failed or not in time.
  POST /v1/idle {"refs":[...]}: at most MaxIdleRefs refs, 204. Bodies at most 64 KiB of
  strict JSON (unknown members, trailing data refused). Anything else, a ref not of the
  20-character form, or a request not of HTTP/1.1 is refused (400/404/405/505) before the
  handler. The target is matched as sent: no query, escape or other spelling reaches it.
- NewClient(path) / (*Client).Wake(ctx, ref): nil | ErrBusy | ErrFailed | ErrUnavailable
  (match with errors.Is; a call that ran out of time is ErrUnavailable joined with
  context.DeadlineExceeded). (*Client).Idle(ctx, refs). Nothing is dialled without a socket
  file at the path; one connection per call, none kept; every call returns within WakeBound;
  answer header 8 KiB, body read 64 KiB at most.
- Serve(ctx, path, peerUID, h): replaces a stale socket, refuses anything else at the path,
  sets root:<peerUID> 0660 (the owner only when run as root), closes a peer of another uid
  unanswered, at most 16 connections, header 8 KiB within 2 s, body within 2 s, idle 2 s.
  Each Handler call (Wake and Idle) gets a context ending at WakeBound and is answered then
  (504) whether or not it returned; a handler that ignores its context keeps its goroutine,
  so it must return within WakeBound. Up to 16 calls may run at once.

Gateway (wake.go; route entries gain their own asleep state, the route file's idle_stop_s
is at most 86400):
- An asleep project is woken only by a request that passed the key check, the rate bucket,
  the route check and the declared body length; a keyless request gets 401 as for an active
  project. One wake per project in flight, the others wait on it; at most 4 on the node; a
  source (IPv6 /64) asks at most 6 wakes a minute per project (joining spends none). A
  project holds at most its in-flight cap (128) of waiting requests, asker included, counted
  until each is answered: at most 512 on the gateway. A request waits at most WakeBound for
  the wake and for the table to show the project active, then forwards; every refusal is
  the draining 503 project_restarting with Retry-After: 5, at once when over a limit.
- A wake that failed or was not answered within the bound backs the project off for Backoff
  (its requests answered at once); ErrBusy starts none and is answered at once.
- (*Gateway).SetWake(*wakesock.Client) before serving; (*Gateway).ReportIdle(ctx) runs the
  idle report every 30 s: the active projects with no request in flight and none for
  idle_stop_s since the report at which each was first seen active; sent in pieces of
  MaxIdleRefs. Activity is a request that passed the checks above; anyone holding a
  project's public anon key can keep it awake.
- cmd/gateway dials /run/wake/wake.sock; the gateway's container needs that directory
  mounted (read-only is enough). Without the socket an asleep project answers 503
  project_restarting and nothing is sent.
- Known limits: held requests sit outside the in-flight caps (bounded at 512 above); a tenant
  owning many projects whose wakes stall can keep the four places busy; the declared body
  length is checked before the wake, a chunked body over the cap is refused while streaming.

### 2026-11-21 — bkjob: the job environment, the tool runner, the push job; supapaced job
internal/bkjob runs inside a backup job container; cmd/supapaced/jobcmd.go dispatches it.
- Env(stanza, kind, controlPlane): the pgBackRest environment of a job kind, every option pinned,
  PGBACKREST_CONFIG=/dev/null for all; push has no PG1 options; stanza-create, backup and check
  add the socket, the user (supapace_backup, control plane supapaced) and PGOPTIONS from
  pgsock.StartupParams(false) ("-c name=value", space and backslash escaped). Environ adds the
  passphrase (PassName) for push, stanza-create, backup, check, restore and serve only.
- Run(ctx, args...): execs Tool (/usr/bin/pgbackrest) without a shell, the job's environment;
  stdout and stderr captured together, the last 64 KiB kept, never written to the job's stdout.
  A tool that exits: (code, output, nil); err only when it could not start or was signalled.
- Error{Code, Message}: a job program's failure; the message is cut to 256 bytes on a character
  boundary. Codes(kind): the failure codes a kind's program can end with — the one list; the
  recorder (internal/backup) records any other code of a listed kind as crashed. Kinds that
  are not listed keep the rule that refuses the runner's own codes. A new job program lists
  its codes here; a nested push's codes must be mapped to the outer kind's.
- Push(ctx, in, spool): lists the spool in batches of 1,024, keeps the lowest candidates up to
  in.MaxEntries (cap bklimit.PushMaxEntries, 56): histories first, then by name. Each entry is
  opened O_NOFOLLOW|O_NONBLOCK and must be a regular file of in.UID within SegmentMax (segments,
  at least 1 MiB) or SmallMax; it is copied below /tmp and that copy is pushed; the spool entry
  is unlinked only after exit 0. Set aside (renamed <name>.quarantined-<16 hex>, bytes kept):
  a timeline not admitted (timeline), any other shape (shape), the tool's exit 29 (shape) and
  44/45/46 (refused-<n>) — only once the pass has its result, which lists them. Failure codes:
  repository_quota (exit 104 naming error 122), repository, spool, stopped (context ended); a
  failed or stopped pass sets nothing aside. Old .tmp- entries (bklimit.SpoolTmpAge) are
  unlinked unopened, 1,024 a pass; other names are counted in other_entries.
- Result: newest = per admitted timeline the highest segment in /repo when the job ends (names
  checked with walname.RepoPath, the 64 highest timelines); histories = every history name in
  the repository, the 64 highest, [] when none; spool_entries/bytes/oldest = matching entries
  left untaken (spool_entries == remaining).
- supapaced job KIND reads /job/input.json (strict, kind must match), replaces every PG*
  variable by Environ (passphrase from the container), stops on SIGTERM/SIGINT, prints one
  result line: exit 0 result, 1 failure, 2 usage, 3 internal (no line: recorded crashed).
  Only push is dispatched (jobKinds); later kinds add their entries.
- Known limits: exit 29 as content-only is a property of pgBackRest 2.58, re-check at a tool
  bump. A kill between the renames and the result line leaves renamed entries unlisted. A
  synchronous archive-push takes no lock.

### 2026-11-21 — internal/repl: the replication program; supapaced replicate
Runs only inside a replication or probe job (replicator uid, the project's group). Reads
/job/input.json, /cred, /job/ca.pem (optional), /repo (read-only), /index (copy only).
- `supapaced replicate copy|rebuild|probe`: one result line (jobio.MarshalResult), exit 0; a
  failure document, exit 1, code from `repl.Codes(kind)` (replicate: input, credential, index,
  repository, store, result; probe: input, credential, store, result); exit 2 for usage and for
  an empty SUPAPACE_S3_ADDRS (refused before any client exists: the name is never resolved).
- `Key(prefix, subject, rel)`: the one key constructor, "<prefix>/<subject>/<rel>" (no leading
  slash for an empty prefix); rel must pass walname.RepoPath for a stanza of that subject; ErrPath.
- `Copy`: info files read first, uploaded last, only when they changed and the job stopped
  nowhere, walked the whole tree and found nothing unreadable, changed or held. Data files by
  conditional create (multipart above 32 MiB; an unfinished upload is aborted). An existing key is
  compared by HEAD (size and the sha256 metadata): equal is adopted, different is the notice
  offsite-differs; nothing is overwritten. Ascending key order; a timeline's segments wait for its
  history; stops at the first failed upload, at max_files (uploads + adoptions + info), max_bytes,
  the day's budget and its own time bound (stop reason caps).
- Walk: never follows a link at any level, never blocks on a FIFO, depth 12, at most max_entries
  (250,000) entries newest name first, regular files of the project's uid only, size bound per
  kind; a directory read error is unreadable-entry, never a short listing.
- `Rebuild`: one page of at most page_rows (4,000) listed versions, delete markers counted; a row
  per key with its oldest version on the page; next markers and last; keys outside the layout are
  dropped and counted in the one notice a page may carry, unlisted-entry.
- `Probe(ctx, in, ProbeTargets, Deleter)`: the operator check's twelve rows, each denial with a
  positive control on the same credential; an undecidable row is ok:false with "unknown: ...".
  It writes and deletes only below "<prefix>/.probe/" (`Signer` refuses any other DELETE and any
  multi-object delete) and aborts every upload it opened. The credential file holds 4 lines:
  the write pair, then the read-only pair (copy and rebuild: 2 lines).
- `Store` is the subset of *s3x.Client the program calls, plus `Prefix()`; `NewBucket` makes one.
- Index file: jobio index rows, read once at 40 bytes a row (about 230 MB peak at 2.95 M rows
  with a full walk); a malformed file is code index.
- Bounds: copy and rebuild end within CopyBound (240 s), the probe within ProbeBound (100 s),
  below their job deadlines; CallTimeout 60 s per call; s3x bounds each connection attempt at
  10 s, so at most five dropping addresses ahead of a good one are tolerated.
- Secrets: never in the environment (a name with PASS, SECRET, KEY or TOKEN is refused); keys
  are printable ASCII and scrubbed, with every prefix of 8 bytes or more, from all printed text.
- Tests against the object-store stand-in: SUPAPACE_STANDIN_TEST=1, TestStandin_* (this
  package's TestMain starts it; a later file of the package reuses it).

### 2026-11-21 — backup runner: replication records, index files, budgets, rebuild, fetch plan
`internal/backup` `replication.go`, `rebuild.go`, `index.go`, `fetchplan.go`: replicate and fetch
halves of the runner. Their `init()` assigns the four seam variables of `jobspec.go`
(`buildReplicate`, `buildFetch`, `recordReplicate`, `recordFetch`); nothing is exported.

Launch, replicate. While `backup_state.rebuild_epoch` is below the epoch the job is a rebuild page
from the markers stored at its launch (never from a result or memory); past
`bklimit.RebuildMaxPages` pages it is refused, code `internal`, no container. Otherwise a copy:
a subject paused for its budget is refused, code `budget` (and `queueReplicate` queues none while
paused); input = what is left of today's budgets (never negative; -1 for `cp`, which has none)
and each info file's newest recorded hash. `MemMB = bklimit.ReplMemMB(ObjectCount)`.
Launch, fetch. `fetchPlan` builds `/job/plan` from the record alone: the set's files, other sets'
files recorded at or before its `listed_at`, each info file at its newest version at or before it
(sized `bklimit.SmallMax`: an upper bound, the record keeps no size), the history of every
timeline row (recorded, pending, abandoned), archive files of admitted timelines from the set's
start segment: all for `latest`, through the segment of a position (16 MiB segments), or up to a
time plus `bklimit.FetchMargin(archive_timeout, extra)` and the lowest later segment per timeline.
Refused as a failed job without a container: `record_not_rebuilt`; `fetch_too_large` (sum above
the repository quota, saturating; notice `fetch-too-large`). `max_bytes` = the repository quota;
`SetReplicatorQuota(2 x largest quota)` just before the launch. `cp` is refused (`internal`):
`recover` fetches it. The plan's history names are kept in memory per runner and subject until
that job's record; a record without its own plan is `crashed`.

Record. Every bound is checked before the first store write; a failure is `crashed` and nothing
is recorded. Copy: probe rows <= 32, notices <= 16, info <= 4, uploaded+adopted <= 2,048, figures
not negative, stop in {"", caps, budget, upload-failed, held}, every key a repository path of the
subject's stanza and of an admitted timeline within its kind's size. Rows and info versions are
recorded at the runner's own time, never the job's `at`. `complete` is false while segments are
held, and `stopped` becomes `held` when the job gave no other stop. Over budget, or stopped at
it: paused until 00:00 UTC, notice `budget-exceeded` with the projected time to a full quota.
Rebuild page: no copy lists; last page complete with no stop, others stopped `rebuild` with a
next key marker that sorts after the launch markers (or the same key, another version); merged
with the job row's launch number; `store.ErrConflict` (already rebuilt) is a late page, done.
Notices: copy codes as listed in `copyNotices`, rebuild only `unlisted-entry`; count not
negative, detail <= 1,024 bytes (the store cleans and cuts it to 256). The store keeps one row
per subject and code: its count is the number of reports, the detail the last report's.
Stored documents: replication = counts, not lists: {ok, mode, complete, stopped, uploaded,
adopted, info, sets_complete, rows, notices, bytes, objects, walked, truncated, held, last};
fetch = {ok, files, bytes, histories (from the plan)}. Readers must not use `jobio.ParseResult`.

Index file `nodecfg.Paths.IndexFile(subject)`: the daemon's regular file, 0444, in a root 0700
directory; one `jobio.IndexRow` line per record row; no promised order (a rebuild writes key byte
order, appends follow); at launch its line count equals the record's and every line parses with
`jobio.ParseIndexRow`; keys unique then; never written while the subject's job runs. Appended
all or none after a copy; rebuilt by rename after an adoption, after the last rebuild page, and
when a copy launch finds it missing, another mode, owner or type, a bad or torn line, or another
line count. A file the runner wrote or parsed is remembered (inode, size, mtime) and not re-read;
a restart parses each file once. Known limit: a file changed in place by root to the same size
and mtime is taken as known. Stale temporaries `.<subject>.idx-*` go at the next rebuild.

### 2026-11-21 — harness: dashboard node mode, issuer and delay stand-ins, dashboard test build

Make (all without DASH behave as before, but for the memory check):
- `make node-up` / `node-bare` refuse unless MemAvailable (whole GiB) >= NODE_MEM + 2. NODE_MEM is
  4, or 6 with DASH=1. On a 16 GiB CI runner that is about 8 GiB of margin.
- `make build` also builds `bin/pgcap-nopeer` and `bin/pgcap-faulthook` (tags nopeer, faulthook);
  test binaries for bind mounts, never in an image.
- `make studio`: `studio/build.sh image` with IMAGE_CACHE=$(IMAGE_CACHE)/dash (archive, build
  record and the build's own cache under dash/). Never part of `make images`.
- `make images DASH=1`: also `supapace-pgcap:local` and `dash/supapace-pgcap.tar`; refuses when
  `dash/supapace-studio.tar` is missing. DASH=1 exports SP_DASH=1 for scripts/cache-images.sh.
- `make browsers`: `supapace-browsers:local` and `$(IMAGE_CACHE)/browsers/supapace-browsers.tar`
  (needs the network; not under dash/, so dashboard nodes do not load it at boot).
- `make node-up DASH=1 [STUDIO_DOMAIN=studio.test]`: 6 GiB node; node-init.sh passes
  `--studio-domain` to init only when the variable is set and `supapaced init -h` lists the flag,
  and only then loads `/images/dash/*.tar`. init runs on first boot only: run `make node-down`
  before switching a node between modes.
- `make reach-dash [REACH_ARGS=…]`: builds `bin/dash.test` (tags `reach dash`), loads the browser
  archive into the node when it exists, runs bracketed by the suite reset like `make reach`.
- `make node-proof PKG=<dir> [RUN=<re>]`: `go test -c -tags reach` of that package, run as root in
  a bare node (loads the dash/ archives it lacks, never a `supapace-studio-*.tar` variant); without
  RUN it runs `^TestNode_` only, since a package's unit tests may read the source tree.
- `make browser-test [RUN=<re>]`: test/browser (tag browser) in a bare node, browser image loaded.

Suite (test/reach):
- `suiteHooks []func(testing.TB)`: run once in TestMain after fixtures A and B; a failing hook
  stops the run ("a suite hook failed; no test ran"). Empty in reach.test.
- dash.test = reach.test + `//go:build reach && dash` files; `-test.list` is identical until a
  `dash_<topic>_test.go` exists. New package-level names in dash files start with `dash`.
- dashSetup (hook): fails at once on a node without a studio domain; starts `sp-dashstub issuer`
  on 127.0.0.1:<random> as issuer.<base domain> (leaf from the node's dev CA), registers it with
  `supapace dashboard issuer set`, adds members a-owner, a-developer, a-read-only on A and
  b-owner on B. On a rerun a member with another role fails the run, naming it.
- Helpers: needDash(t) the studio domain; issuer(t) *dashIssuer (Iss, Host, AuthorizeURL, Addr,
  Priv, KID, SetSubject); signIn(t, ref, sub) the session cookie via login, callback and session
  post; dash(t, ref, cookies...) *dashClient{Origin, Addr, H1, H2} ("_" is the sign-in host;
  clients send browser Sec-Fetch-* headers, keep any header the test set, never follow
  redirects); addMember(t, ref, sub, role); bypassGateway(t) a client dialling Studio from the
  gateway's netns (the test sets the assertion; dashAssert(key, a, now), dashNodeKey(t));
  socket(t, uid) a client of the dashboard socket whose connects run as uid:uid on a locked
  thread that is never reused (supplementary groups dropped first); withRTT(t, d) the delay
  relay's address towards the gateway (set
  dashClient.Addr); studioMem, pgmetaMem(t, i), proxyMem: cgroup current and peak bytes;
  browsers(t, scenario) the browser image's JSON result (same container shape as test/browser).
- Untagged: dashNewIssuer, dashIDToken (300 s), dashAssert (30 s), dashScenario, dashFetch,
  dashPathForms(p, ref, foreign) map of named path forms.
- TestReach14 full-node clause: fills with scratch projects up to mem_alloc_mb / 768, asserts
  node_full, removes them; a node without a studio domain must need no filler.

sp-dashstub:
- `issuer --listen --cert --key --signing-key (PKCS #8 DER RSA) --issuer --client-id
  --subject-file`: GET /authorize (response_type id_token, response_mode form_post, client_id,
  nonce, https redirect_uri; else 400; other path 404, other method 405; empty subject 409)
  answers a form posting id_token (RS256, 300 s), state unchanged and session_state; the page
  submits itself unless the request carries the cookie hold=1. Subject file read per request.
- `delay --listen --to --rtt`: TCP relay; each chunk (<= 32 KiB) delivered rtt/2 after it was
  read; at most 16 chunks queued per direction, then reading stops; EOF passed on as half close.
- Usage errors exit 2, runtime errors 1; both print "listening ADDR" on stdout once bound.

CI: job `dash` (matrix: studio.test, and the public-suffix name of test/browser), Studio archive
cached on the hash of its inputs; loads nft_connlimit; runs browser-test once, then `make reach`
on the dashboard node until a test/reach/dash_*_test.go exists, then `make reach-dash` (second
configuration: `-test.run Browser`, i.e. TestDash14_SignIn_Browser and
TestDash15_CrossSite_Browser; the step fails when a dashboard test file exists and no test
matches). unit also vets tags `reach dash` and `browser`.

### 2026-11-21 — The sign-in seam's answers counted by cause; the sign-in model as the gateway

The gateway (internal/gateway):
- signInCause: a fixed list of twelve causes - ok, state, binding, token_key,
  token_signature, token_claim, token_time, token_form, issuer_error, ticket,
  cross_origin, not_presented. Nothing of a request names one.
- Dashboard.countSignIn(ref, cause): one count, under d.mu, beside the rule
  counts. Every count is made after the handler's hosted check, so ref is "_"
  (the sign-in host) or a ref of the table. The map holds at most the refs the
  table had in the minute, plus one.
- logRefusals, once a minute: after the rule lines, one line per ref that has
  counts, in ref order:
    gateway: dashboard sign-in in the last minute: ref <ref>: ok N state N
    binding N token_key N token_signature N token_claim N token_time N
    token_form N issuer_error N ticket N cross_origin N not_presented N
  (one line; the logger's prefix comes first). Both maps are swapped under the
  lock and written after it is released: a request never waits on the log.
  Nothing is logged per request; no token, cookie, state, nonce, return path,
  subject or error value reaches the line.

What counts as what:
- ok: a session cookie set.
- state: a state that does not parse or names no table host (callback), or
  that is not this host's (session endpoint).
- binding: the attempt's cookie absent, doubled or not 43 characters, or
  jwtx.ErrNonce - on the retry page and on the final 401 alike.
- token_key: ErrNoKID, ErrUnknownKID (also a kid listed twice in the set),
  ErrAlg, ErrKey.
- token_signature: ErrSignature. token_claim: ErrClaim.
- token_time: ErrExpired, ErrNotYetValid.
- token_form: ErrMalformed, ErrDuplicateMember, a body or field either post
  refuses (a state field absent or doubled among them), and a callback token
  over 8 KiB or outside its alphabet.
- issuer_error: the callback's body holds "error" (its value never read),
  with or without a token.
- At the callback the first of: issuer_error, a refused body or field, state,
  the token's form.
- ticket: every log-out 400.
- cross_origin: the seam's 403.
- not_presented: the 401 page of rule 5's exception and of the picker.
- Not counted: the login's 302, 404, 405, 503, 401 login_required, the log-out
  redirects (?ended=0 included), the signed-out page, the relay page, and the
  picker's page and its redirect.
- signIn.fields reports "error" for any body that parses. The answers are
  unchanged: the callback refuses either way, the session endpoint ignores it.

The model (cmd/sp-dashstub flow) answers as the gateway does:
- Log-out without a session ends on signed-out?ended=0.
- The unsigned ticket is "<iat>.<0|1>.<refs>": more is set past 16 other
  refs, carried by every hop, and the last hop adds ?more=1.
- The signed-out page has the gateway's three sentences: ended=0 and more=1,
  each written exactly once, select them; both at once show both.
- The policy: script-src is the page's own hash (the relay's, or the
  navigating script's on the session and retry pages) or 'none'; style-src is
  the one style's hash.
- On the sign-in host any method but GET of its endpoints is 404, and so is
  POST / with a session.
- The posts read the body alone.
- The not-presented page's link carries a validated return path.
- cross_origin, not_found and login_required are JSON refusals; Accept is
  read in any letter case.
- The state's path must be strict base64url; the cookie must hold a
  43-character secret.
- A project page checks the session before the same-origin rule.
Known limit: the model reads the first segment raw where the gateway reads
it percent-decoded (/%61pi).
test/browser: the log-out scenarios wait for signed-out?ended=0 (no session,
or reached from another site) and signed-out?more=1 (from the sign-in host).

### 2026-11-21 — saga: the switch in restart; the delete's final jobs; purge
What it provides (internal/saga):
- Restart steps R0 R1 S1 R2 R3 R4 R5 S2 S3 S4 S5 S6. The S steps run only
  when the pass's target configuration is at layout 2; a rollback to a
  layout-1 configuration skips them.
- S1, before R2 on the candidate's spec: EnsureSpoolDirs, EnsureRepoDir,
  EnsureBackupState and the stanza passphrase (secret backup.cipher_pass,
  made once), all idempotent. Its failure leaves the project serving.
- S2 decides once, into params first_backup: true when no roll-forward is
  recorded and the project has no backup set; then the backup role's grant.
  S3 stanza-create (skipped with a stanza), S4 backup, S5 check, S6
  replicate run only when first_backup is true. The project is active
  again from R5, so a failing grant or job leaves it serving; op retry or
  any later restart completes the switch.
- R2 of a project whose previous configuration is layout 2: after the
  route drains, Jobs.PushNow(ref, bklimit.DrainPushWait); its outcome in
  params drain_push (ok, incomplete, timeout, failed; skipped without a
  stanza). Never fails R2.
- The roll-forward (R3, R4) writes rollback_gen, rollback_error and
  rollback_step (absent after R4) into the stored parameters and keeps
  every other member, unknown ones included.
- sameConfig compares every configuration field (JSON), a nil and an empty
  GUC map equal: the same relation as the store's own config comparison.
- Delete steps D1 D2 Db D3 Dp Dr D4 D5. D1: project deleting, then
  Jobs.CancelSubject (layout 2), then the route. Db backup (cluster up),
  Dp push until a push reports complete (at most PushLoopMax jobs), Dr
  replicate (declared store only) are layout-2 steps and best effort.
- The delete's result document: final_backup, final_push,
  final_replication, each ok, skipped (no stanza; Dr: store not declared),
  incomplete (push loop at its bound) or the failing job's code
  (interrupted_limit among them). An interrupted job is submitted again.
  None fails the delete.
- Purge: P1 cancels the project's jobs before the stops; P4 cancels again,
  then PurgeDir, PurgeRepo (every layout) and the off-site purge flag.
  Nothing is deleted off-site.

Store (internal/store/job.go):
- A failed job of a delete moves neither the operation's attempts nor its
  last_error (FinishJob); other kinds count as before.

Caller rules:
- Readers of backup_state must filter on layout 2: a failed S1 or a switch
  rolled back to layout 1 leaves its row, passphrase, spool and repository
  behind (the purge removes them).
- Jobs queued for a deleting project after D1 are refused at pick by the
  job runner (op-less jobs run only for active or restarting projects).

Known limits:
- A delete after a failed restore backs up whatever cluster runs; a failure
  is recorded only.
- A delete parked on a job that is never picked waits without a bound of
  its own.

### 2026-11-21 — Studio: the project of a request and the control-plane client
Patches 0005-0009 (topic context), files under apps/studio/lib/api/self-hosted/. One server
process serves many projects; what it knows of a request's project comes from the control
plane's answer and is held for that request alone. No route calls these yet: the request guard
(a later patch) verifies the assertion, calls resolve and runs the route inside the context.
- limits.ts: limits() - SUPAPACE_LIMITS parsed at the first call: exactly the fourteen members,
  each a positive safe integer. parseLimits(text) throws; orStop(read) logs one line and exits
  1. Nothing is read at import: the build's prerender starts the server without the node's
  environment. So a bad setting stops the process at the first use, not at start;
  checkSettings() (exported: limits, then the key file) is for a start hook of a later patch.
- project-context.ts: Assertion {text, ref, iss, sub, name, role, purpose} (as verified);
  ResolveAnswer (the socket's members); ProjectContext = the answer + principal {iss, sub,
  name}, role, purpose, assertion (the text); projectContext(assertion, answer) (frozen;
  refuses another ref); runWithProject(context, fn); getProjectContext() throws ProjectError
  500 no_project_context outside a request. ProjectError(status, code, message) holds nothing
  else. roleClass(role): rw for owner and developer, ro for read_only, else 401 bad_assertion.
- dash-socket.ts: resolve(assertion), keys(assertion), dropProject(ref), checkDsn(dsn, pgcap?),
  MAX_ANSWER_BYTES (64 KiB), MEMORY_ENTRIES (4096). Settings at the first call, a bad one stops
  the process: SUPAPACE_DASH_SOCKET, SUPAPACE_DASH_DATA, SUPAPACE_DASH_KEYS (absolute paths),
  SUPAPACE_PGCAP (<IPv4>:<first port>:<last port>), <keys>/cache.key (43 base64url
  characters, an optional = and line end).
- util.ts: getConnectionString({readOnly}) - the context's dsn_ro when asked or when the role
  is read_only (none: ProjectError 403 no_read_only_login), else dsn_rw. The POSTGRES_*
  connection constants and their defaults are gone; outside a request it throws.
- generate-types.ts: sends x-connection-encrypted for the context's string; a caller's header
  of any spelling is replaced.
Caller rules:
- resolve and keys take an assertion whose signature the caller has verified; a warm entry is
  answered without asking the socket.
- Read the context before waiting on anything another request may complete: a callback run by
  another request runs in that request's context.
- A ProjectError is the answer {code, message} with its status; mapping it is the caller's.
One call: POST /v1/resolve or /v1/keys on the Unix socket, header X-Supapace-Assertion, no
body; bounded by socket_call_ms from its creation, response head 8 KiB, body 64 KiB.
- 200: fatal UTF-8, JSON, a closed schema (unknown members dropped); ref and api_url must be
  this project's; dsn_rw present exactly for the class rw; each string through checkDsn; both
  logins on one port; service_role_key only for an owner under purpose reveal. A 200 that
  fails a check is 503 project_unavailable.
- Passed on with status and code: 401 bad_assertion, 403 not_a_member, 404 not_here, 429
  rate_limited, 503 unavailable. Every other answer is 503 project_unavailable.
- No answer (no connection, no response head in time, connection ended before a head): for
  resolve the disk entry, else 503 project_unavailable; for keys always 503. Once a head has
  arrived the socket has answered: no disk entry, whatever follows.
Caches (resolve only):
- memory: key (ref, iss, sub, role class), resolve_memory_s (60 s), at most 4096 entries
  (expired swept, then the oldest dropped); requests of one principal that arrive together
  share one call. A member removed from a project can be answered from a warm entry for up to
  that time.
- disk: <SUPAPACE_DASH_DATA>/<ref>/cache/<rw|ro>.bin = 12-byte nonce, AES-256-GCM of the
  answer's JSON, 16-byte tag; associated data <ref>:<class>; 0600 in a 0700 directory; written
  by rename at every answer of the socket; never written or touched on a read; not used when
  its modification time, or the answer's own `at` inside the sealed bytes, is older than
  resolve_disk_days or more than 60 s ahead of the clock (so a restore that drops file times
  revives nothing). Before a write, at most 64 leftover <rw|ro>.<16 hex>.tmp names are removed.
  Per role class, not per member: on silence any member the gateway admits gets the class's
  entry. Never copied into memory.
- dropProject(ref) removes the project's memory entries and its cache directory.
checkDsn accepts postgresql://<login>:<password>@<proxy address>:<port>/postgres?sslmode=disable
and nothing else: login postgres or supabase_read_only_user; password of printable ASCII,
every byte outside A-Z a-z 0-9 - . _ ~ as %XX in upper case; the port in the proxy's range,
canonical decimal; at most 512 bytes. Same vectors as internal/dashcfg (testdata/dsn.json).
Its messages never hold the string.
Known limits:
- Which postgres-meta is asked, the header-encryption key, and every route that answers from
  the process (project, settings, configuration, keys, snippets, profile) are unchanged here.
- A stand-in or fixture that seals an answer must take `at` from the clock: a fixed date stops
  being served from disk seven days later.
- The memory lifetime is counted on elapsed time (performance.now), not the wall clock.
- Upstream's tests of the removed constants are skipped in place.
- Unit tests: studio/build.sh test (an HTTP server of the test on a Unix socket).

### 2026-11-21 — internal/repl: fetch (supapaced replicate fetch)
`repl.Fetch(ctx, in, plan, dest, st)` writes objects of the store below the job's fetch
directory with the subject's read-only credential; `supapaced replicate fetch` runs it (one key
pair in /cred, the plan at /job/plan, a regular file; the destination /fetch).
- By plan (a project): every jobio.PlanRow is checked before the first request — a repository
  path of the job's own stanza (walname.RepoPath), an admitted timeline, a key built by Key, no
  duplicate, a version id of the right shape, a size within its kind's bound — else code path.
  A row without a version id takes the oldest version that is an object. Every body is checked
  against its row: the version the store answered, the size (exact; an info file's row carries
  its kind's bound), the sha256 when the row has one. At most 262,144 rows (too_large above).
- list_current (subject cp only, no plan): lists the stanza's two trees ("archive/<stanza>/",
  "backup/<stanza>/"), takes write-once kinds at their oldest object version and the four info
  files at their newest, never a delete marker; keys the layout refuses are skipped. Reports
  newest_set (the newest label whose backup.manifest it fetched; none is code missing) and
  newest_segment (the highest segment number fetched, whatever its timeline; may be absent).
- Writes: every directory opened from its parent's descriptor without following a link,
  created 2750; files created exclusively (O_CREAT|O_EXCL, never through a link), 0640; a file
  that fails is unlinked. A stale or linked target fails with code path; /fetch must be empty.
- Bounds: at most max_bytes written in all (too_large); each version listing at most
  ListCurrentMaxPages (2,048) pages (code store); the program ends within FetchBound(max_bytes),
  the fetch deadline for that quota less 60 s; each listing page 60 s, each GET 60 s plus its
  object's bound at 4 MiB/s; each connection attempt 10 s. The job's deadline and max_bytes must
  come from one quota figure.
- Codes, repl.Codes("fetch"): input, credential, path, missing, mismatch, quota (EDQUOT,
  ENOSPC), too_large, store, result.
- Trust: a holder of the write credential can offer older info files or deny the fetch, never
  other content under a write-once name; whoever controls the listings can offer an older state
  unseen.

### 2026-11-21 — Logs by container: a project's and the node's

What it provides
- GET /v1/projects/{ref}/logs?container=cluster|rest&tail=N and
  GET /v1/node/logs?container=gateway|pooler|proxy|platform-db&tail=N answer
  {"lines":[{"container","at","text"}],"notes":["..."]}. A project's container is optional (both,
  merged by time); the node's is required. tail is 1 to 1000, default 100. Any other query key, a
  repeated key or a value outside the lists is 400 before the daemon is asked.
- adminapi: LogLine, Logs (the answer and what the daemon returns), LogsMaxTail (1000),
  LogsMaxBytes (1 MiB of text), LogLineMax (16 KiB), LogAtLayout
  ("2006-01-02T15:04:05.000000000Z": UTC, nanoseconds, fixed width, so string order is time order;
  the API's other times are in seconds), ProjectLogContainers, NodeLogContainers.
- The daemon's capabilities, asserted at use: Logs(ctx, ref, container, tail) (container "" = both)
  and NodeLogs(ctx, container, tail); each returns at most tail+1 lines a container, so a cut is
  known. supapaced's projectLogs and nodeLogs implement them; until ops offers them both routes
  answer 409 conflict "logs are not available on this node: ..." (after 400 and 404).
- supapace project logs REF [--container C] [--tail N]; supapace node logs --container C [--tail N].
  stdout is the body; stderr lists "CONTAINER TIME | TEXT", then the notes. Exit 0 on 200, 1
  otherwise, 2 on a usage error.

Contracts
- A project's lines come only from containers labelled with its ref and the role cluster or
  postgrest, read by id; task and job containers are not included. The node's come from a closed
  map: gateway sp-gateway, pooler sp-pooler, proxy sp-pgcap, platform-db sp-platform-db; an absent
  one is a conflict naming it. A shared container's lines are never under a project, whatever
  they say.
- container is set by the daemon from the container it read; at is Docker's own time prefix. The
  API fails the whole answer (500) on a line of a container the route does not serve or with a
  time outside LogAtLayout, and neither answers nor logs its text.
- Text and notes lose invalid UTF-8, C0 and C1 controls (CR, LF, ESC included; a TAB becomes one
  space) and Unicode
  Cf, Zl and Zp (bidi overrides among them); the CLI cleans again. JSON consumers get valid UTF-8.

Bounds
- The answer: the newest tail lines, at most 1 MiB of text (newest kept), no line over 16 KiB;
  each cut is a note, and there is no note without a cut. At most 16 daemon notes of 1 KiB.
- One read: at most two at once; a third waits at most 15 s for a slot (then a conflict saying two
  reads are running), and a read that has its slot runs its Docker calls within its own 15 s.
  A call over the Docker client's
  output caps (4 MiB of stdout, 64 KiB of stderr) is asked again for half the lines, down to one;
  the note says how many were read. The lines are always the newest. A container that writes its
  log to stderr (the database, PostgREST, the gateway) thus yields at most 64 KiB a read.

Errors
- Daemon refusals wrap store.ErrConflict (match with errors.Is) and are answered 409 with the
  reason: no slot, past the deadline, an absent node container, a newest line over the cap, a
  read that failed before its deadline (a container replaced mid-read: "try again"; the daemon
  logs one fixed line with the container's role and the exit status, nothing Docker printed).
- While the routes answer 409 the CLI prints, per container, the command to run on the node:
  docker logs --timestamps --tail N NAME 2>&1 | cat -v (both streams filtered).

Known limits
- On a terminal narrower than a long line, a wrapped row can look like a line of its own; use the
  JSON on stdout or less -S. Docker splits a long line into 16 KiB chunks: their time stamps can
  appear inside the text, and a tail may begin with a line's last chunk.

### 2026-11-21 — agent: recovery start and re-key; pgsock: startup parameters of platform sessions
internal/agent/recovery.go starts a restored data directory, reports its promotion and gives
it the platform's passwords. Layout 2 only.
- EnsureRecovery(ctx, Spec, pgconf.RecoveryTarget) error. Order: spec check; layout 2 (else an
  error naming the layout); pgconf.RecoveryPins (a refusal wraps pgconf.ErrGUCValue and
  touches nothing); state.json compared (ErrEpochDivergence, ErrStaleGeneration); any
  pg-<ref> removed — a failed removal ends the call, so one directory never has two
  servers; platform files rendered (override file by OverridesPinned, archive binary);
  create, start gate, start; state.json written with phase R, the init's pid and start time.
- Its argv is the first boot's (every hardening flag, no network, no access-file mounts: the
  image's own files stand at the pinned paths) without the password variable, with label
  supapace.phase=R and no configuration or image label. Command line: the image's pins,
  pgconf.Pins, pgconf.RecoveryExtensionPins(), recoveryStartPins, then
  pgconf.RecoveryPins(t) — nothing after it, the chosen target last. A line of the restored
  system file does not override a pin.
- recoveryStartPins, for the recovery start only: pre_auth_delay=0; pg_net.database_name and
  cron.database_name empty (no database has an empty name: the HTTP extension's worker and
  the scheduler's launcher cannot connect, so neither runs anything the restored database
  defines); autovacuum=off; max_logical_replication_workers=0 (a restored subscription gets
  no apply worker). The two workers are started again every second after the
  promotion, two log lines each, until the container is stopped; none starts during replay.
  The normal start after it carries none of these.
- It never wipes and never bootstraps. Without the password variable the image initialises
  nothing: an empty data directory ends as a failed start ("is not running after docker
  start") or an exited container, never as a fresh cluster.
- A failed start leaves state.json as it was and keeps the container for its logs; the next
  EnsureRecovery, EnsureCluster or StopCluster removes it. A phase-R container is never
  adopted: EnsureCluster removes it and makes a normal start.
- RecoveryState(ctx, Spec) (promoted, exited bool, err error): needs state.json at phase R of
  the spec's epoch (else an error and no session). exited comes from Docker's record alone
  (absent or not running). promoted comes from one bounded session without a password to
  the recorded process (bootstrap.InRecovery). Not promoted and no error: pgsock.ErrConnect,
  pgsock.ErrNotSocket, a budget error of the dial or of the statement, SQLSTATE 57P03. Any
  other failure: exited when the container stopped meanwhile (a session cut by the server's
  own exit), else an error — pgsock.ErrPeer for another process than the recorded one, a
  refused login, a malformed answer. The answer is the restored cluster's word about itself.
- Caller rule: RecoveryState never ends a wait. A server that neither exits nor promotes
  reads "not promoted" for ever; the caller polls under its own deadline and stops the
  container when it passes. A start that exits at once can fail EnsureRecovery instead.
  Stop the recovery start soon after the re-key: it logs until it is stopped.
- Rekey(ctx, Spec) (timeline int, err error): one session without a password to the recorded
  recovery start: bootstrap.Rekey (the password statements first), bootstrap.ReadTimeline,
  bootstrap.ResetStatementStats (best effort: logged with the ref, 256 sanitised bytes,
  never returned). It does not ask whether the server is in recovery. Errors are cleaned
  and keep *pgsock.ServerError (25006 on a server still in recovery) and the budget
  sentinel. It can be repeated after a cut at any statement: no password is needed.
- Stopping a recovery start is StopCluster. Pass RecoveryState and Rekey the spec given to
  EnsureRecovery.

pgsock.StartupParams. The common list (every platform session; internal/bkjob sends it as
the jobs' PGOPTIONS) now has synchronous_commit=local — a platform write is durable on this
server alone and never waits for a standby named in the system file — and post_auth_delay=0.
StartupParams(true) adds nineteen parameters only a superuser session sends
(superuserParams, each with its reason): event_triggers=off, session_preload_libraries
(empty), log_statement=none, log_min_duration_statement=-1, log_min_duration_sample=-1,
log_transaction_sample_rate=0, log_duration=off, log_min_messages=warning,
log_min_error_statement=panic, debug_print_parse=off, debug_print_rewritten=off,
debug_print_plan=off, track_activities=off, pgaudit.log=none, pgaudit.role (empty),
auto_explain.log_min_duration=-1, pg_stat_statements.track=none,
pg_stat_statements.track_utility=off, plan_filter.statement_cost_limit=0.
- They are in force from the startup packet in every start kind, above any setting of the
  login role, the database or the system file. A platform session therefore does not load
  the image's session-preloaded library, shows no statement in pg_stat_activity, keeps none
  in the statement statistics, and a failed or killed statement is logged without its text.
- A role that is not a superuser is refused (42501) when it sends one of the sixteen the
  server reserves to superusers; the three debug_print_* are settable by any role.
- The lists are pinned by TestConfig_StartupParameters,
  TestStartupParams_SuperuserListIsTheReviewedNineteen and the LIST and SUPER lists of
  test/harness/experiments/e15.sh; each parameter has a case against the pinned image that
  fails without it (session_cluster_test.go, session_system_test.go). An image bump re-runs
  them before the bootstrap baseline is regenerated.

bootstrap: the drift check does not report a pinned name as missing from the command line
when the platform session sets that name itself (it reads source "client" there); the pin
is the container's command line, covered by the configuration label. For such a name it
reads the settings catalogue's rows for every role and reports "… is set for every role of
a database, not only on the command line". Lines of the system file are still reported for
such names (pg_file_settings).

Known limits. Settings of the system file that the command line does not pin are the
project's own: one that stops the server, moves its socket or names a start-time script
fails the platform's sessions, and with them a restore, for that project only; in a normal
start so does pre_auth_delay, for that project's own sessions. The same holds when the
platform's login role lost its login right or its superuser attribute, or the database is
closed to connections. A restored subscription runs nothing in a recovery start: no logical
replication worker is allowed there (and a backup holds no replication slot). Every read in a
platform session is answered
by the cluster and can log itself; none carries a secret. Password verifiers are written
to WAL and to the role catalogue, as at first boot.

### 2026-11-21 — bkjob: stanza-create, backup and check; the data-directory pre-check
internal/bkjob, inside a job container (data directory read-only at /var/lib/postgresql/data,
socket, /spool, /repo). Dispatched by `supapaced job stanza-create|backup|check`.
- StanzaCreate(ctx, in) / Check(ctx, in) (jobio.CheckJobResult) and Backup(ctx, in)
  (jobio.BackupResult): pre-check, the tool, then a final Push whose result is the `push`
  member (never nil on success). check and backup run a push loop beside the tool (a pass,
  then 0.5 s): the tool waits for its WAL in the repository. The loop is stopped by a flag
  between passes and waited for before the final push, so two pushes never overlap.
  stanza-create has no loop (no stanza yet): one push after it.
- Backup refuses any in.Type but "full". The set is read from `info --output=json` (its own
  read bound of 8 MiB, about 650 bytes a set): exactly one stanza of in.Stanza, the newest
  label; label ^[0-9]{8}-[0-9]{6}F$, type full, segments of 24 hex digits on one timeline
  1..2^31-1, LSNs, times from the tool's unix seconds in UTC with stop >= start > 0.
- Codes (bkjob.Codes, the same five for the three kinds): login (exit 56 or 27 with the tool's
  "unable to check pg1: [DbConnectError]" warning line), archive_timeout (exit 82; the message
  names the loop's last push failure, else a late lane), pgbackrest (any other tool failure,
  a failure of the final push with the push's code in the message, a backup type other than
  full, an info answer out of shape), tablespace, symlink. A push's own codes never pass out.
- Messages: the passphrase replaced, cleaned with pgsock.Sanitize, at most 256 bytes.
- precheck(root): walks from directory descriptors, opening only directories with
  O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK from the parent's descriptor; any link is symlink, any
  entry of pg_tblspc is tablespace; a directory replaced by a link or a non-directory before
  its open is symlink; an entry gone is skipped; FIFOs, sockets, devices and files are passed
  over (the tool skips special files itself). Bounds: depth 64, 2^24 entries; past either,
  or a directory that cannot be listed, is symlink ("not walked whole").
- Known limits: the pre-check is a best effort — a link made after the walk is stored by the
  tool; the controls are the job's mounts and absent network, and the restore job, which
  refuses a set whose manifest holds a link. Entries a loop pass set aside are listed only
  when the job succeeds (the failure document has no push; the message counts them). An entry
  whose type the listing does not give is symlink ("not walked whole"), never looked up by
  a path. An info answer at its bound fails the backup (pgbackrest: too many sets). check takes
  no lock in pgBackRest
  2.58; stanza-create and backup exit 50 on an unwritable lock path (pgbackrest).

### 2026-11-21 — bkjob: restore, serve and seed jobs
The restore, serve and seed programs of internal/bkjob, dispatched by supapaced job KIND.
- Restore(ctx, in): restores set in.Set into the empty data directory. First it reads the
  set's manifest with the tool's repo-get backup/<stanza>/<label>/backup.manifest (only that
  path, the job's environment, never --raw), streamed: at most bklimit.SetFileMax bytes and
  1 MiB a line, the tool stopped at the verdict. Refused before anything is written:
  any pg_tblspc entry or link (code tablespace); a [backup:target] entry other than pg_data
  of type path, a [target:file]/[target:path] key outside walname's set-file form, a
  malformed or oversized manifest, any repo-get failure (code set_invalid).
  Then restore --set=<label> --type=none, or --type=standby --target-timeline=<n>.
  On success: none writes recovery.signal (O_EXCL|O_NOFOLLOW); standby renames the tool's
  standby.signal (a regular file) to recovery.signal. Result {"ok","mode"}.
  Codes: tablespace; history_mismatch (exit 58); set_invalid (75, a signal, a manifest
  refusal); pgbackrest (anything else, a data directory that is not empty). A failed job
  leaves the tool's files and no recovery.signal; the caller wipes before the next restore.
  Messages never hold the passphrase or the set's key (also a key cut at 256 bytes).
- Serve(ctx, in, rspool): answers the archive binary's requests until ctx ends (SIGTERM),
  then exit 0 with {"ok","served","none","refused","last","last_none","last_segment"}.
  req/ and out/ are opened once without following links; a non-directory there is
  replaced; failure code rspool. A request must be a regular file of in.UID named as
  walname.Request; anything else is unlinked unread (directories stay). Each pass answers
  at most 8 requests without a waiting answer, newest ctime first. A name answered
  in.MaxAnswers times (cap bklimit.ServeMaxAnswers) is removed unanswered, so the server
  times out and stops instead of promoting. An unadmitted timeline is answered <name>.none
  without the tool; archive-get exit 1 is <name>.none; other failures retry. A file answer
  is checked against SegmentMax/SmallMax and copied to out/.tmp-<name>-<16 hex> (exclusive,
  no link), fsynced and renamed. Old .tmp- entries in out/ are removed at start.
  last_segment: highest segment number answered with a file. none: last 64 names.
  A kill (deadline) leaves no result line.
- Seed(ctx, repo, fetch): checks all of fetch/ first (directories and regular files only,
  names [A-Za-z0-9_.+-]{1,255}, at most 32 levels; failure leaves repo/ untouched), then
  empties repo/ (rmtree.Remove per directory, unlink otherwise; repo/ is a mount) and copies
  by descriptor: directories 0750, files 0640, exclusive and unfollowed; each file is synced
  before it is closed, each directory after its walk, repo/ last. Result
  {"ok","files","bytes"}; failure code seed. A failed copy leaves repo/ partial; running
  the job again over the same fetch/ is correct. A fetch/ carrying pgBackRest's latest
  link is refused.
- The manifest check also reads backup.manifest.copy when the repository holds one, by the
  same rules; two manifests with different keys are set_invalid. Serve's listing returns
  after the current batch once its context ends.
- Known limits: Serve's per-name counts reset past 65,536 names.

### 2026-11-21 — agent: job containers, the backup network, two node-check rows
- `RunJob(ctx, JobSpec) (JobResult, error)` runs one job of a subject (a project ref or `cp`)
  in the worker image and returns its exit code, its result line and the tail of its standard
  error. Kinds: push, stanza-create, backup, check, restore, serve, seed (no network, the
  subject's ids) and replicate, fetch, probe (the backup network, 65530:65530, for replicate
  and fetch with the subject's group). Every kind: no capability, no new privileges, the
  platform's seccomp profile, read-only root, a private /tmp, `--ipc none` (no /dev/shm),
  memory = swap, a pids limit, one CPU, `GOMEMLIMIT` 32 MiB under the memory limit (it does
  not cover a tool the program starts); entrypoint `/supapaced`, command `job <kind>` or
  `replicate <mode>` (copy or rebuild from the input, fetch, probe).
- Mounts per kind, nothing else: push spool, repo; stanza-create, backup, check data (ro),
  sock, spool, repo; restore data, repo (ro); serve data (ro), rspool, repo (ro); seed repo,
  fetch (ro); replicate repo (ro), the index file (ro), /cred (ro); fetch fetch, /cred (ro);
  probe /cred (ro). Always the daemon's executable at /supapaced (ro) and the job's directory
  at /job (ro: input.json and the spec's files, 0444 in a 0755 directory).
- Limits: 512m/256 pids/128m tmpfs for the six worker kinds, 128m/64/16m for seed, 256m/64/64m
  for fetch and probe, `MemMB` (default 256, at least 128) for replicate.
- Name `job-<subject>-<kind>`, labels supapace.role=job, supapace.ref, supapace.job,
  supapace.kind. A probe: `Subject` is the bucket role (`projects` or `cp`), name
  `job-probe-<role>`, ref label and files `probe-<role>`, id may be 0, ids unused.
- Refused before anything is created: an unknown kind and `recover`; a subject that is no ref,
  ids outside the project range (`cp`: 70:70); no id or deadline; an input whose kind, subject
  or job differ from the spec's; a replicate input without mode copy or rebuild; a passphrase
  for another kind than the six, any other secret name; a credential for a worker, none for a
  networked kind, or one that is not exactly 2 lines (probe 4) without a final newline or an
  empty field; `MemMB` on another kind; an `Env` name outside `^SUPAPACE_[A-Z0-9_]{1,100}$`
  (and, for a networked kind, one holding PASS, SECRET, KEY or TOKEN) or a value that is not
  one printable line; a file name outside `[a-z0-9][a-z0-9._-]{0,63}` or `input.json`. A
  networked job is refused with ErrContainment while containment has failed or the `backup`
  network is not the platform's. `JobSpec.Addrs` is not read: a program's address list is its
  `SUPAPACE_S3_ADDRS`, and what a job can reach is the node ruleset's set.
- Source check (`ErrHostState`, match with errors.Is; nothing launched or made): every mount
  source must exist, not be a link, be a directory (the index file and the executable: a
  regular file) and be owned uid and gid by the subject (data, sock, spool, rspool, repo), by
  65530:<gid> (fetch, made by root when absent, after the other sources passed), by root
  (index, executable, job directory) or by 65530:65530 (the credential file). The daemon's
  executable must be root's: a daemon run from a binary of another owner starts no job.
- Secrets: `Env` and `SecretEnv` go through `<jobs>/<id>.env` (root 0600), removed as soon as
  `docker run -d` returns; from then the passphrase is in Docker's record of the container
  (root and the socket's group) until the container is removed. `Cred` is written to
  `<jobs>/<id>.cred` (65530:65530 0400, jobs directory root 0700) and mounted at /cred; it and
  the job's directory are removed with the container. The index file must be readable by
  65530 (0444).
- Lifecycle: every job container of the subject is removed first, whatever its kind and
  state — if one stays, nothing is started; the container runs detached and is polled every
  second; at `Deadline` it is killed and removed (`TimedOut`); when ctx ends it is stopped
  (`docker stop -t 10`) and its result read as after any exit — ctx's error is returned only
  when no line was read. The calls after a job (stop, output, removal) have 60 s from the
  job's end. A removal that fails after the job ended is logged and the result returned; the
  leftover goes before the subject's next job or at the next daemon start. Callers must not
  run two jobs of one subject at once: the launcher has no lock.
- Result: the last newline-terminated line of the whole standard output, at most 1 MiB; more
  than 4 MiB of output, no terminated line or a longer line give an empty result. `Stderr` is
  the last 4 KiB of the first 64 KiB, sanitised.
- `KillJobs(ctx, subject)`: the subject's job containers and files (`probe-projects` and
  `probe-cp` name the probes); "" removes every job container, every container labelled
  supapace.phase=R and everything under the jobs directory. Each removal has its own 60 s.
- `SetReplicatorQuota(ctx, mb)`: uid 65530's quota on the repository filesystem; 0 clears it.
- `EnsureBackupNetwork(ctx)`: bridge `spb0` on the node's backup subnet, IPv6 off, no other
  option; a network `backup` with anything else is refused, never changed; a create that
  loses a race checks the network the other made. Leaving it is the node ruleset's: the
  declared store addresses only, nothing between members, nothing to or from the node. A
  job's resolver is 192.0.2.1: no lookup leaves the node.
- Node check: `repo-filesystem` (blocking everywhere): the repository root is the topmost mount
  at its path, XFS, mounted usrquota,nosuid,nodev,noexec, and on another device than the
  projects directory; `protected-hardlinks` (informational on a development node):
  fs.protected_hardlinks is 1; `docker-networks` accepts `backup`.
- internal/backup: a mount-source refusal is matched with errors.Is(err, agent.ErrHostState).
- Test node: the host's build is mounted read-only at /opt/supapace/build; node-init.sh
  installs root-owned 0755 copies into /opt/supapace/bin at boot and on
  `docker exec <node> /usr/local/bin/node-init.sh install-bins`. `make reach`, `reach-dash`,
  `reach-reboot` and `harness-test` install first; after any other rebuild on a running node
  (a test binary built into bin/, an experiment script) run install-bins before using it. A
  binary that did not change keeps its file, so a running daemon's /proc/<pid>/exe still names
  it; one that changed is replaced by rename — the daemon then runs its old program, its jobs
  the new one, and the suite, which finds the daemon by that link, needs the daemon restarted.
- Known limits: a job at a project's uid runs beside that project's cluster with shared
  directories but separate pid, mount and IPC namespaces; a daemon killed mid-job leaves the
  container and its files until its next start; the environment file is synced to the
  platform filesystem before it is removed.
- Node tests (reach tag, bare node with the object-store stand-in, as root):
  `go test -c -tags reach ./internal/agent`, run `-test.run '^TestJobReach_'`; the test
  binary is the job's program there, and the node's installed daemon binary for one test.

### 2026-11-21 — test hardening, second part
- Gateway tests: serve a test server with goServe, never a bare go Serve. It counts the running
  handlers. A cleanup that restores a package global (a seam, the limits) calls stopServers(t)
  first: it closes the test's own servers and waits (20 s at most) for the handlers of those and
  of its parent tests' servers. A handler may still read the global until it returns.
- Bootstrap static tests read the package source embedded at build time (the source variable,
  go:embed *.go), not the working directory: a checkout under a running binary changes nothing.
  Use parseSource and fs.Glob(source, "*.go"), never parser.ParseFile on a path.
- A control session in bootstrap tests sends only the startup parameters it needs (rawDial);
  to leave a role's statement_timeout out of its own query, set only that one to 0.
- The shared test database of a package lives 4 h as a backstop (the watchdog removes it when the
  test process ends); a -count run outlives 30 min. Use 14400 in a new package's startDB.
- A process killed with its group counts as ended when it is gone or a zombie: its new parent
  (init or a subreaper) may reap it late. Wait with waitDead (10 s), not a short loop.
- Search a stored key set for the quoted member name ("x5u"), not bare letters: a random key's
  base64 may contain them.
- A helper that repeats is stopped after N runs have ended, bounded at 30 s, not after a sleep.

### 2026-11-21 — saga: the restore operation

internal/saga/restore.go, restore_submit.go. A restore replaces a project's data in place with a
backup set and the archive after it: to a time, a WAL position, or the end of the archive; from
the project's repository or from the off-site store.

Submit
- Runner.Submit(ctx, "restore", ref, params): params are exactly {"to","timeline","from"}.
  to: "latest", an RFC 3339 time, or "lsn:<hex>/<hex>". timeline: 0 = the newest recorded one.
  from: "" = the default (local), "local", "offsite".
- The timeline followed is the one named, else the newest recorded; it is rendered as its decimal
  for every target, the end of the archive included ("latest" is never rendered: the server
  would follow the newest history the archive holds, a branch no restore finished included).
- Rules run before the store is touched, in this order: target (pgconf.RecoveryPins), window,
  source, disk quota, repository quota, replication pause. Nothing is written on a refusal.
- Errors: a target outside the backups' window is a *store.WindowError (errors.As); a target the
  recovery pins refuse wraps pgconf.ErrGUCValue and store.ErrConflict (the admin API answers 400
  bad_request); every other refusal wraps store.ErrConflict with its reason (409 conflict).
- The set is chosen from the recorded sets, never from repository files: the newest that stopped
  at or before the target on the lineage of the timeline followed. Lineage of timeline k: the
  sets on k, plus — when the restore that recorded k is known (the timeline row names its
  operation, whose parameters name its set L) — the lineage of L's timeline up to L's stop, down
  the chain. A timeline whose restore is not known contributes its own sets only.
- The source becomes off-site without being asked on a node that has no state file of the
  project, and for a set that stopped before the repository's seed time; off-site needs the store
  declared and a set recorded as replicated and listed.
- Also refused: the repository quota full by the last push's quota report or by the newest push
  job's code (not on a node without a state file, where the figure is stale); with the store
  declared, a replication paused for its budget (a restore replicates before it wipes).

Steps (operation.step), in order
- T1 target rendered again (refusal: final, invalid_target, nothing changed); on a node without a
  state file of the project: directories, network and rendered files, no first boot.
- T2 project restoring, route draining, PostgREST stopped. T3 cluster stopped and removed.
- T4p slot taken; push jobs until one reports the spool empty (bound: bklimit.PushLoopMax, then
  final push_incomplete). T4r replication, then what the repository holds is recorded and compared
  with the timeline rows; a difference sends the restore off-site.
- T5a (off-site): only after a copy job of T4r in the same pass ended complete (mode copy, not
  stopped, not skipped) — else back to T4p; then the fetch directory emptied and the fetch job.
- T5b (off-site): the seed time is recorded, then the seed job, which empties the repository
  and copies the fetched range in; the held histories are then the fetch plan's.
- T5 "wiped" recorded, then the data directory wiped: the first step that changes it.
- T6 restore job, mode none; after a history_mismatch one standby retry with the timeline
  followed when the set lies on it, else the off-site store. tablespace is final. The job's
  reported mode must be the one asked.
- T7 the timeline this recovery will create is chosen, then the recover job. T8 re-key with the
  spec the recovery start was given, the new timeline confirmed (t8_done in the same
  transaction); the recovery start is stopped on every outcome.
- T9 normal start and check. T10p, T10r, T10c, T10b, T10s: push, replicate, check, full backup,
  replicate; a check or backup that ends tablespace or symlink is final.
- T11 PostgREST, route active, fetch directory removed, done and slot freed in one transaction.

Re-entry and attempts
- A step reads only jobs above the operation's job floor; every rewind and every op retry raises
  it, so the steps passed again submit fresh jobs. A step that needs an earlier step's job of the
  same pass and finds none goes back to that step (T4r to T4p, T5a to T4p, T5b to T5a, T6 with an
  unseeded off-site source to T5a).
- Failed or interrupted job at T6: back to T5 (wipe first). At T7, and any failure of T8 before
  t8_done: back to T3. A seed that finds no fetch directory: back to T5a.
- A rewind costs an attempt unless a job that was already counted caused it; cancelled and
  interrupted jobs are not counted at their end, so their rewind is. Five attempts, then failed
  with the cause's code.
- T8 with t8_done set only stops the cluster: no second re-key.
- A failed restore leaves the project restoring, its route draining; op retry continues it, a
  new restore or a delete supersedes it. Its last_error ends with the state it leaves — data
  directory unchanged or replaced, or nothing on the node yet — the commands that leave it, the
  way back to the state before ("--to latest --timeline n") once the directory was wiped, and
  the first reason the source became the off-site store.

Shortfall (end-of-archive restores only)
- Compared by segment number: the highest segment the serve job handed out against the newest
  segment of the timeline followed as the last T4p push reported it (the off-site record's on a
  node that held nothing). Below it: the result's shortfall object and notice restore-shortfall;
  the restore still completes. A missing figure, or no serve result: "not checked" and the notice.
- The figure is what was handed to the recovering server, not what it replayed.

Result document (operation.result of a done restore)
- to, from, set, mode, reached_segment, new_timeline, previous_timeline,
  previous_newest_segment, seeded, shortfall (null, an object, or "not checked"), steps
  (seconds per step, parked waits included). A failed restore has none.

Parameters the steps add (operation.params; written member by member, others kept)
- set, set_start_segment, replaced, n, n_newest_segment, reached_segment, histories, newest,
  t7_started, t8_done, standby_tried, fetch_extra, seeded, shortfall, mode, times, clock, decided,
  wiped, switched.

Job parameters written
- recover: {"target":{"timeline", "time"?, "lsn"?}}, timeline a decimal;
  restore: {"set","mode","target_timeline"}; fetch: {"set","to","timeline","extra"}.

Codes of its own
- Final: invalid_target, push_incomplete, fetch_too_large, set_not_offsite, set_expired (T4r: the chosen
  local set was expired before the slot was taken),
  offsite_not_declared, tablespace, symlink, and internal for a stored job result out of shape.
  Counted: timeline_conflict, timeline_mismatch (notice timeline-mismatch).

Touches outside the package
- pgconf.RecoveryPins: with no target the timeline is "latest" or a decimal id (the end of that
  timeline's archive); with a time or a position, "current" or a decimal id, as before.
- adminapi: an error wrapping pgconf.ErrGUCValue answers 400 bad_request.

Caller rules
- SetJobs and SetRecoverer before Run: without them a restore fails with code internal.
- Every stored job result is checked for shape and bounds before use.

Known limits
- Nothing lifts a replication pause before its time; the refusal says when the pause ends.
- The stop after the re-key runs within what is left of the step's deadline (5 s at least); the
  step's own parameter writes have a bound of their own, so a re-key out of time rewinds.
- symlink at T10c/T10b is final also when the data directory could not be walked whole.
- Without a named timeline a restore follows the newest recorded one — also the timeline of a
  restore that failed after its re-key. After a control-plane recovery that lost a recorded
  timeline's row, that timeline is abandoned and is not followed.
- A restore job's refusal of a set (tablespace, link) comes after the wipe.
- A restore to a time after the last commit fails target_not_reached, five passes.
- Nothing here has run on a node yet.

### 2026-11-21 — Control-plane database: archiving, its move, the recovery start

internal/agent/platform.go. The control-plane database (container sp-cp-db, uid and gid
nodecfg.ControlPlaneUID = 70, no network, peer authentication over its socket only) archives
like a project's cluster, lives on the projects filesystem under quotas, and can be restored.

Where things are
- CPProjectDir()/{data,spool,rspool/{req,out}}: 70:70 0700; CPProjectDir() itself root 0700.
- CPDir()/sock (70:70) and CPDir()/etc (pg_hba.conf, pg_ident.conf, root 0444): unchanged.
- RepoDir("cp")/repo: 70:70 0750; RepoDir("cp")/fetch: 65530:70 2750, only during a restore.
- ToolsDir()/supapace-arch: root 0555, copied from beside the daemon's executable; its
  digest is part of the container's configuration label.
- CPDir()/initialised: the stamp, root 0444, empty. CPDir()/restoring: the restore marker,
  root 0600, empty. CPDir()/data.moved: the old tree after a move; this package never
  removes it.

Exported
- EnsureControlPlaneDB(ctx) error: refuses while the marker exists; sets uid 70's two
  quotas (nodecfg.CPQuotas) first and at every call, so a filesystem without enforced
  quotas stops it before anything is written; moves a database from an older build's
  CPDir()/data; stamps the node; starts or adopts sp-cp-db, re-creating it when its label
  differs. Command line adds archive_mode=on, archive_command=pgconf.ArchiveCommand (with
  its marker word, without which a backup is refused), restore_command=
  pgconf.RestoreCommand, archive_timeout=300; environment adds
  POSTGRES_INITDB_ARGS=--data-checksums (acts on an empty data directory only).
- EnsureControlPlaneRecovery(ctx, pgconf.RecoveryTarget) error: sp-cp-recovery, the same
  arguments without a restart policy and without the initialisation variable, role label
  cp-recovery, the recovery settings last. Only while the marker exists and sp-cp-db does
  not; an earlier sp-cp-recovery is removed first. On an empty data directory it exits 1.
- StopControlPlaneRecovery(ctx) error: stops (30 s grace) and removes it; absent is done.
- PrepareControlPlaneRestore(ctx) error: starts nothing. Refuses while sp-cp-db exists and
  while CPDir()/data exists. A first call (no marker) also refuses a non-empty data
  directory or repository, then writes the marker, makes the trees with their quotas and
  empties spool and rspool. A call that finds the marker also empties data and repo/ and
  removes fetch/. A removal task that fails is an error.
- ControlPlaneRecoveryState(ctx) (promoted, exited bool, systemID string, err error):
  exited is true for an absent or stopped container, and then no session is opened; a
  server that does not accept a session yet is promoted=false with no error; systemID is
  the database system identifier as an unsigned decimal, set once promoted.
- FinishControlPlaneRestore(ctx) error: stops the recovery start, removes fetch/, and
  last the marker.

The move (once, at the first ensure that finds CPDir()/data)
- Order: the old tree is checked (directories and regular files only), sp-cp-db is stopped
  and removed, the tree is copied to data.part with owners and modes, the projects
  filesystem is synced (syncfs on a descriptor opened before the copy; its error stops the
  move), CPDir()/data is renamed to data.moved, data.part is renamed to data.
- Resume by names alone: data.moved + data.part finishes with one rename; data.moved +
  data is done; the old tree alone (with or without data.part) copies again.
- Refused: data.moved alone; the old and the new data without data.moved.
- The copy does not watch the context: a deadline that passes during it fails the call
  after the move is complete, and the next call starts the container.

The stamp
- Written once the data directory holds PG_VERSION. A stamped node whose data directory
  holds no database is refused with a message naming the path, the stamp and the mount to
  check: no new database is ever created over an empty or wrong projects filesystem.
- Anything at the stamp's path counts as the stamp (it is not opened). It is part of the
  container's configuration label.
- Only a start on an unstamped node carries the image's initialisation variable; without
  it the image refuses to initialise an empty directory.
- A fresh node's first ensure therefore starts the database twice: once to initialise it,
  then — when it answers and the node is stamped — again without the variable; it returns
  when the second answers. An ensure waits for an answer (3 min at most; a stopped
  container or another session error ends it at once) only when it stamps the node in that
  call; on a stamped node it never waits.

Caller rules
- The archive binary must lie beside the daemon's executable at every ensure.
- EnsureImageFiles before EnsureControlPlaneRecovery and before a second
  PrepareControlPlaneRestore (the removal tasks need the seccomp profile).
- No job container of subject "cp" may run during PrepareControlPlaneRestore or
  FinishControlPlaneRestore; no daemon may run during a restore (the recovery start
  listens on the daemon's socket path).
- repo/ and fetch/ are emptied only by tasks at their owners' ids (70:70, 65530:70) on the
  control-plane image; root empties data, spool and rspool.

Errors
- All refusals are plain errors with fixed wording; none is exported for matching. The
  marker refusal contains "a control-plane restore is marked".

Known limits
- The quotas are set from the configuration at every ensure: a quota changed by hand is
  put back within a repair round. Change cp_disk_quota_mb or cp_repo_quota_mb instead.
- At uid 70's quota a write that needs WAL space stops the server; while recovery cannot
  write, Docker restarts it at its back-off. Committed rows are kept. Nothing reports the
  state in the node check yet.
- Nothing pushes the control plane's spool yet: it grows by one 16 MiB segment every five
  minutes at least.
- A daemon that dies during a fresh node's first start waits, when it comes back, until
  that start has answered; only then is the node stamped and the container made again
  without the initialisation variable.
- The suite's quota test keeps the node file's bytes in node.json.reach-orig while the
  quota is lowered and restores only from that copy; without a copy it changes nothing.
- A build older than this one must never run on a moved node; docs/operations.md has the
  four steps back.
- A database moved from an older build has no page checksums; a new one has.
- internal/agent/sys_linux_amd64.go and sys_linux_arm64.go hold the syncfs call number;
  another architecture needs its own file.

### 2026-11-21 — Studio: the request guard; how the server reads a path; a path ending in a space
Patches 0011-0013 (topic guard). The first request middleware of the dashboard's server
(start.ts), ahead of every other and listed once; it covers route handlers, server functions
and pages.
- lib/api/self-hosted/assertion.ts: verifyAssertion(text, now?) - the header
  X-Supapace-Assertion, checked as internal/dashtok checks it, on the same vectors: size,
  envelope (strict unpadded base64url), Ed25519 with <SUPAPACE_DASH_KEYS>/assert.pub (43
  base64url characters, at most one line end), a fatal UTF-8 decode, types and domains, the
  payload's bytes against their re-serialisation, times, SUPAPACE_NODE_ID. Every refusal is
  401 bad_assertion with one message. checkAssertionSettings() reads the two settings now.
- lib/api/self-hosted/request-guard.ts: guardRequest(ctx, getRouter), readPath(router,
  pathname) -> {segments, route, methods}, checkStart(). Order: assertion (401); the path it
  is handed - never the request's own URL - read with the router's decoder and matcher: first
  two segments api + ai|mcp: 404; a segment with the shape of a ref that is not the
  assertion's, any letter case: 404; under /api, no exact route with handlers: 404, no handler
  for the method: 405 with Allow (HEAD follows GET); then resolve, and the rest of the request
  inside the project's context. A ProjectError from any of it, or thrown further down, is
  answered {code, message}.
- lib/api/apiWrapper.ts rethrows an error named ProjectError (the module is shared with the
  browser's bundle: it must import nothing of self-hosted/).
- lib/api/self-hosted/start-check.ts: a server plugin (vite.config.ts, nitro plugins); at
  process start it calls checkStart(): limits, the control-plane client's settings, the
  assertion's. A server without one exits 1 before it listens, with one log line and no
  other: "supapace: <reason>; the server stops". The plugin is bundled into the server entry
  with its own copies of those modules: module state exists twice; a start hook proves
  settings and warms nothing for requests.
What the assertion binds: node, principal, project, role, purpose - not the request. Accepted:
exp > now, iat <= now + 5 s, 0 < exp - iat <= 60 s, whole seconds, no leeway. One assertion is
accepted again within its life, for any route of its project.
Answered before the guard, never by a handler: a GET or HEAD of an existing public file; a
path beginning // (308 to the same path with one slash); a path under /_serverFn/ without a
function id, and what normalises to one (the framework's 500 with its fixed body, no detail);
the HTTP parser's 400 and 431; 400 for an invalid percent sequence.
The build's prerender starts the server with TSS_PRERENDERING=true and no setting of a node,
and asks for the shell (GET, header X-TSS_SHELL: true). In that mode only a page passes: GET,
that header with the value true, no assertion, no path under /_serverFn/, first segment not
api in any case, no server handler on the matched route - all judged on the handed path.
Everything else is 401 and no setting is read. A process with the switch and any of
SUPAPACE_NODE_ID, _DASH_SOCKET, _DASH_KEYS, _DASH_DATA, _PGCAP, _PGMETA, _LIMITS exits 1 (the
test of _PGMETA is of its presence; the guard never reads its value). No request and no node
can choose the mode.
Caller rules:
- Every request to a built image needs an assertion; a container needs the node's settings
  and both key files or it exits at start (studio/build.sh gives its measured containers
  test settings and waits for a 401).
- The project comes from the context alone: never from a path parameter (the framework
  decodes parameter values once more than the path), a query, a body or a function's payload.
- Code that catches every error under the guard must rethrow a ProjectError. No secret,
  connection string or path in an Error message: upstream's 500 bodies and a server
  function's error answer carry the message.
- A setting added later is read by checkSettings() or checkAssertionSettings() - or it is
  checked at first use only - and joins the prerender stop's list and env.tsv.
- A route whose handlers are not an object of methods is answered 405 for every method.
studio/prove (run by build.sh prove; each `bash F IMAGE`; hosts need openssl 3 and curl):
- stand-ins.bash (sourced): the image as a node runs it, sp-dashstub socket and pgmeta, three
  projects, a key pair of the run; tok REF SUB ROLE [PURPOSE [IAT_OFFSET [LIFETIME]]];
  PROVE_PREFIX names what it starts. Answer times come from the clock.
- context.sh (72 rows): each request answered for its assertion's project (single,
  interleaved, one kept-alive connection, pipelined); refusals; the chain's order; start-up
  without settings; the prerender mode.
- manifest.sh (2,045 rows at this pin): from the image's own route tree (paths.mjs --routes,
  which must equal the non-deleted rows of routes.tsv): 401 without an assertion for every
  route, page and server function; 404 for another project's ref in every $ref position; 404
  for the routes not served; the guard's 404 for every deleted row, every method, with and
  without a slash; 405 with Allow; then the controls, the last on a server whose own project
  settings are marked: no page's HTML holds a marked value of the control plane or of the
  process, and a route that still answers a process value shows that the search finds one.
  It fails when a started row left no line. A release checks the build record's proofs member.
- paths.mjs SRV <paths.in >paths.json: reads its input first, starts the built server
  in-process, replaces the request-middleware chain by an observer, and records for each raw
  path {raw, href, segments, route}: the URL as the server's parser left it (null: answered
  400 unread), the segments the router matched on (null: no router asked), the route's full
  path. paths.in holds the fixed lines. Derived from the built route tree: for every route its
  mechanical forms (dot segments, capitals, slashes, another project's ref, encodings, a
  trailing space alone, doubled, before an empty and a non-empty query, as a segment, behind
  a dot segment), and every octet %00-%ff at eight places of three routes chosen from the
  tree. 15,846 vectors at this pin. It fails when the guard's readPath disagrees with the
  router, when a /_serverFn/ path reaches the route tree, or when a route's plain, dot-dot or
  capitals form does not match.
- Gate 45-paths: the generator's output, given 600 s, must be studio/prove/paths.json byte
  for byte. After a change of the pin or of a route: build.sh paths, commit, run
  TestDashPaths_ServerVectors.
- The build record has no pages_with_project_data and no pages_fetched; gate 55-record holds
  bypass, mcp_chunk_importers and listener.
internal/gateway TestDashPaths_ServerVectors: seven assertions over every vector, no
exception; among them that what the gateway forwards, the router matched on the segments the
gateway read, and that a path ending in an encoded space is answered 400.
Gateway, the first path rule (internal/gateway/dashpath.go; the sign-in model's ruleZero): a
path whose last segment, percent-decoded, ends in a space is refused, 400 bad_request,
whatever the query - counted with that rule's refusals, not forwarded, on project hosts and
the sign-in host. The server parses the decoded path as a URL a second time; a URL parser
drops a space that ends it and then resolves a dot segment it hid, so /project/<ref>%20,
/api/mcp%20? and /api/parse-query/x/..%20 were routed without the space. A return path of
the sign-in follows the same rule (it becomes /). A space elsewhere in a segment, or in the
query, is an ordinary character.
How the server reads a path (pin: router-core 1.171, start-server-core 1.169, Nitro 3 beta,
Node 24): the HTTP parser refuses a raw space, control and byte above 0x7e and accepts a raw
#; the request URL is parsed once (dot segments, backslash); the path is decoded once -
%25, %5C and the URL delimiters ; / ? : @ & = + $ , # stay encoded, controls are re-encoded -
and parsed as a URL again; the router decodes the same way again (no change), trims trailing
slashes and matches without regard to case. Path segments are never decoded twice.
Known limits:
- A route parameter value that ends in a space cannot be addressed: the gateway refuses the
  path (with an empty query the server dropped the space itself).
- Server functions are dispatched by the prefix /_serverFn/, not through the route tree; the
  vectors do not cover their handlers, the guard and manifest.sh do.
- A page's body streams after the guard's next() returned; a read of the context from a
  callback the response's consumer drives may find none (500, fail closed). No page reads the
  context yet.
- The assertion is not bound to a method or a path; it lives 30 s as minted.
- Studio has no request-body bound of its own; the gateway's caps are the only ones.
- manifest.sh's control for process values needs a route that still answers one.
- paths.mjs depends on the bundle exporting getRouter, startInstance and readPath by name.

### 2026-11-24 — pgsock guard uses the shared wire checks
- guard.go no longer reads lengths, subtypes or counts itself; it calls internal/pgwire:
  Header (backend and client message headers), AuthSubtype and the Auth* constants,
  ScramIterations (shape of the server-first message and its count).
- The guard keeps: the salt compare (constant time, against the platform's salt), the exact
  count 4096, the SASL mechanism list split, taking the payload after the subtype (b[4:]),
  and its own refusal of a negative body length.
- Refusals are unchanged: ErrScramParams, ErrNotScram, ErrCleartextRequested, ErrBudget keep
  their meaning; a non-canonical count now reads "malformed server-first message".
- Caller rule: keep the order in checkServerFirst: ScramIterations first, then the salt is
  read from field two (safe only after that shape check).
- guard_test.go: a source test forbids length, subtype and count parsing in guard.go.
  It reads guard.go only and is a tripwire; the behaviour tests are the proof.
- pgwire.Header and ScramIterations refuse a stated length or count that does not fit an
  int, so a 32-bit build cannot see a negative length or a wrapped count.
- Known limit: one test of the wire proxy (the largest stated length streams without an
  allocation) cannot hold on a 32-bit int; 64-bit builds only are tested.

## 2026-11-24 — control-plane tests on a host run

- The restore-marker test and the quota test of the control-plane suite skip, as their first
  statement, when the suite runs against a host (SUPAPACE_HOST=1): on a host the daemon is a
  system unit that logs to the journal and restarts outside the harness's hold, so these two
  tests would read a log file that does not exist and restart the daemon under other tests.
- The read-only control-plane test (data moved, socket stays) runs on both kinds of run.

### 2026-11-24 — Reach suite: off-site tests (test/reach/offsite_test.go)
Written ahead of the daemon's backup wiring: on a layout-1 node all three tests skip; with
SUPAPACE_BACKUP=1 they fail at once naming the layout (needBackups), and without a declared
object-store stand-in they skip, or fail with SUPAPACE_STANDIN=1 (needStandin). They need a full
node with the stand-in (make node-up; make reach exports SUPAPACE_STANDIN=1).
- TestReach24_RepositoryScope: A's push and replication jobs mount nothing of B; the replication
  job's /repo is A's, read-only; its /cred is the projects' write pair. Planted in A's repository:
  files under B's stanza name, a top directory named for B's ref, links into B's tree; none reaches
  the store under any key; every key beginning with A's ref is below "<ref>/" and names a path of
  A's stanza (control: a forged file at a valid name of A's stanza is uploaded). Known limit,
  logged: on the stand-in the write pair places delete markers; locked versions stay. A's set
  restored by hand with B's passphrase fails (control: with A's it restores).
- TestReach25_ObjectLock: a locked version is not removed by the admin keys, nor with the
  governance-bypass header (control: the same request without a version places a marker); forged
  empty overwrites of a segment and the info files become current; a restore --from offsite still
  completes from the recorded versions and a row written before it is present.
- TestReach29_Replicator: walk (links out, to the root and into B; a FIFO; a 100 GB sparse file;
  5,000 names of a timeline never admitted; a file of another uid; 14 levels; a name swapped for a
  link) — nothing planted is uploaded, the copy's notice detail counts every entry; write_once
  (history-rewritten, one version kept); copy_order (a set without backup.manifest is not uploaded);
  history_first (failpoint restore:T10r with the supervisor hold: timeline 2 stays local while its
  history is unreadable, segment-without-history, no info version; then both go up); budgets
  (upload_objects_per_day=1 pauses until 00:00 UTC, the notice gives a fill time, pushes and B go
  on); offsite_outage (the replication jobs' packets dropped in the inet supapace forward chain:
  pushes continue, last_ok and lag show it, the stand-in still answers the suite, catch-up after);
  repository_quota_full (1 GiB repository filled: segments stay spooled, B and the control plane
  push on, a restart with a larger disk_quota_mb recovers).
- Keys are read as "<ref>/<path>" (the harness declares no bucket prefix). Long bounds: a restore
  45 min; history_first up to about 105 min. The outage holds the drift tick, refreshed per push.
- Helpers local to the file: versionsAt/objectsOf/inStore (sp-probe s3 versions/head), waitKey,
  waitRepl, noticeCount, noticeEntries, waitNotice, archiveDir, plantRepo, segPath, handRestore,
  s3Client, s3Delete (signed DELETE with an optional bypass header), restoreLong.

### 2026-11-24 — test/reach: restore tests and the restore drill
test/reach/restore_test.go (tag reach): TestReach30_Restore, TestReach31_RestoreDrill,
TestReach32_Switch. Written ahead of the daemon's backup and restore wiring: not yet run.
- Reach30: refusals of a restore request (out of the window, an unrecorded timeline, a full
  disk); the recovery start (no network, phase R, removed by a daemon restart); a daemon killed
  at restore:T7 and restore:T8; time and position targets; a spool of more than one push job's
  worth pushed empty before the wipe, and the shortfall; restored settings and restored content
  (role settings, a login trigger, a password check, a scheduled job) that must not delay, stop
  or observe the re-key; failed restores: exactly five passes, restart refused, delete, op
  retry, superseded. Sub-test offsite: the off-site source, a stray history, two off-site
  fetches at once.
- Reach31: the restore drill, both sources, with durations logged. Reach32: the switch of a
  layout-1 project by one restart, and one whose first backup failed.
- After every restore to a time or a position, archiveClean: pg_stat_archiver.failed_count is 0
  and pg_wal/ holds no .partial file two minutes on.
- Each test skips on a node at layout 1 and fails at once naming the layout when
  SUPAPACE_BACKUP=1. The sub-tests offsite need the object-store stand-in (needStandin).
- Needs a development node (failpoints, --layout 1), the daemon running backup jobs and
  restores, and about 3 GiB free on the projects filesystem (one case spools ~1.9 GiB).
- restoreScratch: the scratch fixture of a test that restores. Its clean-up waits for an open
  restore and deletes a project left restoring before the scratch clean-up runs.
- holdQuiet: holds the daemon while no push of the project is queued or running. The spool case
  repeats a pass (at most 3) whose restore did not stop the project being served within one push
  interval of the hold's end.
- hide(): redaction plus password verifiers, for every printed error and statement.
- concurrent_fetches writes forged rows into the off-site record through the store. They stay
  until the project's off-site purge.
- Bounds: a restore 45 minutes, replication 15, a forced full 10. Estimated 5 to 6.5 hours for
  the file at layout 2; split it over several node jobs.
- Known limits: a restore still open at 45 minutes leaves its project restoring for the suite's
  own clean-up. The password check's counterpart for logins (pg_tle clientauth) is not covered.

## 2026-11-24 — browser tests: a return path that ends in an encoded space

- The browser test of return paths from another site expects a path ending in an encoded space
  to land on /, as the gateway and the flow model have answered since the first path rule; a path
  with an encoded space inside a segment is still kept. It also fails when any request reaches a
  path that ends in a space.
- The test's path lists are literals and the binary runs only in a node: after a change of the
  sign-in vectors or of either return-path function, run `make browser-test`, not only a compile.

## 2026-11-24 — worker image: the zstd pin follows Alpine

- Alpine moved zstd from 1.5.7-r2 to 1.6.0-r0 in the pinned release, so `apk add` refused both
  pins in deploy/worker/Dockerfile and every node build in CI failed. Both pins are bumped; the
  image builds, pgBackRest starts and links the new library. Nothing else in the list moved.
- A pinned package that Alpine replaces fails the build with "unable to select packages": bump
  that pin (the release keeps one version of a package), rebuild, and let the node suite run.

### 2026-11-24 — The wiped-node recovery drill (TestReach27_WipedNode)
test/reach/recovery_test.go. Written ahead of `supapaced recover`, `escrow show` and their wiring
in the daemon; it has not run end to end yet.
What it covers, in order (each phase's duration is logged as `drill: <phase>: <d>`):
- the escrow set shown in two parts and kept in the test's temporary directory; the key, stanza,
  bucket and read-only credential checked against the node;
- untrusted store content: another control-plane database's objects under another stanza name, a
  far higher history, an unusable object at the key of a segment not yet uploaded, and 5,000
  objects of a non-existent set in A's prefix;
- a deleted project whose purge waits, a finished create, a create held at step 12b with the
  stand-in paused, and a restore parked on a paused push;
- recover refused on a node that still has its control-plane database, and refused for a key part
  of another key before anything is written; a serve job killed mid-recovery: no promotion;
- the wipe: every container, network and volume of the node's Docker, /etc/supapace, and all of
  /var/lib/supapace except the two filesystems, which are emptied;
- recover stops at the shortfall naming the newest fetched segment and the end of replay;
  --accept-shortfall finishes; init; the daemon released;
- before `offsite set`: create refused "partly declared", no project path made; after it: a new
  epoch, open operations failed (a provisioning create aborted) with "recovered", the purge still
  pending and then done with the keys destroyed; A restored from the store to a time between two
  markers (a Vault secret decrypts); the finished create and B restored to the end of their
  archives.
How it skips and fails: it skips off the test node (no /run/sp-node-ready, or SUPAPACE_HOST=1);
then needBackups and needStandin as every backup test; then it needs SUPAPACE_WIPE_NODE=1. Without
the switch it skips, or fails when SUPAPACE_BACKUP=1. A full run therefore passes
-test.skip '^TestReach27_WipedNode$' and runs it afterwards alone with SUPAPACE_WIPE_NODE=1.
It destroys the node's state by design. After a failure past the plant or the wipe, recreate the
node and its stand-in (make node-down, node-up): the planted objects stay locked for a day.
Needs: the harness's stand-in, the worker image under its default name, dev mode (failpoints) and
the hold-file supervisor.
Known limits: images, kernel tables, quota limits and /run survive the wipe (the image archive
option of recover is not exercised); the epoch check sees two calls in one run, not a call by a
stopped run.

### 2026-11-24 — The read-only login's platform password, and the clean-up of its scheduled jobs

What it provides
- `bootstrap.Secrets.ReadOnlyPassword`, with the salt key `supabase_read_only_user` in
  `ScramSalts`. Empty: nothing is sent or expected for that login. Set: `Run` and `Rekey` send a
  fourth password statement after supabase_admin, postgres and authenticator (in a re-key before
  the pooler manager's). The four passwords must differ.
- `Rekey` skips the read-only login's statement, like the pooler manager's, when the server
  answers that the role does not exist (SQLSTATE 42704). For the three platform roles, and in
  `Run` for all four, that answer is an error. Nothing reports a skip; a missing role is drift.
- `bootstrap.SetReadOnlyVerifier(ctx, conn, Secrets) error`: that one statement as the session's
  first, in the form and through the check of the other password statements.
- `bootstrap.AssertReadOnlyVerifier(ctx, conn, Secrets) ([]nodecfg.CheckResult, error)`: the
  check `service-passwords` for this login. No stored password passes. With `ReadOnlyPassword`
  set, only the platform's verifier passes ("differs from the platform's"); without it any stored
  password is a finding ("present without a platform secret"). At most 512 characters of the
  stored value are read and compared as a whole, in constant time; nothing read is parsed. The
  login is no longer in the list of roles that must have no password. The agent's assertion runs
  the check at a create's two blocking assertions and in the drift check.
- `bootstrap.DeleteReadOnlyJobs(ctx, conn) error`: ends every session and worker of the login and
  deletes its rows of the scheduler's job table. One pass is one transaction of seven constant
  statements sent as one query: begin; end the login's backends; lock the job table; delete the
  login's rows; clear the session's activity snapshot (the server reads its activity view once
  in a transaction); end the login's backends again; commit. Passes repeat 0.1 s apart until a
  clean one: the lock granted, no row deleted, no backend other than a client session ended at
  either ending, and begun at least 3 s after the answers of the last pass that ended such a
  backend or deleted a row. It returns no count.
- `(*agent.Agent).SetReadOnlyLogin(ctx, Spec) error`: one superuser session, the verifier, then
  the statement-statistics reset (best effort, logged). `saga.Agent` has the method.
- `(*agent.Agent).DropReadOnlyJobs(ctx, Spec) error`: `DeleteReadOnlyJobs` in a superuser session
  with `lock_timeout` 2 s and `statement_timeout` 10 s, triggers on, under 15 s of its own.
  `saga.Agent` does not have it.
- `pgsock.Target.LockTimeout` and `StatementTimeout`: above zero they are sent at startup in
  place of the list's 0, in milliseconds rounded up; they hold against role and database
  settings.
- Saga: create step 2 makes the secret `pg.supabase_read_only_user.password`; a specification
  carries the password exactly when the secret exists (a secret that cannot be read fails the
  specification); restart step `R6`, last and at every layout, gives a project without the
  secret its verifier and then stores the secret.

Caller rules
- Use `DropReadOnlyJobs` on a cluster started for service. Its outcome is "ran" or "failed" and
  nothing more: what the cluster answers decides only whether a pass is repeated.
- A lock not granted (55P03 at the lock) is repeated. No job table or schema (42P01 or 3F000, as
  the lock's answer only) ends the run without error, after the first ending. Any other error
  ends the run at once.
- A deadline is worded by its cause and matches `context.DeadlineExceeded`: `no clean pass
  within 15 s` with the last pass's reason (the lock was not granted, a worker was ended, a row
  was deleted); `the caller's deadline passed before a clean pass`; `a pass ran out of its
  statement budget`. A failed run is safe to run again.
- A run that ended a worker or deleted a row lasts at least 3 s; one that finds nothing ends
  after one pass. The 3 s cover one loop of the scheduler (at most 1 s) and a worker's launch.
- `R6` writes nothing to the operation's parameters: the secret's existence is the record. A
  stop between verifier and secret leaves no secret, and the next attempt sets a fresh password.
  A refused verifier fails the step and stores nothing.
- A statement of the clean-up is a package constant sent through `pipeSQL`; the two
  constant-statement tests admit that wrapper beside `execSQL` and `querySQL`.
- Tests of the clean-up on the pinned image go through the platform's own session (its budget
  included), not a bare driver connection.

Known limits
- The delete is by the login's name; rows under any other name are not touched.
- A session of another role that holds a lock on the job table makes every run fail at its
  deadline. The delete has the statement timeout as its only bound on the number of rows.
- "No job table" is the cluster's word, as every answer is: it does not prove that no job runs.
- A project made before this has no read-only password until its next completed restart, and a
  failing `R6` ends a restart failed after its configuration is in force.
- `pgsock.Target`'s printers do not show the two timeouts.

### 2026-11-27 — Studio: per-project configuration, version and state from the request context
Patches 0014-0018 (topic config). What upstream read once from the process for its one project
is read for the request's project from its context; the per-project constants and their
defaults are deleted, so an importer left behind stops the build.
- lib/api/self-hosted/util.ts: checkHeaderKey() - postgres-meta's key for the
  x-connection-encrypted header, the file <SUPAPACE_DASH_KEYS>/crypto.key: exactly 64 base64url
  characters and at most one line end (^[A-Za-z0-9_-]{64}\n?$), used byte for byte, the line end
  included. Read by checkStart() at process start and by the request path at its first use;
  never re-read. A missing, unreadable or malformed file, or a key directory that is not an
  absolute path, stops the process ("supapace: the header key file ...; the server stops"); the
  message never holds the key. encryptString() uses it. There is no other key: upstream's
  PG_META_CRYPTO_KEY setting and its built-in key are deleted.
- lib/api/self-hosted/project-values.ts: projectUrls() {restUrl, endpoint, protocol, dbHost}
  from the context's api_url; dataApi() {schemas, extraSearchPath (comma-joined), maxRows
  (number or null)}; contextProject() - upstream's project shape with the context's ref, name,
  status (active ACTIVE_HEALTHY, restarting RESTARTING, restoring RESTORING) and dbVersion (the
  answer's db_version); PROJECT_DB_PORT = 5432. Each throws outside a request
  (no_project_context): there is no default.
- Routes answering from them: projects/, projects/$ref/, props/project/$ref/ and /api,
  projects/$ref/{databases,settings,config/,config/postgrest,run-lints}, organizations/,
  profile/, type generation (included_schemas = the project's schemas, URL-encoded); the
  opt-in MCP files compile against them. The organisation bears the project's name; the
  profile's one project is the request's. max_rows is null when the project sets no limit.
- No project answer asks the project's database: the version is the control plane's.
- studio/build.sh test single-quotes each test path for the build container's shell, so a
  test file under a directory named $ref runs.
Caller rules:
- Read every per-project value through these helpers, synchronously, before the first await
  of the handler; never from the path's $ref, the process or a module variable.
- postgres-meta must receive the header key BY FILE: CRYPTO_KEY_FILE naming the same bytes (it
  reads the file untrimmed); CRYPTO_KEY as an environment value cannot carry a line end. The
  pinned postgres-meta falls back silently to its built-in key when the setting is missing or
  empty, so a node checks that a header sealed with the file is accepted. A new key needs
  Studio and postgres-meta restarted together.
- A container needs crypto.key beside assert.pub and cache.key or it exits at start (the
  measured containers of build.sh and the proofs' stand-ins write a throwaway one).
- Patch 0016 is exported with one line of context (upstream's stub lines beside it hold e-mail
  literals the content gate refuses); `build.sh export` writes default context, so re-export it
  with -U1 until the gate exempts context lines. Patch 0015 builds only with 0016 after it.
studio/prove/config.sh (28 rows): two projects with different names, Data API settings,
versions and states, every converted route interleaved; no postgres-meta request for a project
answer; no start without the key file or with one of another form; the key with and without a
line end against postgres-meta's stand-in.
What the next packages inherit:
- Keys: the API keys and the JWT secret are still answered from the process and upstream's
  defaults (settings, props/project/$ref/api, the key routes, jwt_secret of config/ and
  config/postgrest, apiKey sent to postgres-meta) - release-blocking until the keys come from
  the control plane; manifest.sh's process-value control then moves. The edits of this patch
  set in settings.ts and props/project/$ref/api.ts are local (imports, two consts, values).
- Stores: no shared file; nothing to rebase.
- Query: generate-types.ts sends included_schemas from dataApi(); keep it when the request goes
  through the one postgres-meta caller; STUDIO_PG_META_URL is still in the proofs' stand-ins
  and manifest.sh's marked list.
Known limits:
- LOGFLARE_URL (analytics) is still a process value; only opt-in and deleted routes reach it.
- The UI's edge-function URL for hooks and cron jobs is upstream's fixed internal address.
- The Data API settings form rejects a null row limit; the pooling route is a fixed stub.

### 2026-11-27 — The worker image pins versions, not Alpine's package revisions

- Alpine replaced two more package revisions inside the pinned release (libxml2 -r3 to -r5, zstd
  -r0 to -r1) three days after the last bump; every node build failed again at `apk add`.
- deploy/worker/Dockerfile now pins each package as `name~version` (apk's prefix match): the
  upstream version stays fixed, the revision Alpine rebuilds in place is taken as it comes.
- This replaces the earlier rule "bump the pin; do not unpin". Still do not drop a pin: a build
  that fails with "unable to select packages" now means a version moved. Look at what changed,
  bump that pin, rebuild, and let the node suite run.
- The base image stays pinned by digest in internal/nodecfg/images.lock.

### 2026-11-27 — The dashboard node side: keys, Studio, postgres-meta, data volume, gateway files
internal/agent/dash.go. Nothing here acts on a node without a studio domain: no directory, no
file, no image, no Docker call, no row.
- EnsureDashboardFiles(ctx): calls dashcfg.For first; a refusal makes it do nothing (nil) and
  becomes the failing row dashboard-config. Creates the keys once in KeyDir (root 0700, each
  file root 0600, never replaced): assert.key and assert.pub (dashtok.GenerateKey), cache.key
  (32 random bytes: 43 base64url and one line end), crypto.key (48 random bytes: exactly 64
  base64url characters, no line end - the one form Studio's reader and postgres-meta's file read
  take alike). Then the copies, each written by nodefs.WriteFile (temporary name, no link
  followed, rename) only when not in place in content, mode and owner:
  StudioKeys assert.pub root 0444, cache.key and crypto.key Studio's uid 0400;
  <platform dir>/dash/pgmeta/crypto.key postgres-meta's uid 0400 (directory root 0755);
  GatewayDash assert.key gateway uid 0400 and domain root 0444 (one line);
  GatewayStudioTLS key.pem gateway uid 0400, cert.pem root 0444 (from StudioTLS).
  SocketDir root, group Studio's uid, 0750. Starts no container.
- Refused and left as found: a KeyDir file that is not a regular file of mode 0600 owned by the
  daemon, a link, a key not in its form, a public half not matching assert.key, a public half
  without its key (a key without its public half gets one). Errors name the path, never a key.
- EnsureDashboard(ctx): EnsureDashboardFiles, then Studio's user quota (Limits.StudioVolumeMB) on
  the projects filesystem before DataDir (<projects dir>/dash, Studio's uid 0700) is handed
  over, then sp-studio, sp-pgmeta-0, sp-pgmeta-1. Each is adopted only at its configuration
  label, alone on platform at its address (started when stopped), else removed and made
  again. The label covers options, command, image id, the seccomp profile and the keys read at
  start (Studio: its three copies; postgres-meta: KeyDir's crypto.key). A failing
  dashcfg.Limits.Check renders nothing.
- Every dashboard container (dashHardening): cap-drop ALL, no-new-privileges, the node's
  seccomp profile, read-only root, core 0, no healthcheck, restart unless-stopped, ipc
  private, the two sysctls, one network (platform) at a fixed address, a supapace.role label
  (studio, pgmeta).
- sp-studio: StudioImage, Studio's uid, 896 MiB (swap the same), 256 pids, tmpfs /tmp; SocketDir
  at /run/dash ro, StudioKeys at /etc/dash ro, DataDir at /var/lib/dash rw. Environment:
  dashcfg.StudioEnv with the image label supapace.studio.env (a JSON object of strings); a label
  StudioEnv refuses, a missing label, or an image ENV naming a listener name, a fixed name or
  ENABLED_FEATURES_* fails the creation naming the image.
- sp-pgmeta-0/1: nodecfg.PgMetaImage() (the lock's "pgmeta"), postgres-meta's uid, 768 MiB, one
  CPU, 128 pids, tmpfs /tmp; dashcfg.PgMetaEnv plus CRYPTO_KEY_FILE=/etc/pgmeta/crypto.key, the
  copy's directory mounted read-only there: the key is in no container configuration. The
  image falls back to a built-in key when that file is missing or empty, so postgres-meta is
  rendered only while the copy is in place. Refused: any libpq name (PG followed by a letter) in
  the image's ENV or the arguments; CRYPTO_KEY or CRYPTO_KEY_FILE in the image's own ENV.
- CheckDashboard(ctx) []nodecfg.CheckResult: nil without a studio domain; dashboard-config alone
  when dashcfg.For refuses; else dashboard-config, dashboard-files (KeyDir root 0700 and its
  files, every copy, DataDir Studio's 0700), and one row per container: exists, runs, carries
  this daemon's label, at its address - and fails while Docker restarts it or when it has
  restarted and its last start is under a minute old (Docker reports it running meanwhile),
  with its last log line cut at 256 bytes on a character boundary and quoted.
- The gateway's label also covers dash/domain, KeyDir's assert.pub and the studio certificate,
  only with a studio domain (a node without one keeps its label).
- nodefs SetQuotaAt and QuotaUsage accept dashcfg.StudioUID. scripts/cache-images.sh handles
  the lock key pgmeta only with SP_DASH=1, in both modes, saved under dash/.
For the wiring that calls these:
- Call EnsureDashboardFiles before the daemon's first EnsureGateway (it starts nothing).
  EnsureImageFiles (the seccomp profile) and EnsurePlatformNetworks must have run before
  EnsureDashboard; nothing checks that order. The images are not pulled: Studio's image and
  the pinned postgres-meta must be in the node's store.
- Every row above is containment-blocking under Blocking() as it stands (only control-plane-db
  and gateway are exempt); a later package may exempt the three container rows, never
  dashboard-config or dashboard-files (a wrong key file is an exposure, not an outage).
- The purge of a project's data directory (<DataDir>/<ref>) is the wiring's: DataDir is
  writable by Studio's uid, so remove it relative to DataDir without following links (Go's
  os.RemoveAll on Linux does), only for a valid ref, after the project has left the
  dashboard file.
- A further dashboard container reuses dashHardening, ensureDashContainer and the row pattern.
  Known limits: a crash loop whose crashes are more than a minute apart passes the restart rule
  outside the minute after each restart; a postgres-meta that restarted while root had removed
  its key copy keeps the built-in key until it is made again.

### 2026-11-27 — Studio: no secret in settings responses; keys from the control plane
The secrets patches of the Studio series. What a dashboard answer may hold of a project's keys:
- `settings`, `config`, `config/postgrest`: no `jwt_secret` member; the server holds no JWT
  secret. `settings.service_api_keys` names the anon and service_role keys with empty values;
  the props route has no `defaultApiKey`/`serviceApiKey`. These routes ask the control plane
  for no key, so they answer while it is silent.
- `GET /api/v1/projects/<ref>/api-keys` and `…/api-keys/<id>`: one `keys` call per request with
  the request's own assertion (`projectKeys()` in `lib/api/self-hosted/api-keys.ts`), nothing
  kept. The list holds the anon key; `service_role` is listed only when the query is exactly
  `reveal=true` AND the control plane answered the key, which the client module accepts only
  for an owner under the purpose `reveal`. Unknown id: `404` `API key not found`. Both answer
  `Cache-Control: no-store`.
- `GET …/config/auth/signing-keys`: the control plane's public keys in its order, each
  `{id: kid, algorithm, status: "in_use", public_jwk: {kty, kid, alg, n, e}}`, no dates.
- Refusals are the control plane client's: its five passed-on codes, else
  `503 project_unavailable`; no key in an error body or a log line.
- postgres-meta receives `Content-Type` and `x-connection-encrypted` (the request project's,
  never the caller's) beside the HTTP client's own headers; type generation also sends a
  request id its sender makes.
- Key page: the anon key from the key list; `Reveal` sends `…/api-keys/service_role?reveal=true`
  once, on the click. JWT keys page: a read-only table of the signing keys.
Caller rules: call `projectKeys()` in the request's own flow; only the two key routes pass on
`service_role_key`; an answer that can hold a key is `no-store`. Removed: the self-hosted
constants file, `AUTH_JWT_SECRET` and the four `SUPABASE_*` key names (an importer or a read
fails the build).
Known limits: three client components still fetch the revealed list on load (an owner's page
load fetches the key; others get the anon key alone); the `Reveal` button shows for every role;
pages that read the anon key from `settings` show none. Proof: `studio/prove/secrets.sh`.

### 2026-11-27 — test-container watchdog, node-test lock, content-gate patch rule, serve order
- internal/testdocker (tests only): Labels(t) returns --label supapace.test=1 and
  --label supapace.test.owner=<random per process>; the first call starts a watchdog in its own
  session that waits until the process (pid and /proc start time) is gone, then removes every
  container and volume of that owner value at once, after 5 s and after 30 s. Never by name, age
  or the shared label. Bounded(image, cmd...) runs cmd as pid 1 and sends it SIGINT after 4 h;
  cmd must end on SIGINT (postgres does). Callers: pass Labels to every docker run/create and
  volume create of a test; give Bounded the image's own entrypoint and command explicitly.
  Known limit: a docker run still under way 30 s after the process is gone is not removed.
- Node tests on one node run one at a time: reach, reach-dash, reach-reboot and node-proof hold a
  host lock file named after the node ($TMPDIR/sp-node-tests-<node>.lock, flock) over everything
  they do to the node (node-proof from building its test binary, reach-reboot from the restart).
  A docker exec ended by ^C leaves its process in the node after the lock is released. By hand:
  one package at a time (go test -tags reach -p 1).
- make reach, reach-dash, reach-reboot pass SUPAPACE_BACKUP into the node only when it is set.
- The reach suite's TestMain requires a dial of the admin socket to succeed within 30 s.
- bkjob serve: a request is answered only when no answer of its name waits in out/, checked
  before the request itself; with the archive binary removing the request before the answer,
  no request is answered twice. A refused request (not a regular file, wrong owner) whose answer
  still waits is refused on the first pass after the answer is taken.
- check-public: new rule "short code", two letters of one case and two digits standing as a
  token or a name's start (not after a letter or digit, not followed by a digit or a letter of
  its case, not two hex letters such as fe80). An exact token in scripts/public-allow.txt passes
  this rule; the deny-list ignores the allow file. Name test containers by meaning
  (sp-test-logs-..., sp-test-job-...), never by an id.
- check-public: in studio/patches/*.patch the context and removed lines of a hunk, counted as
  git applies them and only after the patch's first diff --git line (never in the commit
  message), are exempt from the generic e-mail and host-name rules only; the deny-list,
  IPv4/IPv6, home-path and short-code rules apply to every line, and headers, message, file and
  hunk headers, added lines and the trailer are judged in full. A context line is taken as
  written; the apply gate of the Studio build shows whether upstream holds it.
- Test helpers wait for a final state, not a first sign: the wake socket's mode 0660, a relay's
  end before its test ends, a bound of 30 s on every wait for a child process in sp-probe.

### 2026-11-27 — Studio: snippets private per member, shared per project
Patches 0025-0027 (topic stores). The module is
lib/api/self-hosted/member-store.ts. The process-wide snippets folder (SNIPPETS_MANAGEMENT_FOLDER)
is gone; a remaining importer fails the build.
- Store calls: listSnippets(params), getSnippet(id), putSnippet(body), deleteSnippets(ids),
  countSnippets(name?), listFolders(), createFolder(name), deleteFolders(ids).
- Checks and names: checkId, checkName, NAME_BYTES (200), principalDir(iss, sub),
  sharedId(author, name).
- Read slots: sqlAnswer(fn), acquireRead(ref), readsHeld(ref?), READ_SLOTS (4),
  READ_SLOTS_PROJECT (2), READ_WAITING (32), READ_WAITING_PROJECT (8).
- Types: Snippet, SnippetMetadata, Folder, ListParams.
- The five content routes under /api/platform/projects/$ref/content call these; their wire shapes
  are upstream's.
- Project, member and role come from getProjectContext() alone; nothing in the path, query or
  body names a directory. Ids are checked to the lower-case UUID form and names are checked.
On disk, under SUPAPACE_DASH_DATA (directories 0700, files 0600, every write by rename):
  <ref>/snippets/<P>/<name>.sql            a member's own, at the root
  <ref>/snippets/<P>/<folder>/<name>.sql   in one of its folders (one level)
  <ref>/snippets/shared/<P>/<name>.sql     shared by member P
  .<16 hex>.tmp                            a write in progress; leftovers removed at a write
<P> = lower-case hex SHA-256 of u32be(len iss) iss u32be(len sub) sub. The file holds the SQL only.
- Ids. An own id is upstream's, derived by the editor from folder and name (a 32-bit hash). A write
  whose id another own snippet already has is refused 409 exists. A shared id is SHA-256 of author
  and name. A share or unshare moves the file and changes the id; the client follows the answer.
- Names. A create replaces a snippet of its name. A rename, move, share or unshare onto a taken
  name is refused 409 exists, and so is a folder whose name a file uses.
- owner_id (and owner.id) is 1, the profile stub's id, for the asking member's own snippets and 0
  for another member's; the editor then shows another's shared snippet read-only.
- Names are 1-200 UTF-8 bytes: no leading dot, no / \ NUL or control character, no half surrogate.
Bounds:
- Per project, all members together: snippet_entries (2,000 snippets, folders and any other names
  below a member's directory) and snippet_bytes (64 MiB of SQL). They are checked against the disk
  and written under one in-process lock per project; other projects do not wait.
- One snippet, and the SQL of one listing answer, are at most result_bytes (8 MiB). A larger
  snippet is refused 413 too_large. A listing past it ends with a cursor, the base64url JSON of
  [sort key, id] of its last snippet; the next page holds the snippets strictly after that place.
- An answer that carries SQL (content/ GET and PUT, item/$id) holds one of READ_SLOTS slots of the
  process, at most READ_SLOTS_PROJECT for one project. It holds the slot until the server has taken
  its body, the client has gone, or handover_ms has passed; at handover_ms the answer is cut.
- A request that finds no slot waits at most slot_wait_ms, behind at most READ_WAITING requests in
  the process and READ_WAITING_PROJECT of its project; otherwise it is answered 429 busy.
Refusals ({code, message}, no path):
- 400: bad_id, bad_name, bad_request (also a cursor not of this listing);
- 403: read_only (every write of a read_only member), not_author (another member's shared
  snippet);
- 404 not_found; 409 exists; 413 too_large; 429 busy; 507 store_full;
- 503 store_unavailable: every file-system failure; the log line names the ref and the errno code
  only.
Caller rules:
- Exactly one Studio process writes a data directory: the lock and the slots are in the process.
- A route whose answer carries SQL returns sqlAnswer(...) unbuffered. A wrapper that reads, clones
  or buffers the body frees the slot early.
- Keep the gateway's body deadline below handover_ms.
- A purge removes <data>/<ref> whole without following links.
Known limits:
- The bounds are shared: one member can fill the project's bounds for all, and a 507 shows a
  member the project's total use.
- A removed member's private snippets count until the purge; nobody can delete their shared ones.
- The byte count stops at the entry bound: with more entries on disk than the bound, bytes are
  under-counted.
- The slot caps are per project, not per principal: a member of two projects can hold all four
  slots for handover_ms.
- Every PUT takes a slot; many writes at once in one project get 429 busy.
- A snippet rewritten or renamed while a listing pages can move past the cursor and be missed in
  that pass.
- Every write walks the project's tree (about 80 ms at 2,000 entries).
- Favourites are not stored; the folder PATCH changes nothing.
- Unit tests: studio/build.sh test (member-store.test.ts, member-store.hostile.test.ts).

### 2026-11-27 — reach: "served" means the gateway's current route generation

- reach: a 200 through the gateway is no proof of the current routes. After a daemon start the
  routes are drained, then re-activated per project about a second later, and the gateway reads
  the route file once a second. `gatewayCurrent` (the file shows the projects active and the
  gateway's /-/health reports that generation or later) gates `cpBack` and `waitServed`.
- New test TestControlPlane_BackMeansServedAfterADaemonRestart: restart, cpBack, then 3 s of 200s.
- Tenants see 503 project_restarting for that adoption window on every daemon restart (about one
  to two seconds with a few projects; four adoptions run at a time). The drain is the deliberate
  fail-closed order of a start; whether a start may keep serving shown-contained projects is open.

### 2026-11-27 — supapaced recover, escrow show|ack, offsite check, offsite rebuild-continue

cmd/supapaced: recovercmd.go, escrowcmd.go, offsitecheck.go, offsiterebuild.go. Root only; exit 0
done, 1 refused or stopped (one line on stderr, prefixed with the command's name), 2 usage.

recover --escrow F [--escrow F2] [--worker-image-archive F] [--accept-shortfall]
- Brings the control-plane database back from the escrow set and the object store, on a node
  that holds none. Runs with nodecfg.Defaults(); a node.json left on the node is named in one
  line and not read, except its uid range (where a surviving owner is looked for).
- Refused before any write: a key part that is not the document's; a newer document or schema;
  another control-plane image; a key file, sealed passphrase or declaration that is not the
  document's (another key, or another endpoint, region, addressing style, CA, bucket or prefix
  of the control plane); container sp-cp-db; a database at the old data path; a data directory
  or repository that holds anything without the restore marker; /etc/supapace that is a link,
  a file, another owner's or group/other writable; an executable that is not root's or no
  supapace-arch beside it; the worker image absent, or of another id, without an archive.
- Worker image: with an archive it is loaded when the image is absent or has another id, and
  the id compared again; an inspection that fails otherwise is "could not be inspected".
- Holds the daemon's lock (serve.lock) for the whole run: no daemon and no second recover.
- Order: key 0400 with its marker, passphrase sealed, a partial declaration (the control
  plane's bucket, read-only credential; the node's own full declaration of the same location
  is kept); EnsureImageFiles; KillJobs("cp"); PrepareControlPlaneRestore;
  SetReplicatorQuota(2 x repository quota); backup network; resolve and nft.InstallSet; jobs
  1-4 of subject cp through Agent.RunJob: fetch (list_current, max_bytes and deadline from the
  repository quota), seed, restore, serve beside EnsureControlPlaneRecovery(latest) until
  promotion; the checks; Migrate, ListProjects, EnterNewEpoch once; KillJobs("cp");
  FinishControlPlaneRestore; the report.
- The restore job runs in mode standby with a target timeline: the highest fetched history
  that is not above the newest fetched segment's timeline, else 1.
- (Superseded 2026-12-01: a history left without segments is followed; see that entry.)
- After promotion the newest history in the data directory (that of the new timeline N) must
  name the timelines 1 to N-1, each once, in order, spelled as numbers; otherwise the run
  stops as a denial. This is what judges which histories replay followed: the names the store
  lists do not.
- "Reached" is the segment holding the byte before that history's last switch point (16 MiB
  segments). Reached below the fetch's newest segment by number, or no serve result: a
  shortfall — exit 1, or accepted with the flag. Segment names in the store beyond what replay
  reaches show as a shortfall, whatever put them there.
- A recovery start that exits before promotion, a failed restore job, a fetch without a
  segment, a promoted history out of order: a denial ("the store denies this recovery"); the
  flag does not pass it. The message names the last request the serve job answered: what the
  server asked for next is what could not be read.
- The restored database's system identifier must be the document's incarnation.
- Nothing is written to the restored database before all of these have passed.
- Every line is scrubbed of the passphrase, the read-only pair and the key, and of any
  beginning of one of at least 8 bytes.
- SIGTERM, SIGINT or a closed output end the run "interrupted by a signal". A run that does
  not finish removes the control plane's job containers and the recovery start and keeps the
  marker; the next run starts from emptied trees. Every stop exits 1.
- Report lines: "recovered point: set L, reached segment S, new epoch N"; "memberships,
  session revocations and service keys are as of the recovered point"; per project that was
  still being created (layout 2) "… what is under R/ below the projects bucket's prefix";
  "next: run supapaced init, …".

escrow show [--part kek|rest] / escrow ack
- nodeEscrow(ctx, paths, cfg, key, store, at) builds the document from the node's state for
  show, ack and any other reader; refused until the store is declared and the control plane's
  stanza exists. A missing passphrase file is an error, never made.
- show prints the whole document or one part on standard output.
- ack prints the rest part unless its hash is the acknowledged one, refuses the null device,
  and writes Paths.EscrowAcked() only after a display that succeeded: offsite.EscrowRestHash,
  64 hex digits, no newline, 0600.

openCPStore / dialCPStore (escrowcmd.go)
- openCPStore: the control-plane database for a command run by hand; refuses an environment
  with PG* variables and a node whose restore is marked ("finish supapaced recover first").
  Used by escrow show, escrow ack and offsite rebuild-continue.
- dialCPStore: the same without the marker's refusal; recover's own.

offsite check
- Resolve, nft.InstallSet, backup network, one probe job per bucket (kind probe, subject the
  bucket's role, write pair then read pair, the other bucket's name only when it differs).
- Record at Paths.OffsiteCheck(), 0600 by rename, and the same bytes on standard output:
  {"at","endpoint","rows":[{"bucket","name","ok","detail"}]}. A probe without a result is one
  row named "probe" with ok null; a refused result (unparsable, more than 32 rows, a malformed,
  reserved or repeated name) or a failure document is "probe" with ok false. Details are
  cleaned and cut to 256 bytes.
- Exit 1 with "not passed: N of M rows are not ok" unless every row is true; the record is
  written either way. Passed = every row true and the record's endpoint the declared one.
- A signal stops the running probe and writes no record.

offsite rebuild-continue --subject <ref|cp>
- Store.ContinueRebuild(ctx, subject, bklimit.RebuildMaxPages): one statement sets the page
  count to 0 for a subject at the cap whose record is not rebuilt for the epoch and returns
  the old count; store.ErrConflict otherwise (also for a cap below 1), store.ErrNotFound for an
  unknown subject. Then ClearAlert(subject, "rebuild-page-cap"). The markers stay.
- internal/backup: a launch past the cap raises the notice rebuild-page-cap ("<n> pages
  merged") and the alert of that code, severity page, figures {"pages": n}.
- Store.EnterNewEpoch empties every subject's rebuild markers and page count.
- store.SchemaVersion() is the schema version this build migrates to.

Tests
- The job command's tests put every PG* variable back (keepToolEnv); a test that opens the
  store through openCPStore still clears them first (cleanPGEnv).
- The fakes of a recovery bound their waits: a wrong ordering fails in a named test.

Known limits
- The check of the promoted history assumes this database's timelines arise one per recovery,
  at the end of its archive. A tool that restores it to an earlier point must restate it.
- The new epoch: see the 2026-12-01 entry (the promoted timeline is its floor).
- Agent.RunJob carries a launch through when its context ends during it, then stops and
  removes the job.
- recover killed outright (SIGKILL) leaves the recovery start and the serve job running; the
  marker stays, a daemon start is refused on it, and the next recover run removes both.
- Killed between the marker's removal and the report, the report is lost; the undone creates
  are the projects left aborted with an off-site purge due.
- Two offsite checks at once remove each other's probe; both end "not passed".
- The quotas and the ruleset are the defaults' until the daemon's first start.
- The version the escrow document names is fixed unless the build sets main.supapacedVersion.
- A store that leaves objects out of its listings offers an older state unseen.

### 2026-11-27 — Studio: one bounded, audited path to postgres-meta
Patches 0028-0032 (topic query; 0032 holds further tests). Every statement and type generation
of the dashboard's server reaches postgres-meta through one function. Upstream's address
constant (PG_META_URL) and getPgMetaRedirectUrl are deleted.
- lib/api/self-hosted/pg-meta.ts:
  - callPgMeta(call) -> {status, text}; call is {kind:'query', sql, parameters?, readOnly?} or
    {kind:'typegen', schemas}. In order: the connection string of the request's project (the
    read-only one whenever the member's role is read_only or the call site asks); the request
    body built and bounded; a slot; the audit record, flushed; the request to the instance the
    control plane names (pg_meta 0 or 1) with Content-Type and x-connection-encrypted and nothing
    a caller handed in; the answer read under a deadline and a byte bound. One connection per
    call, closed after it; no redirect is followed.
  - handOver(request, next): called by the request guard around next(). A request holds at most
    one slot and its calls run one after the other on it. The slot is kept until the response
    has been handed to the client in pieces of 64 KiB, the client has gone, or handover_ms have
    passed since postgres-meta's last answer (the body is then cut).
  - parserSlot(fn): parser_slots parses at a time per project (POST /api/parse-query).
  - checkPgMetaSettings(): reads SUPAPACE_PGMETA and the limits; checkStart() calls it.
- SUPAPACE_PGMETA is exactly http://<IPv4>:<port>,http://<IPv4>:<port> in instance order, as
  dashcfg.StudioEnv renders it. Anything else stops the server at start ("supapace:
  SUPAPACE_PGMETA is not http://<address>:<port>,http://<address>:<port>; the server stops").
  The request guard no longer tests its presence in the prerender mode (six settings do).
- Refusals, thrown as ProjectError and answered by the guard as {code, message}:
  403 no_read_only_login (no read-only string for a read_only member or a read-only call site);
  400 bad_request (a statement that is no text); 413 body_too_large (the serialised body above
  meta_body_bytes; before a slot, on no record); 429 busy (the project's project_waiting places
  taken, or slot_wait_ms waited); 503 audit_unavailable; 504 query_deadline (meta_call_ms from
  the send); 400 result_too_large (more than result_bytes, announced or counted; reading stops);
  499 client_gone; 500 no_project_context outside a guarded request. postgres-meta giving no
  usable answer (no connection, not HTTP, a short body, not UTF-8, a head above 8 KiB) is a
  plain Error with a fixed text and no address; the client gets 500 {"error":{}}.
- Slots: instance_calls in flight per instance, project_calls per project; a project's second
  slot only while two are free; waiting projects are granted in turn. A slot is freed on every
  end: the answer handed over, an error, the deadline, a bound, the client gone.
- A login the database refuses is an answer that is not 2xx and holds either code 28P01 with
  severity FATAL (a password refused when the connection is made), or no code and a message
  that begins "SASL: SCRAM-SERVER-FINAL-MESSAGE: " (the database client's own report that the
  server did not prove it holds the password). An error a statement raises is neither. Then:
  one log line "supapace: security: the database of <ref> at port <port> did not take the
  login: <reason>", dropProject(ref), one resolve; the call is sent once more only if the
  control plane now names another connection string, never a third time. Sent again to another
  instance, it gives the first instance's slot back and takes one of the other's.
- lib/api/self-hosted/audit.ts: writeAudit(record), MAX_LINE_BYTES = 4096. The file is
  <SUPAPACE_DASH_DATA>/<ref>/audit.log (0600; its directory 0700): one JSON line per request SENT
  to postgres-meta, members in this order, each a string:
  {"t","ref","iss","sub","role","login","kind","sql_sha256"} - t is UTC with milliseconds; kind
  is query or typegen; sql_sha256 is the hex SHA-256 of the statement's text, absent for typegen.
  Written after the slot is granted; appended and flushed (the directory too for a new file)
  before the request leaves; the file becomes audit.log.1 (one generation) before a line would
  take it past audit_file_bytes. It is opened for reading and writing, never through a link and
  never waiting: a file that does not end in a line end (a write the machine did not finish)
  gets one first, so the fragment is a line of its own. Not written: 503 audit_unavailable,
  nothing sent, one log line "supapace: the audit record of <ref> could not be written
  (<errno>)". A statement refused before it is sent (403, 400, 413, 429, a client that left
  while waiting) is on no record; a statement sent twice is on record twice; a record does not
  say that the statement ran.
- SUPAPACE_LIMITS has exactly fifteen members, in this order: socket_call_ms, slot_wait_ms,
  meta_call_ms, handover_ms, result_bytes, instance_calls, project_calls, project_waiting,
  parser_slots, resolve_memory_s, resolve_disk_days, snippet_bytes, snippet_entries,
  audit_file_bytes, meta_body_bytes. dashcfg.LimitSet.StudioJSON() renders the last one from
  MetaBodyMB x 2^20, the figure postgres-meta's own body limit is rendered from; there is no
  second field. This server stops at start on fourteen members ("meta_body_bytes is missing") and
  a server built before this change stops on fifteen ("unknown member"): the daemon and the
  image must come from the same commit.
- studio/gates/85-single-caller.sh (eight seeds): the name SUPAPACE_PGMETA occurs in no source
  file of the build tree but pg-meta.ts and unit tests (*.test.ts, *.test.tsx); pg-meta.ts
  exports exactly PgMetaAnswer, PgMetaCall, callPgMeta, checkPgMetaSettings, handOver,
  parserSlot; no file that is no unit test imports a module named *.test. It is a tripwire for
  the setting's name, not a proof: an address written into the code, the container's name, an
  escaped identifier, a glob import of test modules, or a change inside the wrapper pass it.
  A patch that touches the path to postgres-meta is read with that in mind.
- studio/prove/stand-ins.bash: two postgres-meta stand-ins, `pgmeta [stub args]` (containers
  <prefix>-pgmeta-0 and -1), named to the server by address through SUPAPACE_PGMETA, which
  `studio` appends from $META; `seen [0|1]` counts both instances or one, 0 before a first
  request. No proof names a single postgres-meta host any more. STUDIO_PG_META_URL is gone from
  the stand-ins, from manifest.sh's planted list (four values) and marked list (which looks for
  the instances' addresses instead) and from env.tsv, with PLATFORM_PG_META_URL; turbo.jsonc
  lost both names. secrets.sh rows 5.x read the request count and the headers at the project's
  instance; type generation carries the same two headers as a statement. The measured
  containers of build.sh are given SUPAPACE_PGMETA.
- studio/prove/bounds.sh IMAGE (55 rows, about five minutes; the pinned postgres-meta image must
  be loaded, it is never pulled): the instance and the record; no record, no send; the byte
  bounds of an answer and of a body; the slot wait, the deadline, clients leaving; the hand-over
  and its bound; the connection-string vectors read by the pinned image's parser as they arrive
  and as that image rewrites them (row 6.0.1 fails when its rewrite changes), the refused ones
  never sent.
- studio/test-patches/0001-early-release.patch: never part of the product; `build.sh image
  --variant early-release` builds supapace-studio:early-release and leaves the product's tag,
  archive and record as they were. It frees the slot at postgres-meta's answer; bounds.sh then
  fails rows 5.3, 5.5, 5.7, 5.8, 5.9.7, 5.9.8, 5.10 and no other.
Caller rules:
- Reach postgres-meta only through executeQuery, generateTypescriptTypes or callPgMeta; never
  read or write its address elsewhere; a new export of pg-meta.ts must join the gate's list.
- callPgMeta runs inside a guarded request, in the request's own flow: a callback the response's
  consumer drives has no context (500 no_project_context).
- A handler that asks postgres-meta answers with a Response that has a body; otherwise its slot
  ends when the handler returns.
- Headers handed to executeQuery or generateTypescriptTypes are ignored.
What the next work inherits:
- The node's dashboard wiring: SUPAPACE_PGMETA exactly as rendered; the image and the daemon
  from one commit (a mismatch of the limits is a start loop with one log line - show it in the
  node check); Studio's data directory writable by its uid, or every statement is 503; the
  volume sized for every project's snippets, two audit generations and cache together (a full
  volume refuses every project's statements). To confirm on a node: a wrong password through
  the wire proxy reaches the server as severity FATAL, code 28P01, and the security line is
  logged. The severity is the database server's localised word: pin the cluster's message
  language (lc_messages=C on its command line); today the image's own file sets it. With
  another word a refused password is not seen: nothing is dropped, and a member with a rotated
  password in its kept answer gets the database's refusal for at most resolve_memory_s.
  The audit's reader: the eight members, lines up to 4 KiB, "sent" (possibly twice), not "ran".
  The limits test's control image is supapace-studio:early-release.
- Pages and the shell: a loader or a stream callback has no project context; a route that asks
  postgres-meta returns its Response from the handler.
- The hidden surfaces: the opt-in AI and MCP files call executeQuery from stream callbacks and
  fail closed there; MCP passes parameters, which the record's hash does not cover.
Known limits:
- The record holds the hash of the statement's text, not its parameters; no served route passes
  any.
- Any member, a read_only one too, can roll its own project's two audit generations out with
  statements of its own, and can hold its project's slots.
- A login that really is refused costs, per statement, the project's kept entries and one
  question of the control plane, against that project's budget there.
- result_bytes bounds the bytes of an answer, not what parsing it allocates. Three projects can
  hold an instance's four slots.
- One Studio process writes a data volume: one writer per project's audit file is a rule of the
  process.
- A request whose client leaves costs eleven log lines of the server framework's own.

### 2026-11-27 — Experiments e20–e28 on the platform's own code (ag/exp.go, ag/lab.sh)
- Files: `test/harness/experiments/e20.sh` … `e28.sh`, `lib-agent.sh` (sourced after
  `lib-backup.sh`), `ag/lab.sh` (host runner, bash) and `ag/exp.go` (build tag `supapace_exp`).
- Run, from a checkout with Go and Docker: `make images`, `make node-bare NODE=sp-x`
  (with the object-store stand-in; never `SP_OFFSITE=0`), then
  `test/harness/experiments/ag/lab.sh sp-x test/harness/experiments/eNN.sh`; `make node-down
  NODE=sp-x` at the end. One script per node at a time.
- lab.sh builds `supapaced` from the tree with one more command, `supapaced exp …`: `go build
  -overlay` puts `ag/exp.go` into `cmd/supapaced` as `zz_exp.go`, with `-tags supapace_exp`.
  No product build or test build contains it; `go build -tags supapace_exp ./...` fails
  on purpose (the file is a fragment of `cmd/supapaced`). `make check-exp` (a step of CI's unit
  job) vets it through the same overlay and shellchecks the scripts; nothing of the kit runs in
  CI. It calls internal/agent, nft, s3x, store, jobio, pgsock and walname.
- The binary and the node's `supapace-arch` go to `/var/lib/sp-exp/ag/bin` in the node (root,
  0755): every job, task and archive-binary copy runs the platform's programs, because RunJob
  mounts the daemon's own executable. `exp` refuses a non-root caller; lab secrets are derived
  from a random seed in the kit directory (0700) and never printed.
- lab.sh refuses a node where the daemon runs or the kit directory exists; on TERM, INT or HUP it
  stops the run by its recorded pid (60 s, then KILL) and removes the lab: `exp downall`
  (projects, control-plane database, platform networks, ruleset, quotas, by name) and
  `lab_down`. After a KILL of lab.sh, run `make node-down`.
- Output: PASS / FAIL / CONTROL / RECORDED lines, then one `VERDICT ENN: confirmed — …` line;
  exit 0 confirmed, 1 a criterion failed (`unknown`), 3 a lab error (the EXIT trap prints an
  `unknown` line naming the step).
- Questions: e20 the replicator's group read of repo/ and hostile entries; e21 the repository
  quota at push and backup, fetch/ charged to the replicator, a disk-quota stop with and without
  the runbook; e22 conditional create and versions on the stand-in, the probe job; e23 the backup
  network's egress with the off-site set, F7, no lookup, a set change in flight, the drift check;
  e24 the re-key against hostile restored settings and content; e25 recovery leftovers (target
  beyond the archive, a seeded repository, an altered segment, a stop between promotion and
  re-key, a self-promoted cluster); e26 the control-plane stanza end to end; e27 idle WAL and a
  segment archived again after a crash; e28 the `.partial` rule under the real server.
- Durations on a loaded workstation: e20 2–3 min, e21 5–8, e22 <1, e23 3, e24 2, e25 15–18,
  e26 2–3, e27 ~28 (25 of them idle sampling at `archive_timeout` 300 s), e28 2–3.
- Stand-ins left in the lab: the fetch plan is built from the store's listing (`exp` xPlan), the
  record of timelines is shell state (the serve job admits `SERVE_TL`, default 1,2,3), single
  connection probes and the slow reader are sp-probe containers, and pgBackRest's verify, info
  and expire run in a plain worker container.
- Limits: the stand-in keeps every object a day on a 512 MiB tmpfs; one round of all nine uses
  about 111 MiB, so about four rounds fit one node. e20's repository holds about half the
  replication job's file cap (1037 of 2048 files). Re-run e24 at every image
  bump of the cluster image (the platform session's startup list is one image's).

### 2026-11-27 — check-exp under an older shellcheck

- The CI runner's shellcheck (0.9.0) reports a function reached only through a trap as SC2317;
  newer versions report it as SC2329. ag/lab.sh's EXIT-trap handler disables both by directive.
- A lint step must pass under the runner's tool version, not only the workstation's: print the
  version in the step (CI does) and prefer a directive with a reason over a global exclusion.

### 2026-11-27 — Browser harness: a cookie barrier the engine keeps

- run.mjs setCookie: the page reads its cookies back after writing the cookie and a host-only
  mark; the mark is waited for in the jar when the page holds it, else the cookie, else the jar
  is read once after the page's read. WebKit keeps no cookie, the mark included, on a host that
  is itself a listed suffix, so a wait for the mark there can only time out.
- A barrier cookie must be one the engine keeps on that host; a refused barrier is not a delay.

### 2026-11-27 — Node network: exact members of a project network; no forwarding on two networks
internal/agent (gate.go, nodecheck.go, postgrest.go, platform.go), internal/dashcfg (env.go).
- dashcfg.NoForwardArgs(): the docker arguments that keep a container on two networks from
  forwarding between them - six --sysctl pairs, in this order: net.ipv4.ip_forward=0,
  net.ipv4.conf.all.rp_filter=1, net.ipv4.conf.default.rp_filter=1,
  net.ipv4.conf.all.arp_ignore=1, net.ipv4.conf.default.arp_ignore=1,
  net.ipv6.conf.all.disable_ipv6=1. sp-gateway and every postgrest-<ref> are created with them
  (a PostgREST after its own options; the IPv6 setting is there once); the wire proxy must be.
- Why the conf.default pair: for the reverse-path filter and arp_ignore the kernel takes the
  larger of conf.all and the interface's own value, and an interface starts with its
  namespace's default, which a new namespace takes from the host - often 2, the loose filter.
  With conf.all=1 alone every interface stayed loose. With both, the first interface, one
  connected before the start and one attached after it are strict. The arp_ignore default
  changes nothing in effect (conf.all=1 already gives 1); it keeps each interface's value at 1.
- The settings are part of the configuration label of the gateway and of each PostgREST. At
  the first daemon start after the upgrade the gateway is made again (log: "re-creating
  sp-gateway: its configuration changed") and each PostgREST at its adoption; clusters are not
  touched. Measured with two projects: about 1 s of refused connections, then about 3 s of 503
  on each project. Later starts make nothing again. Changing the list changes every label.
- Start gate, condition 7 (CheckContainment, CheckAdopted) - the member rule: proj-<ref> holds
  at most pg-<ref> at ClusterAddr(i), postgrest-<ref> at PostgRESTAddr(i) and, only on a node
  whose dashboard is configured (a studio domain and a configuration dashcfg.For accepts),
  sp-pgcap at dashcfg.ProxyAddr(cfg, i). Any other member, one of the three at another address
  (the reserved host included), or one created without a configured address refuses the start,
  whatever its capabilities. Fewer members are not refused. It covers every container the gate
  reads: the running members of the three networks and the two tenant containers by name,
  running or created. Text (match on "member rule"):
    proj-<ref>: member rule: <container> is on it at "<address>"; it may hold only
    pg-<ref> at <a>, postgrest-<ref> at <b>[, sp-pgcap at <c>]
  It names nothing of another network and no label. A completed finding: ErrContainment, never
  ErrCheckIncomplete. An operation ends as final with containment_failed; a refused restart
  leaves the project restarting with its route draining until the member is removed and
  'supapace op retry <id>' is run. Other projects start and serve meanwhile.
- Start gate, fixed addresses: each of the dashboard's four addresses on platform
  (dashcfg.Static, on every node) may be held only by its own container - sp-studio,
  sp-pgmeta-0, sp-pgmeta-1, sp-pgcap. Another holder, running or created, refuses every start:
    <container> holds <address> on platform, the address of <owner>
  A stranger elsewhere on platform does not refuse a start; the node check reports it.
- ctrConf.Sysctls: Docker's record of a container's sysctls, read with
  index .HostConfig "Sysctls" - Docker leaves the key out of a container that has none, and a
  field reference then fails the read of every container in the call.
- Node check rows, all blocking under Blocking():
  - platform-members also accepts the dashboard's four containers, each at its address with
    its role label (studio, pgmeta, pgmeta, pgcap), only on a node whose dashboard is
    configured; elsewhere each is "foreign member <name>". A mismatch reads
    "<name> at <address>: not at <want> with the role label <role>".
  - project-addresses: every network named proj-*, its members read as the gate reads them,
    held to the member rule; the slice is the number in the bridge name spp<i>, confirmed by
    the subnet. A member on such a network that is no slice of the node:
    "<network>: member rule: <container> is on it, and it is not a slice of this node".
    It passes with a member missing, a network empty or gone since the listing, an endpoint key
    that resolves within the re-reads; it fails on any read error and on a key that stays.
    Cost: three Docker calls a project network (about 50 ms each network on a test node).
  - forwarding: Docker's record of sp-gateway, of every container labelled
    supapace.role=postgrest (running or not) and of any container named sp-pgcap holds each
    setting at its value, else "<container> was not created with <key>=<value>". The gateway
    and a PostgREST are judged only when they carry the configuration label this daemon
    computes now (a PostgREST's from its own ref, generation and epoch labels, its platform
    address and postgrest.conf on disk): one with another label is not adopted, is made again
    by its next ensure, and the rows gateway and rest-container report it - so a daemon start
    after an upgrade does not stop the node's projects. sp-pgcap is always judged, whatever
    its label, state or networks.
- Caller rules:
  - Attach a container to a project network only with --ip; a connect without one takes the
    first free address, and from then on every start of that project is refused.
  - Create the proxy with NoForwardArgs from its first version, with no capability, the role
    label pgcap, at its platform address. On a node whose dashboard is no longer configured
    remove it, with its attachments, before the node check of a daemon start: left there,
    platform-members and project-addresses fail and every project is stopped until it is gone
    (the node then recovers by itself within seconds). The same holds for sp-studio and
    sp-pgmeta-*.
  - A package that exempts dashboard container rows in Blocking() leaves project-addresses
    and forwarding blocking.
- Known limits: Docker lists only running containers as members, so a stopped stranger
  configured on a project network is seen when it runs (the two tenant containers are read
  created or stopped). The row forwarding reads Docker's record, not the namespace; the node
  test TestNode_ForwardingDefaultsAndApplied reads the namespace, per interface. The gate
  accepts sp-pgcap on a project network by name and address alone; its settings are the row's.
  A container on one project's network fails project-addresses for the node: at the next
  daemon start every project is stopped, not only that one.
- Tests: TestGate_ProjectNetworkMembers, TestGate_FixedPlatformAddressUnderAnotherName,
  TestGate_TransientEndpointIsReadAgain, TestNodeCheck_ProjectAddresses,
  TestNodeCheck_Forwarding, TestNodeCheck_PlatformMembers_AcceptsTheFour_OnlyWithAStudioDomain;
  on a node (make node-proof PKG=internal/agent) TestNode_ForwardingDefaultsAndApplied and
  TestNode_GateProjectNetworkMembers. A test that needs a scratch member for the capability
  rule puts it on the platform network, never on a project's.

### 2026-11-28 — The wire proxy on the node: container, table, attachments, two node-check rows

One container per node, `sp-pgcap`, carries the dashboard's SQL connections. It sits on the
platform network at `dashcfg.Addrs.Pgcap` and at host 4 of every project network it serves, and
reads one table, `<platform dir>/dash/pgcap/pgcap.json`. `internal/agent/dashnet.go` makes the
container, writes the table and attaches and detaches the proxy. `EnsureProxy`, `AttachProxy`
and `DetachProxy` do nothing on a node without a studio domain, or on one whose configuration
`dashcfg.For` refuses.

Provided (methods of `*agent.Agent`):
- `EnsureProxy(ctx, list func(context.Context) ([]Spec, error)) error` — takes the table's
  lock, calls `list` once for the live projects, then: the table with this daemon's classes
  and the slices of the listed projects it is attached to; `sp-pgcap` running with this
  daemon's configuration (made again when its label, its platform membership or its address
  differ, and then started from a table without slices); attached at host 4 of every listed
  project whose network exists; detached from every other network but `platform`. Every
  project is tried and the errors are joined: after a failed attach a project keeps its slice
  and attachment only where the proxy already held the slice's own address, and a network that
  has not the slice's shape is never kept. An error of `list` is returned with nothing
  changed; a nil `list` is refused.
- `AttachProxy(ctx, s Spec) error` — a create's step `7a`: attach at host 4, then add the slice
  with `dashcfg.Limits.Proxy.ConnsPerProject`. Makes the container when the node has none, from
  the table on disk (one without slices when there is no file). Starts a stopped proxy.
  Idempotent. An absent project network is an error.
- `DetachProxy(ctx, ref string) error` — remove the slice from the table, then detach. Called
  by `RemoveNetwork` first; a failure there leaves the network. Idempotent; nil when the network
  is absent. The slice is read from the network itself.
- `RemoveProxy(ctx) error` — on any node, under the table's lock: removes `sp-pgcap`, and with
  it its attachments, only under its exact name with the role label `pgcap`, by the id that was
  inspected. Nil when there is none. A container of that name without the label is left and is
  an error naming it. The table stays: with no proxy `proxy-networks` passes, `proxy` reports
  the absence, and `EnsureProxy` makes the proxy again and attaches the listed projects.
- `RemoveDashboard(ctx) error` — only on a node whose dashboard is NOT configured: removes
  `sp-studio`, `sp-pgmeta-0`, `sp-pgmeta-1` (each under its exact name with its own role label,
  by the inspected id; one without its label is left silently) and the proxy as `RemoveProxy`
  does (so a container named `sp-pgcap` that is not the platform's is an error here), then the
  proxy's table. Keys and Studio's data stay. Every container is tried; the errors are joined.
  The daemon calls it at a start, before the node check, and logs its error
  (`cmd/supapaced/boot.go`, asserted at use): what it left is for the member rows to judge.
- `saga.Agent` gained `AttachProxy(context.Context, agent.Spec) error`. Step `7a` follows `7`
  in every create and completes at once where the agent does nothing. It has no compensation of
  its own: `RemoveNetwork` (delete D4, abort C6) undoes it.

The table:
- `pgcap.Table.Marshal`'s bytes, written whole by rename, root `0444` in a root `0755`
  directory (every write puts the directory's mode back), at most 1 MiB, never read through a
  link, not rewritten when already in place.
- One lock (`proxyMu`) from the read of the file to the last Docker call of each method; the
  node check's read, `RemoveProxy` and `RemoveDashboard` take it too.
- Two orders, everywhere: a slice enters the table after the proxy holds its address on that
  network; it leaves the table before the proxy leaves the network.
- Refused before anything is attached or written: a table `pgcap.ParseTable` refuses (terms
  above the ceiling among its rules), one above 1 MiB, one whose terms at their class's cost
  plus 16 MiB pass 80 % of the container's memory. The step that asked fails with that reason.
- A file that is no table (not canonical, a link, too large) makes attach and detach fail and
  change nothing; only `EnsureProxy` replaces it.
- A network of a project's name that has not this node's shape for the slice is never joined
  (`ErrContainment`).

A proxy the runtime holds between two restarts: the runtime then refuses to connect or
disconnect it. Every call that changes an attachment goes through one helper (`proxyNetwork`):
when the call fails and the runtime reports the proxy restarting, the proxy is stopped, the
call made once more, and the proxy started again — so a create, a delete or an abort does not
wait for the proxy to be well. A proxy that runs, or whose state cannot be read, is never
stopped for a failing call.

The container: image `supapace-pgcap:local` (it must be in the node's store; nothing is
pulled), uid 65529, the dashboard containers' hardening and the settings against forwarding,
64 MiB memory and swap, 64 pids, `nofile` from the table (1,216 on a default node), the table's
directory read-only at `/etc/pgcap`, `GOMEMLIMIT` at half the memory limit, the command
`/pgcap /etc/pgcap/pgcap.json`, role label `pgcap`. Its configuration label covers the options,
the command, the image id, the seccomp profile and the table's shape (listen, block, slice
prefix, ceiling; per class its name, port base, peers, pool and buffer sizes). A change of any
of them re-creates the container and cuts every dashboard SQL connection of the node — so does
a changed per-peer cap, which enters `nofile`. A changed rate, allowance or deadline rewrites
the file only.

Node check, on a configured node only (`NodeCheck` appends both rows itself):
- `proxy-networks` — BLOCKING. Fails when the proxy, running or not, is attached to a network
  that is neither `platform` nor a project network of this node (named `proj-<ref>`, with a
  slice's bridge, subnet, internal flag and isolated gateway); when the table holds a slice for
  which no such network exists; when the proxy or one of its networks cannot be read. A table
  that cannot be read or parsed does not fail it: the attachments are then judged alone, and
  the file is the row `proxy`'s to report. Passes when there is no proxy.
- `proxy` — reported, not blocking (`agent.Blocking` exempts it as it does `gateway`). Fails
  when `sp-pgcap` is absent, stopped, of another configuration or at another address, or caught
  by the restart rule; when the table is absent, unreadable or no table; when a slice of the
  table lacks the proxy at host 4; when an attachment has no slice; when the proxy's log of
  the last five seconds names a port of the table it could not open.
- One restart rule (`dashRestarting`) for `sp-studio`, `sp-pgmeta-0`, `sp-pgmeta-1` and
  `sp-pgcap`: the runtime is restarting the container, or it restarted and its last start is
  under a minute old, or its restart count grew since the last check of that name. A count
  below the one last seen counts from nought: the runtime counts anew at a start by hand, and
  at the agent's own start of a stopped or held proxy.
- `platform-members` and `project-addresses` read a project network's slice by the same strict
  rule (`sliceOf`): a member on a `proj-…` network that is not internal with an isolated gateway
  fails both rows.

Rules for whoever wires this into the daemon:
- Call `EnsureProxy` at every daemon start and in the repair round; `list` returns the placed
  projects that are not deleting or later. Nothing else starts a stopped proxy, attaches a
  project created before the node had a studio domain, or re-attaches one whose network was
  made again by a recovery.
- `list` runs with the table's lock held, so no create's attach falls between the reading of
  the list and the work. Every attach, detach, removal and node check waits behind it: it must
  return promptly (give it a deadline), and it must not take or wait for a project's own lock
  or anything else a saga step holds across its agent call — those steps are waiting for it.
- What `proxy-networks` reports is repaired by `EnsureProxy`, by `RemoveProxy` (which starts
  nothing, so it may run on a node that is not contained) or by hand. A start's node check
  runs before the store is open: a row that fails there stops the tenants first.
- `EnsureImageFiles` and `EnsurePlatformNetworks` come first. One agent per process: the lock
  and the restart counts are package state.

Known limits:
- The restart count is the daemon's memory. Its first check of a name compares nothing, so at
  a start the count never fails a row; a container made again counts from nought; a growth is
  reported once, to the caller that reads it.
- After `make reach-reboot DASH=1` the proxy is stopped (the harness stops nested containers by
  hand, which the restart policy does not undo): `bridge_members_d` is red on a dashboard node
  until the daemon calls `EnsureProxy` at a start. `make reach DASH=1`, and both targets on a
  node without a dashboard, pass.
- The agent has no list of projects. A network made by hand with exactly a slice's shape under
  a project-like name passes `proxy-networks`; the row `proxy` reports the attachment.
- With a table that cannot be parsed the blocking row cannot judge the table's slices; the
  proxy itself keeps the last table it read.
- The row `proxy` asks the runtime for the last five seconds of log and judges what one call
  returns (64 KiB): on a node of about a hundred slices that all log every second, a line past
  that bound is not seen.
- If the daemon's context ends between the helper's stop and its start, a proxy that was held
  between two restarts stays stopped until the next attach or ensure starts it.
- The blocking row `forwarding` judges whatever container is named `sp-pgcap`, on any node, by
  that name alone: one that is not the platform's and was not created with the settings fails
  it. `RemoveDashboard` and `RemoveProxy` leave such a container and say so; it is removed by
  hand.
- The public resolver's leg of the hostile-cluster node proof runs only when
  `SUPAPACE_PUBLIC_RESOLVER` names one in the proof's environment.

### 2026-11-28 — A pooler node: node file, init, image lock and cache, harness

A node has a pooler when its node file names a pooler label. This entry is what the node file,
`supapaced init`, the image lock, the image cache and the test harness provide for such a node.
No container, ruleset or daemon wiring is part of it: a labelled node runs as any other until
those arrive.

Node file (`internal/nodecfg`) — seven members, all `omitempty`; a file without them is written
byte for byte as before:
- `pooler_label` (`PoolerLabel`): the pooler zone is `<label>.<domain>`, a project's pooler host
  `<ref>.<label>.<domain>`. Empty: no pooler.
- `public_addrs` (`PublicAddrs`): every IPv4 address under which the outside sees the node — what
  its names resolve to, and every source address the provider gives its outbound traffic.
- `egress_subnet` (`EgressSubnet`): the outbound network's subnet. Read it through
  `Config.Egress()`, which returns the member or `10.212.10.0/24`; never read the member.
  `EgressBridge` is `spe0`, `EgressNetwork` is `tenant-egress`.
- `proxy_max_conns`, `rest_idle_stop_s`, `offsite_window_s`, `rekey_settle_s`: figures their users
  resolve; 0 is "the built-in value" (`rest_idle_stop_s` 0: never stopped for idleness).
- `Validate` — and so `Load`, every daemon start and every `init` — refuses, with joined plain
  errors that begin with the member's name and come in one fixed order:
  - a label that is not one DNS label of `[a-z0-9-]` (1 to 63 characters, no hyphen at either
    end), one with a project ref's shape (20 of `[a-z0-9]`), or one under which
    `<ref>.<label>.<domain>` passes 253 characters;
  - a public address that is not dotted IPv4 in canonical form, or is unspecified, broadcast,
    loopback, link-local or multicast, or lies in `0.0.0.0/8` or the reserved block
    `240.0.0.0/4`, or repeats, or lies inside a network of the node (project block, platform,
    ingress, Docker pool, backup, egress); more than 32 of them;
  - an egress subnet, as `Egress()` resolves it, that is not a masked IPv4 network or overlaps
    another network of the node;
  - `rest_idle_stop_s` outside 0 to 86400; a negative `proxy_max_conns`, `offsite_window_s` or
    `rekey_settle_s` (named in that order).
- The label's two patterns are written twice: in `Validate` and in `poolcfg.ValidLabel`
  (`nodecfg` cannot import `poolcfg`); a test holds them equal. Change both together. The 253
  rule is in `Validate` only.
- Upgrade: the default egress subnet now counts among the node's networks. A node file whose
  networks were moved by hand onto `10.212.10.0/24` no longer loads; `init` never wrote one.
- `Paths`: `PoolerSecrets()` `/etc/supapace/pooler`, `PoolerTLS()` `/etc/supapace/tls-pooler`,
  `NftLimitFile()` `/etc/supapace/nftables-limit.nft`, `WakeDir()`
  `/var/lib/supapace/platform/wake`, `ScheduleCache()`
  `/var/lib/supapace/platform/schedule.json`. Paths only: of these `init` creates `tls-pooler`
  alone (root 0700; `cert.pem` and `key.pem` root 0600), on a node with a label.

Images (`internal/nodecfg/images.go`, `images.lock`):
- The lock row `supavisor` holds the tag, the index digest and both platform digests; a test
  holds it equal to the pooler lab's pins file.
- `SupavisorImage()`: `<repository>@<index digest>`; an error when the row or its index digest is
  missing. Never a platform digest.
- `PostgresImages()`: image reference → version, from the row `postgres` and every row
  `postgres@<version>`. Errors: a version that is not dotted digits, a tag that does not end in
  `:<version>`, a row without its index digest, two rows naming one image. The lock has no such
  row yet, and neither the cache script nor the Makefile reads a key with `@` in it: whoever
  adds the first one extends both.

`poolcfg.ValidAllowList` refuses the egress subnet as it refuses the node's other networks, and
a network of the node that does not parse is now an error naming it (it was skipped before).

`supapaced init`:
- `--pooler-label L`: set once — at the first init, or at a later one of a node that has none.
  Another label is refused (exit 1, nothing written); without the flag the stored label stays.
  A labelled node must pass `poolcfg.For` at every init.
- `--pooler-tls-cert F --pooler-tls-key F`: required with the label unless `--dev` is given or a
  pair is stored; refused with `--dev`. The first certificate of the file must match the key, be
  valid now, allow server authentication, and carry the DNS name `*.<label>.<domain>` and no
  other DNS, address, e-mail or URI name (compared as written, lower case). Its common name is
  not looked at. Further certificates of the file are stored as given. Regular files of at most
  1 MiB; a link is followed.
- `--dev` issues the pair from the node's CA; the zone lies under the base domain, which the
  CA's name constraint covers. A development pair — the base one, the studio's, the pooler's —
  is issued again when it cannot be loaded or expires within 30 days, and all of them are
  whenever the CA itself is issued (none was in place): a pair in place is never left under a
  CA that is gone. With the CA in place and the pairs valid a run writes nothing. An operator's
  node has no CA and is never issued a pair; `--dev` cannot be added to it.
- `--public-addr A`, once for each: the flags of one run replace the stored list; a run without
  the flag keeps it; nothing else of the node file moves. To return to declaring none, remove
  `public_addrs` from the node file (the help and the installation document say so). The daemon
  reads the list at its start.
- A node file that carries `offsite_window_s` or `rekey_settle_s` is refused without `--dev`;
  with both, the first is the one named.
- The node file, with the label, is written before the pair. An interrupted run leaves a
  labelled node without its pair: the next init asks for it (operator's node) or issues it
  (development node). Whoever starts the pooler treats a missing pair as a failing check.

`scripts/install-node.sh` passes the new flags to `init`, writes
`/etc/modules-load.d/supapace.conf` (`nf_conntrack_bridge`, `nft_connlimit`; 0644) and, when
either is not under `/sys/module`, prints `modprobe -a nf_conntrack_bridge nft_connlimit` for the
operator to run. It loads no module. `node-init.sh` writes the same file in a test node and
loads none.

Image cache (`scripts/cache-images.sh`):
- `SP_POOLER=1` (`make … POOLER=1` exports it): the row `supavisor` is saved, as every row is,
  into `DIR/pool/supavisor-<12 hex>.tar`, or pulled by its index digest with `--pull-only`.
  Without the variable the row is neither pulled nor saved.
- "Cached" means, for every row: the archive's `index.json` names the lock's index digest as a
  manifest entry's digest and in the image's name. Anything else at the archive's path is
  removed before the pull and saved again; when the pull fails the path stays empty.
- The pooler lab's own archive is saved for one platform and fails that check, so the lab keeps
  it under `pool/lab-supavisor-<12 hex>-<arch>.tar`, which no node loads. A checkout from before
  this change still uses the pooler's name for it: in a cache shared with such a checkout each
  side finds the other's file unusable. One cache for each checkout until all carry the change.

Harness (`Makefile`, `test/harness/node/node-init.sh`):
- `make images POOLER=1`: the pooler's row, and the wire proxy's image built and saved as
  `dash/supapace-pgcap.tar`, as `DASH=1` does (the save line makes `dash/` itself).
- `make node-up POOLER=1` and `make node-bare POOLER=1`: 6 GiB (8 with `DASH=1`; `NODE_MEM`
  overrides); the node container gets `POOLER=1` and `SP_POOLER_LABEL=db`; `node-init.sh` loads
  `/images/pool/*.tar` except `lab-*`, and `dash/supapace-pgcap.tar`, and in full mode gives
  `init` `--pooler-label db` when the binary knows the flag. The zone of a test node is
  `db.sp.test`.
- A node started with `POOLER=1` from a cache whose `pool/` holds no archive but the lab's stops
  before it loads any image, with one line naming `make images POOLER=1`. Without `POOLER=1`
  nothing looks at `pool/`.
- The outside lab, made once the node is up: the network `$(NODE)-out` — internal, without an
  address of the host — on `OUT_SUBNET`, by default `198.51.100.<16·(S3_SLOT mod 15 + 1)>/28`;
  the node at its base + 8; the container `$(NODE)-client` (the control-plane image, sleeping,
  `NET_ADMIN` its one capability) at base + 9; the client's address in `/var/lib/sp/outside` on
  the node. Two nodes whose slots agree mod 15 collide: the second `node-up` stops at the
  network with a line naming `OUT_SUBNET`, its node already running — `make node-down`, then
  `node-up` with another `OUT_SUBNET`.
- `make node-down` always removes `$(NODE)-client` and `$(NODE)-out`, by those exact names and
  without looking at a label: never name a node `<another node>-out` or `<another node>-client`.
- `make reach` and `make reach-dash` pass `SUPAPACE_POOLER=1` when the node file has a label and
  `SUPAPACE_OUTSIDE=1` when `/var/lib/sp/outside` exists; the other node targets pass neither.
- The suite passes on a pooler node: its one test that took a node without a studio domain for
  a 4 GiB node now takes a pooler node for a 6 GiB one.
- A harness script must start with its interpreter line: a line in front of it passes `sh -n`
  and stops the node at its start. A test holds the first line of each.

Known limits:
- Nothing in the node can run a command in the outside client: the client is a container of the
  host's Docker that only sleeps, and the node knows its address alone.
- `init` takes no lock: two runs at once with different labels can both succeed and leave a
  pair that is not the stored label's. One run at a time.
- A development CA issued now replaces every pair in place — also the stored copy of an
  operator's pair, on a node whose node file was removed by hand before `init --dev`.
- The stop looks for the pooler's archive alone: a cache that has it and lacks
  `dash/supapace-pgcap.tar` gives a pooler node without the wire proxy's image, silently.
  `make images POOLER=1` always writes both.
- The "cached" check reads the digest and the name anywhere in `index.json`, not in one
  manifest entry: an archive made by hand with the two in different entries is kept.
- `Validate` puts no bound on the size or kind of the egress subnet beyond "an IPv4 network that
  overlaps no other".
- On a node with a studio domain the row `proxy` fails until the daemon ensures the proxy, so
  `supapace node check` exits 1 there, with or without `POOLER=1`.
- The suite's reset removes nothing of the outside lab; there is nothing of it in the node yet.

### 2026-11-28 — agent: the platform database on a node with a pooler label
internal/agent (platformdb.go; nodecheck.go, gate.go).
- sp-platform-db holds the pooler's registry. Derived state: never backed up; registering the
  projects again rebuilds it.
- (*Agent).EnsurePlatformDB(ctx) error. Without a pooler label: nothing, nil, no Docker call.
  With a label and a configuration poolcfg.For refuses: nothing made, the refusal returned.
  Else, in this order: the node secret; the directories and the two access files; an
  initialisation when there is no database; the container adopted, started or made again; the
  registry role and database over the socket. Idempotent. Never two calls at once (one task
  name, one directory): call it from the daemon's round, before the pooler's ensure.
- (*Agent).CheckPlatformDB(ctx): the node-check row platform-db. It fails when the restart rule
  catches the container ("sp-platform-db is restarting; its last log line: ..."), or when the
  container is absent, stopped, of another configuration or at another address. Not blocking
  (Blocking exempts it). No row without a label; one failing row carrying the refusal when
  poolcfg.For refuses.
- Until the daemon calls the ensure, every node with a label has the failing row
  "sp-platform-db absent" and 'supapace node check' exits 1 there; the node stays contained.
- The container: the control-plane image at uid and gid 65525 (poolcfg.PlatformDBUID; not in
  the image's account file), network platform at poolcfg's PlatformDB address (base + 7) and no
  other, the control-plane database's hardening, 256 MiB, 128 pids, restart unless-stopped, role
  label platform-db, no environment of its own. Settings: listen_addresses=<that address>,
  max_connections=40, password_encryption=scram-sha-256, hba_file and ident_file in /etc/sp.
- Files under /var/lib/supapace/platform/pdb (root 0700): data and sock (65525, 0700 as made;
  the image sets sock to 3775 at each start), etc (root 0755) with pg_hba.conf and
  pg_ident.conf (root 0444), and the stamp "initialised" (root 0444, empty). The access file
  is exactly:
    local all postgres peer map=agent
    host supavisor supavisor_meta <pooler address>/32 scram-sha-256
  and the mapping "agent root postgres". A file found changed on disk is written back and the
  container made again; the row reports "another configuration" until then.
- A database is the stamp and data/PG_VERSION together. The stamp is written last, after the
  initialisation task ended with code 0 and left a version file. Without either: the stamp is
  removed (an error there stops the repair), the server's container and a left-over
  task-pdb-initdb are removed by name, data is emptied, and the task runs again. A task killed
  part-way leaves a version file and no stamp, so it is repaired by the next call.
- The task task-pdb-initdb: same image, uid 65525, no network, the data directory alone
  mounted, the image's initdb with --auth=reject. The superuser has no password. The image's
  entrypoint is never asked to initialise: under the exact access file its own first session is
  refused, and without a password variable it refuses an empty directory.
- The secret /etc/supapace/pooler/meta.password: 64 lower-case hexadecimal characters, root
  0600 in a root 0700 directory, made once and never replaced. It is written under a temporary
  name (.meta.password.*) in that directory, synced and linked into place, so its name never
  holds a partial file; when two makers race, both return the one that was linked first.
  Anything else at the name (a link, a directory, a FIFO, another mode, owner or form) is
  refused before a container is made; the error names the path, never the content. The server
  is given a SCRAM-SHA-256 verifier of it (4096 iterations, a fresh salt at every call).
- Over the socket, as postgres (root maps to it), at every call: role supavisor_meta - login,
  nosuperuser, nocreatedb, nocreaterole, noreplication, connection limit 30, the verifier;
  database supavisor owned by it; CONNECT revoked from PUBLIC on supavisor and on postgres.
  Measured for a call that adopts: about 100 ms, 7 commits, 600 bytes of WAL; sessions stay.
- The wait for the server, tried every second while the container runs: at most 3 minutes when
  this call made or started the container, at most 10 seconds when it found it running - a
  restart loop costs the caller 10 seconds a call. Errors: "stopped before it answered",
  "did not answer within <bound>"; any other session error is returned at once.
- Node check: platform-members accepts sp-platform-db at its address with its role label on a
  node with a label that poolcfg.For accepts; anywhere else it is a foreign member (blocking).
  Start gate, on every node: only sp-platform-db may hold the platform database's address:
    <container> holds <address> on platform, the address of sp-platform-db
- Its log: on standard error (one entrypoint line a start on standard output); lines of about
  150 bytes; driver json-file. A read over the cap on standard error is halved as for the other
  databases.
- Measured: 34 MiB and 7 processes idle, 78 MiB and 37 with 30 sessions.
- Caller rules: read the secret through metaPassword and make it nowhere else; a name in the
  secrets directory that begins with ".meta.password." is not a secret; never mount pdb/sock
  into another container (a process of uid 0 that reaches the socket is the superuser); build
  the argument list with pdbConfig only after the profile and the access files are on disk.
- Known limits:
  - A stamped directory the server cannot start on is not repaired by itself: the row names the
    restart loop; remove pdb/initialised and the next ensure makes the database again.
  - Another image reference makes the container again on the same data; another major version
    needs that removal too.
  - A paused container: each call returns after 10 seconds and the row stays OK.
  - Removing the label by hand, or a configuration poolcfg.For refuses, leaves a foreign member
    that stops every project until the container is removed. Nothing removes it.
  - A temporary name left by a process killed while making the secret is never cleaned.
  - The verifier is written at every call. The two syncs of the secret are not under test.
- Tests: TestPlatformDB_*, TestNodeCheck_PlatformDB*, TestNodeCheck_PlatformServiceRows,
  TestPlatformMembers_PlatformDBOnlyWithALabel,
  TestGate_ForeignHolderOfThePlatformDBAddressRefuses; on a bare node, as root:
  make node-proof PKG=internal/agent RUN='TestPlatformDB_|TestNode_PlatformDB'
  (no CI job runs it).

### 2026-11-30 — Cluster: outbound network, a project's image, IO limits; REST settings

What the specification's newer fields do in `internal/agent`, with the pieces of
`internal/pgconf`, `internal/nodecfg`, `internal/store` and the image cache that go with them.
Nothing fills the fields yet: until a caller does, no cluster has the outbound option, an
image of its own or IO limits, and no route carries audiences, a rate or `stopped`.

Provided by `internal/agent`:
- `EnsureEgressNetwork(ctx)` — makes `tenant-egress`: a bridge `spe0` on `cfg.Egress()`, IPv6
  off, not internal, no other option. A network of that name with anything else is never
  adopted, re-created or removed: `ErrContainment`. Nothing calls it yet.
- `EnsureImageFilesFor(ctx, image)` — a cluster image's `passwd`, `group`, `supautils.conf`,
  `conf.d` and `postgresql.conf` into `platform/image/<first 12 hex of the digest>/` (root;
  directories 0755, files 0444), once per digest, through a container that is created and
  never started. `image` is `name@sha256:<64 hex>`, anything else is refused.
  `EnsureImageFiles` is the seccomp profile and then this, for the node's image.
- `ImageVersion(ctx, image)` — the version an image is admitted with: the version of the row
  of the image lock that names it (`nodecfg.PostgresImages`), or, only on a node with the
  dev-mode marker, the image's own label `supapace.pg_version` (numbers joined by dots). The
  image must be pinned by digest and present in the node's Docker. The lock's version wins
  over a label; every refusal says which condition failed.
- `ApplyIOLimits(ctx, s)`, `CheckIOLimits(ctx, s)` — write, and read back, `io.max` of
  `pg-<ref>`'s cgroup for the device of the projects filesystem: one line
  `<major>:<minor> rbps=… wbps=… riops=… wiops=…` from `s.IO`. A zero `s.IO` writes and
  checks nothing; a non-zero one with a zero member is refused. The device is the
  filesystem's block device, or its disk when that is a partition (read from
  `/sys/dev/block`): the kernel takes no limit for a partition. A filesystem on no block
  device is refused before anything is written. `EnsureCluster` applies the limits after
  every start and every adoption, and a failure there fails the ensure. `CheckHost` has the
  row `io-limits`.

How a specification is rendered:
- `s.Image` (empty: the node's) is read wherever the node's cluster image was: the create's
  image and image label, the files the cluster is rendered from, the candidate's `conf.d`,
  the configuration label, the task containers, the recovery start. `s.ImageVersion` (empty:
  the locked one) chooses the embedded baseline (`bootstrap.BaselineFor`) for the arguments,
  the restart check and the assertion; a version without a baseline is an error, never the
  node's baseline. An image that is not pinned by digest is refused before anything is made.
  The agent does not ask the lock again: admission is the caller's, with `ImageVersion`.
  A first boot bootstraps against the locked baseline: a project gets another image only by
  a later start. The caller runs `EnsureImageFilesFor` before the first render.
- `s.Outbound`: the networked start is create on `proj-<ref>` with the settings of
  `dashcfg.NoForwardArgs()`, `docker network connect tenant-egress pg-<ref>`, the start gate,
  start. A failed attach, a refusal of the gate and a failed start remove the created
  container (a full network fails the start: the runtime gives the address there). The
  supautils file lists the five network extensions. The configuration label covers the
  settings, the file and the attach: changing the option makes a new container. The first
  boot and the recovery start have no network, whatever the option.
- `s.API`: `postgrest.conf` takes the schemas, the extra search path and `db-max-rows`; each
  zero value renders the line as before. `pgconf.PostgREST` refuses a list that is not names
  of `[a-z_][a-z0-9_]*` (at most 63 bytes) joined by `", "`, and a negative row limit.
- `s.Aud`, `s.Rate`, `s.Stopped`: `RouteFor` writes the audiences and the rate on every
  rewrite of the entry, and `stopped` where it was asked for `active`; `draining` stays
  `draining`. `SetRoute` accepts `stopped` and refuses audiences or a rate outside the route
  file's bounds before it reads the file. `DrainAllRoutes` drains a stopped entry too.
  `EnsurePostgREST` of a stopped project is `StopPostgREST`.

Containment:
- Start gate, condition 8. For a project with the option: `tenant-egress` is as
  `EnsureEgressNetwork` makes it, and every member of it is a cluster — named `pg-<ref>`,
  role label `cluster`, ref label `<ref>` — without a capability and created with every
  setting of `dashcfg.NoForwardArgs()`. For every project: its own cluster is on
  `tenant-egress` only with the option, and no other container the gate reads (the gateway,
  a PostgREST, the wire proxy, the platform database) is ever on it. The first boot of such
  a project is gated too.
- Node check: `docker-networks` accepts `tenant-egress` by its name. `forwarding` (blocking)
  also reads the settings of every container labelled a cluster and of every running member
  of `tenant-egress`, and holds each container on that network to the gate's member rule: one
  that is no cluster fails the row by name, whatever its settings.
- `CheckHost` expects an outbound cluster on its project network and at an address of the
  egress subnet. For a stopped project `rest-container` passes without a container and fails
  with one, and `route` passes on `stopped` and fails on any other state; a project that is
  not stopped is judged as before.
- On the node's tables as they are, nothing is routed out of `spe0`, nothing crosses between
  its members and nothing from it reaches the host: an outbound cluster reaches nothing until
  the ruleset carries rules for `spe0`. Its default route is the outbound network's gateway.
- Every cluster's supautils file reserves `supapace_pooler` beside `supapace_backup`, with
  and without the option. The recorded renderings were re-recorded with that one name.

Other packages:
- `nodecfg.Validate`: `egress_subnet` is at least a `/27` and lies, first address to last, in
  one private-use block; each refusal begins `egress_subnet:`. A node file without the member
  takes the default and loads as before.
- `store.CheckEgress(ctx, ref, capacity)`: `ErrConflict` ("the node's egress subnet has no
  free address (room for N projects, M outbound projects)") when `capacity` or more other
  projects of the node count. Counted, each once: a project not `deleted`, `purged` or
  `aborted` whose stored configuration has the option, and a project with an open restart
  that turns it on. `capacity` is the caller's: the subnet's host addresses less two. The
  text does not name the subnet. An unknown ref is `ErrNotFound`.
- `scripts/cache-images.sh` also reads a lock row `postgres@<version>` (two or more numbers
  joined by dots, as the Go reader admits): saved as `postgres@<version>-<digest12>.tar`,
  pulled by its index digest in the pull-only mode. The node loads every archive of the
  cache directory; the Makefile reads lock rows by exact key.

What the next packages must do:
- Fill `s.IO`, `s.Image`, `s.ImageVersion`, `s.Outbound`, `s.API`, `s.Aud`, `s.Rate` and
  `s.Stopped` where the specification is built from the store. The first suite run after
  `s.IO` is filled is the first proof of the default limits on every cluster.
- Call `EnsureEgressNetwork` with the platform's networks at the daemon's start and in the
  repair round, before any outbound start; without the network the gate refuses the start.
- Admit the option: `CheckEgress` and the submit of a restart that turns it on (and the
  retry of a failed one) run under one lock of the caller's — the check reads a fresh count
  and reserves nothing. Admit an image with `ImageVersion`, check the baseline and the
  major, store the version beside the image, and run `EnsureImageFilesFor` before the submit.
- A caller that rewrites a route takes it from `RouteFor`, or the entry loses its limits.
- A route state added later (a project put to sleep) needs its own rule in `CheckHost`, as
  `stopped` has: without one its rows fail.
- Still owed before the option is offered to a tenant: one proof on a node with the
  ruleset's rules for `spe0` loaded that the agent's own outbound cluster reaches a public
  address and is refused, each with a control, at another project's cluster and PostgREST,
  at every platform member, at the node's own addresses on every bridge and uplink, at the
  metadata address and at a private address beyond the node. Until then the two halves are
  proven apart: the rules with stand-in members, the cluster on tables that pass nothing.

Known limits:
- An existing cluster is adopted as it runs: it keeps the supautils file it was started with
  until its next start, so until then a project role can still make a role of the reserved
  name there. Neither `project check` nor `node check` reports that. A role named
  `supapace_pooler` that a data directory already holds stays; `EnsurePoolerLogin` and the
  row `service-logins` deal with it.
- `tenant-egress` is the runtime's network: its resolver answers a member the name and the
  reverse lookup of every other member, so an outbound project can learn which other
  projects of the node have the option. Name lookups leave as the host's own traffic.
- The IO limit is the cgroup's, not the container's configuration: it is not in the
  configuration label and is written again after every start. It needs cgroup v2 and the
  container's cgroup at `system.slice/docker-<id>.scope` or `docker/<id>`; elsewhere the
  apply fails, and with it the ensure. Proven on a real kernel for the plain directory, a
  loop device, and a partition of a loop device and of an NVMe disk; the systemd scope
  form, device-mapper, LVM and md devices are held by reasoning and unit tests only.
- The gate judges one project: a container made by hand that is named and labelled as a
  cluster and created with the settings passes as a member of `tenant-egress`. A member
  that is stopped is not listed by the runtime: a stopped foreign container attached there
  is seen only when it runs.
- A cluster that starts and exits at once is kept for its logs until the next ensure, as
  before; it is then still recorded on both networks, and is no member while it is down.
- `ImageVersion` trusts the label only on a development node; an image directory is keyed
  by 12 hex digits of the digest.

### 2026-11-30 — agent: the node's inventory and the rendered digests

Two read-only calls of `internal/agent` for a caller that compares the node with the store,
and, for them, the three renderers split into a render and a write. Nothing calls the two
methods yet.

Provided:
- `(*Agent).Inventory(ctx) (Inventory, error)` — what is on the node, every name as found:
  - `Containers []InvContainer{Name, Ref, Role, Running}` — every container, running or
    not, that carries the label `supapace.ref`, with that label's value and the role
    label's. That is clusters and REST containers, and also job containers: role `job`,
    ref the job's subject — a project's ref, `cp` or a probe's name. The gateway, the
    platform database, the pooler and the wire proxy carry no ref label and are not listed.
    In Docker's order.
  - `Networks` — the networks whose name begins `proj-`. The whole listing is read and
    filtered here: Docker's own name filter matches anywhere in a name.
  - `ProjectDirs`, `RepoDirs`, `RenderDirs` — the entry names of `projects/`, `repo/` and
    `platform/projects/` below the node's state directory: one read of each directory,
    sorted by name, whatever an entry is. No entry is opened, read or followed. `cp`, the
    control plane's subject, is an entry of the first two on a node that backs up its
    store: the caller explains it, as it explains the job containers of `cp` and of probes.
  - `RouteRefs` — the refs of the route file, sorted.
  - `ProxySlices map[int]ProxySlice{Meta, Pooler}` — by subnet index, the allowances of the
    classes `meta` and `pooler` in the wire proxy's table. 0 is "no entry of the class" and
    also an entry of 0. Nil when there is no table file; empty when the table has no slice.
  An absent directory or file gives an empty member. Errors: either Docker listing; a
  parent that cannot be read or is not a directory; a route file or a table that does not
  parse (the table is read without following a link, at most 1 MiB). There is no partial
  result. It changes nothing and acts on no name it returns: a name is data, of any length
  and any byte Docker or the filesystem admits.
- `(*Agent).RenderedDigests(ctx, s) (want, have map[string]string, err error)` — `want`:
  the lower-case hex SHA-256 of each file `EnsureCluster` and `EnsurePostgREST` would
  render for `s`, rendered in memory by the functions they write with; `have`: the same of
  that file on disk. Keys are paths below the project's render directory: `conf.d/<name>`
  for each file of the image's include directory and for `zz-supapace.conf`, then `group`,
  `passwd`, `pg_hba.conf`, `pg_ident.conf`, `supautils.conf`, `pgsodium_root.key` and
  `postgrest/postgrest.conf`.
  - A file missing on disk has no entry in `have`. An entry of the include directory that
    no render names — a file added by hand, a write's leftover, a link, anything — is in
    `have` alone, under `conf.d/<name>`, with the value `not rendered`: it is named, never
    opened or followed. So `have` can hold a key `want` lacks: compare both ways. The
    listing is one read of that directory, however many entries it has.
  - Left out: `postgrest/jwks.json` (it follows the store's keys, not the specification),
    `tools/supapace-arch` (copied from beside the daemon) and `candidate/`. A stopped
    project (`s.Stopped`) has no REST file on either side.
  - The root key is compared with the specification's although a render never replaces
    it: a key on disk that is not the store's is a difference.
  - Errors, each for the whole call: a specification `EnsureCluster` would refuse (checked
    before a path is named); a refusal of the render (an image file absent, a setting not
    allowed, no root key, keys the token package refuses); anything in a rendered file's
    place that is not a regular file of at most 1 MiB — a link, also one to nothing, a
    FIFO (it does not block), a directory; and an include directory that is a file or
    cannot be listed. A caller that reports differences reports such an error too: it is
    the strongest difference, not a failed comparison.
  - Nothing is written, no directory is made, Docker is not called. The specification
    must carry its secrets and the image's files must be on the node, as for an ensure.
  - Two digests are of secrets (`pgsodium_root.key`, `postgrest/postgrest.conf`): compare
    them, do not log them.
  - A running cluster is adopted without a render and keeps the files it was started
    with. A cluster started before the reserved names gained `supapace_pooler` therefore
    differs in `supautils.conf`, and in nothing else, until its next start.
  - The directories themselves are not compared. An include directory replaced by a link
    to a copy with the same files shows no difference: only root can make one, a running
    container does not see it, and the next render refuses it.

The split (`cluster.go`, `postgrest.go`):
- `clusterFiles(s)`, `confDFiles(dir, s)` and `postgrestFiles(s)` return the file set —
  `renderedFile{dir, name, data, mode, uid, gid}` — and write nothing; `writeCluster`,
  `writeConfD` and the loop of `renderPostgREST` write it. `renderCluster`, `renderConfD`
  and `renderPostgREST` are the render and then the write, with the bytes, modes, owners
  and callers they had.
- What stays in the write half: making the directories; removing every entry of the
  include directory the set does not name; the archive binary at layout 2, after the five
  files and before the key; the root key written only when absent, a path there that is
  not a regular file an error; `renderPostgREST` returning the hash read back from disk.
- The order of writes is now fixed: the include directory's files by name, then
  `zz-supapace.conf`; `group`, `passwd`, `pg_hba.conf`, `pg_ident.conf`, `supautils.conf`;
  the archive binary; the key. REST: `jwks.json`, then `postgrest.conf`. Before, the first
  two groups were written in a map's order.
- `writeCluster` takes the set by position: the include directory's files first, the key
  last. A file added to the render goes between them, in `clusterFiles`.
- One error path moved: a refusal while the include directory is rendered (an image entry
  that is not a regular file or sorts after the override file, a setting not allowed,
  memory too small) now comes before any directory is made. The error is the same.
- `testdata/render_writes.golden` is the write log of the renderers as recorded before the
  split — path, mode, owner and content digest of every write, in order, for a cluster at
  layout 1 and 2 and a REST container, with and without the newer fields; the two groups
  once written in a map's order are compared as sets. A change that is meant to alter a
  rendered byte re-records it: `go test ./internal/agent -run
  TestRender_SplitWritesTheSameBytesInTheSameOrder -update-writelog` (run the whole test:
  a subtest filter fails it). `TestRender_TheWriteIsTheRender` holds that what is written
  is exactly what the render half returns.
- New names: the seam `inventoryReadDir` (tests count the directories read) and the
  constant `proxyPoolerClass = "pooler"`, the class name the table's writer will use.

Node tests (`reach` tag): `TestNode_InventoryMatchesDockerAndTheDirectories` is read-only
and runs on any node (`make node-proof PKG=internal/agent RUN=…`), holding the inventory
against `docker ps`, `docker network ls` and `ls`. `TestNode_RenderedDigestsFindAnEditedFile`
makes its own cluster: a bare node, the node lock, `CL_SUPAPACED` naming the daemon binary.

### 2026-11-30 — supapaced serve: backups, replication and restores wired in

What the daemon now does (cmd/supapaced: serve.go, boot.go, drift.go, ops.go, resolver.go):
- Start-up, after the store opens and migrates: removes <control-plane dir>/data.moved;
  ensures the control plane's stanza passphrase (a failure is logged, the daemon serves);
  ensures the backup network (a failure is retried by every repair round); hands the
  job runner the off-site declaration and the saved address set (only when both can be
  read: an unknown set is never handed on as an empty one); backup.Runner.Start (job
  containers, recovery clusters and job files of the last run removed, its running
  jobs ended "interrupted") BEFORE saga.Runner.ResumeAll; SetJobs and SetRecoverer;
  the control plane's backup-state row and its stanza, first full backup and check.
- Loops beside the operation worker: the job runner's lanes, the endpoint resolver
  (onChange set before run), and the backup round (every push interval, 60 s).
- Stop: a running job's container is stopped (10 s); its row stays "running" and the
  next start ends it "interrupted". The store closes after every loop has returned.
- The layout default is still 1: as merged only the control plane is backed up (and
  replicated where a store is declared).

Adoption and repair
- An operation in pending, running, waiting_job or aborting owns its project: the
  project is neither adopted nor repaired until the operation has ended AND the next
  round has run (rounds: at start, on a drift signal, on a refused request — below —,
  every 60 s). Exception: an active project whose restart has completed its resume
  step (R5) or a step of its first backup (S2 to S6) and is pending or waiting_job is
  adopted and repaired beside it — host-side ensures only, the route written under the
  ref lock; a step that runs holds that lock and is left alone.
- A project not yet adopted answers 409 "not yet adopted" to restart and delete; the
  refusal wakes the round, so the next try a second later passes once the project can
  be adopted. A restore, and the delete of a project left restoring, are accepted for
  a project that is not adopted.
- A restoring project is never adopted or repaired; boot re-drives no failed restore.
- After each adoption of a layout-2 project (not after a repair) the cluster's timeline
  is read beside the round and compared with the newest recorded one; a difference
  raises the notice timeline-mismatch ("the cluster is on timeline N; the newest
  recorded timeline is M") and changes nothing else. A cluster or record that cannot
  be read is read again beside every round.

The off-site declaration
- ops.Submit (restore, restart, delete) first takes up a declaration written since the
  last hand-over: the resolver's loop is asked for a round (resolver.kick, answered
  when that round has ended) and waited for at most 20 s, then the declaration is
  handed to the job runner as by every round. Hand-overs are serialised by a mutex
  taken before the ruleset's lock, never inside it. An unchanged declaration costs one
  read of the sealed file. A declaration that cannot be read changes nothing.
- A submission can so take up to 20 s for the round plus 30 s for the ruleset's lock.
  While a hand-over cannot be made (the saved address set unreadable) every submission
  asks for a round again.
- supapaced offsite set removes the last check's record before it saves the
  declaration: every new declaration starts unchecked.
- Known limit: a create is admitted on the declaration on disk, and its replication
  waits (steps 5d and 12b) ask the job runner. Within a minute of offsite set a create
  can pass both without a job; the subject's next recorded push queues the copy that
  makes it up, and nothing is recorded as replicated before it is.

Provided
- adminapi.Ops on the daemon: Submit (see above), Offsite() string — the declaration's
  state as it is on disk at the call (no ruleset lock is taken, nothing handed on);
  while it cannot be read, the state the job runner was last given. DiskUsage(uid):
  for a layout-2 project the larger of its use of the projects and the repository
  filesystems.
- backup.Projects: SpecFor = the operation worker's; Adopted(ref) = not pending.
- (*agent.Agent).ArchiveFailing(ctx, Spec) (failing bool, err error) and
  (*agent.Agent).Timeline(ctx, Spec) (timeline int, err error), internal/agent/archiver.go:
  one platform session to the recorded postmaster of a cluster started normally, 5 s
  from the dial to the answer; one read each (pg_catalog.pg_stat_archiver; the current
  timeline); nothing is set or reset. Any error means "not known": false / 0. A state
  file of another epoch or a later generation is refused without a session
  (agent.ErrEpochDivergence, agent.ErrStaleGeneration, matched with errors.Is).
- (*store.Store).ArchiveFailing(ctx) (bool, error): the same read for the control
  plane on the store's pool, 5 s.
- Notice archive-failing (severity warn): "the server reports its archive command
  failing since <RFC 3339>". Raised at every round once a subject has answered
  "failing" for longer than 300 s; a check that cannot be made leaves the age as it is;
  the first "not failing" clears it. Subjects: the control plane once its stanza
  exists, and every active, adopted layout-2 project whose stanza exists; at most four
  sessions at a time; nobody is asked while containment has failed. The ages are in
  memory: a daemon restart starts them again.
- agent.waitTask: a status read that runs out of its own time is repeated until the
  caller's bound; any other failure still ends the wait.
- agent.QuotaFullKB (32 MiB): HostState's QuotaFull — read by the restore's submit
  only, "disk quota full; restart the project with a larger quota first" — and the
  control-plane-quota row call a quota full with less than that free under it.
- backup: the job that makes a project's stanza admits timeline 1 for its own push
  (the row is written when the job is recorded); the control plane admits every one.

Replication after a repository was written anew (a restore from the object store)
- A copy offers every recorded file it finds with its recorded size under another
  inode or change time in its result's list "reidentified", hashed through the guarded
  open and hash of an upload, charged to the job's caps (files and bytes) and not to
  the day's budget; a recorded file of another size is noticed history-rewritten
  without a read. Such a file is not counted as off-site by the job that offers it.
- (*store.Store).Reidentify(ctx, subject, rows) (refused []string, err error): a row
  whose recorded hash and size are the offered ones takes the offered inode and change
  time, nothing else; every other key is returned, in byte order, and the runner
  notices it history-rewritten with the copy's own. Its one caller is the runner's
  record of a copy, after RecordUploads, in a transaction of its own. The stored
  result's "reidentified" is the number taken. A copy that uploaded nothing and had at
  least one row taken does not count against a replicate step's copy bound.
- Known limits: until a seeded repository is worked off (2,048 files or 1,280 MiB a
  job) the copy ends "caps" and last_repl_ok does not move. A refused file is hashed
  again at every copy, before whatever follows it in the walk: a repository with more
  such files than one job's caps uploads nothing behind them until they are put back
  or removed (history-rewritten with its count, and the stop "caps", say so each time).

Create
- Step 12a names the control plane's segment that holds its WAL position at 12a and
  switches past it; 12b waits for that segment. Step 2 still records cp_lsn; nothing
  reads it. Known limit: when somebody else switched the segment since this create's
  last write, 12a names a segment that holds nothing yet and the server does not
  switch; 12b then waits for that segment's next switch (another create, a backup of
  the control plane, archive_timeout 300 s), its push and its copy, inside its 900 s.

Node-check rows appended by the daemon — always ok: true, the fact in the detail,
"not known: …" when a source cannot be read — in this order:
  offsite              undeclared | partly declared | declared; the last check's summary
  escrow               acknowledged or not, for which control-plane incarnation
  real-data-ready      yes | no: <reasons joined by "; ">
  backup-lag           subjects over the push (300 s) and replication (600 s) thresholds;
                       never pushed / never replicated (layout 2 only, seen so for longer
                       than the threshold by this daemon); archive failing; projects at
                       layout 1
  control-plane-quota  data and repository use of the control plane's quotas; "over half"
                       from 50 %, "FULL" with less than 32 MiB free
  repo-capacity        the quotas that can fill the repository filesystem (projects +
                       control plane + twice the largest project's, for a fetch) against
                       its size; "overcommitted by N MiB"
- real-data-ready is "no" unless: the store is declared and readable; the escrow set as
  it would be printed now is the acknowledged one (the row runs one image inspect and
  wipes the part it built); the last off-site check passed — every row true, at least
  one row, for the endpoint declared now; the repository filesystem is not
  overcommitted; no active project is at layout 1.
- The escrow hash (offsite.EscrowRestHash) leaves out the print time and the build's
  version; the schema version, both images, the control plane's location and its read
  credential are hashed: an upgrade that changes one of them needs "escrow ack" again.

After a recovery of the control plane
- Every listed project is pending until its restore has ended; each round logs one
  ERROR for each ("adoption failed … no state file, and this is not the project's
  create"), and so does every round a refused request wakes.
- The control plane's record is rebuilt by its first copy after offsite set. Nothing
  rebuilds a project's record before its restore: the restore's own replication step
  does, before any fetch is planned; until then the project's backups listing is the
  recovered record.

Harness
- make node-up waits 240 s for a fresh node's daemon (its first start initialises the
  control-plane database and starts it twice).
- The object-store stand-in keeps 2 GiB on a tmpfs (memory limit 3 g, beside the
  node's own): a full suite run at layout 2 uploads more than 512 MiB and nothing is
  ever deleted there.

Known limits
- While the control plane's first backup pass keeps failing, its three jobs are queued
  again every round (job rows are pruned).
- The restore's submit calls the repository quota full from the last push's report
  within 4 KiB of the limit, or from a newest push job that ended repository_quota: a
  repository with less than a segment free that the last push still fitted into is
  not refused, and the restore's own push then fails with the project restoring.
- Two off-site checks at once, or a check across a daemon start, leave a record with a
  row without a result: the rows then read "not passed" until one check runs alone.
- The timeline comparisons still due are started together, one session each, with no
  bound on their number at once.
- The runner's older sentence that a stop leaves a running job running is true of the
  row, not of the container.

### 2026-11-30 — nft: a load replaces rules in place

The ruleset file deletes nothing. Its head is

    table inet supapace {
    	set offsite4 {
    		type ipv4_addr . inet_service
    	}
    }
    flush table inet supapace
    flush set inet supapace offsite4
    table bridge supapace
    flush table bridge supapace

and the tables' text after it is as before. `nft.Load`, `nft.InstallSet`, `supapaced nft load`,
the boot unit and the daemon's start and drift reload all load this one file, as before, in one
transaction.

Guarantee: a load replaces the rules inside the chains it finds and the elements inside the
set. A packet meets all the old rules of a chain or all the new ones, and no chain is ever
without its rules. A first load (no tables) makes them; until then the node is not contained,
as before. A chain a hand deleted is made again by the next load.

What a load does not do:
- It does not remove a chain or a set that the file does not name. They stay, without rules
  (a table's flush takes the rules of all its chains; a set keeps its elements), and the load
  records the listing with them: `Check` reports drift before that load and none after it.
  No accept elsewhere can undo a drop of ours, so what stays opens nothing; but a rule-less
  base chain with policy drop that stays blocks its whole hook.
- It cannot change a chain's hook, priority or type, or the set's type: nft refuses the whole
  file, nothing is loaded, `Load` returns `ErrUnverified` with nft's line, `Check` stays
  `ErrDrift`, and every later load is refused the same way. Way out, by hand:
  `nft delete table inet supapace; nft delete table bridge supapace; supapaced nft load`.
  Every version of the file so far declares the same three chains and at most this set, so
  existing nodes take the file as any other load.

Rules for whoever edits `internal/nft/ruleset.tmpl`:
1. Nothing in the file deletes; every set the tables fill is declared without elements and
   flushed at the head (`TestRender_ReplacesRulesInPlaceAndDeletesNothing` holds both).
2. Never ship a file that changes the hook, priority or type of a chain it names, or the type
   or flags of a set it names.
3. To change one: the new chain under a new name, with its rules, in one load; the old chain
   deleted in a later transaction of its own. Never the delete and the add of the same hook
   in one transaction.
4. Never just stop naming a chain or a set: keep naming it until a transaction of its own has
   deleted it. The bridge chain has policy drop; left behind without rules it would block
   every bridge while `Check` reports the tables good.

Tests (node, `internal/nft`): `TestLoad_NothingPassesAChainWhileItsRulesAreReplaced` — floods
to the host, out of a bridge and into one through continuous loads, with another table's long
chain of rules that match nothing at the same hook and priority; nothing arrives. It holds
the inet hooks; the head's text test holds the bridge table.
`TestLoad_ReplacesTheSetsElementsAndTheChainsRules` — the set holds exactly the last load's
addresses; a load over tables changed by hand (a rule inserted, a chain deleted, a policy
turned) gives the first load's tables. `TestLoad_OverTablesMadeByAFileThatDeletedThem` — a
load over tables made by a file with the earlier head gives a first load's tables, to the
byte. The datagram receiver of these tests logs how many datagrams arrived and the first
one's sender.

Known limits:
- `TestIngress_MembersIsolated` can read `unreachable EHOSTUNREACH` for its first probe with
  the chain open on a loaded machine: the member's neighbour lookup, started by the blocked
  probe before it, is still failing. No load lies between the two probes. A flush of the
  member's neighbour table before the open probes would end it; not changed here.
- nft older than 1.1.6 has not been run with this head.

### 2026-11-30 — Services: shared contracts and the lab harness

What exists (compiled contracts; the services themselves are not built yet):
- internal/svccfg: names, uids (65523 Realtime, 65524 Storage), ports, limits and port bases of
  the three services; For/Static give the platform addresses (subnet base + 9 Realtime, + 10
  Storage), the functions network's fixed members (base + 2 gateway, + 3 pooler) and the two
  port ranges; RuntimeAddr is base + 16 + slice index. Secret derives a node-level secret from
  the node key (HKDF-SHA256, info "supapace/svc/1/<name>/<node id>"); Render gives the names of
  Rendered as lower-case base32 at a fixed length; FnHeader is the function header secret.
  StorageEnv/RealtimeEnv are the names a shared container is not created without, the
  *Forbidden lists the names it must never get; RealtimeRefusedRoles are refused token roles.
- internal/routes: File.Storage and File.Realtime (node upstreams), Project.Storage, .Realtime
  and .Functions (a member absent: the service is off, its paths answer 404). A file without
  them encodes byte for byte as before. Parse and Marshal hold every figure to its bounds.
- internal/agent: Spec.SvcSpec (nil member: off; secrets never in JSON); RouteFor fills the
  members from it; ReplaceRoute; ErrNotBuilt; stubs EnsureServices, Enable/Disable of each
  service, ProbeService, CheckServices, the container and round stubs; svcSecret and fnKey.
- internal/saga: the Agent interface carries those calls; (*Runner).RewriteRoute.
- internal/store: ProjectSettings.Services (omitted while empty).
- internal/bootstrap: AssertSvc with SvcExpect; per-service drift stubs report nothing yet.
- internal/nodecfg: node file members edge_subnet (default 10.212.16.0/21) and
  storage_quota_mb (default 20480); images.lock rows realtime, storage, edge_runtime with
  both platform digests; RealtimeImage, StorageImage, EdgeRuntimeImage.
- internal/pgconf: every cluster's extension file reserves supapace_realtime.
- Harness: SVC=1 on make images, node-up and reach caches the three images under
  <cache>/svc, loads them in the node, adds 4 GiB to the node and keeps the marker
  /var/lib/sp/svc; make reach then sets SUPAPACE_SVC=1 and a test that needs it fails
  instead of skipping. Without SVC nothing changes.

Caller rules:
- A route is written outside an operation only through (*Runner).RewriteRoute(ctx, ref). It
  takes the project's lock without waiting and writes only while the project is active, has
  no open operation, and its entry is there, not draining and in the state the settings give
  it. false with a nil error means busy: answer conflict, or skip the project this round.
- ReplaceRoute never writes over an absent or draining entry and never changes an entry's
  state. Only an operation's step moves a project between active, stopped and draining.
- Everything a route member shows comes from the Spec (StorageSpec.ReadOnly and SignKID,
  FunctionsSpec.Asleep, EnvGen and Fns). A writer records its fact where the Spec is read
  from, then calls RewriteRoute; it never edits an entry it read from the file.
- A functions member must name the runtime address of the project's own slice; SetRoute and
  ReplaceRoute refuse any other.
- The settings operation carries Services through unchanged: SubmitSettings refuses a target
  whose services differ from the base. Only the service operation switches them.
- A node-level service secret is obtained with (*Agent).svcSecret(name), a name of
  svccfg.Rendered; the function key with fnKey. Values go into a root-only env file or key
  file: never into a label, a log line or an error text. They are derived at use, not stored.
- svccfg.For is for the step that admits a service; Static is for renderers that must not
  fail and leaves a refused member zero. Do not call For when a node is initialised.
- A stub answers agent.ErrNotBuilt (match with errors.Is); the round stubs answer nil.
- A cluster started before this change reserves supapace_realtime only once its extension
  file is rendered again: the Realtime enable step checks the file before creating the login.

Limits:
- svccfg.For refuses more than 4096 slices (a proxy class has 4096 ports), a functions
  network without an address for every slice's runtime, a service address that is the
  gateway's or inside the Docker allocation range, and a project uid range holding 65523 or
  65524.
- Route bounds: body_mb 1-5120, resumable 1-6, sockets 1-2048, bytes_per_s 1-2^30,
  in_flight 1-1024, at most 64 functions, slug ^[A-Za-z][A-Za-z0-9_-]{0,63}$, sign_kid 1-255
  printable bytes. A member without its node upstream does not encode.
- Parse is strict: a gateway built before these members refuses a file that has one.
- Rendered lengths: realtime.cookie 43; realtime.api_jwt, .metrics_jwt, .secret_key_base 64;
  realtime.db_enc_gcm 32 (used as 32 bytes); storage.admin_key 40; storage.auth_enc 32;
  registry.realtime, registry.storage 32. fn.key is 32 bytes and is never rendered.
- Not built here: the service operation and its admission, the admin API and CLI, the
  containers, the gateway classes. Every service call fails with ErrNotBuilt until then.

### 2026-11-30 — Lazy wake: the daemon's wake path

On a node whose node file sets `rest_idle_stop_s`, a project's REST container is stopped when
the gateway reports it idle, and started again by the first request that passed the gateway's
key check. Off (0) by default: no project then sleeps.

What is built
- `cmd/supapaced/wake.go`: `serveWake` serves `internal/wakesock` at
  `<platform dir>/wake/wake.sock` (root, group the gateway's uid, 0660; a peer of another uid is
  closed unanswered) and starts one sleeper goroutine. The daemon must be root for the group.
- `internal/agent`: `SetWakeDir(dir)` (the gateway then mounts dir read-only at `/run/wake`;
  its configuration label covers the mount, so the gateway is re-created once);
  `GatewayUID`; `SleepPostgREST(ctx, spec)`; `WakePostgREST(ctx, spec)`; `RouteState(ref)`.
  The route state `asleep` is accepted; every route write carries `idle_stop_s` from the node
  file (absent when 0: bytes as before).
- Sleep: route `asleep`, wait until the gateway serves that generation, then stop and remove
  the container. A gateway that does not get there within the context: nothing is stopped.
- Wake: `EnsurePostgREST`, then a probe until it passes (GET / on 127.0.0.1:3000 from inside
  the container's own network namespace, 200, 2 s a try, every 200 ms), then route `active`.
  On any error or when the context ends: the container is stopped again on a context of its
  own (30 s) and the route stays `asleep`.

Rules the handler keeps
- Nothing is woken or put to sleep while containment has failed.
- A wake: at most 4 in flight on the node, the stop after a failed one included; the ref lock
  is only tried. A fifth wake, a held lock, a project not yet adopted or an open operation
  (pending, running, waiting_job, aborting) is `wakesock.ErrBusy`. The project must be active
  and not stopped. Route `active`: nil, nothing started. Any state but `asleep`: failed.
- An idle report returns at once. Its refs wait (at most 1,024, each at most 30 s after its
  last report) for the sleeper, which takes them one at a time in ref order, each within 60 s,
  under the same lock and checks, and only when the route is `active`.
- The repair round leaves a sleeping project's REST container stopped and its route as it is;
  its cluster is still ensured. `CheckHost` passes a sleeping project (`rest-container` passes
  absent and fails present; `route` passes on `asleep`).

Caller rules
- `d.setWakeDir()` runs before `boot`; `d.serveWake(ctx)` before the first `EnsureGateway`.
- Whoever rewrites a route entry takes it from `RouteFor`, or it loses audiences and rate.
- Whoever makes a sleeping project's route `active` ensures its REST container first.
- A new state in which an operation owns its project is added to `claim`'s loop in `wake.go`.
- Another kind of wake passes its own function to `(*waker).wake`; it shares the four places.
- Nothing may make a project's REST service answer GET / with anything but 200.

Limits
- Sleeping is not kept across a daemon start or a containment stop: every route is drained
  and adoption starts every project's REST container again; they sleep after the idle period.
- A failed wake holds its place, its ref lock and one store connection until its stop ends.
- A request that meets its project while it is being put to sleep is answered 503 at once.
- A sleep the gateway did not follow leaves the route `asleep` with the container running
  until the next request or daemon start; `CheckHost` reports it.
- The wake does not check that its lock's connection lived before it writes the route.
- A project whose root document does not answer within 2 s cannot be woken.
- The socket is served, and idle reports honoured, also when `rest_idle_stop_s` is 0.
- The wake directory is root 0755 under a root 0700 tree; only the socket's mode, its group
  and the peer check decide who is answered.

### 2026-11-30 — Take-up at create, re-identification caps, 12a's write, repository margin, log once

- adminapi: the create handler asserts the optional capability
  ops.(interface{ TakeUp(context.Context) }) and calls it before it reads Offsite(); an Ops
  without it behaves as before. The daemon's ops.TakeUp is one call of takeUpDeclaration (the
  take-up a submission makes): a create asked right after offsite set is judged by the new
  declaration and its replication waits ask a job runner that holds it. A create so reads the
  sealed declaration twice. This closes the known limit "a create is admitted on the
  declaration on disk" of the entry of the same date on serve's wiring.
- Re-identification caps: bklimit.ReplReidentMaxFiles (1,024) and ReplReidentMaxBytes (640 MiB).
  A recorded file found with its recorded size under another inode or change time is hashed
  within those caps; the hashed bytes no longer count against the job's byte cap. One file
  larger than the byte cap (a set file may be 1,040 MiB) is hashed a job beside the cap.
  Past either cap, or without room in the result's three lists (2,048 rows) or the result
  line, such a file is passed over for the cycle and counted in the result's member
  reidentify_skipped (0 to bklimit.ReplMaxEntries; jobio refuses outside; the runner checks
  it before anything is recorded and keeps it in the stored document). A skip makes the copy
  neither incomplete nor stopped and does not hold last_repl_ok; a set with a skipped file is
  listed complete only by the copy that takes it up (the next push's copy).
- Work one copy job can do: 1,024 files and 640 MiB hashed again, plus one file of at most
  1,040 MiB; its uploads as before (2,048 rows with the re-identified ones, 1,280 MiB).
- Known limit: a refused file (recorded size, other content) is hashed again at every copy.
  Once the refused files ahead of a recorded file in the walk fill either cap — 1,024 of them,
  or so many bytes that the file no longer fits in 640 MiB; for a file larger than the byte
  cap, one refused file of that kind ahead of it — that file is never re-identified and its
  set is not listed complete by a copy. New files are still uploaded (at most 1,024 a job
  then) and last_repl_ok moves; history-rewritten and the skipped count say so each time.
  The product writes no such file: it takes a process at the project's uid in the
  repository, or root.
- Create step 12a records cp_switch (a time) in the operation's parameters before it reads the
  control plane's position, at every entry that still has to switch, so that the segment it
  names holds a write and the server switches. Step 2 no longer records cp_lsn; an operation
  that carries it resumes and nothing reads it. What is left of the 12b known limit of the
  wiring's entry: a switch by somebody else between that write and the read (two statements).
- The restore's submit calls the repository quota full from the last push's report with less
  than agent.QuotaFullKB (32 MiB) free under the hard limit, as HostState does for the disk
  (repo_used_kb + QuotaFullKB > repo_hard_kb: exactly the margin free is not full); a newest
  push job that ended repository_quota still refuses by itself. The wiring entry's known limit
  on this is gone.
- agent.ErrNoStateFile (errors.Is): EnsureCluster's refusal of a project without its state file
  asked for by anything but its create; the message text is unchanged. The daemon's adoption
  logs a failure that matches it at ERROR the first time for a project in the daemon's life
  and at INFO afterwards (a package-level set keyed by daemon and ref, in boot.go; entries
  are never removed); every other adoption failure is an ERROR each time; a refused request
  still wakes a round. It cannot tell a project that waits for its restore from one whose
  state file was lost, and the mark outlives a restore: a state file lost later in the same
  daemon's life is logged at INFO by the adoption.

### 2026-11-30 — supapaced serves a dashboard node: socket, containers, proxy, push, clean-up

From this entry on a node with a studio domain serves the dashboard: the daemon writes the
dashboard file, serves the dashboard socket, keeps `sp-studio`, `sp-pgmeta-0`, `sp-pgmeta-1` and
the wire proxy, and works off the read-only role's owed clean-up. Everything is asserted at use on
the agent, the worker and the store (`cmd/supapaced/dash.go`): `nodeAgent` and `runner` did not
grow, and a fake without the methods leaves the daemon as it was.

A start (`boot`), in order, before the store is open:
- `RemoveDashboard` (a node whose dashboard is not configured keeps none of its containers);
- `EnsureDashboardFiles` — starts nothing; its error is logged and the start goes on, the rows
  decide;
- `readNodeCheck(ctx, "boot")` — the node check read whole. When `proxy-networks` fails, or
  `forwarding`, `platform-members` or `project-addresses` fails with a finding whose subject is
  the proxy (`proxyFinding`: a detail line that begins `sp-pgcap `, is `foreign member sp-pgcap`,
  or holds `: member rule: sp-pgcap is on it`), `RemoveProxy` is called once and the rows are
  READ AGAIN; the second reading is what stops the tenants or does not. Logged at error level:
  `boot: removing sp-pgcap for a containment finding: <row>: <detail>` for every blocking row
  of the first reading, then `boot: after removing sp-pgcap: cleared` or `…: still failing:
  <rows>`. A start at which no such row fails removes nothing: a healthy proxy keeps its
  connections through a daemon restart.
- The drift tick's clearing check is the same function with the prefix `drift:`; once the
  proxy is gone it removes nothing again.
- Not the proxy's: a finding that only lists `sp-pgcap` among what a network may hold, a
  PostgREST's forwarding, a stranger on a network, and a capability finding of the proxy
  (`sp-pgcap: …`). Those stop the tenants as before. The member rows report their first
  violation only, so a finding listed before the proxy's hides it until it is gone.

`serve`:
- `setDashboardSettings`, right after `boot` and only with a studio domain: the store's
  `SetSliceHold(dashcfg.Limits.SliceHoldSecs)` and `SetCleanupDelay(StudioHeaderMS + 2 s)`.
- The first push of the dashboard file immediately before the daemon's own first
  `EnsureGateway` (the files the gateway reads are in place since `boot`), so the gateway is made
  once, with its dashboard class. A failed push is logged; every round pushes again.
- The dashboard socket (`dashSocket`): `dashsock.Listen` and a server over the store's
  `MemberRole` and the worker's `DashProjects()`, closed when the daemon stops. With no studio
  domain there is none. A socket that cannot be made — a refused configuration, an assertion
  key that cannot be read, something that is not a socket at its path — is logged
  (`dashboard socket not served: …`) and the daemon serves on: the dashboard is down, the
  projects are not. Nothing tries again; restart the daemon after the repair.
- The admin API is given `adminOps()`: `ops`, plus `DropReadOnlyJobs` where the agent has it.

A round (`ensureActive`):
1. `d.converge(ctx)` first, before the containment check: the convergers in `d.convergers`, in
   order, each a `func(ctx context.Context, first bool) error` that starts and stops nothing;
   `first` is true once, in the first round. A failure is logged by the caller and repeated by
   the next round. Registered: the dashboard push (`pushConverger`).
2. Behind the containment check, `ensurePlatform`: control-plane database, `EnsureDashboard`,
   gateway, `EnsureProxy(ctx, d.live)` — before any adoption of the round, each under the round's
   budget for a platform ensure. The daemon asks nothing about a studio domain: the agent's
   methods decide, and for these two the round logs no `repair: started` line.
3. The projects, as before.
4. Last, `cleanupConverger`. A round that returned early skips it; the records wait.

`live` (the list `EnsureProxy` calls under the proxy's lock): every project of the store's list
that holds a slice and is not `deleting`, `deleted`, `purged` or `aborted` — ref and slice
alone, no secret read. A store error is returned, never a shorter list (what the list lacks is
detached); bounded by `refillMax`. It takes no lock of the daemon, of a project or of the agent.
Do not call `EnsureProxy` while holding a project's lock or `d.mu`.

The push (`d.push`, `d.inForce`): one call of the writer (`*dashpush.Pusher`, in the backend's
`dash`) within `pushMax`, 10 s; a call that has not returned is abandoned with `the dashboard
push did not return within 10s`. The writer renders and writes under one lock, so pushes are
serial. Generation 0 with no error means no file is in force.
- `ops.StudioDomain()`, `ops.PushDashboard(ctx)`, `ops.DashboardInForce(ctx)`.
- `ops.Submit` pushes after an accepted `delete`. The project is still `active` then, so that
  push normally writes nothing; the round after the delete's first step takes the project out
  of the file (at most one round later). Meanwhile the socket answers `not_here` for it.
- "In force" means written: the gateway reads the file once a second.

The read-only clean-up (`cleanupConverger`), each round that reaches it:
- `ReadOnlyCleanups(ctx, 4)` first; then `DashboardInForce` — nothing is run while the file is
  not the store's rendering; then `FixReadOnlyCleanupDue(ref, generation, seenDue)` for every
  record not fixed; then the records in turn.
- A run is the agent's `DropReadOnlyJobs(ctx, spec)` with the worker's `SpecFor`, started only
  while 15 s (`cleanupRun`) of the round's 20 s (`cleanupBudget`) are left, counted from the
  converger's start — the reads included. The rest keep their turn.
- A failed run: `FailReadOnlyCleanup(ref, retryEvery)`. A run that succeeded:
  `DoneReadOnlyCleanup(ref, now)` with the database's time of the first read.
- `dashOps.DropReadOnlyJobs(ctx, ref)` is the same run for the admin API.

`internal/saga/dash.go`:
- `(*Runner).DashProjects() dashsock.Projects`. `Facts`: a project placed on this node in state
  `active`, `restarting` or `restoring`; anything else, and an unknown ref, is
  `dashsock.ErrNotHere`. `Passwords`: the postgres role's and the read-only login's, `""` for
  the second while the project has no such secret. `Keys`: the anon and service tokens and every
  stored public key.
- `purgeDashData`, the last act of the purge's step P4: the agent's `RemoveDashboardData`. On a
  node with a studio domain only after the dashboard file on disk no longer lists the project;
  while it does, the step is taken again every 5 s with its attempt given back (parameter
  `dash_wait`, logged once). There is no bound: a daemon whose push keeps failing holds the
  purge, and with it the project's slice, and logs the push's failure every round. A file that
  cannot be read or parsed is an error of the step.

`internal/agent`:
- `RemoveDashboardData(ctx, ref) error` — removes `<data directory>/<ref>` whole, on any node.
  A ref not in its form is refused; the data directory must be a directory, not a link; a link
  in the project directory's place or below it is removed, never followed; nothing there is nil.
- `NodeCheck` appends `CheckDashboard`'s rows on a node with a studio domain: `dashboard-config`
  alone on a refused configuration, else that row, `dashboard-files`, `dashboard-files-present`
  and one row per container.
- `checkDashFiles` returns two findings. `dashboard-files`: a file or directory of another
  type (a link included), another owner, or a mode wider than its rule. `dashboard-files-present`:
  absent or unreadable, a key not in its form, a narrower mode, a copy whose bytes differ from
  its source, and a data directory of another mode — its owner is Studio, which can set any,
  and `EnsureDashboard` sets it again every round. A data directory of another type or owner
  is `dashboard-files`; one that does not exist yet is no finding.
- `Blocking`: of the dashboard's rows only `dashboard-files` blocks. The three container rows,
  `dashboard-config` and `dashboard-files-present` are reported (list `notBlocking`).
- `proxyNetwork`: the start that follows its stop runs under a context of its own (60 s), so a
  proxy it stopped is started again whatever became of the caller's context.

`internal/pgconf`: `Pins` ends with `-c lc_messages=C` and `PinnedNames(2)` holds
`lc_messages` (nine names): a refused login reads the same whatever a configuration file says.
Layout 2 only — a layout-2 cluster is made again once at the first start of a daemon with the
pin. A layout-1 cluster keeps the image's setting; Studio recognises a refused password by the
severity word `FATAL` with code `28P01`, so a layout-1 server that speaks another language
loses that recognition for its own project (nothing is admitted).

`supapaced recover`'s report has one line that begins `dashboard: memberships, session
revocations and service keys are as of the recovered point (set <set>, reached segment
<segment>)`: a member removed or a key rotated after that point is in force again, and the line
names `supapace member list` and a rotation as what to look at. The run knows the point by set
and segment, not by a time.

Tests and the node:
- `test/reach/dash_smoke_test.go`, `TestDash00_Smoke` (build tags `reach dash`): sign-in through
  the gateway, a statement through one project's SQL door, the proxy removed, stopped and
  attached to a foreign network by hand, a member removal with the file not writable, a refused
  password through the proxy.
- On a node with a studio domain a purged project's slice is held: the suite's
  `lowestFreeSlice` leaves out the rows of `slice_hold` that have not passed.
- `supapace node check` exits 0 after the first round on a dashboard node; the row `proxy` is
  clean from then on.

Known limits:
- The socket is not tried again after a failed start, and no row names a failed listener.
- A purge on a dashboard node waits without a bound while the dashboard file lists its project.
- A push that hangs in the file system keeps its goroutine, and each later attempt one more,
  until the write returns; none of them writes an older file.
- A capability finding of the proxy is not repaired by the start: the tenants stay stopped
  until the container is removed by hand.
- While the node is contained the node check is not read; a proxy attached to a foreign
  network at run time is detached by the next round's `EnsureProxy`, which needs the store.


### 2026-11-30 — Node tables: the pooler's rules, outbound network, the limit table, in-place load
internal/nft (ruleset.tmpl, ruleset.go, load.go, saved.go), internal/agent/nodecheck.go,
cmd/supapaced (init.go, boot.go, serve.go), internal/nodecfg (no_flow_limits), Makefile,
scripts/install-node.sh, CI (lab-limits, the commit gate's ranges).

The main file (two tables, as before). Label order on a default node:
  I1 I2 F1 F5 F7 F12 F8 F2 F3 F10 F13 F11 F6 F9 F4
  B1 B2 B3 B4 B11 B12 B13 B14 B15 B16 B8 B6 B10 B17 B9
- Into the ingress bridge (spi0) only: the gateway's ingress address on 8080 and 8443 (F3),
  the pooler's ingress address on 5432 and 6543 (F10), three ICMP error types related to a
  flow routed in (F13: destination-unreachable, which carries a path's smaller packet size,
  time-exceeded, parameter-problem; no redirect), then a drop (F11). Deleting F11 shows
  nothing in a test: F4 drops the same packet. A control puts an accept in its place.
- What a member of spi0 sends outside gets no reply back in: F2 stops the first packet and
  F11/F4 the reply. A control that wants such a connection deletes F2, F11 and F4.
- Outbound bridge (spe0): a cluster's own flows (F12); new flows only from an address of the
  outbound network (define EGRESS_NET) and only to public IPv4 (F8); replies in (F9);
  nothing new routed in (F4); members never reach each other (B17, with B9 behind it). IPv6
  from spe0 meets F2. A cluster is on two networks: what it sends from its project-network
  address through spe0 meets F2.
- NOT_PUBLIC4, the set F8 excludes: 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,
  169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3, and each of the node's six
  networks that lies outside those. No element contains another. Documentation ranges are
  not in it.
- What a cluster sends to the node's own addresses is not routed (I2); a published port of
  the node leads to a node network, so a cluster reaches no service of its own node that
  way - also not its own project's public address, where the node itself holds that address.
  Not tested: a public address held by a translator in front of the node, where the
  cluster would arrive as an outside client.
- Platform bridge: the pooler opens the platform database's 5432 (B15) and the wire proxy's
  pool ports (B16); no rule names the pooler's platform address as a destination.
- Inputs: nodecfg, dashcfg.Static, poolcfg.Static (never poolcfg.For: a render cannot fail on
  a pooler setting). A rule that would name a zero member, and its define, is left out: no
  pooler ingress address - no F10, L1, L2; no pooler or platform-database address - no B15;
  no proxy address or port range - no B16.
- Render and RenderWith return an error for a gateway_ingress_ip that is not IPv4 and for a
  node network (project block, platform, ingress, backup, outbound subnet, Docker pool) that
  is no IPv4 network, naming it.

The limit table, inet supapace_limit, in its own file (Paths.NftLimitFile()):
- nft.RenderLimit(c nodecfg.Config) []byte: never fails. Chain forward at priority
  filter - 11, ahead of the main chain: a refusal is final, an accept hands the packet on.
- L1: a new connection to the pooler's two ports from a source with more than
  poolcfg.SourceConnMax (64) tracked ones is reset. L3: a new flow of a member of spe0 with
  more than poolcfg.EgressFlowMax (4096) tracked ones is dropped. L2, L4: a new connection
  whose source is not in the set after the add is dropped - a full set (65536 sources, 4096
  members) refuses a further source and keeps serving those in it. A set that only grows
  larger instead would let a further source through: the companion rules are the form.
- The count's key is the source address as routed: behind an address translator all clients
  are one source. IPv4 only; the pooler's ports are published for IPv4.
- Known limit: a source is counted while it holds a tracked connection, also a half-open
  one, so 65536 distinct source addresses keep every new source out until they age.
- Known limit: a cluster that sends from its other address holds a second element of the
  members' set while it does (its packets are dropped by the main table).

Loading and checking (signatures unchanged):
- A load of the main file is one transaction that deletes nothing. The file's head declares
  the two tables and the set offsite4, flushes the tables' rules and the set's elements,
  and the tables' text fills the same chains and the same set: the rules of a chain are
  replaced inside it, a packet meets all the old rules of a chain or all the new ones, and
  no chain is ever without its rules. A first load makes the tables; until then the node
  is not contained, as before.
- What a load of the main file does not do:
  - remove a chain or a set the file does not name. It stays, without rules (a set keeps
    its elements), and the load records the listing with it: Check reports drift before
    that load and none after it. A rule-less base chain with policy drop that stays blocks
    its whole hook.
  - change a chain's hook, priority or type, or the set's type. nft refuses the whole
    file: Load returns ErrUnverified with nft's line, Check stays ErrDrift, the daemon
    stops the tenants, and every later load is refused the same way. Way out, by hand:
    nft delete table inet supapace; nft delete table bridge supapace; supapaced nft load.
- Rules for a later change of the main file:
  1. Never ship a file that changes the hook, priority or type of a chain it names, or the
     type or flags of a set it names.
  2. To change one: the new chain under a new name, with its rules, in one load; the old
     chain deleted in a later transaction of its own. Never the delete and the add of the
     same hook in one transaction: for its length a packet could meet neither's rules.
  3. Never just stop naming a chain or a set: keep naming it until a transaction of its own
     has deleted it. The bridge chain has policy drop; left behind without rules it would
     block every bridge while Check reports the tables good.
  4. A further set that the tables fill is declared and flushed at the head as offsite4 is
     (TestRender_ReplacesRulesInPlaceAndDeletesNothing holds the head and this).
- Load, InstallSet, EnsureRules(load) load the main file, then the limit table only when it
  is absent, or its file or its listing is not what the sum file records. A reload of the
  main tables keeps the counts.
- Known limit: the limit table's file still deletes its table and declares it again, in
  one transaction. At such a load - a first one, a changed limit file, a limit table
  changed by hand - every count starts again and a new connection may pass a count once.
  Sessions are not cut. The limit table holds limits only (L1 to L4): every drop that
  contains a project is in the main tables, which that load does not touch.
- The limit table's recorded listing is `nft -s -t list table`, less the number of a set's
  elements, which nft prints beside the size ("size 65536<tab># count 3") on a kernel that
  reports it. One function takes it for the loader and for Check. Anything else a later nft
  might print there is drift.
- Before any nft call that names the limit table the loader looks for its two modules; with
  one missing it returns ErrAbsent ("kernel module not loaded: <names> (modprobe -a ...)"),
  the main tables stay loaded, Check reports ErrAbsent and the node is not contained.
- Check covers three tables. The sum file has four lines: file, tables, limit, limit-table.
- EnsureRules writes both files (the only writer of the limit file). The daemon's start is
  one call, EnsureRules with load: written, loaded when written or when the check fails,
  checked again; its error stops the tenants.
- Known limit: Load without the limit file fails with a plain file error (`supapaced nft
  load` exits 1, none of the four classes) while Check calls the same state drift. A node
  installed before the limit table meets it in the tables' unit until the daemon has started
  once on the new binary - and Docker, which requires that unit, does not start.
- Callers that make the node's tables in a test use EnsureRules(ctx, p, c, true), register
  their cleanup first, and delete three tables and both files.
- Node tests of a load under traffic: TestLoad_NothingPassesAChainWhileItsRulesAreReplaced
  (another table's long chain at the same hook and priority slows every packet between
  hooks while loads follow one another; main file alone, needs no module; it holds the inet
  hooks, the head's text test holds the bridge table) and
  TestLoad_ReplacesTheSetsElementsAndTheChainsRules. A datagram receiver of the node tests
  logs how many datagrams arrived and the first one's sender.

A node without the flow-limit table (node-file member no_flow_limits):
- Set by `supapaced init --flow-limits off` (`on` turns it back; a run without the flag
  keeps the stored value; a new node and every existing node file mean on). Only init
  writes it; the node file is root's, 0600, in the 0700 configuration directory. Nothing
  looks at the kernel to decide it.
- What is the same, to the byte: the main file, what nft is given for the two main tables,
  their recorded digests, every containment rule, check and refusal
  (TestNoFlowLimits_MainTablesTheSameAndNothingOfTheLimitTable).
- What is gone: L1 to L4. Nothing bounds the connections one source address holds to the
  pooler's two ports (64 with the limits), or the flows one cluster with outbound network
  holds (4096 with them). One source can occupy the pooler before any login; one cluster
  can fill the host's connection-tracking table, which every project's traffic needs.
  Limits the gateway and the pooler keep themselves are not in that table and stay.
- nodecfg.NoFlowLimitsWarning is the one sentence for it: the node check's row flow-limits
  carries it as a warning (the row always passes, never blocks, and is there on every node)
  and the daemon logs it at every start.
- nft.ModulesOf(c): the modules c's node needs - nf_conntrack_bridge alone when off. init,
  the row kernel-modules and the install script's list follow it; the limit table's two
  modules, named in the host's list or not, loaded or not, are then nobody's concern.
- Loading when off: EnsureRules writes no limit file and removes one that is there; a load
  hands nft nothing of the limit table and deletes, by name and in a call of its own after
  the main file's, a limit table an earlier setting left; Check calls such a table drift.
  The sum file has the first two lines alone, so a record of one state never checks good
  in the other.
- Load and Check read the setting from the node file at each call (a node file that is
  absent or does not load switches nothing off); EnsureRules and InstallSet take it from the
  configuration they are given. So a running daemon keeps the setting it started with:
  restart it right after init changed the setting (the install script does). Until then
  the tables' check fails, tenant starts are refused and each drift check reloads.
- With the limits on and a module missing everything is refused as before; the lines of
  init, of the loader and of make node-up name the setting as the other way out.
- Tests and the lab: LIMITS=0 on every make line that names the node makes a test node
  without the limit table (one module asked of the machine; the suite's reset leaves the
  limit sets alone; the after-reboot test expects the limit table exactly on a node that has
  the limits). A suite test of the per-source limit or the outbound flow count must ask the
  node's setting and say so where it cannot run.

Kernel modules: nf_conntrack_bridge, and for the limit table nft_connlimit and
nft_reject_inet. Nothing loads one.
- nft.Modules(), nft.ModulesFile (/etc/modules-load.d/supapace.conf), nft.ModuleName (a
  hyphen is an underscore).
- nft.ModulePresent(root, name): /sys/module/<name> exists, or ModuleBuiltIn.
  nft.ModuleBuiltIn(root, name): a line of /lib/modules/<release>/modules.builtin whose file
  name is <name>.ko; release from /proc/sys/kernel/osrelease. An absent or unreadable list
  is "not built in". All paths under root.
- supapaced init refuses first, with one line naming every missing module and the command,
  before it writes anything. Load the modules before installing a node.
- Node check row kernel-modules (host-global: informational on a development node): the list
  names the three, every module it names is present, and none of the three is loaded without
  being named ("loaded, not from the list"); a built-in module is never that.
- make node-up stops with one line on a machine without one of the three; make node-bare
  does not check. The node's container gets the host's modules.builtin read-only (--mount).
- On a machine without the modules only tests of the main tables' rules run (helper node:
  the main file alone). Every test that needs Load, Check, InstallSet or EnsureRules against
  the real nft fails with the one line - fullNode / needLimitModule in internal/nft, the
  loader's own refusal elsewhere - and does not skip. So does the lab's wrapper (status 4),
  for every script. Never hand limit-table text to a real nft on such a machine, not even
  with nft -c: the kernel would load the module by itself.
- Known limit: the loader's guard passes when either the node's root or the host's has the
  module. Only a test with a stand-in nft may fake a module under a scratch root.

Harness and CI:
- The suite's reset empties pool_src4 and egress_src4 after its reload of the tables.
- CI job lab-limits (manual runs and master only): the connection-limit experiment, every
  node test of internal/nft with none skipped, the reboot run. On a manual run the job can
  be green with the verdict FAIL - the run's summary says so, and FAIL is not a pass.
- The commit gate's ranges: a push to master, the pushed commits; a manual run and a new
  tag, the commits master does not have (a tag also its tag object); a push whose previous
  head is unknown and that is no tag (a force push), the whole history.
- Known limit: no test reads the workflow file or the lab's scripts; their module lists,
  the limits job's condition and the verdict's case are checked by reading and by the runs.

For the documentation: the modules before the install, and the upgrade step above; the
way out by hand when a load is refused for a changed chain or set (above); the
pooler's limit of 64 per source address and what an address translator does to it; the
lock-out bound of the sources' set; a cluster with outbound network cannot call a
public address its own node holds; a node without the flow limits: what is unbounded, not
for hosting projects you do not trust, restart the daemon after changing the setting.

### 2026-11-30 — The pooler container: sp-pooler, its row, the process-namespace reading

internal/agent/pooler.go, with touches of gate.go, nodecheck.go and platformdb.go (makeSecret),
and three steps in the CI job lab-limits. On a node with a pooler label the agent runs the
connection pooler, sp-pooler: on ingress at poolcfg's PoolerIngress, with 5432 and 6543
published on 0.0.0.0, and on platform at Pooler. Without a label nothing here does anything.
Nothing calls these methods yet.

Exported:
- (*Agent).EnsurePooler(ctx) (ended bool, err error): makes the five node secrets when
  absent, judges everything the builder judges (below), copies the zone's pair, creates,
  attaches, starts, and waits up to 30 s for the health answer through the pooler's network
  namespace. Without a label, or while the node is not contained: (false, nil), no call to
  the runtime. ended: it found the container exited and nothing of ours had stopped it.
  ended can be true beside an error (the start that followed failed): read it first.
  A call during which the node stops being contained returns nil with the container
  created and not started, and says nothing ended.
- (*Agent).StopPooler(ctx) error: docker stop -t 10 within 20 s, then a kill within 10 s on
  a context of its own; nil when the pooler is absent, not running, or found down after a
  kill that failed. Measured: a pooler without pools ends in about 1.4 s, exit status 0.
- (*Agent).CheckPooler(ctx) []nodecfg.CheckResult: the row "pooler". No row without a
  label; one failing row with the refusal when the configuration or the builder refuses.
- (*Agent).PoolerMemoryEvents(ctx) (max, oomKill int64, err error): two counts of the
  running container's cgroup file memory.events (cgroup v2; the systemd and the cgroupfs
  location; at most 4 KiB read, never through a link). Zeros and nil without a label; an
  error when the pooler is absent or stopped, or a count is missing or malformed.

Caller rules:
- EnsurePlatformDB first: EnsurePooler refuses while meta.password is absent, and never
  makes or replaces it. One caller at a time.
- No restart policy: the runtime never starts sp-pooler, not after a crash and not at boot.
  It is back at the next EnsurePooler of a contained node, and that call says ended. The
  first call after the host or the runtime was restarted says ended as well.
- Call StopPooler wherever the tenants are stopped for containment - every time, not only
  when the flag is first set. EnsurePooler reads the flag at its start and again before it
  starts the container; a start already under way is not undone by it.
- The counts of PoolerMemoryEvents belong to one run of the container: they begin at zero
  with every start, and those of a run that ended are gone with its cgroup. A kill that
  ends the pooler shows as ended, not in these counts.
- Blocking() exempts the rows pooler and process-visibility.

The container, as one builder (poolerArgs) makes it and one test pins byte for byte: the
image of nodecfg.SupavisorImage(); user PoolerUID; no capability, no-new-privileges, the
node's seccomp profile, a read-only root, a tmpfs at /tmp, 1024m of memory and of swap, 2
cpus, 1024 pids, nofile 16384, no health check, private ipc, the six no-forward settings;
the pair's directory read-only at /etc/pooler/tls; the role label "pooler"; the command
sh -c '/app/bin/migrate && exec /app/bin/server'; thirteen variables through a root 0600
file that is removed when the create returns. RLIMIT_NOFILE and the nofile limit are one
constant: the image exits at its start when the variable is above the limit.
JWT_CLAIM_VALIDATORS is never set. Both attachments carry --ip. The runtime reports an
address in use at the start, not at the attachment: that is an error naming both
addresses, never a retry and never an attachment without the address.

Files:
- /etc/supapace/pooler (root 0700): cookie (43 characters of [A-Za-z0-9]), vault.key (32
  of them), api.secret, metrics.secret, keybase.secret (64 each).
  Each root 0600, made once under a temporary name (.<name>.<random>) and linked into
  place, never replaced: placeSecret, which the platform database's makeSecret calls too.
  meta.password there is the platform database's; the pooler reads it and holds it to its
  form.
- PlatformDir()/pooler/tls: cert.pem (root 0444) and key.pem (PoolerUID 0400), the copy
  the container serves. A changed pair is copied at the next call and served without a
  restart; the configuration label does not hold the pair.
- PlatformDir()/pooler/held (root 0600, empty): the mark of a pooler that we keep from
  running. Written by StopPooler before its stop and by EnsurePooler before a create or a
  start; removed after a start and beside a pooler found running. A pooler found exited
  without the mark has ended by itself.
- PlatformDir()/pooler/pooler.env: only for the length of a create (a daemon that ends in
  between leaves it, root 0600, until the next create).

The builder refuses, and then nothing is created, EnsurePooler returns the reason, the row
fails with the same words, and the next call asks again:
- the node's configuration gives the pooler no address (poolcfg.For);
- the user would be 0;
- a secret file is absent, a link, not a regular file, not mode 0600, not the daemon's, or
  not 1 to 256 printable characters without a space; meta.password is not 64 hexadecimal
  characters;
- api.secret has the content of another secret file;
- vault.key is not 16, 24 or 32 bytes; the cookie is over 63 bytes, or does not begin with
  a letter or a digit (the error names the file);
- the zone's pair in /etc/supapace/tls-pooler is absent ("run supapaced init"), does not
  match, is not valid now, names anything but *.<zone> (an address or a URI included), has
  the gateway certificate's key, or - on a development node - does not verify against the
  node's CA.
Errors name files and variables, never a value.

The configuration label: the options, the command, the profile's digest, the image id, the
platform attachment, the environment's names and those of its values that are no secret.
A change of it, or a pooler found on other networks or addresses than its two, re-creates
the container. A secret file replaced by hand changes nothing until the container is
removed.

The cookie's first character: the pooler's start hands the cookie to its runtime as an
argument of its own, and the runtime reads an argument that begins with "-" as an option:
it then starts without the cookie and ends. Nothing else in a cookie is read so; "-" and
"_" after the first character are accepted. A cookie made before this entry was base64url
of 32 bytes: it began with "-" on one node in 64 and with "_" on one in 64. Both are refused
now (the second worked). Nothing replaces a secret by itself. On such a node:
remove /etc/supapace/pooler/cookie and, where one exists, the container (docker rm
sp-pooler); the next EnsurePooler makes a new cookie and a new container. With the file
removed alone, the old container is started again with the old cookie in its environment.

Node check and start gate:
- pooler (reported; not blocking): the container runs - or "stopped: the node is not
  contained" - with this daemon's label, no restart policy, at its address on each of its
  two networks and on no third, the served certificate names the zone alone, its command,
  and every mandatory variable by name as created. The row reads the container's
  environment from the runtime to compare names; no value is in any row.
- process-visibility (a warning, never blocking; only with a pooler label; informational
  on a development node): the last /proc line of the daemon's mount table carries
  hidepid=1, 2, noaccess or invisible, and no container on the host, ours or not, has the
  process namespace mode "host" - each such container is named, no process is.
- platform-members accepts sp-pooler at its address with its role label on a labelled node
  only. forwarding judges any container named sp-pooler, whatever its label or state.
- The start gate, platform-members and project-addresses refuse a process namespace that
  is not the container's own ("host" or "container:<id>") for the two tenant containers
  and for every member of the project network, of platform and of ingress.
- The start gate refuses any other holder of the pooler's address on platform or on
  ingress (the ingress subnet's third address) - on every node, labelled or not.
- sp-pooler is never on the outbound network: the builder does not name it, and one
  attached there is refused by the start gate and by forwarding (the member rule of that
  network), fails its own row, and is made again at the next EnsurePooler.
- builders_test.go: one test runs every argument builder of the package and refuses --pid
  in each output. A new builder or job kind adds its row there (a job kind without one
  fails by itself). The image-file extraction's create, never started, is not in it.

Known limits:
- The health answer is waited for after a start only: a pooler that runs and does not
  answer passes EnsurePooler and the row.
- The row says "absent", and fails, on a labelled node that has never been contained.
- The pair is written again at every call, changed or not.
- The stop was measured without a pool; how long a pooler with many pools takes to drain
  is not known. The grace caps it at 10 s.
- The node tests - TestNode_PoolerContainer, TestNode_PoolerPorts,
  TestNode_ProcessNamespaceModeIsRead - run in CI in the job lab-limits (by dispatch and on
  master), on a bare node with the pooler label, and by hand with make node-proof
  PKG=internal/agent on a bare node started with POOLER=1. TestNode_PoolerPorts loads all
  three tables and fails, with the loader's line, on a kernel without the limit table's
  two modules. That job pulls the pooler's image at every run: its image cache shares a
  key with the suite's job, which saves it without the pooler's archive.

### 2026-11-30 — Proof: an outbound cluster under the node's tables

One node test, one CI step and one line of `make node-proof`; no product code. It closes what
the entry "Cluster: outbound network, a project's image, IO limits; REST settings" lists as
still owed before the option is offered.

`TestNode_OutboundClusterUnderTheNodesTables` (`internal/agent`, tag `reach`):
- The agent's own cluster with `Outbound`, made by `EnsureCluster` on the three tables as
  `nft.EnsureRules` loads them, on a bare node started with `POOLER=1` (the outside client's
  address is read from `/var/lib/sp/outside`; without it the test fails).
- Every connection is made from inside the cluster's network namespace. Nothing listens
  anywhere: "refused" is the destination's own kernel answering, an arrival; "timeout" (3 s)
  is nothing back; any other result fails the line.
- Members are stand-ins, sleeping containers at the real addresses, started after the
  cluster (the start gate refuses another holder of the pooler's addresses); the two on
  `ingress` publish 80, 443, 5432 and 6543 as the gateway and the pooler do.
- A namespace beyond the node, on a veth pair, holds the metadata address and a private
  address, and translates a documentation address (192.0.2.1, on no interface of the node)
  to the node's uplink address, sending it on from that same address.
- A table of the test's own, `inet outbound_proof`, only counts: at the uplink (where it also
  drops, so nothing of the test leaves the node) and, after our forward chain, what the
  translator sends back in.

What it shows, twice — with the container engine's filter as it is, and with it opened for
`spe0` (one accept in raw `PREROUTING`, one in `DOCKER-USER`; the cleanup removes both and
fails the test if either is still there), so that only our tables stand:
- Reached: the outside client, a documentation address and so public to the ruleset.
- Not reached: the metadata address; the private address beyond the node; the gateway's
  ingress address on 8080 and 8443 and the pooler's on 5432 and 6543; every address the node
  holds — uplink, the lab's public address, `docker0`, `spi0`, `spe0`, `spb0` — on a closed
  port and on the four published ports.
- Not reached, and nothing sent out for them: every platform member on `platform`, and
  another project's cluster, PostgREST and proxy. The node has no route to them (those
  bridges hold no address of the node) and would send such a packet out of its uplink: under
  our tables the count there stays 0.
- A public address that is not on the node and is translated back to it: the connection
  leaves, comes back in from that address and arrives at the gateway's and the pooler's
  published ports, as an outside client's does — also under the limit table, whose pooler
  rules that connection passes as one more source.
Controls: an accept at the head of our `input` chain (the node's addresses, closed port) or
`forward` chain (everything else) and the same connection arrives — or, for a member without
a route, still times out and is counted at the uplink. For a published port the accept names
the member's address and container port: the engine rewrites the destination before the
forward hook, and that is the path taken.

Facts the proof rests on, for whoever changes the ruleset:
- `F3` and `F10` name no input interface: `F2` alone keeps `spe0`, and every other bridge,
  from the ingress ports they accept. `I2` is what stands between a cluster and the host.
- Docker 29 drops direct access to a member of a non-internal network from any other
  interface (raw table). A "not reached" at an ingress member with the engine's filter in
  place says nothing about our tables: only the second sweep does.
- What turns it red: `F8` without its destination clause, `F2` or `I2` lifted for `spe0`,
  the not-public set without 10.0.0.0/8 or without 169.254.0.0/16, `F9` deleted (the outside
  client), `F3` or `F10` deleted (the translated address), a translator that does not
  translate, an engine accept left behind.

Running it:
- `make node-proof NODE=<node> PKG=internal/agent
  RUN='^TestNode_OutboundClusterUnderTheNodesTables$'` on a node made by
  `make node-bare NODE=<node> POOLER=1`. About six minutes: 52 timeouts in each sweep.
- It needs the limit table's kernel modules: on a machine without them it fails at the
  table load with the loader's line. It never skips.
- `make node-proof` now passes `CL_SUPAPACED=$(NODE_BIN)/supapaced` to every test binary it
  runs: the node tests that make a cluster (`clNode`, the recovery tests) find the installed
  daemon without anything set by hand. No other test reads the variable. A test binary run
  by hand, without make, still wants it set.
- CI: job `lab-limits`, step "Outbound cluster proof", on the pooler node between "Pooler
  tests" and "Pooler node down". Red on a skip and without the test's own PASS line (a
  pattern that matches no test passes otherwise). Its log is `outbound-reach.log` in the
  artefact `lab-limits`.
- When that step, or the pooler step before it, fails, "Pooler node down" removes the node
  before the job's "Node logs" step runs: the step's own log file is what remains. It holds
  every line of the test.

Known limits:
- "Reached" is one SYN and its answer: no later packet of a flow is sent, so `F12` is not
  shown here, nor is `F8`'s source clause (nothing is sent from the cluster's other address).
- The translator is the test's own namespace. Whether a provider's translator returns a
  node's connection to its own public address, and from which source address, is that
  node's fact; the proof shows only what the node's tables do with it.
- One private address and the metadata address are probed; the other blocks of the
  not-public set are held by the ruleset's unit test. TCP over IPv4 only.
- The object-store stand-in's lab address is not probed (the step's node runs without the
  stand-in); it is a private address on a directly attached link, as the neighbour's is.
- A run that is killed leaves the engine's two accepts for `spe0`, the namespace, its two
  routes and the table `inet outbound_proof` on the node until it is taken down.

For the documentation: a project with outbound network opens connections to public IPv4
addresses only — not the metadata address, no private range, no address its node holds, so
not its own public API or pooler where the node itself holds that address. Where a
translator in front of the node holds it and returns the connection, the call arrives as
any outside client's does, and counts as one more source for the pooler's limit.

### 2026-11-30 — agent: pooler tenant calls, the registry read, sessions into a cluster

internal/agent gains the pooler's tenant calls and the registry read (poolertenant.go) and
five sessions into a project's cluster (sessions.go). CheckCluster also returns the pooler's
service-logins rows. The platform database's two access files gain one line each.

Tenant calls
- func (a *Agent) RegisterPoolerTenant(ctx context.Context, s Spec) error
  Registers or updates s's tenant. A specification with Stopped is RemovePoolerTenant, judged
  first. Otherwise it reads the registry and makes no call when a row equals the desired
  one; else one PUT. A registry that cannot be read is the error and nothing is sent. A PUT
  of an existing tenant cuts that project's pooled sessions.
- func (a *Agent) TerminatePoolerTenant(ctx context.Context, ref string) error
  Stops the tenant's pools and cuts its client sessions; nil when there is no tenant. A
  statement already running on the cluster runs to its end (measured: the client is cut
  2.5 s after the call began, the backend ends with its statement).
- func (a *Agent) RemovePoolerTenant(ctx context.Context, ref string) error
  Terminate, then delete; no delete after a failed terminate; nil when there is no tenant.
- func (a *Agent) ClearPoolerBans(ctx context.Context, ref string) error
  Every network ban of the tenant. pooler.ErrRefused (no such tenant, or a refusal: the
  caller judges the project first) and pooler.ErrTooLarge (a list over the client's read
  bound; nothing cleared) are passed up as they are; match with errors.Is.
- func (a *Agent) PoolerTenants(ctx context.Context) ([]PoolerTenantRow, error)
  The registry's tenant rows, sorted by Ref. The pooler is never asked.
  type PoolerTenantRow struct { Ref, DBHost, AuthQuery, SNI string
      DBPort, PoolSize, MaxClients int; AllowList []string; RequireUser, EnforceSSL bool }
- func (a *Agent) DesiredPoolerTenant(s Spec) PoolerTenantRow
  The row a registration of s is compared with, from the one builder of the desired tenant.
  It does not read Stopped or the label: a stopped project has no desired tenant, and the
  caller judges that.
- On a node without a pooler label the first five return nil (PoolerTenants: no rows) at
  once: no inspection, no dial, no read, no secret read.

The desired tenant
- DBHost the wire proxy's platform address (dashcfg.Static(c).Pgcap), DBPort
  poolcfg.PoolPort(s.SubnetIndex); never a cluster's address or name.
- PoolSize and MaxClients of s, or poolcfg.DefaultPoolSize and DefaultMaxClients where s
  holds zero; AllowList of s, or poolcfg.OpenAllowList() where it is empty (an empty list is
  never sent); the manager's password s.Secrets.PoolerPassword.
- A ref that is no ref and a slice outside the node's are refused before the registry is
  read; what poolcfg.Tenant.Body refuses (a size below 1, an entry that is no canonical IPv4
  network, more than 32 entries, no password) is refused before any request.
- "Equals" compares the row's ten members, the list in order. Not compared: the manager's
  password, the database name, the address family, the user's mode.

Caller rules
- After a manager password was newly generated or changed, call RemovePoolerTenant before
  RegisterPoolerTenant: a row left with another password equals the desired one, so the
  registration alone would make no call and pooled logins would keep failing.
- Hand the allow list over in a stable order, or every pass registers again and cuts the
  project's pooled sessions.
- PoolerTenantRow.Ref is the registry's text, not a checked ref: validate it before it
  names anything.
- The five session calls have no label rule: on a node without a label, or for a
  specification without a manager password, SetPoolerLogin is an error, not a no-op.
  SetReadOnly on such a node sets the signal and terminates nothing.

The dial and the secret
- Every request reads api.secret again and dials afresh: an inspection of sp-pooler,
  nsdial.TargetOf of its process, nsdial.DialTCP to 127.0.0.1 and poolcfg.AdminPort with the
  same inspection as the recheck (two inspections a request). The caller's context bounds
  all of it. A pooler that is not running is pooler.ErrUnavailable and is not dialled.
- Bounds are the client's: 30 s a PUT, 75 s a terminate, 150 s a removal, 30 s a ban
  request. A registration adds the registry read's 10 s.
- No error carries the API secret, the manager's password or any part of an answer.

The registry read
- It is the registry role's own session: a login as supavisor_meta by peer authentication
  over the socket in PlatformDir()/pdb/sock to the database supavisor, with
  pgsock.StartupParams(false), the simple protocol, 10 s for all of it and at most 64 KiB a
  message; it does not start when a PG* variable is set. It sends one constant statement
  over _supavisor.tenants, every name with its schema, and nothing of the users table.
- For that login the platform database's access file holds, between its two older lines,
  `local supavisor supavisor_meta peer map=agent`, and its ident file a second line,
  `agent root supavisor_meta`: root, over the socket, to that one database. No other
  database, no other system user and no network rule is touched. The files' digests are in
  the container's configuration label, so a node made before this change has
  sp-platform-db re-created once at its next ensure (logged: its access files were changed
  on disk); its data stay.
- No session of the platform database's superuser enters the registry database. Keep it
  so: that database and everything in it belong to the pooler's login.
- More than 4,096 rows, a row that does not scan, a message over the bound and a read that
  ends early are errors, never a shorter list. A NULL query or name is the empty string.
- The login counts against the registry role's 30 connections, which the pooler shares.

Sessions into a cluster
Each is one fresh pgsock.Dial session as supabase_admin with the superuser start-up list
to a cluster started in phase B: the call's statement first, the statement statistics
reset last (best effort, logged), the session closed at the end.
- func (a *Agent) SetPoolerLogin(ctx context.Context, s Spec) error
  bootstrap.EnsurePoolerLogin with s.Secrets; its read-back error is passed up as it is.
- func (a *Agent) WriteCanary(ctx context.Context, s Spec) error
  bootstrap.WriteCanary. One attempt: a failure gates nothing and is not retried in the
  call (an attempt under a held lock costs the cluster a waiting backend).
- func (a *Agent) RekeyLogin(ctx context.Context, s Spec, role, password string)
      (bootstrap.RekeyResult, error)
  The platform's verifier of the new password with s.Secrets.ScramSalts[role], then
  bootstrap.RekeyLogin. A role without a salt opens no session. The zero result beside an
  error.
- func (a *Agent) SetReadOnly(ctx context.Context, s Spec, on bool) error
  bootstrap.SetReadOnlySignal, then TerminatePoolerTenant once. A failed signal terminates
  nothing; a failed terminate is the call's error although the signal is set: the caller
  repeats the call (both parts are idempotent).
- func (a *Agent) CreateRestorePoint(ctx context.Context, s Spec, name string)
      (lsn string, tli int, err error)
  The restore point and the timeline in one session; zero values beside an error.
- After an error nothing more is sent on the session, the statistics reset neither.
- Every result is that cluster's word, for that project alone.

CheckCluster
- With s.Secrets.PoolerPassword set it appends bootstrap.AssertServices(ctx, conn, true)'s
  rows (check name service-logins) after the assertion's; they gate nothing.

Tests
- Unit: fakes of the namespace dial, the admin API and the registry read; a small wire
  server on a Unix socket for the registry read itself and for the sessions' close.
- Node, bare with the pooler's image: make node-proof PKG=internal/agent
  RUN='^TestRegistryRead_' (a stand-in server at the wire proxy's platform address and the
  slice's pool port). TestNode_TenantCallsOnAKitCluster needs the node's three tables, so
  their kernel modules, and CL_SUPAPACED naming the daemon binary.
- CI: the lab job's step "Tenant tests" runs both on its pooler node, on a runner that has
  the modules, and fails on a skip or a missing pass. It is the only place where the
  kit-cluster test runs: the manager's login set again on a real cluster, the
  service-logins rows (none, then one after a foreign grant of the helper), the canary, a
  restore point, a registration through a forwarder, a pooled login in each mode, the
  read-only signal as a login made after it sees it, a terminate under a running
  statement, the removal.

Known limits
- An allow list of several entries is not shown against the pinned pooler (its order and
  text as the registry returns them); the node tests register the open list only.
- The namespace dial is written twice: here and in the pooler container's health call.
- The path through the wire proxy's own pooler class is not exercised here: the node tests
  put a stand-in or a forwarder at its address.
- The 10 s bound of the registry read is held by no test.

### 2026-11-30 — Backup jobs: expire, verify, spool drop; device rates on job containers

Three job programs for a subject's repository and spool, their kinds in the launcher, and a
device rate on every job container. Nothing submits these kinds yet; a finished one is stored
as `done` with its result and no other record.

Job programs (`internal/bkjob`, run as `supapaced job <kind>`):
- `Expire(ctx, in)` - `pgbackrest expire` with the repository alone (no data directory); the
  environment adds `PGBACKREST_REPO1_RETENTION_FULL=2` (`bklimit.RetentionFull`) and
  `..._FULL_TYPE=count`; then `info --output=json`. Result `{"ok","remaining":[labels]}`: the
  full sets left, sorted. The answer must hold exactly the job's stanza and only full-set
  labels. Failure code `pgbackrest` - also when the expire ran and the info call failed: the
  sets are then already gone.
- `Verify(ctx, in)` - `pgbackrest --output=text verify`. Valid only when the tool exits 0 and
  prints nothing; a non-zero exit or any output (kept: the last 64 KiB) is code `damaged`.
  Nothing printed is read. pgBackRest 2.58 exits 0 on a checksum mismatch and prints the
  finding; without `--output=text` it prints nothing at all. A tool that cannot be started
  or is killed (memory, a stop) is a plain error, never `damaged`: the job ends `crashed`.
  The tool's limits: it reports nothing for a set whose directory or both manifests are
  gone, for a missing WAL segment, or for a repository emptied beside usable info files.
  "ok" is not "restorable".
- `DropSpool(ctx, in, spool)` - unlinks, by name through the spool's descriptor, every
  regular file whose name is a WAL segment's. Never a history file, a backup label, a link
  or a directory (left, counted in `other_entries`). `.tmp-*` entries as the push job: older
  than `bklimit.SpoolTmpAge`, at most 1,024 a run, in no count. Result
  `{"ok","removed","first","last","other_entries"}`; `first` and `last` are the lowest and
  highest names removed, in string order across timelines. The cluster writes the spool
  while the job runs: a name swapped for a link loses the link, for a directory nothing.
  It stops after 60 s (`dropBudget`) or when asked to, and still returns what it removed (a
  failure only when nothing was removed and the listing failed); the rest goes with a later
  drop. Failure code `spool`.

Launcher (`internal/agent`, `RunJob`):
- Kinds: `expire` (repo; passphrase; 512m, 256 pids, 128m tmpfs), `verify` (repo read-only;
  passphrase; same sizes), `drop-spool` (spool; no secret; 128m, 64, 16m). No network, the
  subject's ids, never a credential.
- Every kind gets Docker's four `--device-{read,write}-{bps,iops}` flags with
  `bklimit.JobIO(lane)` (both lanes 128 MiB/s and 2,000 read, 64 MiB/s and 1,000 written),
  once per disk: the projects filesystem's for data, sock, spool and rspool, the repository
  filesystem's for repo and fetch, none for the index file - so `probe` has none. The device
  is `/dev/<DEVNAME>` from `/sys/dev/block/<major>:<minor>/uevent`, the parent disk's for a
  partition. A directory on no block device (major 0) refuses the job before anything is
  made (a plain error, recorded `internal`); XFS, which the node check demands of both
  filesystems, is always on one. Where the io controller is off, Docker drops the flags with
  a warning and the job runs unlimited.
- `jobLane(kind)` repeats the runner's lane rule, for the rates only.

Launch rule (`internal/backup`, `jobSpec`): an `expire` is launched only when
`store.ExpireAllowed` says so - the record rebuilt in this epoch and a done, complete copy
launched after the newest launched job that writes the repository - unless the daemon has
handed over the state `undeclared` (`SetOffsite`). Before the first hand-over the state is
unknown and the rule holds, although `Offsite()` shows `undeclared`. A refused expire ends
`failed` with code `unreplicated` before any container exists. `expire` and `verify` get the
passphrase.

`internal/jobio`: `ExpireResult`, `VerifyResult` (`ok` alone), `DropResult`,
`OffsiteExpireResult` with `UnrecordedObject`; inputs of kind expire, verify, drop-spool.
`ParseResult` is strict for all four and bounds only the off-site result (`marked` and
`unrecorded` at most 2,000 each). Labels, segment names and counts of the other three are
not checked there: whoever records them checks them first.

`internal/bklimit`: `Deadline` for expire (180 s), verify (300 s + repository MiB / 20),
drop-spool (120 s), offsite-expire (300 s); the schedule's constants; `OffsiteMinNewer`;
`IOLimits` and `JobIO`.

Owed by whoever submits these kinds:
- expire done: `MarkExpiredLocal` with `remaining`, `MarkSchedule("expire")`. Failed:
  nothing marked, and the sets may be gone all the same. `unreplicated`: nothing removed.
- verify: only `done` and the code `damaged` are verdicts; any other end says nothing.
- drop-spool done with removals: a gap from `first` to `last` (check both as segment names
  first) and a full due. An end without a result: removals unknown, a full due.
- No kind `offsite-expire` exists in the launcher, the inputs or `Codes`: only its result
  type and its deadline do.

Node tests (reach tag, bare node): `TestExpireAndVerify_OnTheWorkerImage`,
`TestDropSpool_OnTheWorkerImage`, `TestRunJob_DeviceRateHoldsOnAJobContainer`. The job node
tests' roots sit on the projects filesystem with a `sys` link (`jobRoot`): a job's mounts
must be on a block device.

### 2026-11-30 — Edge Functions: the per-project runtime and its main worker

A project with functions gets one container, `fn-<ref>` (label `supapace.role=fn`, ref label):
the pinned edge runtime at the project's uid, serving that project's deployed bundles through
the main service the daemon ships. Whoever can deploy a function is assumed to run native code
at that uid inside it; the container and the network are the boundary, the main's checks and
the workers' permissions are a second line.

NOT IN FORCE YET. The functions bridge (`spx0`, network `edge`) has no rows of its own in the
node ruleset. Until they land:
- nothing reaches a runtime, not the gateway either, and a runtime reaches nothing: not the
  project's API, not the internet. A function can be run only by a test from inside the
  runtime's network namespace;
- no admin route or CLI verb calls `EnableFunctions`; the service round is not wired;
- the node check does not know the network `edge`: on a daemon node its `docker-networks` row
  fails as soon as the network exists. Do not enable functions on a real node;
- no admission of the runtime's memory, no `fn-<ref>` in a project's logs, no removal of the
  runtime by delete or purge, the gateway is not on `edge`.
What holds today holds by the generic rows: everything between members of an unnamed bridge
is dropped, nothing is routed out of a bridge, no bridge member opens anything on the node.

Agent (`internal/agent/functions.go`, `edge.go`):
- `EnableFunctions(ctx, Spec)` — makes the network, renders the files, starts the runtime.
- `DisableFunctions(ctx, Spec)` — removes the runtime and `<render>/fn`; bundles stay.
- `StartRuntime(ctx, Spec)` — a running runtime of the current configuration at its address is
  left alone; anything else of that name is removed, a new one created, passed through the
  gate, started. Refuses when `<project>/functions` or `<render>/fn` is missing (Docker would
  make a missing mount source itself, empty, as root).
- `StopRuntime(ctx, ref)` — `rm -f`; nil when absent. The runtime holds no state.
- `roundFunctions(ctx, []Spec)` — keeps the runtime of every project with functions that is
  neither stopped nor asleep (one that ended is started again; exit 137 is logged as out of
  memory — Docker's flag stays false on cgroup v2) and removes every other container of role
  `fn` in the node's Docker daemon. At most one restart a round; no back-off, no alert.
- `EnsureEdgeNetwork(ctx)` — bridge `spx0` on the node's edge subnet, IPv6 off, not internal,
  no other option; a network of that name with anything else is `ErrContainment`.
- `checkRuntime` (the start gate) — `ErrContainment` unless: not containment_failed, bridge-nf
  off, tables verified, `edge` as above, every member one of gateway (at its edge address),
  pooler (at its) or a runtime `fn-<x>` with role and ref labels at an address of the
  runtimes' range, this project's address held by this project's runtime only, no member or
  namespace sharer with a capability, `fn-<ref>` on `edge` alone without restart policy.
  `edgeViolation(c, Spec{})` is the same rule without a project, for a node check.
- `StopAllTenants` disconnects and kills runtimes with the clusters and PostgREST containers.
- `checkFunctions` — row `svc-functions` of a project check.

Container: `--pull never`, uid:gid of the project, read-only root, no capabilities,
no-new-privileges, the node's seccomp profile, private IPC, 512 MiB (= swap; or
`FunctionsSpec.MemMB`), 1 CPU, 256 processes, 4096 descriptors, no core, tmpfs `/tmp` 128 MiB
noexec (holds `DENO_DIR`), network `edge` only at `svccfg.RuntimeAddr`, IPv6 off, no restart
policy, `--add-host <ref>.<domain>:<gateway's edge address>`, command
`start --main-service /srv/main -p 9000 -i <address>`. No inspector, no event worker, one
listener. Mounts, all read-only DIRECTORIES (a file replaced by rename behind a file mount is
not seen):
    <platform>/edge/main      -> /srv/main        index.ts, root 0444 (embedded: deploy/edge)
    <project>/functions       -> /srv/functions   0700 at the uid
    <render>/fn               -> /srv/fn          0755 root
    <platform>/edge/ca        -> /srv/ca          only when the node has a CA
The configuration label covers the create arguments, the seccomp profile and the main; a
change of any re-creates the runtime at the next start. Environment, secret and manifest are
not in it: the main reads them without a restart.

Files:
- `<render>/fn/env.json` 0400 at the uid: `{gen, ref, vars, jwks}`. `vars` is what a function
  gets: `SUPABASE_URL`, and from `FunctionsSpec.Env` the two platform tokens
  (`SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`) and the project's own variables. Any other
  name beginning `SUPABASE_` or `SP_` (any case) is refused; names
  `^[A-Za-z_][A-Za-z0-9_]{0,255}$`, no NUL in a value, names and values at most
  `svccfg.EnvMaxBytes`. Caller rule: a user-facing call must refuse the two token names too;
  only the platform puts them into the spec. `jwks` holds the project's verification keys
  without the dashboard class.
- `<render>/fn/gw` 0400 at the uid: `svccfg.FnHeader(fn key, ref, EnvGen)`.
- `<project>/functions/manifest.json` 0400 at the uid: `{slug: {version, verify_jwt}}`, slugs
  `^[A-Za-z][A-Za-z0-9_-]{0,63}$`, versions from 1, at most `svccfg.FnMax`; written by rename,
  links refused. One writer: `writeManifest`.
- `<project>/functions/<slug>/<version>/bundle.eszip`: a deploy's (not built yet); 0400 at the
  uid in 0700 directories; never rewrite a version in place — the worker pool is keyed by it.

The main (`deploy/edge/main/index.ts`):
- header `x-supapace-fn` must equal `gw` on every path, `/_internal/health` and upgrades
  included, else 403; the file is read again once before a refusal, so after a new generation
  the old value is accepted until the first request with the new one, then refused. The
  header is removed before a function sees the request.
- `/<slug>/...`: 404 unless the slug is in the manifest; 401 `invalid_jwt` unless the entry
  says `verify_jwt: false` or the request carries `Authorization: Bearer` with an RS256 token
  signed by a key of `jwks` and an `exp` in the future (no audience or role check: the gateway
  is the authority); 429 beyond 32 requests in flight and 32 queued for 5 s; 502
  `function_error` when the worker fails.
- a worker is made from the eszip bundle only, never from a directory; pool key
  `<ref>:<slug>:<version>:<gen>`; environment = `vars` plus `SUPABASE_FUNCTION_SLUG`; it may
  read and write its own `/tmp` (16 MiB) and open any connection, nothing else; 150 MiB,
  CPU 1 s soft / 2 s hard, 400 s wall.

Known limits:
- Docker's resolver on `edge` answers for every member: a function can resolve `fn-<ref>` and
  reverse-resolve the runtimes' addresses, so the refs of projects with a running runtime are
  visible to each other. It also forwards to the host's resolvers.
- The main reads the whole bundle for every request; a slot is released when the response
  head arrives, so streams and sockets are not counted; a session ends with its worker's wall
  time; a refused upgrade is an empty 502 from the runtime.
- With one CPU a CPU-bound function delays the project's other functions for seconds.
- A function cannot reach another project's public host on the same node (only its own
  `<ref>.<domain>` is mapped to the gateway's edge address).

Tests: `TestRuntimeArgs_Hardening`, `TestRuntime_NeverGivenASourcePath`,
`TestMain_NoEmptyPermissionList`, `TestMain_GuardsAsShipped` (the main's guards by text),
`TestFnFiles_*`, `TestFnManifest_Refusals`, `TestWriteManifest_RefusesALink`,
`TestGate_EdgeMembers*`, `TestStartRuntime_*`, `TestCheckRuntime_RefusesWhatTheStartNeverMakes`,
`TestEnsureEdgeNetwork_ForeignRefused`, `TestRuntimeEnded_Exit137IsOutOfMemory`,
`TestRoundFunctions_KeepsWantedRemovesOthers`, `TestDisableFunctions_RemovesRuntimeAndSecrets`,
`TestStopAllTenants_KillsFunctionRuntimes`. Node (bare node, the pinned runtime image loaded
under its digest name): `make node-proof PKG=internal/agent RUN='^TestNode_Runtime'` —
`TestNode_RuntimeStartsServesAndHoldsItsGuards`: two projects' runtimes and a hostile function
(`testdata/edge/probe`); it dials from inside each runtime's network namespace, because no
other path exists before the bridge's rows.

### 2026-11-30 — Gateway: request classes and the Realtime relay

internal/gateway: class.go, relay.go, realtime.go; server.go ends in serveProject.

Classes (class.go)
- A project request, after the host and the TLS name, goes through serveProject: state
  (draining, stopped), the class, the upgrade check, the class's authenticator (nil: the
  key rule), the rate bucket, the declared body length, the service's member (absent:
  404 not_found), the wake (awakeFn, nil: the project's), then the upgrade handler, or
  the in-flight caps and forward. Nothing before the authenticator dials, wakes or counts.
- classify(method, escapedPath) matches rows in order on the method and the path as sent,
  exactly or, with prefix, below it. Only clean paths match: absolute, no empty segment,
  no dot segment or one that decodes to it, no escaped slash or backslash. A request no
  row matches is REST's and is served as before (serveREST): 401 without a key, then 404.
- Rows are appended from each service's own file in init, so order across files is the
  order of file names: rows that must come before others go in one append. Every row sets
  member. A prefix row's path should end in "/".
- classReq carries the host name, ref, the awake entry, the raw query without its apikey
  parameters and the accepted credential.
- forward(w, r, ref, upstream{transport, addr, host, set}, rawPath, query): REST's strip
  list always applies; set adds the class's headers after it. Gateway.svcTransport reaches
  the node's shared services and has no per-host connection cap.

Realtime (realtime.go); a project has it when its route entry has the realtime member
- GET /realtime/v1/websocket with an upgrade is relayed to /socket/websocket;
  POST /realtime/v1/api/broadcast is forwarded to /api/broadcast. Every other Realtime
  path (the single-message broadcast, tenants, metrics, health, long polling) is in no
  row: 404.
- Authenticator: the key rule, and the credential that is forwarded must not carry the
  role supabase_realtime_admin, supapace_realtime or none (401 invalid_token, or
  invalid_apikey when it is the key).
- Socket: any query parameter whose decoded name starts with "apikey" in any case is
  400; the accepted credential is appended as the only apikey parameter, the other
  parameters pass as sent. Host upstream is <ref>.<domain>, which is how Realtime picks
  the tenant. Broadcast: Authorization is the accepted credential, x-api-key is removed.
- Tokens inside frames (join payload, refresh) are not seen by the gateway.
- An asleep project is woken by a keyed Realtime request; an open socket keeps a project
  out of the idle report, and its idle period starts when its last socket ends.

Relay (relay.go)
- relay(w, r, upstream, socketLimits{ref, host, sockets, bytesPerS, origin, keep}):
  HTTP/1.1 GET, one Upgrade: websocket, Connection: upgrade, version 13, one 16-byte key
  of 24 characters, no body (else 400); origin, when set, must equal the Origin header
  (403 origin_not_allowed); an upstream target holding "#" is 400.
- The upstream request is the gateway's own: target, Host, Upgrade, Connection, key,
  version. No client header, extension or subprotocol goes up; the answer must be a 101
  with the right accept value and no extension or subprotocol within 10 s and 32 KiB
  (else 502 upstream_unavailable, 504 upstream_timeout). The client gets the gateway's
  101 with the sandbox headers and nothing of the upstream's.
- Caps: the route's sockets per project and 32 per source (429 too_many_sockets), 1,024
  on the gateway (503 unavailable). Both fixed caps are half the listeners' connection
  caps, because a socket holds its connection: keep them below those.
- Frames are checked, not buffered: mask direction, no extension bit, known opcodes,
  control frames whole and at most 125 bytes, continuations only inside a message,
  3 MiB a message. A refused frame ends the socket without a close frame.
- Bytes: bytesPerS is the project's budget over all its sockets, each way (a second's
  worth at once); sockets take turns one 8 KiB buffer at a time. The budget outlives the
  sockets and is dropped only when whole again. A slow reader blocks its direction (30 s
  a write); nothing is queued.
- A socket idle for 120 s is closed with 1000. When the project's entry is gone, draining,
  stopped, asleep or without the member, its sockets get 1012 within the table's poll and
  2 s; Table.Changed() is the signal. Sockets do not outlive the process: a stop of the
  gateway ends them without a close frame.
- Three goroutines and about 56 KiB a socket without TLS, plus an upstream connection
  with the fixed 32 KiB kernel buffers.

Known limits
- No limit on new sockets per interval beyond the project's request bucket.
- A socket stays open after its token expires or its key is removed; Realtime's own
  expiry applies.
- bytes_per_s far below 8 KiB makes a single read wait long, for the whole project.

### 2026-11-30 — Project settings: the document, stop and start, the settings operation

A project's settings are one document in the store: what touches no cluster, plus the
administrative stop. Members: api {schemas, extra_search_path, max_rows}, pooler {pool_size,
max_clients, allow_list}, rate {rps, burst}, aud [...], stopped, services. Absent means the
default; an empty audience list, like an absent one, means no audience check. TLS is not a
setting: it is always enforced.

Admin API (admin socket only):
- GET /v1/projects/<ref>/settings: the stored document.
- PATCH /v1/projects/<ref>/settings: a JSON merge patch onto the stored document. A member
  named replaces, null removes, an object left empty is removed. Member names are lower-case
  ASCII at every depth; unknown members, wrong types, duplicate members and trailing data
  are 400, and so are "stopped" (use stop and start) and "services" (the service operation
  alone switches them; the stored services are carried through unchanged).
- Bounds, 409 conflict, nothing submitted: schemas and extra search path 1 to 16 names of
  [a-z_][a-z0-9_]{0,62}, none starting pg_, none reserved; max_rows up to 1000000; the
  effective pool size must fit the project's max_connections; max_clients up to 1000; rate
  rps 1 to 100000 with burst from rps to 10 x rps (the route file's bounds); at most 8
  audiences of 1 to 255 printable bytes. An allow list is refused: "network restrictions are
  not offered".
- POST /v1/projects/<ref>/stop and /start, no body: the stored document with only stopped
  changed; the rest is not held to its bounds again, so a stop never waits on another member.
- Each change answers 202 with an operation id. An unchanged document is submitted too and
  its operation does nothing.
- GET /v1/projects/<ref> (project show) carries "settings".

CLI: project settings REF [--set KEY=VALUE]... [--no-wait] (no --set prints the document; an
empty VALUE removes the key; lists are comma-separated; rate.rps and rate.burst go
together); project stop REF; project start REF.

The operation "settings" (internal/saga/settings.go), parameters {"base","target"}:
- Submit refuses (store.ErrConflict) unless the project is active, has no open operation and
  its stored document equals base: a change made meanwhile is "settings changed meanwhile;
  read them again".
- G1 stores the target. G2: REST container, only when the API members or the stop changed:
  route draining, then EnsurePostgREST (renders and replaces, or removes for a stop). G3:
  pooler tenant, only when pool size, client count or the stop changed, through the agent's
  RegisterPoolerTenant (it compares the registry row and sends nothing for an equal one; a
  stop is the removal); nothing on a node without a pooler label and nothing for a project
  without a pooler manager password. G4: the route, only when G2 ran or rate or audiences
  changed: stopped, or active after the end-to-end probe.
- The rule: "changed" is decided by comparing base and target, never by reading the node.
  An unchanged document (an empty PATCH, a second stop, the same values again) re-creates no
  container, changes no route state and makes no pooler call.
- The one exception: when the project's previous settings operation ended failed, the next
  one applies every part, so the same command again finishes what the failed one left.
- A final failure leaves the project active with the column at the target. Retry the
  operation, or send the command again. A retry whose first step finds the column at neither
  its base nor its target (a later operation changed it) ends "conflict" and writes nothing.
- A sleeping project stays asleep: the change is stored, its route is rewritten asleep with
  the new rate and audiences, nothing is started; its next wake renders the stored
  configuration. A stop of a sleeping project ends stopped; a start ends active.

Stop: the gateway answers 503 project_stopped, the REST container is removed, the pooler
holds no tenant (a statement already running ends on its own). The cluster keeps running:
scheduled jobs, outbound calls where opted in, backups; the dashboard still serves the
project's members. There is no pause that also stops the cluster.

Caller rules:
- Every specification built from the store carries the settings and the stop (SpecFor and
  the steps' own). EnsurePostgREST of a stopped specification removes the container;
  RouteFor writes stopped where it would write active; expose does not probe a stopped
  project. Restart, restore, adoption and repair therefore keep a stopped project stopped;
  a wake of one is refused.
- The repair round leaves an absent REST container alone for a stopped project. It reads
  the specification of each active project whose REST container is down and whose route is
  not asleep; a read that fails leaves the project to the ordinary repair, which honours
  the stop itself.
- Change the document only through this operation; change services only through the
  service operation.

Known limits: the pool size and client count are stored and read back but reach a tenant
only for a project that has one; a settings change on a stopped project drains its route
for a moment before writing it stopped again; schemas are not checked against the cluster
(a schema that does not exist is accepted).

### 2026-11-30 — The pooler on the node: the proxy's class and the daemon's round

internal/agent (dashnet.go, dash.go, gate.go, nodecheck.go), internal/poolcfg,
cmd/supapaced/opsnode.go with single lines in boot.go, dash.go, serve.go and drift.go,
test/harness/outside, cmd/sp-probe/sink.go, the Makefile's lab line and one step of the CI
job lab-limits. On a node with a pooler label the wire proxy carries the pooler's server
connections, the daemon keeps the proxy, the platform database and the pooler running, and
stops the pooler wherever it stops the tenants. No project is registered with the pooler yet.

The proxy's class "pooler" (renderProxyTable; the name is proxyPoolerClass):
- Rendered where the node has a pooler label; the class "meta" where it has a studio domain.
  A node with both has both; with a studio domain alone the table is what it was, byte for
  byte.
- Port poolcfg.PoolPortBase + slice (24096+), one peer: the pooler's platform address. A
  connection goes from host 4 of the slice to its cluster's 5432 and nowhere else. No window,
  no message cap, no wall clock; 7 connections a second with a burst of 70; a pool of 48
  refusals in flight; 2 cancels a project; iteration cap 32768 and floor 1 (the parser takes
  no 0, and 1 refuses nothing).
- A slice's entries are {"meta": 5} and {"pooler": Spec.PoolerAllowance}, each where its
  class exists. A slice without a "pooler" entry has no port of the class; an entry of 0 has
  the port and admits nothing.
- With a label the ceiling is the node file's proxy_max_conns (2,144 without one: 28 x 72 and
  poolcfg.ProxyFixedConns = 128) and the container's memory limit poolcfg.ProxyMemMB = 464.
  Both are in the container's label: a node that gains a label, or whose ceiling changes,
  gets its proxy made again, which cuts every connection through it.
- proxyAddrs / proxyWanted: the node runs the proxy with a studio domain (the dashboard's
  addresses) or with a pooler label alone (dashcfg.Static's). EnsureProxy, AttachProxy,
  DetachProxy, the gate's member rule, the rows proxy and proxy-networks, and
  platform-members (sp-pgcap alone of the dashboard's four on a label-only node) follow it.
  RemoveDashboard keeps the proxy, its attachments and its table where the proxy is wanted.

The daemon:
- The round's platform ensures, in order: the control-plane database, the dashboard, the
  gateway, the wire proxy, then ensureOps (opsnode.go): the outbound network, the platform
  database, the pooler once the platform database has been ensured since this start. A
  failure is logged and tried next round; none holds the next one back.
- EnsureProxy has one caller, in ensurePlatform, on every node (the agent decides whether the
  node runs the proxy), with one list: live (dash.go) — every project that holds a slice and
  is not deleting or later, from the store's list alone. On a node with a pooler label each
  entry carries the pooler allowance of the stored configuration: max_connections less 50,
  not below 0 (70 at the default) — store.ProjectShare less poolcfg.CancelsPerProject. No
  secret is opened. A configuration without a connection count fails the whole list: the
  proxy is not ensured that round and nothing is changed.
- ensurePlatformDB is the one way to EnsurePlatformDB: one call at a time, a success
  remembered.
- A pooler found ended is a log line at the pooler's first ensure after the daemon's start
  and the alert pooler-ended (subject "node", raised into the store) from the second. Ended
  is read before the error.
- stopTenants stops the pooler beside the tenants, in parallel, at every containment stop:
  the start's and each of the drift tick's. The platform database keeps running.
- startOps, before the worker: SetNodeAllocs with the ceiling above and half of fs.file-max;
  on a node with a label SetSliceHold (25 h, or the dashboard's 8 days where the node has a
  studio domain too) and SetAbortSliceHold (25 h).
- agent.Blocking exempts the services' rows of both kinds of node: control-plane-db,
  gateway, proxy, platform-db, pooler, process-visibility, the dashboard's three containers,
  dashboard-config and dashboard-files-present.

Caller rules:
- The list's allowance and the specification's must come from one function. Until a
  specification carries the figure, a create's attach writes 0 for its slice and the next
  round writes the list's. A rule that gives a restarting project another figure goes into
  that one function, or the entry flips every round while the restart lasts.
- Keep one caller of EnsureProxy a round. A list of refs and slices alone, on a node with a
  label, writes 0 for every project and refuses every new server connection.
- Never leave a project out of the list for an error: its slice leaves the table and its
  sessions are cut. Fail the list.
- AttachProxy again changes one project's allowance: the file is rewritten, no container or
  network is touched, no connection is cut.
- Stop tenants for containment through the daemon's stopTenants only.
- The pooler is ensured after the proxy, not only when the proxy's ensure succeeded: a
  pooler without the proxy reaches no cluster, and its ports are closed by the rules.
- A new row of the node check that is a service's liveness joins agent.Blocking's
  exceptions; a pooler row that blocked would keep the pooler down.
- pooler-ended is not delivered anywhere yet.

The outside helper (test/harness/outside, cmd sp-outside; in no image):
- make node-up POOLER=1 runs it in the client container on the lab bridge, at the client's
  address, port 7071; a second source address beside it. The node keeps the client's address
  in /var/lib/sp/outside and the token in /var/lib/sp/outside.token (root 0600).
- It answers POSTs from the node's lab address that carry the token (header
  X-Outside-Token) and closes every other connection unanswered. Probes: connect, tls (the
  certificate's names, cleaned, 256 bytes), hold (up to 256 connections for up to 120 s,
  plain or logged in), arrivals, reset. The target is the node's lab address, the source 1 or
  2. Outcomes: open, refused, timeout, reset, tls, auth, or "sqlstate" and a code.
- A project with outbound network reaches the helper too, and arrives from the node's
  address: only the token tells the suite from it. Never hand the token to a container.
- Port 7072 answers any source one line and records up to 256 sources (the arrivals probe).
- The suite's reset asks the helper to close what it holds; make node-down removes the lab
  and the token.
- A run pattern with brackets or a bar is quoted inside the variable:
  REACH_ARGS="-test.run 'TestReach(52|54)'".
- Suite helpers (test/reach/poolhelp_test.go): needPooler, needOutside (skip, or fail where
  SUPAPACE_POOLER=1 / SUPAPACE_OUTSIDE=1 say the node has it), outside, pool, poolerMem,
  refusedAfterControl, waitUntil.
- sp-probe sink --listen ADDR --log FILE records each POSTed JSON document of at most 64 KiB
  as one line. It takes any source and its file is not bounded: bind it where no project
  reaches.

Limits:
- The proxy's memory limit holds about 2,190 connections. Nothing refuses a larger
  proxy_max_conns: above it the store admits a project whose create then fails at the proxy.
- A node with a studio domain and a pooler label whose dashboard configuration is refused
  runs no proxy at all, and no row says the pooler has no path.
- A finding of the proxy's own (an attachment outside the project networks, a slice no
  network accounts for) removes the proxy at a start and at the drift tick's clearing check:
  every connection through it is cut until the round makes it again.
- A failed list is a warning a round; nothing alerts.
- A session-mode client is cut by a restart of the proxy; a new login is served at once.
- The 464 MiB is computed from the buffer sizes, not measured.
- The listeners and the client flood are proven in CI on a node with a pooler label alone,
  before and after a reboot; a node with both labels was proven by hand, on a node without
  the flow-limit table.

### 2026-11-30 — Dashboard suite: sign-in and cross-site in three engines

test/reach/dash_browser_test.go (build tags reach, dash), and one gateway change (below).
- TestDash14_SignIn_Browser: sign-in and log-out against the node's gateway in Chromium,
  Firefox and WebKit, each scenario in a fresh engine. Subtest "client" is the suite's own
  client: the flow of a browser that keeps no session cookie (5 requests, 1 authorisation
  request, the 401 page), the Referer rule's edges, the 405s, the refusals of the relay, the
  session endpoint and the log-out ticket.
- TestDash15_CrossSite_Browser: a sibling origin's GET, POST and navigation to an API path are
  refused, a navigation to a page is served; then what Studio's own guard covers with the
  gateway bypassed.
- TestDash15_CrossSite: no engine. The set headers exactly once, no-store (an HTML page of
  Studio among them; a public file keeps Studio's caching), Clear-Site-Data on log-out,
  compression, the gateway pages' policy, an escaped display name.
- CI's listed studio domain runs -test.run Browser only: a test that claims engine behaviour
  has Browser in its top-level name. dashEnv.listed is true on that domain (dashListedDomain,
  the value of the CI matrix); the first log line of each test says which one ran.

The gateway: no page of a dashboard back from the cache after log-out (internal/gateway):
- filterDashResponse (dashfilter.go) now also sets Cache-Control: no-store on a forwarded
  answer whose Content-Type names text/html (htmlDocument: the header alone, parameters and
  letter case ignored, an exact match). Of several values, on one line or on several, any is
  enough. It replaces whatever Studio sent. Scripts, styles,
  images, fonts and an answer without a type keep Studio's caching. As before: no-store on
  an API path and on a status that is neither 2xx nor 304.
- Only the dashboard's forwarding calls it. A project's API hosts go through filterResponse
  and are not touched.
- signIn.clearCache (dashlogout.go): every redirect of a log-out (the start, each hop, the
  last hop, the one without a session) and the signed-out page carry
  Clear-Site-Data: "cache", once. Never "cookies" or "storage": the chain clears its own
  cookies, and Studio's storage is its own. No refusal carries it (a refused ticket, 503).
- A log-out needs no session to answer, so any site can make a browser drop its cache of a
  dashboard host by sending it there. That costs a reload of static files, nothing else.
- Tests: TestDashFilter_NoStoreOnHTMLDocuments, TestLogout_EveryHopClearsTheCache; on a node
  TestDash15_CrossSite and, in the engines, Back after log-out in log_out_three_projects.

Helpers, for later tests of the suite:
- dashBrowserEnv(t): hosts, the issuer, the host map; waits until the gateway knows the issuer.
- e.scene(t, engine, script, steps...): runs one scenario; fails on a failed step or on a
  document that is not a secure context; prints the request trail and the gateway's sign-in
  lines.
- dashScript.add returns the index of a step's result. Steps: dashGoto, dashWait, dashWaitHas,
  dashNav (a link followed), dashPost (a form another site holds), dashHold, dashClear,
  dashCookies, dashRequests, dashClock.
- e.count(requests): documents asked of the dashboard's hosts (each redirect hop one) and
  authorisation requests. A valid sign-in is 5 and 1; 6 from the studio domain; a refused
  login cookie 7 and 2; one expired at the issuer 8 and 2.
- dashAccess(t, since, ref) and dashWithin / between: the gateway's access lines of a ref
  between two page clocks. ms is 0 for the gateway's own refusal: assert it where a test must
  show the gateway refused and not Studio.
- dashShort(address): query values over 16 bytes become their length. Use it, or print a
  dashReq with %s, in every message; never print a jar entry whole.
- dashMemberLive(t, ref, sub, role): adds a member and waits until the gateway serves it.

Rules for a new scenario:
- The page a sign-in returns to is a public file of Studio (dashPage). Engines cache it: a
  second visit in one scenario needs a query of its own, or it reaches no gateway.
- The harness cannot remove a cookie from an answer. Hold the attempt at the issuer
  (dashHold) and clear the cookie from the jar there.
- An answer to a sibling carries Cross-Origin-Resource-Policy and the page sees a network
  error: read the refusal from the access line.
- Start a log-out from a page of the starting origin (dashNav or a click), never by a typed
  address: WebKit sends no Strict cookie on a typed visit after another site.

Facts recorded on a studio domain off the list:
- A typed visit back after another site: no sign-in in Chromium and Firefox, one silent
  sign-in in WebKit. Asserted: never more than one.
- A reload within a minute of the session page sends that page's address as Referer again
  in all three engines.
- Studio's guard alone serves a sibling's GET and a POST that has neither Origin nor
  Sec-Fetch-Site; it refuses a sibling's POST.
- Back after log-out, from the public file the log-out was started on: Chromium and Firefox
  ask the gateway again and are sent to sign in (asserted). WebKit shows the file it kept
  (recorded): it does not drop a kept page on Clear-Site-Data.

Known limits:
- Log-out by a member of seventeen or eighteen projects is not run on a node. The chain's cap
  is covered by TestLogout_AtMostSixteenOrigins and TestLogout_MoreThanSixteen (gateway) and
  by TestBrowsers_FlowModel_LogOut (the model, three engines).
- The reload after the minute is waited for once: Chromium, a studio domain off the list.
- Back after log-out is tested on a public file, which is not no-store. No engine test goes
  back to an HTML page of a project: none is stable before Studio's shell is final. WebKit
  is the open case; it is to be checked by hand on a project page (no-store there).
- TestDash15_CrossSite's HTML row passes on any status: a page that is not 2xx was no-store
  before the change. The rule's own test is TestDashFilter_NoStoreOnHTMLDocuments.
- Clear-Site-Data is honoured only by engines that know it, and Chromium may take a moment
  to clear a large cache at each hop.
- Three pauses of 300 ms let the gateway write a forwarded request's line before the page
  clock that closes its window. A control that reads [200] where [200 200] is wanted is that
  margin, not the product.
- The log-out ticket's rows send a ticket that does not verify; the rows that need a valid
  one are the gateway's TestLogout_TicketRefusals.

### 2026-11-30 — Edge Functions: the functions bridge's rows, opaque runtime names, resolvers

This entry replaces three statements of "Edge Functions: the per-project runtime and its main
worker": the runtime is no longer named `fn-<ref>`, the functions bridge now has its rows, and
the node check knows the network. Everything else there stands.

STILL NOT IN FORCE. No admin route or CLI verb enables functions and the service round is not
wired; the gateway is not on `edge`, so nothing serves a function; no admission of a runtime's
memory, no runtime in a project's logs, no removal of a runtime by delete or purge. The
pooler's per-source connection count does not cover connections arriving over the bridge.

Names. A runtime's container is `fn-` and 16 hexadecimal digits of an HMAC-SHA256 under the
node's function key over `supapace/fn-name/<ref>` (`(*Agent).runtimeName`). Every member of the
functions network can ask Docker's resolver for names and addresses there; a name says nothing
of a ref and cannot be computed or tested without the key. Rule for all code: FIND A RUNTIME BY
ITS LABELS (`supapace.role=fn` and the ref label; `runtimesOf(ctx, ref)`), never by name. The
name is used twice: to create, and in the gate's check that the project's runtime carries it.
- `StartRuntime`: a single running runtime of the ref with its name, the current configuration
  and its address is left alone; otherwise every runtime of the ref is removed and one made.
- `StopRuntime`, the exit-137 reading, `checkFunctions`, the round: by label. The round leaves
  a wanted project's containers to `StartRuntime` and removes every other of the role.
- A container holding a runtime's name without the labels makes the create fail; remove it by
  hand.

Resolvers. A runtime is created with `--dns` for each address of the node file's
`functions_dns` and `--dns-search .`. No test resolves an outside name yet.
`functions_dns`: one to three distinct IPv4 addresses, none in `nodecfg.NotPublic4` or in a
network of the node; refused by `Config.Validate` otherwise (an empty list too). Absent:
`nodecfg.DefaultFunctionsDNS`, two public resolvers named in docs/node-install.md.
`Config.FnDNS()` returns what is used. A change re-creates the runtime at its next start.
Consequence: a node with no route to a public resolver gives its functions no names.

Node tables (`internal/nft`). Defines `RUNTIME_ADDRS` (the runtime address of the first slice
to that of the last), `GATEWAY_EDGE_IP`, `POOLER_EDGE_IP`; one that `svccfg.Static` cannot
state is left out with every rule naming it. The edge subnet is in the not-public set.
- routed: `F14` a runtime's established flows out, `F15` new ones from a runtime's address to
  public IPv4 only (both before the drop of everything routed out of a bridge), `F16` replies
  to a runtime's address in. Another member of the bridge is routed nowhere.
- bridge `spx0`: `B18` ARP, `B19` replies, `B27` the gateway to a runtime's 9000, `B28` a
  runtime to the gateway's 443, `B29` a runtime to the pooler's 5432 and 6543, `B30` drop.
  Runtime to runtime is dropped; so is any other port of the gateway or the pooler.
- a runtime to the node: dropped by the input row for every bridge, on every address the node
  holds. A published port reached through a node address is rewritten to a private address
  first and then dropped: a function reaches its own project's API by `<ref>.<domain>` (mapped
  to the gateway's edge address), no other project's public host on the same node.
- limit table (its own file; absent with `no_flow_limits`): set `edge_src4`, `L5` drops a
  runtime's new flow beyond `poolcfg.EgressFlowMax` tracked flows of its address, `L6` drops a
  source the full set cannot take. Lookups count as flows. The main tables are the same bytes
  with and without the limit table.

Gate and node check (`internal/agent`).
- `checkRuntime` also refuses: more than one runtime of the project; the project's runtime
  under another name. `edgeViolation` takes a runtime to be a container named
  `^fn-[0-9a-f]{16}$` with role `fn` and a valid ref label at an address of the range.
- The start gate of a project's containers (condition 9): where `edge` exists, every member
  passes `edgeViolation` for that project — a cluster or a PostgREST there refuses the start.
- Node check: `docker-networks` knows `edge`; row `edge-members` (blocking) — the network as
  `EnsureEdgeNetwork` makes it, IPv6 off, every member and every container sharing a member's
  network namespace without a capability, every member by `edgeViolation` without a project.
  No network: the row passes.

Tests. Unit: `TestRuleset_EdgeRows`, `TestRuleset_EdgeRowsOfAZeroMember`,
`TestValidate_FunctionsDNS`, `TestRuntimeArgs_Resolvers`, `TestRuntimeName_OpaquePerRefAndNode`,
`TestStartRuntime_FindsRuntimesByLabel`, `TestStartRuntime_AnotherNameIsMadeAgain`,
`TestStartRuntime_TwoOfAProjectAreMadeAgain`, `TestRoundFunctions_LeavesARunningRuntimeAlone`,
`TestNodeCheck_EdgeMembers`, `TestNodeCheck_Rows` (the row and its fault),
`TestCheckContainment_EdgeMembers`, `TestCheckContainment_StrangerOnTheFunctionsNetwork`.
Node: `TestNode_FunctionsBridgeRows` (full node; every refusal with an inserted accept as its
control on the same path; names and reverse lookups), `TestLimit_RuntimeFlowsCountedPerRuntime`
(`internal/nft`; needs the limit table's modules), and
`TestNode_RuntimeStartsServesAndHoldsItsGuards`, which loads the main tables alone through a
scratch node file with `no_flow_limits`.

### 2026-12-01 — supapaced recover: a history left without segments is followed; the epoch's floor

Supersedes, in the entry of 2026-11-27 "supapaced recover, escrow show|ack, offsite check,
offsite rebuild-continue": the bullet "A fetched history of the timeline just above the newest
fetched segment's stops the run before the seed …" (that stop is gone); the bullet on the
restore job's target timeline (it now climbs, below); the report line "recovered point: set L,
reached segment S, new epoch N" (below); "Migrate, ListProjects, EnterNewEpoch once" (the
restored epoch is read between the last two); and the known limit "The new epoch is the
restored epoch plus one."

cmd/supapaced/recovercmd.go
- restoreTimeline(newest, histories) int: the highest fetched history not above the newest
  fetched segment's timeline, else 1, then upward through each next timeline whose history
  was fetched; a gap ends the climb, and so does the highest number there is. One step a name.
  A node lost after its promotion's history reached the store and before a segment of that
  timeline did leaves such a history: it is followed, and the run needs no flag.
- fetchedHistories(stanza) (timelines, segs, err): also the timelines with a segment
  directory among the fetched names (a directory; a file or a link at such a name is none).
- replayEnd() (reached, own, switches, err): own is the promoted timeline N, switches[i] the
  switch point of timeline i+1. The check that the promoted history names 1 to N-1, once and
  in order, is unchanged and is what judges a followed history: a copy of an older history
  under a later name leaves a number out — a denial, which no flag passes.
- What a store can make of the next names, without the stanza's passphrase: a copy of an
  older history — denial after promotion; bytes the archive tool cannot read, or a history
  altered within a block — the restore job's denial (it reads the target's history first);
  a history the tool accepts and the server refuses — "exited before it promoted"; a copied
  segment beyond a followed history's fork — replay ends at the fork: a shortfall.
- Lines after the promotion and before the report, for each timeline K below N of which the
  fetch took no segment directory:
    timeline K: a node recovered from this store onto it, and nothing that node did
    afterwards is in the store; this recovery takes timeline N
  and, where the promoted history has K end later than it began:
    timeline K: replay went on past its fork in the older timeline's WAL, to segment S; that
    WAL was written by a second writer and is now part of the recovered state
  S is a 16-digit segment number, clamped to where this run's replay ended. With one writer
  per store the second line never appears.
- A reached segment on a timeline without a segment directory is printed as its 16-digit
  number followed by "(timeline K, which has no segment in the store)" — in the promotion
  line, the shortfall and the report; otherwise by its 24-digit name.
- The new epoch is the greater of the restored epoch plus one and N. Report line:
  "recovered point: set L, reached segment S, new epoch E", followed where E is more than one
  above the restored epoch by " (epoch A was passed over: a recovery from this store that did
  not reach it took it)" or " (epochs A to B were passed over: recoveries from this store that
  did not reach it took them)".
- The command's store seam (recoveredStore) gains Epoch(ctx).

internal/store
- EnterNewEpoch(ctx, uidFloor int, epochFloor int64) (epoch int64, err error): the epoch
  becomes greatest(epoch + 1, epochFloor) in the same one transaction; a floor below 1 is
  refused before anything is written. Its one caller outside tests is recover, with N.

Tests
- Unit: TestRecover_TheRestoreTargetClimbsThroughEachNextHistoryFetched,
  TestRecover_ALongRunOfNextHistoriesIsClimbedInOnePass,
  TestRecover_TheHonestWindowRecoversWithoutAFlag,
  TestRecover_TheNewEpochIsThePromotedTimelinesNumber,
  TestRecover_ACopiedSegmentBeyondAForkIsAShortfallNotAnExtension,
  TestRecover_AnAlteredHistoryTheServerAcceptsIsADenialThroughTheGap,
  TestRecover_AHistoryTheServerRefusesIsADenialBeforePromotion,
  TestRecover_SaysWhenReplayWentBeyondAFork,
  TestRecover_OneLineForEachTimelineFollowedWithoutASegment,
  TestRecover_TwoRecoveriesFromOneStoreStateTakeTheSameEpoch,
  TestEnterNewEpoch_TakesTheGreaterOfTheNextEpochAndTheFloor.
  TestRecover_AHistoryOfTheNextTimelineStopsBeforeAnythingIsRestored is removed with its rule.
- Node (cmd/supapaced/recover_reach_test.go, TestNode_Recover_*): a full node with the
  object-store stand-in, a fresh node for each of two invocations:
    make node-proof PKG=cmd/supapaced \
      RUN='^TestNode_Recover_(TheWindow|OwnLater|OlderWAL|TwoRecoveries)'
    make node-proof PKG=cmd/supapaced \
      RUN='^TestNode_Recover_(ACopiedHistory|UnreadableObjects)'
  Each took under 25 minutes on a loaded machine. They REMOVE every container, network and
  volume of the Docker they run in and empty the node's state; they skip without the test
  node's ready marker.
- The wiped-node drill gains a stage (a promotion's history uploaded alone, the node wiped
  again, the second recovery, a create completed). It has not run yet.

Known limits
- Two recoveries run from one state of the store promote to the same timeline and take the
  same epoch. recover holds the read-only credential and can leave no mark in the store: only
  the procedure keeps them apart — fleet recovery is run once from a given state, on one node.
- The epoch taken is a number no earlier recovery of this database took because the restored
  epoch never exceeds the timeline replay ended on (both start at 1 and rise by the same
  promotions). A restart of timeline numbering would break that.
- One segment-named object below a followed timeline's directory makes that timeline count as
  having segments: neither line is printed for it. The lines are information; the shortfall
  and the order check do not depend on them.
- The first line is printed again at every later recovery for a timeline that never got a
  segment.
- Genuine WAL of an older timeline beyond a fork, written by a second holder of the stanza's
  passphrase, is replayed without a flag; the second line is all that says so.
- An altered history is refused by the restore job before the server sees it; the server's
  own refusal is covered by a unit test only.

### 2026-11-30 — Services on the node: proxy classes, service round, frame, rows, registries

Files: internal/agent (svcnode.go, svc_check.go, dashnet.go, platformdb.go, gate.go,
nodecheck.go), internal/nft (ruleset.tmpl, ruleset.go), internal/dashcfg, cmd/supapaced.

The wire proxy's table
- Every table holds three classes: meta, realtime, storage. A service class has ONE peer, its
  service's static platform address (svccfg.Static), its own port range
  (svccfg.RealtimePortBase, StoragePortBase + slice index), a response window (12 MiB), a
  message cap (4 MiB), 16 KiB buffers, 2 cancels a project, a pool of 16 refusals, no per-peer
  cap, no wall clock, the platform's SCRAM count as floor and cap. realtime also has a stream
  window: one connection a project, 1 MiB per 100 ms. The byte figures are provisional.
- A slice gets a service class's allowance (realtime 15, storage 10) only while its project
  has that service enabled AND the table holds the class. The proxy opens a listening socket
  per (slice, class) with an allowance: a project without Realtime has no socket on Realtime's
  port, whatever a registry says.
- Enabling or disabling rewrites the table file only. The container's label covers the
  table's shape (classes, ports, peers, pools, buffers, ceiling); it is made again once, when
  a node moves to this build, never by a project's switch.
- Ceiling: meta's 80, plus for each service class
  dashcfg.Limits.ProxyProjects x (allowance + cancels) + pool = 924 on a default node (28
  projects). A table whose terms pass it is refused WHOLE, so admission must hold
  17 x (projects with Realtime) + 12 x (projects with Storage) <= 28 x 29. Memory limit 640 MiB.
- Notices are relayed, at most 1,000 per window (a response; an idle session's window never
  ends). One more cuts that one connection. Neither service listens on a project database at
  the pinned versions; a class that needs an idle LISTEN needs another figure.

The service round
- (*Agent).EnsureServices(ctx, live): one lock (svcMu); live is read once; then the platform
  database (wanted while a listed project has Storage or Realtime, or on a pooler label),
  then per shared service:
  while a listed project uses it, its container (ensureSvcContainer) and its round; otherwise
  its container and env file are removed. The runtimes' round runs only while a project has
  functions.
- A failed list changes nothing. Every other part is tried; the errors are joined.
- On a node that is not contained the round is refused whole (errors.Is ErrContainment), and
  the frame refuses by itself: no shared container is made or started there. One that already
  runs when containment fails is left running; StopAllTenants stops tenants only.
- live must return promptly, must not wait for a project's lock, and carries no secret.
- The daemon gives the round and the proxy's ensure the SAME list (its live: every project
  with a slice that is not deleting or later, with the services (*Runner).LiveServices gives:
  the stored ones and those an open enable was admitted for; a stopped project has none), at
  the end of every ensure round, within the round's budget. A slow round delays the next
  repair round by at most that budget: a service's round must bound its work per project.

The frame (ensureSvcContainer)
- svcContainer{Name, Role, Image, UID, Addr, MemMB, Pids, Env, Mandatory, Mounts, Cmd}. Name,
  role, image, IPv4 address, uid > 0 and both limits are required.
- Created with the platform containers' hardening (no capability, no-new-privileges, the
  seccomp profile, read-only root, private IPC, restart unless-stopped), a 64 MiB tmpfs at
  /tmp, memory = swap, a pids limit, on platform alone at its address, nothing published.
- Values go in by <platform dir>/svc/<name>.env only (root 0600, directory 0700). The label
  covers options, command, image id, the seccomp and mounted files' digests and the env NAMES.
  A changed value: the container is removed first, then the file is written, then the
  container is made again. A missing file beside a container does the same.
- Refused before anything is written: a mandatory name missing or empty (svccfg's list for
  the container's name and the description's own), a name of svccfg's forbidden list, a name
  that is not upper-case, a value with a control character.
- Mounts are passed as given: each description answers for its own list.
- A container of a service's name without its role label is never removed; it is an error.
- A description is read by the node check at a start, before the store is open: it must need
  nothing from the store.

Firewall rows (bridge table, the platform bridge's closed list, before its drop B8)
- B20 gateway to Storage :5000; B21 gateway to Realtime :4000; B22, B23 Storage, Realtime to
  the platform database's address :5432; B24, B25 Storage, Realtime to the proxy's address on
  their own class's ports; B26 Studio to the gateway :8443. Defines ST_IP, RT_IP, ST_PORTS,
  RT_PORTS. Rendered on every node from static addresses; a member whose address cannot be
  stated loses its define and every row naming it; a row for an absent container matches
  nothing.
- Nothing else reaches a service or leaves one: no row for Storage's admin port, Realtime's
  distribution ports, service to service, or a service to any other member.

The platform database and the registries
- sp-platform-db runs on a node with a pooler label or while a service is in use. It has a
  lock of its own (pdbMu): any caller may ensure it. max_connections 64.
- Beside the pooler's registry: database realtime with role realtime_meta, database storage
  with role storage_meta; connection limit 10 each; passwords are the derived secrets
  registry.realtime and registry.storage (verifiers only in the server); CONNECT revoked from
  PUBLIC on each; one access line per registry: its role, its database, its service's /32.
  All of it is rendered whenever the server exists: one re-creation when a node moves to this
  build, none at an enable.
- On a node without a pooler label the server stays after the last service is disabled, and
  the row platform-db is then absent.

Members, gate, node check
- sp-platform-db, sp-storage and sp-realtime are accepted on the platform network on every
  node by name, static address and role label (svcMembers); at another address or with another
  label each fails the blocking row platform-members. On a project network a shared container
  fails the blocking member rows.
- The start gate refuses a project's start while another container holds one of the three
  addresses.
- Rows svc-storage and svc-realtime (CheckSvcContainers): one for each shared container that
  is wanted (its env file exists) or present; a wanted one fails when absent, stopped,
  restarting, of another configuration or at another address; a present one nobody uses fails
  until the next round removes it. They never block: a service that is down is an outage.

Other
- (*Agent).SetRouteRewriter(f) / rewriteRoute(ctx, ref): the daemon's route writer for a
  writer outside an operation; set before operations resume; an error while unset; written =
  false means the writer left the route (lock held, open operation, project not active).
- Inventory: ProxySlice has Realtime and Storage beside Meta and Pooler.

Known limits
- The two service containers are not described yet (their functions return ErrNotBuilt): a
  round with a service in use makes the platform database and the allowances and fails at
  that service's container.
- On a node with a studio domain and a pooler label the proxy's ceiling is the node file's
  plus the service classes' terms; the services' share is not reserved, so admission must
  count it.
- A node without a studio domain has no wire proxy, so no service can work there; the
  proxy's wanted-rule does not yet count a service slice.
- The admission figures come from dashcfg.Limits (ProxyProjects and each class's cancels).
- No CPU bound on a shared container. The proxy's table is ensured once a round, by the
  platform ensures, on the same list the service round reads.

### 2026-12-01 — Releases: make dist, supapaced images verify|load, install from a release
- `make dist [DASH=1|POOLER=1]` (scripts/dist.sh) packs what `make build images` (and
  `make studio`) left into dist/supapace-<git describe>-linux-<arch>[-dash|-pooler].tar: bin/
  (supapaced, supapace, supapace-arch), images/ (gateway, worker; pgcap with DASH or POOLER;
  studio with DASH), internal/nodecfg/images.lock, scripts/{cache-images,install-node}.sh,
  docs/{node-install,operations}.md, LICENSE, SHA256SUMS (sha256sum lines over every other
  file). GNU tar, name order, 0/0 with no names, the last commit's mtime, modes 0755/0644:
  two runs give the same bytes. It builds nothing. Refusals, one line each: missing inputs
  (named, with the make targets); a dirty tree unless ALLOW_DIRTY=1; image archives not of
  this version. `make images` writes IMAGE_CACHE/supapace-images.version last ("<version>",
  "<version> pgcap" when it built the wire proxy; not under PULL_ONLY); the Studio archive is
  not stamped. The image cache is shared by all checkouts: never pack without make images.
- cache-images.sh --save now packs archives 0/0, --sort=name, --mtime=@0.
- internal/release: `Check(dir) ([]string, error)` verifies an unpacked release: SHA256SUMS
  regular, <=64 KiB, <=256 lines "<64 lower hex>  <name>", names <=128 bytes of segments
  [A-Za-z0-9][A-Za-z0-9._+-]*, no duplicates, not itself; the tree holds exactly the listed
  regular files (links, devices, FIFOs, sockets, extra files or directories, missing files
  refused, one error naming the file); structure before any digest; files opened
  O_NOFOLLOW|O_NONBLOCK and re-checked regular once open. Errors are plain text ("release:
  ..."), not matched by value. It reads by path: the tree must be writable by root only.
- `supapaced images verify DIR` runs Check; `supapaced images load DIR` runs Check, then loads
  images/supapace-{gateway,worker,pgcap,studio}.tar (gateway and worker required; any other
  images/ file refused) and names each as nodecfg.GatewayImage, WorkerImage,
  dashcfg.PgcapImage, StudioImage. The names come from code, never from the archive. A load
  must report one image, either under that name or by ID (then tagged); any other name is
  refused, after Docker has already applied it. Each docker call has dockerx's 60 s.
- scripts/install-node.sh run from a release (SHA256SUMS in the parent of its directory):
  checks bin/supapaced against its own line with sha256sum, then `images verify`, before any
  change; BIN_DIR is the release's bin/; after the host checks, `images load` and
  `cache-images.sh --pull-only` (SP_DASH/SP_POOLER from --studio-domain/--pooler-label or the
  node file). Source mode is unchanged. Unpack as root into a root-only directory.
- Upgrade from a release (docs/node-install.md): check the new daemon's line, stop supapaced
  (containers keep serving), images load, pull, install the three binaries, start; the daemon
  re-creates each platform container whose image changed.
- Harness: `make node-up RELEASE=DIR` mounts only the release at /release (SP_RELEASE=1); the
  node image now has bash (cache-images.sh needs it).
- CI: the reach job runs make dist and uploads dist/*.tar as artefact release-<arch> (7 days).
- Known limits: no signing (SHA256SUMS detects damage, not substitution); services' images
  not pulled by a release install; no systemd install from a release is exercised in CI.

### 2026-12-01 — Services: the per-project switch

One operation kind, `service`, enables or disables one service (storage, realtime, functions) of
one active project. A project's services are stored in one place, the `services` member of its
settings document, and only this operation writes it. No service can be enabled yet: Storage
and Realtime answer `not_built` at their first node step, and Edge Functions are refused at
admission until the node side of their network is complete (`svcOpen` in
internal/saga/service.go; whoever completes a service's node side opens it there).

Operation (internal/saga/service.go), under the project's lock, one open operation a project:
- enable  V1 admission -> V2 node side (EnsureServices) -> V3 the service's per-project secrets,
  then Enable<X> -> V4 route member, gateway generation awaited, ProbeService -> V5 route once
  more, then the settings stored.
- disable W1 route member out, generation awaited -> W2 Disable<X> -> W3 node side -> W4 route
  once more, then the settings stored and the admission released.
- Every step is idempotent; the steps of the other direction are recorded and do nothing.
- A failed enable leaves no route member (V4 and V5 take it out on any failure after the
  write), the settings off and its admission held: `op retry` continues it, `service disable`
  undoes it. A disable runs every step whatever the settings show; Disable<X> is given the
  service's member even then.
- Final at once, one attempt: `not_built` (a service closed in svcOpen, before anything is
  made; agent.ErrNotBuilt from any step - at an enable the admission is given back),
  `conflict` (the node cannot host services, runs no wire proxy, lacks the image - nothing is
  pulled; the project is stopped; the settings changed since the operation was accepted),
  `node_full`.
- A retry of a failed operation runs only while the stored settings are still its base or its
  target. After a later operation changed them it ends `conflict` and changes nothing: submit
  the change again.
- Route state: one helper, (*Runner).routeState, decides the state a step or a route writer
  writes. An entry that is asleep or stopped keeps that state through an enable, a disable,
  the undo of a failed step and RewriteRoute; anything else is written active. Only an active
  entry is probed. A new route state kept only in the route file goes into that helper.
- A stopped project: an enable is refused at submit (409) and again at admission; a disable
  runs, and its Disable<X> must work with the cluster stopped.
- The node-side steps pass the live projects with this operation's target in place of its own
  project. Each entry carries the project's stop. A shared service a project is admitted for
  counts as used although its settings still show it off. (*Runner).LiveServices is the same
  list for the daemon's round: use it, build no second list. A round must accept an admitted
  project that is not registered yet (default settings, no secret).
- V3 makes, once, sealed under the project's key: pg.supabase_storage_admin.password,
  storage.jwt_secret, pg.supapace_realtime.password (32 random bytes, base64url - may begin
  with a dash: pass by env file or connection string, never as an argument).
- ProbeService: storage GET /storage/v1/bucket with the apikey header -> 200; realtime the
  socket upgrade with apikey in the query -> 101; functions nothing. Errors never carry the
  address asked.

Delete and purge: delete step Ds (after the route is removed, before the REST container and
the cluster stop) and purge step Ps (after the leftover containers stop, before the keys are
destroyed) undo what the project's services left, whatever its settings show: DisableStorage,
DisableRealtime, DisableFunctions with all three members present, then EnsureServices with
the live list (a deleting or deleted project is not in it), then store.ClearServices.
agent.ErrNotBuilt is nothing to undo; any other error fails the step, nothing is cleared, and
the retry runs every part again. Each Disable<X> must therefore be idempotent and work with
the cluster stopped or gone.

Route writers outside an operation: record the fact (store.SetStorageReadOnly,
SetStorageSignKID, SetFunctionsAsleep), then call (*Runner).RewriteRoute(ctx, ref). It writes
only under the project's lock (tried, not awaited), for an active project with no open
operation whose newest service operation is not a failed disable, and only over an entry that
is present, not draining and in the state it already has. false means nothing was written:
call again later. Nothing else outside an operation writes a route.

Store (internal/store/services.go, migration 5):
- SubmitService(ctx, ref, service, base, target): target is base with one service's member set
  or removed, nothing else; ErrConflict for an unknown service, bounds, a project not active,
  an enable of a stopped project, an open operation, settings changed meanwhile.
- SubmitSettings refuses a target whose services differ from its base; the settings route
  refuses a `services` member (400). A settings change carries the services through unchanged.
- AdmitService(ctx, ref, service, memMB, pids): under the node lock. Functions hold their
  memory (default 512 MiB, mem_mb 128 to 4096) and 256 processes a project; storage and
  realtime hold nothing a project and their shared container's memory (1024, 2048 MiB) once a
  node while any project holds the service. Also refused, ErrNodeFull, when the projects with
  Realtime and Storage would pass the wire proxy's ceiling (17 and 12 units a project against
  28 x 29). Admitted again with the same share it does nothing. The term is part of every
  placement's admission.
- StoreServices(ctx, opID, target): only for an open service operation; releases the admission
  of that operation's own service when target has it off, of no other.
- AdmittedServices(ctx, ref): the services ref is admitted for. ClearServices(ctx, ref): its
  admissions, recorded facts and the services of its settings removed, whatever its state.
- GetServiceState and the three writers above; SpecFor fills ReadOnly, SignKID, Asleep from them.
- Migration 5: operation kind `service`; project columns svc_admit, storage_read_only,
  storage_sign_kid, functions_asleep; table function (ref, slug, version, verify_jwt, sha256,
  bytes, created_at), key (ref, slug, version).
- Bounds: quota_mb up to 16 TiB, file_size_limit_mb up to 5120, max_sockets up to 2048; 0 is
  the default (1024, 50, 200).

Admin API (the admin socket only):
- GET /v1/projects/{ref}/services -> {"ref","storage","realtime","functions","notice"}; null is
  off; settings in force; notice while Storage is on.
- PUT /v1/projects/{ref}/services/{name} {"enabled":bool, the service's own settings} -> 202
  {"ref","operation_id"}. 404 unknown service; 400 no enabled, another service's setting, a
  setting with enabled false; 409 as SubmitService. Admission's refusals are the operation's.
- GET /v1/projects/{ref} gains "services": the names enabled.

CLI: supapace service show REF | enable REF SERVICE [--quota-mb --file-size-limit-mb
--service-role --max-sockets --mem-mb] [--no-wait] | disable REF SERVICE [--no-wait]. Enabling
storage and showing a project with it print, on stderr, that its objects are on this node's
disk and in no backup.

Also: (*Agent).ServiceImage (the pinned image is in the node's store); CheckServices is part
of the daemon's agent interface and gives the rows svc-storage, svc-realtime, svc-functions of
`project check`; bootstrap.AssertSvc rows in the cluster's drift check; scripts/cache-images.sh
tries a pull three times (SP_PULL_BACKOFF seconds, default 15, then twice that); CI job `svc`
(a node with DASH=1 SVC=1, suite tests 70 to 89).

Known limits:
- Between a failed disable and its retry, a restart or a wake writes the route from the stored
  settings and the member is back until the retry's last step takes it out again.
- An enable of a sleeping project is not probed (its entry is not active).
- Shared containers are admitted by memory only.

### 2026-12-01 — Service-key rotation: immediate, with a key-set reload; membership changes

What it provides:
- store: `Rotation`, `SealedSecret`, `RotationSecrets` (jwt.service_role.private,
  token.service_role, jwt.secret); `RotateServiceKey(ctx, r)`; `ChangeMemberRotating(ctx, ref,
  issuer, subject, from, to, r)` (member change and rotation in one transaction).
- saga: `(*Runner).RouteKeys(ctx, ref)` (stored public keys, the agent's key source);
  `NewRotation(ctx, ref)` (new RSA key, token, jwt.secret, sealed); `Failpoint(name)`.
- agent: `SetKeySource(f)`; `SwapRouteKeys(ctx, ref) (gen, changed, err)`; `SyncKeySet(ctx, ref)`
  with outcomes `done`, `unchanged`, `owed: signal follows`, `skipped: no running service`;
  `OweKeySetSignal(ref)`.
- daemon: `ops.RotateServiceKey`, `ops.ChangeMemberRotating`; converger "the service keys".

Order of a rotation (in the request, nothing queued): commit -> route entry swapped -> wait until
the gateway serves that generation -> key set rendered from the store -> SIGUSR2 to PostgREST.
Steps after the commit are bounded at 30 s together; a step that has not returned answers
`503 not_in_force`, and the next round repairs it.

Contracts and caller rules:
- Every writer of a route entry (SetRoute, ReplaceRoute, SwapRouteKeys) takes the entry's keys
  from the key source while it holds the route file's lock. A new writer must do the same
  (`sourceKeys`), or a snapshot read before a rotation writes the old key back.
- The key set (jwks.json, root 0444, public keys only) is written only under the key-set lock,
  from the source asked under that lock, by SyncKeySet and EnsurePostgREST's rendering.
- The reload signal is sent only while the node is contained, the container runs, the route is
  active and the container started at least 5 s ago; otherwise it stays owed. A delivered signal,
  a start issued after the last replacement, or the container's absence clears it. At a daemon
  start every live project is owed one.
- Owed marks live in memory per agent; the first round re-derives them.
- The store rotates only active, restarting or restoring projects (a stopped project is active:
  its start renders the new key). A rotation whose dropped key is no longer current is
  ErrConflict and changes nothing.
- Without the agent's, worker's or store's capability a rotation is refused before anything is
  changed: "service-key rotation is not available in this daemon; nothing was changed".

Known limits:
- Until the owed signal is delivered (worst case one retry period, about a minute, after a daemon
  stopped mid-rotation) PostgREST itself still accepts the old key. Only the gateway can open a
  connection to PostgREST's port; it refuses the old key. A new platform flow to port 3000 would
  void this.
- (Superseded 2026-12-01: a rotation now renders the function files; see "Edge Functions:
  rotation, the idle stop on a node, the runtime's logs".)
- A member added back can use a session cookie kept from before the removal; `supapace dashboard
  revoke` ends it.
- `--keep-service-key` leaves the removed owner's key valid; the answer says so (still_valid).
- adminapi logs each member change once ("admin API: member changed": ref, issuer, subject,
  from, to, and whether the service key was rotated, kept or unchanged).

### 2026-12-01 — Edge Functions: deploy, the gateway's class, environment, wake and idle stop

A project with functions enabled (`supapace service enable REF functions`, the service
switch) takes pre-built bundles, serves them at
`https://<ref>.<domain>/functions/v1/<name>[/...]` through the gateway, and has its runtime
stopped when idle and started again by the next request. Guide: docs/functions.md; operator's
part: docs/operations.md "Edge Functions".

Who starts and removes a runtime (keep this list whole when adding a path)
- enable: `EnableFunctions` (files, then the runtime); disable, delete, purge:
  `DisableFunctions`; a purge also removes `<project>/functions`;
- a project's stop removes it after the route says stopped; its start starts it before the
  route is active, unless the member is asleep;
- the wake and the idle stop, under the project's lock;
- the daemon's round (below) for everything else. The shared services' round
  (`EnsureServices`) does not touch runtimes.

Bundle (internal/svccfg/bundle.go)
- `CheckBundle(b, cap)`: magic `ESZIP2.3`; options header of 2 to 64 bytes in pairs, each
  option once, inside the file; option 0 must be 1 (SHA-256 module checksums), option 1, when
  there, 32; the header's own SHA-256 must follow and match. Nothing after it is read: the
  bundle is the tenant's code. `ErrBundle`.
- `BundleCap(memMB) = min(20 MiB, memMB MiB / 64)`: the main reads a whole bundle per request,
  32 at a time, so 32 take at most half the container. 8 MiB at 512 MiB.

Store (internal/store/function.go; table `function`, key ref+slug+version)
- `NextFunctionVersion`, `PutFunction` (the project's row locked; a version not above the
  newest, or a new slug past `svccfg.FnMax`, is `ErrConflict`), `ListFunctions` (newest per
  slug), `DeleteFunction` (`ErrNotFound`), `ReplaceSecret`.
- `GetServiceState` / `SetFunctionsAsleep`: the fact "the runtime is stopped for idleness".

Files (internal/agent/fndeploy.go)
- `WriteBundle(spec, slug, version, b)`: checks b again, writes
  `<project>/functions/<slug>/.<v>.tmp/bundle.eszip` (O_EXCL, no link followed, 0400 at the
  project's uid, synced) and renames the directory to `<v>`. Directories 0700 at the uid; an
  entry that is a link or another owner's is refused. A directory `<v>` already there is an
  interrupted deploy's (no stored version names it) and is replaced. Versions below v-1 are
  removed. `RemoveBundles(spec, slug)`, `RenderFunctionFiles(spec)`.
- The daemon is the only writer below `<project>/functions`; the runtime mounts it read-only
  and no other tenant container mounts it.

Calls (internal/saga/functions.go; all under the project's lock, tried, never waited for)
- `DeployFunction`, `DeleteFunction`, `SetFunctionEnv`, `FunctionEnvNames`,
  `FunctionsSpecFor` (= `SpecFor`: the member carries the functions, the environment, its
  generation, the two tokens and the asleep fact). Refusals: `ErrFnInput` (a name, a bundle,
  an environment), `ErrFnBusy` (lock held or an operation open), `ErrFunctionsOff`,
  `store.ErrConflict` (the project not active; its newest service operation failed; the
  function cap).
- A deploy: bundle checked at the cap of the project's runtime, next version, files, row,
  manifest, route. Nothing restarts; the runtime reads manifest and environment per request.
- Versions only go up while a function exists. A delete removes rows, manifest entry, route
  entry and bundles, and raises the environment's generation twice: before (whatever follows,
  a later deploy of the name is under another generation) and after the bundles are gone. The
  runtime pools workers by slug, version and generation and reads manifest and environment
  separately, so a request during the delete may pool the removed code under the first new
  generation; none can under the second. Keep that order when changing the delete.
- Environment: one sealed secret `fn.env` = `{gen, vars}`; every change is gen+1 and with it
  a new header secret and new pool keys (the previous secret stays accepted for 5 s after an
  environment change or a delete, never after a key rotation: see 2026-12-11). Names `^[A-Za-z_][A-Za-z0-9_]{0,255}$`, none
  beginning `SUPABASE_`, `SP_` or `SB_` in any case; no NUL in a value; names and values at
  most `svccfg.EnvMaxBytes`. Values are write-only: no answer, error or log line carries one.
  The CLI takes them on its command line.
- env.json also holds the two tokens and the project's verification keys, and only enable,
  deploy, delete, an environment change and the wake write it. Whatever changes a project's
  keys or tokens later must render the function files and raise the generation. The
  service-key rotation does so since 2026-12-01 (see that entry).

Admin API and CLI (internal/adminapi/functions.go, cmd/supapace/functions.go)
- `PUT /v1/projects/{ref}/functions/{slug}?verify_jwt=true|false` (raw body, at most 20 MiB,
  413 `too_large`), `GET .../functions`, `GET|DELETE .../functions/{slug}`,
  `GET|PUT .../functions-env` (`{"set":{},"unset":[]}`, 1 to 256 names). 200, no operation.
  Writes are refused while containment is not verified.
- `supapace functions deploy|list|delete`, `functions env set|unset|list`.

Gateway (internal/gateway/fn.go)
- Class `fn`: `/functions/v1/<slug>[/...]`, any method, to `/<slug>[/...]` of the runtime in
  the project's entry. The slug is read once from the path as sent and must have the name
  form unescaped; `%00` and `%25` below it are 404.
- Order: a CORS preflight (OPTIONS with one Access-Control-Request-Method) of any well-formed
  name that is not a listed verify_jwt-off function is answered by the gateway BEFORE the
  authenticator (`class.preflight`): 204, any origin, no key, no token of the project's
  bucket, nothing reached, the same answer for a name that does not exist. Then the
  authenticator: no check for a listed verify_jwt-off function, the key rule for everything
  else. Then bucket, member, `awakeFn` (404 for an unlisted name before anything starts; an
  asleep member is woken), the caps, the forward. Nothing keyless may take a token of the
  bucket except a request to a verify_jwt-off function.
- Upstream: the client's `x-supapace-fn` is removed in every class and the gateway's set
  (`svccfg.FnHeader(key, ref, route generation)`); verify_jwt on: `Authorization: Bearer
  <accepted credential>`; off: the client's `Authorization` and `apikey` as sent;
  X-Forwarded-For, -Host and -Proto are the gateway's. Without the key (`SetFunctionsKey`,
  or the file of `SetFunctionsKeyFile`, read at a request while none is set) every function
  request is 503.
- Bounds on the runtime's answer: head 32 KiB and 30 s, body 64 MiB (the response ends
  mid-way, never as complete), the sandbox headers whatever it sends. In flight per project:
  the route's `in_flight` (429).
- Sockets go through the relay with an allow-list of headers (credentials, the secret); cap =
  `in_flight`, counted and paced together with the project's Realtime sockets. The relay asks
  `keep` alone whether an entry still serves a socket: Realtime's says "has the member and
  the project is not asleep", the functions' "the name is listed and the member not asleep".
  A function request, plain or socket, never wakes or needs the project's REST service.
- `ProjectAPI()`: the handler for the functions network's listener — the project API, no
  studio host.
- Idle: a member active, with no request in flight and no socket of the project, whose last
  request or socket end is 400 s + 5 min back, is reported (`wakesock` `IdleFn`).

Gateway container (cmd/gateway, internal/agent/platform.go)
- `-edge ADDR`: a TLS listener on ADDR:443 serving `ProjectAPI()` under the projects'
  certificate, behind the same connection limiter; connections made to ADDR on 8443 and 8080
  are closed unanswered. A runtime is a public client there, with its own address as source.
- The container is on the functions network at `GatewayEdge`, connected with
  `--gw-priority -1`: without it Docker moves the default route to that bridge and replies to
  public clients leave by it. 1 GiB; `net.ipv4.ip_unprivileged_port_start=443` in its own
  namespace. `EnsureGateway` makes the functions network first: no network, no gateway.
- `<platform>/gateway/fn/key`, 0400 at the gateway's uid, written by the first enable.

Wake and idle stop (internal/wakesock, internal/saga/fnwake.go, cmd/supapaced/fnwake.go)
- `POST /v1/wake-fn/<ref>`; the idle body gains `"fn"` (at most 1,024 refs). A handler
  without `FnHandler` answers wake-fn 404.
- Wake (`WakeFunctionsLocked`, under the REST wake's slots, lock and checks): render, start
  behind the start gate, the main's health with the header secret, the fact awake, the route.
  Any failure stops the runtime again and leaves the member asleep.
- Idle stop (`SleepFunctionsLocked`, its own sleeper, same lock and checks): the fact asleep,
  the route, the gateway's generation awaited, the runtime removed. A gateway that does not
  follow leaves it running.

The daemon's round (`daemon.roundFunctions` → `agent.RoundFunctions`; its own step after the
platform's ensures, never while the node is not contained)
- starts the runtime of every live project with functions that is neither stopped nor
  asleep; an ended one after 10 s, doubling to 10 min; the third restart in a row is one
  alert `fn-runtime-failing`;
- removes every runtime of a project that is stopped, gone or has functions off: this is
  also what removes a runtime nothing else owns;
- NEVER touches the runtime of an asleep member: the round holds no project lock, a wake has
  started its runtime before the fact says awake, and an idle stop says asleep before the
  gateway has stopped sending;
- holds (neither starts nor removes) the runtime of a project with an open operation — an
  enable starts it before the settings say so, a disable or a stop removes it while they
  still do — and of a project whose specification cannot be read. The operations are read
  before the specification. Held projects are passed to the agent as asleep.
- `svc-functions`: asleep is in order, with or without a container.

Known limits
- A request that arrives after the idle report and before the gateway reads the asleep route
  is cut when the runtime is removed (502); one during the stop itself is 503.
- A runtime left running by an idle stop that failed stays until the project's next request
  and idle period.
- An operation that opens between the round's read of the operations and its removal can
  still lose its runtime to that round (milliseconds; the next round starts it again).
- The restart record is dropped when a round finds the runtime running: one that ends less
  often than the round runs is restarted every time, without back-off or alert.
- An ended runtime answers 502 until the round starts it again (up to a minute, then the
  back-off).
- A project with 64 or more Realtime sockets open gets no function socket.
- A verify_jwt-off function is public: anyone starts the runtime and spends the project's
  request rate through it.
- `SUPABASE_DB_URL` is not set.

Tests: `TestBundle_*`, `TestFunctions_VersionsCapListDelete`, `TestWriteBundle_*`,
`TestDeploy_*`, `TestDeleteFunction_*`, `TestEnv_*`, `TestAPI_Functions`,
`TestCLI_FunctionsRequests`, `TestFn_*` (gateway and saga), `TestProjectAPI_NoStudioHost`,
`TestRun_EdgeListenerServesNoStudioHost`, `TestNotTo_*`, `TestServe_WakeFnAndIdleFn`,
`TestIdleFn_Bounded`, `TestFnWake_SharesTheClaim`, `TestFnSleeper_*`, `TestFunctionsRound_*`,
`TestEnsureActive_RoundsTheRuntimesOnlyWhileContained`, `TestRoundFunctions_*`,
`TestFnRestarts_*`, `TestCheckFunctions_Rows`, `TestGatewayFnKeyFile_ForTheGatewayAlone`,
`TestSettings_StopRemovesTheRuntime`. Node: `TestNode_FnInvoke` (bare node),
`TestReach81_FunctionsOnDemand` (full node, through the gateway container).

### 2026-12-01 — Dashboard suite: test clients close their connections; what a landing is

test/reach (dashnode_test.go, dash_browser_test.go, dashhelp_test.go). No product change.
- dash() builds transports with DisableKeepAlives: the gateway caps a source at 64 connections
  and keeps an idle one for 120 s, and every suite client dials from the node's own address,
  so kept-alive test connections made the next tests' connections close (EOF).
- dashGatewayConns counts the gateway's established connections of the node's address; both
  browser tests end by waiting (15 s) for none and fail with the count otherwise. A new suite
  helper that opens connections to the gateway must close them the same way.
- dashForbiddenLanding judges DOCUMENT requests only (log-out, /api in any case, a path ending
  in %20): a page a kept return path loads may make its own API requests, a refused return
  path can only lead somewhere by a navigation. Self-test: TestDashHelp_ForbiddenLanding.
- A host stall (Docker, nft and quota calls timing out for minutes) fails a create's cleanup
  and then every test that finds the scratch project left behind; rerun at normal load.

### 2026-11-30 — A project through the pooler: tenant steps, admission, the connection string

What a project's operations do at the shared pooler, how a restart is admitted against the
node's connection ceiling, and the route that issues a pooled connection string.

Steps (in every node's tables; without a pooler label each completes at once):
- create `8`, after `7a` and before `9`: the tenant is registered. Step 2 makes the manager
  login's password on a node with a pooler label: one random password a project, stored
  wrapped, never in an operation's parameters, never rotated.
- abort `C1p` and delete `D1p`, after the route and before anything stops: the tenant is
  terminated and deleted. A removal that fails holds the abort or the delete: the cluster
  is not stopped, the slice stays in the proxy's table and its index is not released. On a
  node whose pooler does not answer, no delete and no abort finishes.
- restart `R2`: the larger of the two configurations' shares is reserved first, before
  anything is touched; then the route drains, the tenant is terminated (a pooler that does
  not answer is logged and fails nothing: the cluster stops next) and the proxy's table
  takes the lesser allowance. `R5` first writes the applied configuration's allowance and
  share. `R7`, last: the manager login is set and the tenant registered; a project without
  the manager's secret gets one here — tenant removed, login set, secret stored, tenant
  registered, in that order.
- restore: `T2` terminates as `R2` does; the re-key covers the manager login when the
  role exists; `T11` sets the login and registers before the route is activated. A project
  without the manager's secret is skipped there and gets both at its next restart.
- A stopped project is never registered: its registration is a removal, at `R7` and `T11`.

`saga.Agent` gained `RegisterPoolerTenant`, `TerminatePoolerTenant`, `RemovePoolerTenant`
and `SetPoolerLogin`.

The specification built from the store (`Runner.SpecFor`) now carries:
- IO limits always (`store.DefaultIO` when the configuration has none), the image, its
  version and the outbound option from the configuration;
- pool size, client count, allow list (stored order), API settings, audiences, rate and
  `stopped` from the project's settings. A settings document that cannot be read, or a
  list entry that is no masked IPv4 network, is an error naming the project — never an
  empty list, which would be sent as the open one;
- the manager's password when its secret exists;
- `PoolerAllowance`: `max_connections` less 50; while the project is `restarting`, the
  lesser of its newest restart's two configurations.
`Runner.ProxySpec(ctx, ref)` is the placement and that allowance alone, with no secret
opened: the caller that lists every project for the proxy's table uses it.

Admission of a restart:
- At the admin API: `max_connections` must hold the pool size's need, 50 + 2 x (2P + 3) —
  76 at the default pool size 5 — or the answer is `409 conflict` with both figures; a
  share that grows must fit the node's ceiling or the answer is `409 node_full`. This check
  reads the shares recorded so far and reserves nothing.
- In the restart itself: `store.ReserveConns(ctx, ref, conns)` checks and records in one
  transaction. A share above the recorded one is admitted under the node's placement
  lock, with every other project's recorded share and the proxy's fixed 128 against
  `node.conn_alloc`; `store.ErrNodeFull` carries the figures and nothing is written. A
  share that does not grow is recorded whatever the ceiling. Of two restarts accepted for
  the last room, the second ends `failed` with code `node_full` and its project as it was.
- `SetConns` writes without a check: only for a share that has been reserved or shrinks.

The connection string:
- `GET /v1/projects/{ref}/connection?role=owner|developer|read_only[&mode=session|
  transaction]`, on the admin socket; `supapace project connection REF --role ROLE
  [--mode MODE]`. Answer: `host`, `port` (5432 session, 6543 transaction), `database`,
  `user` (`<login>.<ref>`), `password`, `uri` (no password, `sslmode=verify-full`) and
  `ca_cert` (the node CA's path when it signed the pooler's certificate, else null).
- `owner` and `developer` are the login `postgres`; `read_only` is the read-only login.
- Refusals, in this order, each before anything is recorded: a query key other than
  `role` and `mode`, a repeated key or a value outside the lists (400); an unknown project
  (404); then `409 conflict` for a node without a pooler label, a project without the
  manager's secret ("restart it once"), `read_only` on a node without a studio domain, a
  project without that login's secret.
- Every issuance is recorded (`store.RecordIssuance`, asked by `operator`) before the
  answer.

Node file: on a node with a pooler label `proxy_max_conns` is 200 to 2,190 (zero: the
default). 2,190 is the most the proxy's memory rule allows at its 464 MiB limit; a change
of that limit or of the proxy's buffer sizes moves this bound too. The image references
are checked in the sorted order of their keys.

Known limits:
- Every cluster gets the default IO limits at its next ensure. No container is made
  again for it; where the limit cannot be written the ensure fails, and after a daemon
  start that project's REST route stays draining until it can.
- Between a restore's start of the cluster and its last step the tenant is registered as
  before the restore: pooled logins reach the restored cluster before the manager's
  helper has been set back.
- A restart that takes over a failed one gives the proxy's table the lesser allowance of
  its own two configurations from its submit on, whatever the cluster still runs with.
- The route issues a string for a project in any state that still has its secrets.
- A restart that reserved its share and then ended at its first write keeps the larger
  share recorded until the project's next restart.
- `project show` does not name the pooler's host and ports yet.

Joined with the settings operation, stop and start (2026-12-01)
- The settings operation's pooler step calls RegisterPoolerTenant, which compares with
  DesiredPoolerTenant and makes no call when the row is equal. A change of pool size, client
  count or the stop updates the tenant, and that update cuts the project's open pooled
  sessions (a running statement ends on its own); a change of rate, audiences or API
  settings does not run the step.
- A stop removes the tenant: pooled logins are refused on both ports while stopped. The start
  registers it again with the stored manager password. A restart or restore of a stopped
  project removes instead of registering.
- saga.PoolerAllowance is the one function for a project's allowance in the proxy's pooler
  class; the daemon's live list calls it, so a restart's lowered figure is not written back.
- Delete order: D1, D1p (the tenant's removal), Ds (the services' undo), then the rest.
- Suite: TestReach40, 43, 46, 50, 53, 57, 58 on a pooler node (the lab job's tenant run);
  TestReach50's pool_size and stop_start parts skip on a node without a pooler label.
- Owed: the pooler's login helper does not yet exclude a shared service's database login.

### 2026-12-01 — Studio: one project per origin, what is hidden, the recorded session

What the dashboard's patches of topics `shell` and `hiding` provide, and the rules they leave.

The page's project. A dashboard page is served on `<ref>.<studio domain>`; the client knows no
studio domain. `lib/project-host.ts` reads the page's host and nothing else:
- `hostRef()` the first label; `projectHome()` `/project/<ref>` (`/project/_` without a host);
- `signInHome()` `https://sign-in.<host minus its first label>/` (the home icon's target);
- `loginPath(pathAndQuery)` and `LOGOUT_PATH` (`/-/auth/logout`), both on the page's origin.
The client still builds API paths from the address. A path that names another project is
refused by the server's request guard (404), page and API alike: the client is never trusted
with the project.

Signed out. Every answer of the client's fetch (`fetchHandler`, `fetchGet`, `fetchPost`) passes
`showSignedOutOn`: status 401 with the top-level member `code: "login_required"` shows a
blocking "You are signed out" state (`SIGNED_OUT_ID`), whose one link is the gateway's
sign-in on this origin, returning to the page. Nothing navigates by itself: an open tab must
not sign a member back in after a log-out. The state marks everything else of the page
`inert` and takes it out of rendering: nothing the page showed can be read, copied, searched,
printed or reached by the keyboard. It stays in the tab's memory until the tab navigates.
Rules:
- a new fetch helper goes through `fetchHandler`;
- code that reloads the page for a part that failed to load calls `reloadUnlessSignedOut`,
  which asks the server first and shows the state instead when the session has ended;
  `useChunkLoadReload` and the boundary's handler both do;
- a page shown for an address that is no page, or for a page that failed, is `PlatformPage`:
  its two links, the page's project and Log out, are plain anchors.

Entry points. `matchRedirect` (root `beforeLoad`), when self-hosted: every address that is not
under `/project`, is not `/account` or `/account/me`, and is not in the server's own
namespaces (`/api`, `/-`) leads to the page's project, whatever upstream page it names.
Segments are compared decoded once and without regard to case, a trailing slash ignored, as
the router matches. `/project/_[/rest]` goes on to `/project/<ref>/rest`. An address that is
no page shows "Page not found" with a link to the project and Log out. A new top-level page
must be added to `isOwnPage` or it is never shown.

Profile, role and log-out. `/api/platform/profile` names the member asking (its name at the
issuer, else its subject) and its `role` on the project (owner, developer, read_only), both
from the request's assertion; the id is 1 for every member. `lib/member-role.ts`
(`useMemberRole`, `useIsReadOnlyMember`, `useCanRevealKeys`) lets a page leave out what the
role may not do. It is presentation only, and may lag a changed role: the gateway and the
database refuse whatever the page shows. The account menu shows the name as text and Log
out, a plain link: the gateway ends the session.

Hidden pages. `lib/guarded-pages.ts` `GUARDED_PREFIXES` lists the prefixes under
`/project/<ref>` this dashboard does not serve; the project layout shows "Not available on
this platform yet" in place of the page, which is never mounted. Rules:
- to hide a page add its prefix there and to the list written out in its test;
- a project route must have no `loader` and no `beforeLoad` that fetches: it would run before
  the guard;
- `isOfferedLink(href)` is false for a guarded page: the link component renders such a link
  as its text, and the command menu registers no command whose route is one;
- the routes a hidden page calls are not in the build or are refused by the request guard —
  the notice is presentation, the guard is the refusal.
Feature switches (`studio/features-off.txt`, checked against upstream's list by the build; and
the build's define of `NEXT_PUBLIC_DISABLED_FEATURES`) only remove entries from menus, and only
once the page's first fetch has answered. They refuse nothing.

Not offered here: the assistant (never registered; its shortcuts off), branch creation, the
support form and its commands, the documentation search and the docs assistant of the
command menu (what a member types would leave for another origin). The connect sheet offers
one tab: the project's API URL and its anon key. Settings the operator manages are shown
read-only with one note; their saves are not served.

Keys. No list of keys with their values is ever fetched (`revealedApiKeysQueryOptions` has no
query function when self-hosted). One key is revealed by a click of its own, offered to an
owner. Who may is decided by the gateway and the daemon, never by the page.

Statement answers. A status a route handler sets that is not a whole number from 200 to 599 is
answered 500. An answer of postgres-meta that is no database error is passed on with its
status and at most 300 characters of its message when it carries no code or the result
bound's; with any other code (a connection the database client could not make: the message
names the address) the text is "the database service refused the statement".

The recorded session. `studio/session.tsv` lists every request each kept or guarded page makes
on its load, as owner, developer and read_only: role, page, method, path, query, trigger,
outcome (`served`, `guarded`, `removed`). A ref is written `{ref}`, a query value as its
length (the value itself only for `reveal`), another origin as `origin:<digest>`.
`TestDashSession_Record -dash.session-out FILE` regenerates it and fails when a key, a
password, a session cookie or a ref of the node is in a field — as written, percent-escaped
or cut to 16 bytes — or when a page asks another origin. `TestDashSession_Replay` fails on a
request the file does not list for its page (guarded pages included), on one that is not
served, on another origin, on `reveal=true`, and on a guarded page without the notice.
`TestDashSession_SecondTabAfterLogOut` holds that a second tab shows the signed-out state
after a log-out and asks neither the sign-in nor the issuer. `make reach-dash` copies the
file beside the test binary.

Unit tests. `studio/build.sh test` runs the test files the series adds or changes and
upstream's tests beside every source file a patch modifies. A patch that changes what such a
test asserts changes the test too. A patch exported with one line of context is checked by
comparing the tree its series gives with the private branch's.

Known limits.
- The recording sees a page's load only: not a click, a hover or an idle page.
- The gateway's content policy on a dashboard host restricts frames, bases, forms and objects;
  it names no script, connection or image source.
- The router's error page is upstream's.
- Text typed since a snippet's last save is lost when the session ends.

### 2026-12-01 — Edge Functions: rotation, the idle stop on a node, the runtime's logs

Supersedes, in the entry "Edge Functions: deploy, the gateway's class, environment, wake and
idle stop": the sentence "KNOWN GAP: the service-key rotation does not do so yet, so after a
rotation a running function keeps the old service token (refused by the gateway) until its
next deploy or environment change", and the two known limits "No runtime in `project logs`"
and "The idle stop after 700 s and the wake through the daemon are proven by unit tests and
on a bare node, not yet on a full node". In the entry "Service-key rotation: immediate, with
a key-set reload; membership changes" it supersedes the known limit "A function runtime's own
key check follows the round that renders its environment; a function given the service token
as a variable keeps the old token after a rotation" (see the last limit below for what stays).

Rotation reaches the functions
- A rotation's steps are now: commit, the gateway's route entry until the gateway serves it,
  the REST key set, then the function files. The fourth runs only after the first three; a
  failed gateway or key-set step answers "not in force" and says nothing of the functions.
- `(*saga.Runner).RefreshFunctionKeys(ctx, files, ref)`: when the rendered env.json does not
  carry the stored tokens and verification keys, the environment's generation is raised and
  the files rendered, under the project's lock (the deploy's conditions). Nothing is started:
  a sleeping runtime's wake starts it on these files. Outcomes `done`, `unchanged`,
  `skipped: not enabled`, `owed` (lock held or an operation open: nil error; anything else:
  `owed` with the error). The keys are looked at again under the lock.
- `(*agent.Agent).FunctionKeysCurrent(spec)`: compares only the two tokens and the key set of
  `<render>/fn/env.json` with what the spec would render; a file that cannot be read is "not
  current". The file is the project uid's, in a root directory no tenant container mounts
  writable; the comparison decides "render again" and nothing else — never trust it for more.
- The answer's `rotation.functions` carries the outcome; a step still running at the
  rotation's bound is `owed`. The CLI says what owed means.
- The keys' converger runs the same step every round for every live project with functions:
  one specification read, the node key file and one small file per project, no container
  call. Nothing is remembered in memory: what is owed is read from the files, so a daemon
  stopped between the key set and the render is caught up by its next round.
- While `owed` (as a rule milliseconds; a busy project: the next round) the functions hold the
  old key: the gateway and the REST service refuse it, a `verify_jwt` function never sees it,
  but a function that checks its callers against its own `SUPABASE_SERVICE_ROLE_KEY` still
  accepts it. After `done` no new request runs with the old key (new pool keys).

The idle period on a development node
- Node file `fn_idle_stop_s` (0 to 86400) reaches the route file's `fn_idle_stop_s` only while
  the `dev-mode` marker is a regular file beside node.json; every write of the route file
  sets it again, 0 without the marker. The gateway uses the route file's value when it is not
  0, else its own 400 s + 5 min. The route file has one writer. On a real node the setting
  does nothing; it exists for the tests.

The runtime's logs
- `supapace project logs REF [--container functions]`: the runtime is found among the
  containers labelled with the ref, by the role label, read by id under the name "functions";
  its container name is never shown or taken from a caller. Same slots and bounds as the other
  log reads. Without a runtime there is a note only when it was asked for by name.

Functions steps and the shared services' stubs (internal/saga/service.go)
- A functions enable or disable calls the shared services' round like any service step. A
  stub of a shared service another project's enable has just admitted answers "not built"
  there: `fnNodeErr` passes an error ALL of whose parts, however joined or wrapped, are that
  (`onlyNotBuilt`), and returns any other error without the stub's mark, so the step fails as
  an ordinary one and can be retried. A functions step must never end as `not_built`: that
  ends the operation for good and gives its admission back. Both go when the last stub does.

Gateway command
- `withEdge(lim, tlsLn, plainLn, addr, port)` opens the functions network's listener behind
  the public listeners' limiter and wraps both public listeners to refuse `addr`; `main` only
  calls it. Keep the wiring there: it is what the tests reach.

Proven on a full node (`TestReach82_FunctionsIdleWakeRotation`, a development node with a
short idle period): the idle stop and the wake through the daemon, thirty stops and wakes
with the round on its timer, one start for six first requests, a socket while REST sleeps,
deploy and environment change on a sleeping project, delete and redeploy under load, stop
and start with an asleep runtime, the gateway's 8443 and 8080 closed from a runtime, the key
file, the files' owner, a rotation reaching the functions.

Known limits (still)
- Not shown on a node, held by unit tests: preflights against a small request rate, an
  enable while the round runs, a runtime out of memory three times in a row (the alert).
- Owed before a release: the gateway's memory at its socket cap over TLS, measured.
- A route write that fails right after a render (an environment change, a delete, a
  rotation) leaves the files one generation ahead of the route until the next route write;
  a runtime that restarts in between refuses the gateway's header (403) until then.
- A function that copied the service token into a variable of its own keeps the copy.
- The round and the keys' converger each read every project's whole specification a round.
- The suite's containment tests expect the gateway on ingress, platform and the functions
  network; the functions address is svccfg.Static(conf).GatewayEdge, the one the start gate
  and the node check use. A bundle that changes a platform container's networks, addresses
  or limits runs the whole `make reach` on a node before it merges.

### 2026-12-01 — Studio: the signed-out state hides the page; one error page; small fixes

- Patches 0051 and 0052; 0044 regenerated. The "Signed out" passage of the Studio entry above
  is rewritten in place and is the rule now.
- `/sql/new` opens a new empty query; a failed statement shows no row count; a click anywhere
  on the index form's column field opens its list.
- The router's error page and the boundary's fallback are one page: "Something went wrong",
  the page's project, Log out. Self-hosted it no longer shows the error's text.
- `TestDashSession_SecondTabAfterLogOut` holds that a row a second tab showed is not in the
  page's text after the log-out and that a focus starts no sign-in. It drops its table: the
  recorded session lists the routes the table editor asks, one more with one more table.
- Open: a part of the page failing to load after the session ended is held by the hook's unit
  test only; the layout at 800 px wide is not tuned.

### 2026-12-01 — The shared Realtime on the node

One `sp-realtime` serves every project of a node that has Realtime on
(`supapace service enable <ref> realtime [--service-role]`). Files: `internal/agent/realtime.go`,
`internal/rtadmin/`, `internal/bootstrap/realtime.go`, `deploy/realtime/` (the overlay and the
recorded hashes); the key-set sync is in `internal/agent/keyset.go`.

Exported
- `agent.(*Agent).EnableRealtime(ctx, Spec) error`, `DisableRealtime(ctx, Spec) error`: one
  project's enable and disable; both idempotent, each step its own session or call.
- `agent.ErrRealtimeRefused`: the project as it stands cannot have Realtime (match with
  `errors.Is`; a retry gives the same answer; nothing outside the project was touched): no wire
  proxy on the node, the cluster's extension file does not reserve `supapace_realtime`, a major
  other than 17, a `realtime` schema that is neither empty nor at the pinned count (97), a dump
  the cluster refuses. The service operation ends `conflict` and is not retried; its admission
  stays until `service disable`.
- `agent.RealtimeSpec.AnonToken` (`json:"-"`): the project's anon key; required by the enable.
- `agent.(*Agent).SyncKeySet` also brings a project's key set in Realtime to the store's.
- `bootstrap.RealtimeMigrations`, `EnableRealtime`, `DisableRealtime`, `RealtimePartitions`,
  `RealtimeSessions`; `Baseline.WithRealtimeServiceRole()` (the cluster's drift check for a
  project with the opt-in).
- `rtadmin.New(dial, apiSecret)`, `Client.Health/Get/Put/PutKeys/Delete`, `Tenant`,
  `Registered`, `Status(err)`, `ErrRefused` (a 4xx), `ErrUnavailable` (dial, deadline, 5xx,
  malformed answer).
- `realtime.RuntimeExs`, `RuntimeExsPath`, `ImageRuntimeExsSHA256`, `TenantDumpPath`,
  `TenantDumpSHA256`, `ImageDigest`.

The container (`realtimeContainer`, made by the shared containers' frame)
- Pinned image, uid 65523, read-only root, no capability, 2 GiB, 512 pids, platform network only.
- The HTTP listener binds Realtime's platform address through the overlay (upstream's
  runtime configuration plus four lines, mounted read-only); every Erlang listener is on
  loopback. No port mapper runs: the distribution listens on 127.0.0.1:4370 (`ERL_AFLAGS`).
  `bin/realtime rpc` needs the same flags plus `-dist_listen false`.
- `ERL_ZFLAGS=+hmax 8000000`: a 64 MiB heap cap a process, the process killed past it. It must be
  `ERL_ZFLAGS`; the image's own arguments override `ERL_AFLAGS`.
- `CLUSTER_STRATEGIES=NONE` (mandatory): no discovery of other nodes.
- `RUN_JANITOR=true`, `JANITOR_CHUNK_SIZE=1`, `JANITOR_MAX_CHILDREN=4096`: about every four
  hours Realtime drops, as the project's own login in the project's database, the partitions of
  `realtime.messages` older than 72 hours and makes the coming ones, for each project connected
  since its last pass — one project a task, so one project's failure is its own.
- `DB_ENC_KEY` is never set (the frame refuses it): registry values are under the authenticated
  cipher only. In clear in the registry: ref, public key set, limits. Encrypted: the database
  address, port, name, user and password.
- Secrets are derived per node and enter by the root-only env file. The cookie guards the
  loopback distribution listener and nothing else.
- At an image bump `TestOverlay_IsTheImagesFilePlusFourLines` fails until the overlay, both
  hashes, both paths and `ImageDigest` are re-derived.

The registry is a database of the platform database, owned by Realtime's own registry role. The
daemon reads it as that role over the platform database's socket (one access line and one map
line for it), at most 64 KiB of one row — never with more rights than the role has.

Enable, in order (each refusal before any change)
1. settings present (login password, anon key, socket cap), a wire proxy on the node;
2. the cluster's rendered extension file reserves `supapace_realtime` — no session before this;
3. major 17; with no `realtime.schema_migrations` rows the tenant schema's dump is read from the
   image (refused unless its hash is the recorded one) and run as one query — it commits or
   rolls back whole; the count must then be 97;
4. the cluster's side (`bootstrap.EnableRealtime`, constants only): the dump's lines for the
   admin role; the login `supapace_realtime` (replication, no inherit, connection limit 15) with
   its three grants; row-level security forced on `realtime.messages` with two policies by which
   Realtime's own login reads and writes messages only for itself; `service_role` granted to the
   admin role with the opt-in and revoked without; then everything is read back;
5. the tenant row: key set only (no shared secret), `max_concurrent_users` = the socket cap,
   100 channels a socket, 3,000 KiB a message, the wire proxy's address and this project's port
   of the proxy's Realtime class. A new row is judged by reading it back (a 401 from the
   creation is expected); any other failure deletes it. A present row is written again only when
   its key set or limits differ: writing a key set disconnects the project's sockets;
6. unless the cluster already shows a partition of `realtime.messages` and a session of
   Realtime's login: one public socket with the anon key from inside the container's namespace,
   joined again every 5 s, until both are there (at most 60 s).

Disable: the tenant row is deleted while `sp-realtime` runs, judged by reading it back (Realtime
answers an error for a row it did delete when the project's database does not answer); then, on
a cluster that is in phase B, runs and takes the platform's session, the login may no longer log
in, its sessions are ended and the opt-in is revoked. The schema, its rows and the forced
row-level security stay. A delete runs it before the cluster stops, a purge after.

Keys: `SyncKeySet` (the rotation's last step and every round of the keys converger) compares
the store's key set with the tenant row's and, when they differ, writes the key set alone and
reads it back; Realtime then closes the project's sockets, so a rotated key stops being accepted
inside a socket too. The registry is asked only after the store's set changed or an enable ran.

Round and checks
- Each service round asks `/healthcheck` from inside the container's namespace. A container that
  answered once and then misses three rounds in a row is unpaused and restarted; a stopped one,
  or any on a node whose containment failed, is never started here.
- Project check row `svc-realtime`: the tenant row is there when on, absent when off.
- Cluster drift: `AssertSvc` judges Realtime's objects against the settings (on: every attribute,
  membership, grant and policy as made; off: a login that can log in, a left opt-in). The
  cluster's own drift check expects what the schema leaves, watches the login as a platform role,
  and reports the opt-in's membership unless the caller states it.

The management client (`rtadmin`)
- One connection a call, dialled by the caller; HS256 token whose only claim is `exp`, 60 s.
- An answer is hostile input: at most 64 KiB of it is read, headers included; bounds 5 s (health),
  15 s (read), 60 s (write), 30 s (delete) and the caller's deadline; nothing is followed or
  decompressed. No error carries any part of an answer, the token, the secret or a password.
- A ref that is not 20 lower-case letters and digits never reaches a path. `PutKeys` writes the
  key set alone and only into a row that exists.

Known limits (also in `docs/operations.md`)
- The row's database address, port and password are written at creation only: a change of any
  needs a disable and an enable.
- A disable while `sp-realtime` is not running leaves the tenant row; one while the cluster is
  not running or takes no session leaves the login as it is. Neither is reachable; the checks
  name both.
- While `sp-realtime` is not running no key set is written; the first round after it runs does.
- Per project inside the shared VM: sockets, channels a socket, message size and the heap cap a
  process hold; rates are the gateway's. Memory and CPU as a whole are the container's alone.
- Projects at a major other than 17 are refused.
- Node tests: `make node-proof PKG=internal/agent RUN=TestNode_Realtime`; reach tests 76 to 80.

Rotation, as merged (master's rotation also writes the function files)
- Order: the store, the gateway's route keys (waited for), `SyncKeySet` (the REST key set, then
  Realtime's), the function files.
- The rotation's answer has no member for Realtime: a failed write of Realtime's key set shows
  as `"rest": "failed: … Realtime's key set …"`, the command answers `not_in_force`, and the
  function files are owed to the next round.
- Reach test 79: a rotation and an owner's removal end the sockets opened with the old key, the
  old token is refused in a join, and a frozen `sp-realtime` gives `not_in_force` that a later
  round makes up. Reach test 80: the registry is read once a project after a daemon start, then
  not again.
- `TestReach71` waits for the service round to remove the shared containers no project uses
  before its stand-ins start, and leaves the platform database alone on a node with a pooler.

### 2026-12-01 — Gateway: a sign-in after a log-out authenticates again; pages for refusals

internal/gateway (dashauth.go, dashlogout.go, dashpages.go, dash.go, dashproxy.go), internal/jwtx,
cmd/supapace, cmd/sp-dashstub, test/harness/browsers.

The marker:
- Cookie __Host-sp-reauth: host-only, Path=/, Secure, HttpOnly, SameSite=None, 30 days. Its
  value is the time of the log-out, in whole seconds. SameSite=None because the session
  endpoint reads it on the relay's post, which is cross-site on a listed studio domain.
- Set by: a log-out on the host it starts on when a session was ended there, every hop of the
  chain, and the signed-out page (whoever asks). Not set by a log-out that ended nothing, a
  refused log-out address, a login or the picker.
- A login on a marked host adds max_age to the request to the issuer: the seconds since the
  log-out plus one, at most 30 days. Never prompt. The marker holds whole seconds, so the
  seconds read from it can fall short of the time that passed by up to one; the one more
  keeps an authentication made just after the log-out inside max_age, so that one
  authentication after a log-out serves every host the log-out ended.
- The session endpoint reads the marker itself, whatever the login asked. On a marked host a
  token signs in only when auth_time is present, not more than 60 s before the log-out and
  not more than 60 s ahead of the clock. Otherwise: 401, a page with "Try again", cause
  token_auth_time, the marker kept. A sign-in that passes clears the marker.
- The value is not signed. A value that is not a number, or a time ahead of the clock, counts
  as a log-out now - at the login (max_age=1) and again at the session endpoint, where the
  authentication must then be under 60 s old. No other origin can write the cookie; script of
  the host can while none exists.
- An authentication made before the log-out passes only inside the 60 s of leeway. An issuer
  that honours max_age lets through without asking only one made in the last second or two
  before the log-out.
- It is not a defence against whoever holds the browser, who can delete it. What ends the
  issuer's own session is the issuer's end-session address on the signed-out page.
- Another site can have the SIGN-IN host marked (a navigation to the signed-out page), and a
  member with a fresh log-out address a host both are members of. The cost is one more
  authentication.
- Issuer requirement: the issuer honours max_age and returns auth_time in the ID token when
  max_age is asked. One that does not signs no one in on a host after a log-out there until
  the marker expires or the browser's cookies of that host are removed. No setting relaxes
  it. "supapace dashboard issuer set" says so before its request, and so does the help.

jwtx:
- IDClaims.AuthTime: auth_time, 0 when absent. VerifyID checks its form only. An auth_time
  that is not a whole JSON number is ErrMalformed - on every host, marked or not.

Causes: thirteen now. token_auth_time is the last count of the minute's sign-in line; the
twelve before it keep their order.

Refusal pages:
- Dashboard.refuse(w, r, status, code, local): a browser's navigation (Sec-Fetch-Mode
  navigate, or a GET that accepts text/html) gets a page - fixed words by code (refusedText),
  a link to the sign-in host's projects and one to Log out; anything else gets the error body
  it always got, byte for byte. Status and headers are the refusal's; the page carries the
  policy of the gateway's pages. Nothing of the request is on the page.
- local: Log out is this host's own (/-/auth/logout) for a host of the table and the sign-in
  host, else the sign-in host's.
- Callers: the class switch (no table, an unknown host, a path refused before the rules, the
  studio domain's 404), the slots, the rules, the forwarder's 502 and 504, and the sign-in
  handler's own refusals (signIn.refuse).
- Not through it: the forwarder's 405, 413 and its 503 when it cannot sign for Studio, and
  421 - the error body in a browser too.
- The sign-in handler's pages a signed-in member can meet - a log-out address that is not
  valid, another method on the two posts - offer Log out (signIn.refusalOut). Its pages of a
  sign-in that failed do not.
- A new refusal code needs its words in refusedText, or it reads "This address is not one the
  dashboard serves."

The picker shows the name of the session, isolated against bidirectional characters, each
project with its ref and the member's role from the table (read_only reads read-only), and
for a member of no project what to do. The signed-out page claims nothing about projects:
anyone can link a browser to it. It says that the sign-in page's session ended, and offers
"Sign in again".

The issuer stand-in (cmd/sp-dashstub): it keeps one session, begun at the subject file's
modification time; a new time begins a new one. A request with prompt=login, or with a
max_age its session is older than (measured to the nanosecond), authenticates: the page
waits for its button and auth_time is now. Otherwise the page submits itself and auth_time
is the session's. The cookie hold=1 makes a page wait and is never an authentication. The
node suite's SetSubject sets the file's time an hour back: a session older than any log-out
of a test.

The browser harness (run.mjs): the cookies step returns the cookies not expired at the read
and counts the rest in "expired". Firefox and WebKit can list a cookie that a Max-Age=0
answer cleared until they purge it.

Tests: TestReauth_* (dashpages_more_test.go, dashreauth_test.go), TestRefusalPage_NavigationsOnly,
TestRefusalPages_LogOut, TestPicker_WhoAndRoles, TestVerifyID_AuthTime,
TestIssuerStub_NewAuthentication, TestBrowsers_ExpiredCookiesLeftOut; on a node, in
TestDash14_SignIn_Browser: client/after_a_log_out (tokens made by the test: no engine and no
stand-in can hide a missing check), refused_page, signed_out_page, and the second tab in
log_out_three_projects.

Known limits:
- A token whose auth_time is up to 60 s before a log-out passes.
- In the engines the stand-in honours max_age, so they cannot show an issuer that does not;
  client/after_a_log_out does.
- In a scenario, a sign-in within about two seconds after a second log-out may or may not be
  asked to authenticate: keep one sign-in per log-out, or let more than two seconds pass.
- The sign-in model (cmd/sp-dashstub/flow.go) has no marker.
- An unknown host answers 404 and a project's host 302 or 403: that a ref exists is visible.

### 2026-12-01 — Database credentials: password reset, re-key at a member's removal, pooler bans

What an operator can do
- `supapace project reset-password REF --login postgres|supabase_read_only_user`: the platform
  makes and stores a new password (none is typed or printed); `project connection` issues it.
  Answer 202 `{ref, login, operation_id}` or `{ref, login, queued:true}`.
- `supapace project pooler-unban REF`: clears every ban the pooler holds for the project. 204.
- `member remove` and a lowered role (`member set-role`) change the password of the login the
  former role used (owner, developer: postgres; read_only: the read-only login) unless
  `--keep-db-password`. The answer's `db_password` is `{operation_id}`, `{queued:true}` or
  `{kept:true}`; the log line "admin API: member changed" carries
  `db_password=submitted|queued|kept|unchanged`.
- No password is changed at a member change on a node without a pooler label (no connection
  string is issued there), for a raised or unchanged role, or by a daemon without the
  credentials capability.

The operation `rekey-login` (internal/saga/rekey.go; parameters `{"login"}`)
- L1 a new password stored under `<secret name>.next`, sealed under the secret's own name
  (L3 moves the row as it is; nothing reads a `.next` row but L1, L2 and restart's R6).
- L2 the role's SCRAM verifier set (computed in the daemon: 4096 iterations, the role's salt of
  the project; the clear password is in no statement, log, error or result), then every session
  of the role terminated; for the read-only login its large objects removed. The result gains
  the counts and `rekeyed_at`.
- L3 `store.PromoteNextSecret`: secret replaced, login out of `rekey_pending`, and for the
  read-only login the clean-up owed again — one transaction.
- L4 the project's pooler tenant terminated (every role's pooled sessions reconnect).
- L5 the second termination, `saga.RekeySettle` (615 s: the server's largest authentication
  timeout, 600 s, and a margin) after L5's first entry: a login already in its authentication
  exchange at L2 completes with the old password and is ended only here. Its first entry
  writes `settle_generation` (the project's desired generation), then `settle_after`; entered
  before that time it waits again. When the applied generation is above `settle_generation` a
  restart stopped the cluster after L2 and stands in (`second_termination: "restart"`);
  otherwise the same call is made again with the stored password (`"done"`). For the
  read-only login `store.OweReadOnlyCleanupOnce` follows in both cases.
- While it waits the row is a settling re-key (`store.Operation.Settling`: pending, step L4,
  `settle_after` in the parameters): restart, delete and settings operations are accepted
  beside it and run first; it is picked only when it is the project's one open operation; wake
  and adoption pass over it; a delete that ends done ends it `superseded`. A restore, a service
  change and another re-key are not accepted beside it (409 naming it; a re-key is queued).
- A stopped or sleeping project is re-keyed like any other: its cluster runs; nothing is woken.
- `(*Runner).SetRekeySettle(d)` shortens the wait on a development node only (a regular file
  `dev-mode` beside the node file; node file member `rekey_settle_s`); call it before Run.

When the old password stops working
- New direct logins: from L2's statement. Through both pooler ports: from L4 at the latest
  (seconds). No session begun with it outlives L5. `op show` prints the waiting line.
- If the operation fails before L2 took effect the old password stays valid; after it, the
  cluster has the new one and `project connection` still issues the old until `op retry`.
- These are statements about what the platform sent. Nothing is read back from the cluster,
  and no answer of a cluster could prove it: whoever held the project's postgres password may
  have left a role, a job or a setting of their own behind. The re-key ends the platform's
  login for that member; it does not undo what an owner or developer did in the database.

Known limits
- A re-key asked for while another operation of the project is open (a second removal within
  the 615 s of the first is one) is only recorded (`project.rekey_pending`): the old password
  STAYS VALID until it runs. A pass of the reconciler submits it once the project has no open
  operation (at most a minute after); the command's answer still names `project
  reset-password`, which does the same by hand. The page `rekey-pending` names a login queued
  over 15 min, one whose newest re-key failed, and an overdue open one.
- `--keep-db-password`: the member's database password stays valid, and a read_only member
  keeps the means to schedule jobs.
- `project keys` shows the operator the postgres password on every node, unrecorded; after a
  re-key it shows the new one.
- `POST /v1/projects/{ref}/password` is refused while the node's containment is not verified
  (as every mutation); a member's removal still submits its re-key then.
- A re-key that failed between L2 and L3, followed by a restore before its retry: the restore
  sets the stored (old) password again; the retried re-key's L5 sets the new one.

Admin API (internal/adminapi/connection.go)
- `credentialOps{PoolerUnban(ctx, ref) error}`: asserted before a connection string is
  issued, a password reset or a ban cleared; without it 409 "database credentials are not
  available in this daemon; nothing was changed", before anything is recorded.
- `pooler-unban`: 409 "the project has no pooler tenant" for a project that is stopped or not
  active (no call); 409 for the pooler's refusal (`pooler.ErrRefused`) and for a ban list over
  the read bound (`pooler.ErrTooLarge`), matched with errors.Is; never a 5xx for those.
  The pooler bans a source address for a project after repeated failed logins, for 120 s;
  clients behind one address share its ban. The command clears; it does not prevent.

The pooler's lookup helper (internal/bootstrap/sql.go)
- Returns nothing for a login named `supapace_*` except `supapace_pooler`. Every login the
  platform makes for itself must be named so or be in the helper's list
  (TestPoolerHelper_PlatformLoginsAreNamedByTheRule fails otherwise).
- A project's own role named `supapace_*` cannot log in through the pooler.
- A project placed before this change keeps the old helper until its next restart; the check
  `service-logins` reports it until then. Restart each pooled project once.

The read-only clean-up (internal/bootstrap/rojobs.go)
- A pass deletes the scheduled-job rows whose user is the read-only login or one of the five
  predefined roles it belongs to — whoever scheduled them — at most 100,000 rows a pass
  (a default, not measured). A run cut at its deadline after a committed pass deleted the
  full 100,000 returns `bootstrap.ErrCleanupProgress`; the daemon requeues it (`store.
  RequeueReadOnlyCleanup`) behind the records already due, with no failure counted. A cut
  run that deleted fewer is a failure and backs off as before, up to an hour.
- `store.OweReadOnlyCleanupOnce(ctx, ref)`: one run that starts after the call and no delayed
  run after it; an existing record keeps what it has, its due raised to now.

Suite
- `TestReach55_HostileCluster` (a scratch project's cluster with a hostile helper and a
  costly manager verifier), `TestPool_ResetPasswordCutsTheOldOneOnBothPorts` (waits the full
  615 s), `TestPool_UnbanClearsABan`: pooler node only; CI runs them in the pooler tenant run
  with `-test.timeout 90m`. Open: a check that a line written into the pooler's log through
  a hostile project's error text never reaches another project's `project logs`; it waits
  until the daemon serves a project's logs.
- A suite that removes a member on a node with both a dashboard and a pooler changes that
  project's postgres password: fixtures must read it again or pass `--keep-db-password`.

### 2026-12-01 — Gateway: one connection may carry all of a browser's studio hosts

internal/gateway (dash.go, dashpages.go). A browser reuses one HTTP/2 connection for every
host a certificate covers when they resolve to one address. The studio certificate names the
studio domain and one label under it, so a request for one studio host can arrive on the
connection made for another. Firefox showed the gateway's 421 for it instead of trying
again; a log-out through three projects failed that way.

The rule:
- Dashboard.inZone(r): a request to a host of the studio domain is taken when the
  connection's TLS server name, in any letter case, is the studio domain or exactly one
  label under it - a project's host, the sign-in host, or a label nothing answers to: the
  label itself is not read. A request on a connection without a server name is judged by its
  Host, as it always was (such a client was handed the first certificate, the projects').
- Any other server name is 421 misdirected: a name that only ends like the studio domain, an
  empty label, two labels down, a port or a trailing dot in the name, an address, a name of
  the projects' API domain. A browser's navigation gets the refusal page, with the sign-in
  host's Log out; anything else the error body.
- The projects' API domain keeps its rule: the server name is the Host (sniAgrees), on the
  main listener and on the edge listeners. A project's API host on a studio connection is
  421, and a studio host is never served on an edge listener (404).
- The certificate choice (Gateway.Certificate) reads the server name the same way and hands
  the studio pair to every name under the studio domain, at any depth; a name two labels
  down gets that certificate, which does not cover it, and 421.

What a request is judged by, after the check - the Host alone:
- the host's class (the studio domain, the sign-in host, a project's host), the ref, the
  unknown-host answer, the rule counts and the sign-in counts, the access line;
- the session: a session names its host, and the gateway compares it with the request's
  (Dashboard.session, s.Ref != ref). A's session cookie sent to B is no session of B,
  whatever the connection; the cookie is host-only, so a browser does not send it either;
- membership, the role, the dashboard slots of a ref, the log-out hops, Clear-Site-Data
  (a browser applies it to the answer's origin).
Nothing after the check reads the server name. What stays per connection:
- the peer address: the per-source connection cap, X-Forwarded-For;
- the HTTP/2 stream cap and windows and the server's timeouts: one connection now carries
  the requests of all of a browser's projects, so they share its cap of 8 streams at a time
  (maxH2Streams) where each host had its own connection, and its own 8, before. Eight slow
  requests of one project hold back that browser's other projects and its Log out until
  one ends.
The dashboard class takes no upgrade (400), and the relay is the projects' API's: neither
is reached by a studio host. A later limit, TLS setting or log field for a studio host must
key on the Host, never on the server name.

Tests: TestDashZone_OneConnectionManyHosts (B on A's connection: A's session is none of B's,
B's session is served as B; the picker and the studio domain; 421 as a page and as the
error body; a project's API host on A's connection), TestDashZone_ServerNameForms (the forms
in and outside the zone; no server name; the page's Log out), TestDashHostClasses and
TestDashHostClasses_PerRequestOnOneConnection (HTTP/1.1 and HTTP/2 on one real connection),
TestResolve_SNIMismatch421 (the projects' API domain, unchanged).

Known limits:
- A server name is lower-cased as text, not as a domain name: a few characters outside
  ASCII lower-case into letters. Being in the zone grants nothing, so it is left so.
- The 421 that remains is a refusal a browser may show without trying again.

### 2026-12-01 — The recorded session: optional rows; what the replay counts

`studio/session.tsv` has a fourth outcome, `optional`: a request a page makes only for some
contents of the project. Six rows carry it, the Data API settings read
(`GET /api/platform/projects/{ref}/config/postgrest`) on the project's home and on the table
editor, for each of the three roles. The home asks it once a table has no row-level security;
the table editor's menu asks it once the schema it shows holds a table. A fresh project asks
neither, a project other tests have filled asks both. The answer holds no secret (the anon
role's name, the exposed schemas, the search path, the row limit) and was already served to
every role on three other pages.

What the outcome means.
- To the replay an optional row is a served row: allowed on its page, and it must be served
  when asked. The replay requires no row of any outcome; it refuses what no row lists.
- To a new recording it is a row to keep: `TestDashSession_Record` carries the committed
  file's optional rows it did not see, as it carries the removed ones. An optional row the
  new recording did see is written with the outcome it saw.
- It is written by hand. Add one only for a read (GET) of the project's own routes, on a page
  that is kept, that depends on what the project holds. A unit test refuses anything else, an
  unknown outcome, and a request of a page that has two outcomes.

What the replay counts.
- A request is counted on the page that started it: the browser harness logs a request when
  it starts. A page's window runs from its navigation to its `requests` step, five seconds
  after its load.
- Counted: every request to the page's origin but the build's own `/assets/` files, and every
  request to another origin. Not counted: `blob:` and `data:` URLs, which name an object the
  page holds (the SQL editor's worker is one).
- Refused, whatever the page: another origin, an answer that is not a served route's (404,
  405, a server error, none), `reveal=true`. Refused for its page: a request no row lists
  for that role and page — by method, path with the ref written `{ref}`, and the names of
  the query's parameters (not their values).
- The replay loads pages in the file's order, the recording in the order of its page list.

Helpers and their tests. The file's rows, what is counted, the listing and the carry are in
`test/reach/dash_session_help_test.go`, with no build tag; `go test -run TestDashSessionHelp
./test/reach` needs no node and also reads the committed file.

Known limits.
- A page is watched for five seconds. What it starts later is not seen, except in the
  milliseconds before the next navigation, where it is held to the next page's list.
- A project whose contents differ from the recording's may make a kept page ask a served
  route the file does not list for it. The replay then fails on that request; if the request
  depends on the project's contents, the fix is an optional row.

### 2026-12-01 — Suite: the pooler listeners' control flushes the member's neighbour entry

- `TestReach52_PoolerListeners/from_ingress` failed about every second run in the limits job:
  the control after the dropped probes got EHOSTUNREACH. The bridge chain's policy drops ARP
  between ingress members too, so the probes leave the member's neighbour entry for the pooler
  unresolved; a connection queued on it after its last request fails whatever the inserted rule
  accepts. The control now flushes that entry first (`flushNeighbour`) and logs the state found.
- No rule changed. A client never meets this: it reaches the pooler routed through the node,
  never bridged from another ingress member.
- A control that opens a bridge after probes the policy dropped needs the same flush.

### 2026-12-01 — The reconciler: a pass a minute, the reaper, drift, the quota signal, alerts out

internal/reconcile compares the node with the store. It never removes, stops or restarts anything.

Provided:
- Convergers {Add, Names, Converge, ConvergeLast}: the steps of every round that start and stop
  nothing. First place (before the containment check): the dashboard push, the service keys. Last
  place (after the check and the projects): the read-only clean-up. Each runs under
  ConvergerDeadline (30 s); one still running from an earlier round is not started again. Keep every
  converger's own budget under 30 s.
- New(st, ag, pr, cfg, paths) *Loop; Run (a Pass every 60 s); Pass(ctx) Report{At, Projects,
  Skipped, Findings}. Agent, Store and Projects are the interfaces it needs; *agent.Agent and
  *store.Store satisfy them (compile-time checked in the tests).
- Codes: the alert codes a pass raises and clears; every one is on the alert table.
- agent.PoolerTenantRow.Equal: the one comparison of registry rows (the agent and the pass).

A pass:
- Nothing while containment has failed; the flag is read again under each project's lock.
- Bound 300 s; projects four at a time, 30 s each; the ref lock only tried; a project with a
  pending, running, waiting_job or aborting operation, or not yet adopted, is skipped and keeps its
  rows. The re-keys, the pooler's memory and the raising of findings have their own 30 s after the
  projects, so a pass at its bound still raises what it found.
- Reaper: containers with the ref label (role job is never an orphan), proj-* networks, entries of
  projects/, repo/, platform/projects/ (cp explained), route entries, pooler slices of the wire
  proxy, pooler tenants. Explained by any project of this node not purged. One row per kind on
  subject node, figure found; names only in the log, sanitised, at most ten of 64 bytes.
- Per active project: rendered digests both ways by key (a call error is a finding; the override
  file rendered without its last line, client_connection_check_interval, is accepted as an earlier
  start's file); failing host-check rows; IO limits re-applied, io-limits-failed (page) when that
  fails; the tenant row against DesiredPoolerTenant and the route entry against RouteFor (keys
  excluded). On a difference both are read again under the lock and put back only if they still
  differ: the tenant by RegisterPoolerTenant (a stopped project's row is removed), the route by
  the runner's RewriteRoute (never from draining or asleep; a stopped entry stays stopped). The
  proxy's pooler allowance by AttachProxy. project-unreadable when the specification cannot be
  read or the lock's connection died.
- Quota signal: at 90 % of the disk quota (host accounting) SetReadOnly(on), then the record; below
  80 % SetReadOnly(off), then the record cleared; between, nothing. A failed set or terminate is
  retried next pass (at most one terminate a minute). Advisory: open sessions keep their value and
  a session may turn it off; the hard limit is the quota. Platform sessions connect read-write.
- Re-keys (after the projects, in their own 30 s): every queued re-key is submitted through the
  store's submit — queued again while the project has an open operation, a settling re-key among
  them — making at most 16 operations a pass (a login queued again costs none, so busy projects
  never hold back the others), not within 15 min of that login's last failed operation; a node
  without a pooler label submits none. The pass submits only while the node is contained. One
  queued login gives at most one operation: the submit queues again while one is open.
  rekey-pending (page) on the project, with a figure queued_<login>, failed_<login> or
  overdue_<login>: queued over 15 min, newest re-key failed, or an open one whose second
  termination is over 15 min past; cleared when none is left; a list that cannot be read keeps
  the rows and submits nothing. Store reads and operation rows only: no cluster is reached.
- Pooler memory: a rise in max or oom_kill is pooler-memory; a lower reading is a new container's
  baseline.

Daemon:
- The sender of alert rows runs beside the round (every 15 s) with the pass; node check row alerts
  lists open rows (at most 32 named) and where they go (scheme://host[:port], or none declared).
  live-list-failed (warn) when the proxy's or the services' live list cannot be read.
- Convergers: the dashboard push and the service keys first, the read-only clean-up last. The
  service keys continue from the project after the last one finished; a project cut by the
  deadline is taken first next round, unless the round began with it: then the list moves on.
- A wake, REST's or a function runtime's, and the sleepers wait up to 3 s (100 ms steps) for a
  project lock that is held, inside the gateway's 10 s hold; then busy. Each waiting wake holds one
  of the four wake places meanwhile.
- A restore removes the read-only setting in its re-key session and clears the record; the next
  pass decides from the quota.

Known limits: sleep is not kept across a daemon restart (boot drains every route); orphan tenant,
route and slice are proven by unit tests and in the exit run; the services and function runtimes
have no rows in the builders' test; a restore that fails after its re-key session leaves the
record set without the setting, until usage goes below 80 % and back.

In the credentials entry, the limit "Nothing submits it by itself yet" becomes: "A pass of the
reconciler submits it once the project has no open operation (at most a minute after); until
then the old password STAYS VALID."

Open after the merge: a wake takes one of the node's four wake places before its 3 s wait for a
held project lock; answering busy at once while the project has an open operation would free it.

### 2026-12-01 — Dashboard suite: network, wire proxy contract, wire caps

The network and wire tests of the dashboard suite (tags reach and dash; `make reach-dash` on a
node started with DASH=1): dash_net_test.go, dash_proxy_test.go, dash_caps_test.go, the list
of served routes with its unit test, and three modes of the fake Postgres backend. No product
code.

Tests
- TestDash01_PgMeta: postgres-meta reaches no database without the connection header; neither
  instance is on a project network; Studio answers 503 project_unavailable to a connection
  string that names anything but the proxy (the daemon's socket is held and a stand-in serves
  the string; control: the same stand-in with the daemon's own string reaches the cluster).
- TestDash07_PlatformBridge: from Studio, both postgres-meta instances and the proxy a
  PostgREST's data port times out (control: connected with rule B8 deleted); no resolver of
  the node answers them. The public resolver's leg runs with SUPAPACE_PUBLIC_RESOLVER set.
- TestDash10_DirectAccess: only the listed peer reaches Studio, postgres-meta and the proxy;
  a cluster reaches no port of the proxy and nothing through it; a member that is no peer is
  closed by the proxy itself (control: the build with the tag nopeer relays it); the port of
  a slice without a project is refused by the kernel; the forwarding settings read inside the
  namespaces; with the gateway bypassed every served handler answers 401 to five wrong
  assertions; the socket's refusals by code (bad_assertion, not_a_member, not_here, peer) and
  the service key only in an owner's reveal.
- TestDash21_ProxyContract: the class meta on a proxy of the test's own (auth, routing,
  constant memory, fault, allowance, pool of refusals, cancel, iterations, rate, both-ways
  copy, parameter-status cap, the authentication and wall clocks, reload), and routing on the
  node's own proxy. The node's proxy is never reconfigured. The rate clause serves the class
  with a burst of 10 at 5 a second, so that thirty logins in a row outrun it on any runner.
- TestDash11_WireCaps, over HTTP/1.1 and HTTP/2, each clause with the status and the message
  the client sees:
  - request bodies over the bound, sent behind Expect: 100-continue: 413 body_too_large;
  - a result over postgres-meta's size: 400 naming the size; an answer over Studio's byte
    bound: 400 result_too_large; a statement over the query timeout at a 100 ms round trip:
    408;
  - type generation of 3,000 tables: an answer within the wrapper's deadline, 200 within its
    byte bound or 400 result_too_large, postgres-meta inside its memory and not restarted;
  - fourteen shapes of a hostile cluster. What the proxy refuses (a password asked in clear
    or as MD5, an authentication-ok without an exchange, an iteration count out of range, a
    huge message, a flood before authentication, a huge row, a row description of 32,767
    columns) arrives as postgres-meta's 400 "Connection terminated unexpectedly". A server
    that never authenticates is ended by postgres-meta's connection timeout (504), a
    statement never answered by its query timeout (408 "Query read timeout"), endless rows by
    its result size (400 "Query result size (...") — each fires before the proxy's own clock
    or window, which TestDash21 shows on the scratch proxy. A refused password is passed on
    with FATAL and 28P01. Another announced server version changes nothing;
  - in every shape: no control characters but line feeds, no password in another form than
    SCRAM at the cluster, the proxy inside its memory, another project on the same instance
    served, and the fake backend reached;
  - no cluster at the address: Studio's 400 "the database service refused the statement",
    naming no address, no sooner than a second before the proxy's dial bound and inside
    postgres-meta's connection timeout;
  - the daemon's socket silent: the kept answer of the class rw is served, and a read-only
    member whose class has nothing kept gets 503 after the socket call's bound.
- TestDash12_ProjectLimits: a project holding its slots is answered 429 busy after the slot
  wait while another is served and audited; a disconnect frees its slot; slow readers and
  readers that do not read hold at most a project's slots and lose them at the transfer bound.
- TestDashServedAPI_MatchesTheRoutesFile (unit job, no tag): the list of served routes the
  suite probes is the served API rows of studio/routes.tsv and the served function.

sp-probe fakepg gains three modes: rowdesc-wide (a row description of 32,767 text columns),
version (announces "99.0 (fake)", answers one row "fake-version"), auth-failed (FATAL 28P01
after the startup; needs neither password nor salt). The probe is a test program: no image
and no product binary holds it.

Helpers for other dashboard tests
- dashPxStart(t, k, bin, slices...): a proxy on scratch networks, k = 0..2 for proxies that
  live at once; serve(allowances) writes its table and waits until it is applied; fake(i,
  mode) puts a fake backend at slice i; pg(peer, i) logs in through it.
- dashFake, dashListenIn: a fake backend or a listener of the test in a namespace.
- dashHeldSocket(t, table, mode): the daemon's dashboard socket put aside and a stand-in in
  its place until the returned function runs. One hold at a time.
- dashSlow(t, c, session, h2): a client of the gateway with a 16 KiB receive buffer and the
  smallest HTTP/2 windows, so that a reader that does not read holds the gateway's stream;
  it waits ten seconds for 100 Continue before it sends a body it announced with Expect.
- dashIn, dashTCP, dashDialIn, dashPgConnect, dashUntil, dashStudioDo, dashSocketCall. The
  browser tests own the name dashWait.
- socket(t, uid) connects through Studio's root: the host's path lets only root in.
- dashQuiet(s): an answer for a failure text, without tokens and connection-string logins.
- dashServedAPI (dashroutes_test.go, no tag): the served routes, each with a method.

Rules
- A refusal is asserted beside a control on the same path, and a "closed" or "not 200" beside
  proof that the far end was reached (the fake's log holds a connection).
- Scratch slice bridges are named spp99<k><i>, so the node's rules for project bridges apply
  to them; the scratch platform bridge spq<k> gets one accept rule of the test (comment
  reach-spq<k>), deleted by handle in clean-up. No bridge of the product is named spq. Whatever
  lists project bridges sees the scratch ones while the test runs. Scratch addresses:
  10.215.208.0 to 10.215.252.255.
- A free slice of the node comes from lowestFreeSlice, never from a count of the test's own.
- dashHeldSocket waits 3 s: Studio may keep a connection to the daemon's socket, which the
  daemon closes after 2 s idle. Nothing else may call Studio in that window.
- A failure text never carries a connection string or a key: dashQuiet, or redact.
- Clients of the gateway close their connections (DisableKeepAlives), as dash() does.
- A body over the bound is sent behind Expect: 100-continue by a client that waits: the
  gateway answers 413 from the stated length and closes, and a client still writing would
  read the reset in place of the answer.
- The kept answer of a silent socket is one file per project and role class (rw, ro), not per
  member, and its class is sealed into it: a test that needs "nothing kept" for a class
  removes that class's file first, as the silent-socket clause does for ro. Another test's
  member of the class may have left one.
- dashServedAPI is a copy of the routes file's served rows; the unit test fails when they
  differ.

Not shown by these tests, and where each is held
- The bounds an honest chain never lets fire first (Studio's hand-over, the gateway's wait for
  Studio's header, the wrapper's deadline), the second-slot rule, the round-robin of an
  instance, the parser slot and the snippet bounds: the unit tests of the gateway and of
  Studio's wrapper and stores.
- The proxy's dial bound as the thing that ends a connection to an absent cluster: an address
  nobody holds also fails by itself after about three seconds, and the client reads the same
  answer. `go test ./internal/pgcap` (TestDial_Deadline) holds the bound.
- That the gateway asks for no body it will refuse, and cuts a client that sends one over the
  bound without stating its length: `go test ./internal/gateway`
  (TestServer_BodyLimitExpectContinue, TestDashProxy_BodyCapReachedWhileForwarding).
- The proxy's node-wide ceiling: `go test ./internal/pgcap` (the class's terms never pass it).
- A flood past the gateway's per-address cap, the three classes of later shapes: not tested
  yet.

Known limits
- The messages compared are the database client's own, as postgres-meta passes them on: a
  new postgres-meta that words them otherwise fails these clauses, and they are then read
  again from its answers.
- A run that is killed leaves scratch objects and the test's rule for the suite's reset, and a
  held socket for the hook that puts it back at the next start.

### 2026-12-02 — Worker image: the OpenSSL pin; a converger that outlives serve in a test

- `deploy/worker/Dockerfile`: Alpine 3.24 replaced OpenSSL 3.5.9 with 3.5.10, so `openssl-dev`,
  `libssl3` and `libcrypto3` are pinned to 3.5.10 (the build refused to select packages, and every
  job that runs `make images` failed with it). A version pin moves when the release moves it: read
  the apk error, bump the three together.
- `reconcile.Convergers.Idle()` reports that no converger runs. A converger may outlive the round
  that started it (its bound, or the round's context ending), so a test that rewires a daemon
  value after `serve` returned waits for it first:
  `TestRotate_StoppedBetweenSwapAndKeySet_ConvergesAtStart` did not, and the race detector saw it.
- Verify: `go test -race -count=40 -run TestRotate_StoppedBetweenSwapAndKeySet ./cmd/supapaced`;
  `make images`.

### 2026-12-02 — Restart's members: image, the outbound option and its names, IO limits

`supapace project restart REF [--image NAME@sha256:DIGEST] [--outbound on|off] [--io K=V]...`;
internal/adminapi/restartmembers.go, cmd/supapaced/restartops.go, cmd/supapace/restartmembers.go.
Each member is stored with the restart that applies it, so later restarts keep it.

The call
- `adminapi.RestartAgent` (ImageVersion, EnsureImageFilesFor, EgressSubnet): asserted on Ops at
  use; without it an image and turning the option on are `conflict`, nothing changed.
- Each member costs a restart: pooled and database sessions are cut; the pooler tenant is not
  registered again; services' routes and function runtimes are untouched; a stopped project
  stays stopped and takes the members at its start.

Image
- Form `^[a-z0-9][a-z0-9._/:-]{0,254}@sha256:<64 hex>$` (else 400), then ImageVersion: the
  lock's row, or the version label on a dev-mode node only; present in the node's Docker; the
  same major as the stored image_version (or the locked one); an embedded baseline; its files
  extracted. Each refusal is a 409 that says which. The version is stored beside the image.
  Back to the node's image = `--image <it>`, stored as given.
- A failed bump (R3/R4) rolls forward to g+2 with the previous image and version, op `aborted`
  (not retryable); a second attempt repeats it. The refused image's files stay, inert.

Outbound: admission
- Admitted under one package mutex across CheckEgress and Submit/RetryOperation; capacity =
  the egress subnet's host addresses - 2 (gateway, probe); the refusal is the store's text
  + ", on <subnet>". Counted only when a restart turns the option on; a retry of a rollback
  pass is never counted.

Outbound: what the cluster reaches (internal/nft)
- `F12` its established flows out. `F8` new flows from an address of the outbound network
  (define `EGRESS_NET`): TCP only, to public IPv4 only (`NOT_PUBLIC4` holds the special-purpose
  blocks, the metadata address among them, and every network of the node). `F9` replies in,
  the ICMP errors of a flow with them. UDP, ICMP, every other protocol and IPv6 are dropped
  (`F2`). An address the node itself holds is never reached: the input chain drops every
  bridge. Members never reach each other (`B17`).
- `F18`, right after `F8`, only where the node file names outbound resolvers:
  `iifname "spe0" ip saddr $EGRESS_NET ct state new ip daddr $OUTBOUND_DNS udp dport 53 accept`.
  It is the one UDP a cluster may send. A lookup over TCP is `F8`'s.
- `L3` (limit table) has no protocol match: a cluster's lookups and its TCP flows share one
  count per member address, 4096 tracked flows. With `no_flow_limits` nothing bounds either.
- A default node renders no `F18` and no `OUTBOUND_DNS`: its file is byte for byte as before.

Outbound: names
- Node file `outbound_dns`: absent, or one to three distinct IPv4 addresses, none in
  `nodecfg.NotPublic4` or in a network of the node (`validateResolvers`, shared with
  `functions_dns`; an empty list is refused). No default. The renderer keeps only public IPv4
  resolvers again (`publicResolvers`, for both lists): with none left the define and the row
  are left out and the tables still load.
- A cluster with the option is created with `--dns` for each outbound resolver. The engine's
  resolver (the container's resolv.conf names it) then sends a lookup from inside the
  cluster's namespace, source its outbound address, to those addresses: that is what `F18`
  admits and `L3` counts.
- Without `outbound_dns` such a cluster is created with `--dns 127.0.0.1`, its own loopback,
  where nothing answers: it reaches addresses and resolves no names. NEVER create a container
  on a routed network without a resolver of its own: the engine then forwards its lookups to
  the node's own resolvers, from the node (always from Docker 28; before that when the node's
  resolver is a loopback address), outside the tables and the count, and they see every name
  the node's resolvers serve.
- A cluster WITHOUT the option gets no `--dns` and is as before: on its internal project
  network alone the engine forwards nothing outward, and the cluster has no route out.
- The option and the resolvers are in the cluster's configuration label: turning the option
  on or off, or changing `outbound_dns`, makes a new container at the next start.
- `node check` row `outbound-dns` never fails: it lists the resolvers, or says that an
  outbound cluster resolves no names.
- Known limits: the engine's resolver answers the names and reverse lookups of the other
  members of the outbound network, and cluster names carry the ref: projects with the option
  can see each other's refs (nothing passes between them). A cluster can send any UDP payload
  to port 53 of the outbound resolvers itself. Lookups are a way out, as on any system that
  resolves names.

IO
- API in bytes (1 MiB..4 GiB) and operations (100..100000); the CLI's bps in MiB. Keys not
  given keep the stored values (none stored: DefaultIO). `project check` row `io-limits`.

Function runtimes, changed with the same rules (see the functions bridge's entry)
- `F15` is TCP only. `F17` admits new UDP from a runtime's address to port 53 of the functions
  resolvers (define `FN_DNS`, from `functions_dns`); other UDP, ICMP and other protocols are
  dropped. `L5` counts a runtime's lookups and TCP flows together. `FN_DNS` holds public IPv4
  addresses only, checked at render as `OUTBOUND_DNS` is.

Tests
- Unit: `TestValidate_OutboundDNS`, `TestRuleset_OutboundResolvers`,
  `TestRuleset_OnlyPublicResolversAreRendered`, `TestCluster_OutboundResolvers`,
  `TestNodeCheck_OutboundDNSRow`; the golden text, `mainOrder` and `closedListOrder` stay those
  of a default node (no `F18`); `TestRender_EveryRuleHasUniqueComment` renders with a resolver.
- Node, internal/nft: the tests load `testNodeConfig()`, a default node plus one outbound
  resolver, so `F18` is in the loaded tables (`nodeOrder`). `TestEgress_OutboundLookupsOnly`:
  a lookup through the engine's resolver answers, and does not with `F18` deleted; port 53 of
  another public address and another port of the resolver are dropped. `TestEgress_PublicOnly`
  (a datagram and an echo request dropped where TCP arrives), the two flow-count tests (SYN
  fills). A default node's file is loaded on a kernel by the agent's node tests and the suite.
- Suite: `TestReach41_OutboundOptIn` (the lab serves no names: it reads the `outbound-dns`
  row), `TestReach49_ImageBump`. On a host install whose Docker cannot resolve a local build by
  name@<id> (a classic image store) Reach49's image rows skip; on a node that is a failure.
  Its restore row runs only on a layout-2 node.
- A cluster created with `--dns 127.0.0.1` resolves nothing while a container on the same
  network that names no resolver is answered through the node (Docker 29):
  TestReach41_OutboundOptIn/names_without_outbound_dns. It fails, never skips, when the node
  itself cannot resolve the name.
- Not shown by a test: that lookups are counted by `L3` (the rule cannot tell protocols apart;
  the fills use SYNs).

Not built: `image roll`.

### 2026-12-01 — Dashboard suite: the second-stage properties; one retry in the browser harness

test/reach/dash_ref_test.go, dash_secret_test.go (build tags reach, dash); dashhelp_test.go;
test/harness/browsers/run.mjs; test/browser/browser_test.go; Makefile. Tests only.

The tests, each one sweep over the route table (studio/routes.tsv, copied beside the suite's
binary by make reach-dash as routes.tsv; dashRoutes reads it and fails under 100 rows):
- TestDash02_RefConfusion: on A's origin, every route that takes a ref, with B's ref plain,
  in capitals and percent-encoded, is 404 with the gateway's own error body; A's own ref by
  GET is passed on (control); the path forms a parser could read another way are 400. With
  the gateway bypassed and A's assertion, Studio answers B's ref 404. Without an assertion
  every row of the table is 401 in Studio. B's ref in a query, in two request headers and in
  a statement of A's own request is one request each: answered about A.
- TestDash20_OptInRefused: every AI route and MCP, for each role and method, as written, with
  a letter percent-encoded and in capitals: 404 with the gateway's own body; by a dot segment
  400; bypassed with an owner's assertion 404. Control: a served route answers 200 on both
  paths.
- TestDash05_DeletedRoutes: every deleted route answers 404 for each of its methods and GET;
  no answer of the owner's sweep names jwt_secret; the signing-keys answer holds A's key id.
- TestDash09_OriginBinding: A's session on B's host is none (302 to sign-in, 401); a
  Service-Worker request is 404; a forged assertion does not reveal; and what a client sends
  in the headers the gateway sets or removes does not reach Studio - by the recorder below.
- TestDash16_NoSecretInResponses: per role, no answer of the sweep holds a secret; only an
  owner's reveal holds the service key; in Chromium no page of the recording reveals a key on
  its load, and one click on the key page is exactly one reveal; the description, environment
  and mounts of Studio and both postgres-meta containers hold no project secret (control: the
  header-encryption key is found in a postgres-meta mount).
- TestDash19_BuildGates: the image's build record lists every gate with at least one seed it
  refused, no unknown gate, and six named seeds. One seed, 40-compat.unshimmed.patch, reads
  "needs a build" (a patch seed is listed, not run); no other result but "refused" passes.

Helpers:
- dashRoute.path(ref): the route's path with ref in its ref positions and x1 in every other
  parameter; method(): its first method, GET for a page.
- dashStudio(t, client, method, host, path, ref, sub, role, purpose): a request straight to
  Studio from the gateway's network namespace with an assertion the test signs (none when
  role is empty). dashGatewayRefused(resp, code): the answer is the gateway's own error body.
- dashSweep(t, client, ref, pages): GET of every served API route and, when asked, every
  page; each answer's headers and body as one text. It fails when no answer is 200 and logs
  how many are: a sweep of refusals proves nothing.
- dashPathForms has one form more, "space_end": the path with an encoded space at its end.

The recorder (dashRecorded1), and where it may run:
- It listens on 127.0.0.1 and Studio's port inside the gateway's network namespace, writes
  the dashboard file with that address as the Studio address, makes the request, returns the
  headers the gateway forwarded and puts the file back - only while the file is still its
  own; a file the daemon wrote meanwhile stays. sp-studio is never replaced.
- For one to three seconds EVERY project's dashboard request on the node reaches the
  recorder and is answered {}. The suite runs its tests one after another, so that is safe
  where it stands. Never make a test that uses it parallel, and never run it on a node
  another run is using.
- A test binary that is killed inside that window leaves the file naming an address nothing
  listens on: the dashboard is down until the daemon writes the file again.

What the secret sweep searches for, as written and in no encoded form: A's database password
and service key, the header-encryption key, the cache key, B's ref, keys and database
password; any connection string that carries a password; the words x-supapace-assertion and
jwt_secret. A secret under 8 bytes fails the test: it cannot be searched for.

The browser harness: one retry.
- run.mjs: a goto, wait, reload or drive step that ends in net::ERR_NETWORK_CHANGED - the
  engine shares the node's network namespace, and an interface that appears or goes there
  ends a navigation in flight - is done once more from that step. The result counts such
  steps in "network_changed" (absent when none). A second such end, any other error and any
  other step fail as before.
- A repeated step sends its request twice. A scenario that counts requests fails then, and
  the suite's scene logs the count beside it.
- TestBrowsers_NetworkChangedRetriedOnce (build tag browser, a bare node, root): a bridge
  with a test address comes and goes while a slow page loads. It records what the engine
  did, fails on such an end left unretried, and its control shows another error is not
  retried.

Known limits:
- Bypassed, TestDash02 takes any 404: for a route with a parameter besides the ref, Studio's
  own "not found" is not told from its refusal of the ref.
- TestDash05 takes any 404 for a deleted route, its body unread. That a deleted route is not
  built is the image's gate 50-routes, whose seeds TestDash19 reads.
- The sweep does not know the read-only login's password, a project's other platform
  secrets, the node's assertion key or a token's value, and searches no encoded form.
- B's ref in a query, a header and a body is one request each, not a sweep.
- The retry has not been seen to run: on the node Chromium did not end the navigation.
- The reveal by click is counted after fixed pauses of 5 s and 3 s.

### 2026-12-02 — Lab kit: the cluster flag guard knows `--dns`

- `test/harness/experiments/pool-lab.sh` compares the kit's cluster flags with `clusterRunArgs`
  and refuses a flag the kit lacks. `--dns` is given only to a cluster on the outbound network
  (see the restart entry above), which the kit's clusters are not on: it is exempt like
  `--network` and `--ip`. Without the exemption the limit experiment ended with no verdict.
- A flag added to `clusterRunArgs` is either added to `CLUSTER_FLAGS` in `lib-pool.sh` or, when
  it belongs to one network phase only, to that exemption list — in the same change.

### 2026-12-02 — The quota's read-only default in the runbook; the runbook test no longer races a pass

- `docs/operations.md`, "A project at its disk quota": at 90 % of the quota new sessions are
  read-only by default (`ERROR:  cannot execute INSERT in a read-only transaction`); a default,
  not an enforcement — a developer deletes data in a read-write transaction (`begin read write;`
  or `set default_transaction_read_only = off;`); removed below 80 % by the next pass (about a
  minute, after space was freed or the quota raised); `node check`'s `alerts` row lists
  `disk-soft` meanwhile.
- `TestReach13_Quota/block_limit_and_runbook`: after the quota raise it waits, bounded by
  `passWait`, until a new session is no longer read-only, then inserts. Before, a pass that fell
  between the fill and the restart set the default and the insert right after the restart failed
  (reproduced on a node by waiting for `disk-soft` before the restart: the same error; with the
  wait the sub-test passes and the daemon logs the signal set at 99 % and removed at 49 %).
- Not changed: a restart that raises the quota does not remove the default at once — no hook
  from a finished operation to the reconciler exists; the documented behaviour is "within about
  a minute". `TestReach48_QuotaStops` stays the signal's own test.

### 2026-12-02 — Hostile clusters against the shared Realtime (`TestReach87`)

`test/reach/svc_hostile_test.go`, `TestReach87_HostileClusterBehindTheProxy`; in the services job
(`TestReach(7[0-9]|8[0-9])_`), about 19 minutes on a `DASH=1 SVC=1` node of 10 GiB (a smaller
node refuses the fifth project). Results: `docs/measurements.md`.

What it does
- Three projects with Realtime on have their cluster replaced by `sp-probe fakepg` at the
  cluster's own address, with the cluster's image, flags, mounts and labels; Realtime reaches a
  fake only through the wire proxy's realtime class. Each attacker opens a socket subscribed to
  Postgres Changes. Nine ways of misbehaving run 60 s each, the three attackers at once, while
  project B times broadcast round trips on its own socket.
- The drift hold is taken and refreshed (per attacker, per row): the daemon repairs nothing
  meanwhile. Every attacker's project, stand-in and file is removed by its own cleanup.

What a row requires
- The Realtime container unchanged (id, start time, restart count); every round trip of B echoed
  within 10 s; B's 95th percentile under the larger of 500 ms and five times its own at rest;
  Realtime's memory under 80 % of its limit and within 96 MiB an attacker of its size at rest.
- Controls, counting only connections that log in as Realtime (the project's PostgREST reaches
  the fake directly too): a fake was reached; after-login rows: a fake was asked after the login.
- The proxy's own log names the cut for the 1 GiB message and the 64 MiB row (message cap),
  the flood before login (a message before the login is complete) and the SCRAM iteration
  count; for the last, no fake receives a client-final message from Realtime.
- Outcome only (no check of the proxy's part): the endless result (no cut at the 12 MiB
  byte window was logged in three runs; the cause is not traced, and the window is shown by the
  proxy's own tests only), the parameter-status flood (under the
  class's caps of one response, so passed on), the both-ways copy, a server silent before login, a
  server silent after login.
- Recorded, not required: Realtime's log volume, writes of its registry database, attackers'
  sockets ended.

Proven, and owed
- Proven on a node without its kernel-module limits (`LIMITS=0`), 2026-12-02, with every check
  above: all nine rows — B loses no round trip, the container is unchanged, memory stays within
  20 MiB of its size at rest, the proxy's cuts logged (35 to 105 a row) where required.
  Observed besides: the registry is not written; the others pay in log volume only (at most
  260 KiB a minute). The five rows after login also ran on a node with its limits, with the
  same figures.
- Owed: the four rows before login (`huge`, `flood`, `stall`, `sasl-iter`) once more on a node
  with its limits.
- Not covered: Realtime's heap cap. No row sends a well-formed replication stream without end;
  that needs a further mode of the fake.
- `make measure-svc` (`test/measure/svc_mem.sh`: N projects with Realtime and Functions, one
  socket and one call a minute each, the containers' working sets sampled) is written and has
  not run; its figures in `docs/measurements.md` are open.

For whoever changes it
- A fake's log is new each row (the container is made again); `fakeSaw` reads it and keeps
  only connections whose startup names Realtime's login.
- A reason of the proxy is matched by a fragment (`hostileRow.cut`); change both together.
- The baseline is taken at the loop's pace (a reading and 200 ms after each round trip).

### 2026-12-02 — The reaper: the platform's own directories come from the functions that name them

- On a dashboard node the reaper reported `dash` as `orphan-directory` every pass: the
  dashboard's data volume (`dashcfg.Paths.DataDir()`, made by `EnsureDashboard` in the projects'
  filesystem, under its own quota) sits among the project directories the inventory lists, and
  the reaper explained only `cp`, by name, in all three parents.
- `internal/reconcile`: `(*Loop).platformEntries` lists the platform's own entries as the paths
  the platform makes them at — `Paths.CPProjectDir()`, `Paths.RepoDir("cp")`,
  `dashcfg.Paths.DataDir()` — and a directory is the platform's only at that exact path (`dash`
  under `repo/` or `platform/projects/`, or `cp` among the rendered directories, is an orphan).
  The control plane's subject no longer explains a container that is not a job. A new entry the
  platform makes beside the projects' adds its path there.
- Checked for the other optional parts (code reading, and a dashboard node for the dashboard):
  containers — only those with the ref label are listed; Studio, both postgres-meta, the wire
  proxy, the platform database, the pooler and the shared services carry none, a function
  runtime carries its project's ref, a job is never an orphan; networks — only `proj-<ref>`,
  made per project; routes — the file's project entries only (the services' upstreams are
  file-level members); slices — only the pooler class, written from the live projects; tenants —
  registered for projects only; directories — at layout 2 the spool, repository and fetch trees
  are inside `projects/<ref>` and `repo/<ref>`.
- `TestReaper_ThePlatformsOwnDirectoriesAreNoOrphans`; `TestReach42_ConcurrencyAndReaper`
  passes on a dashboard node.

### 2026-12-02 — Lab kit: the pooler's cookie is letters and digits

- `test/harness/experiments/lib-pool.sh`, `lab_secrets`: the cookie was 32 random bytes in
  URL-safe base64, so one kit in 64 had a cookie beginning with `-`. The release's start script
  puts the cookie on the VM's command line; one that begins with `-` is taken for an option, the
  VM starts without a cookie and tries to write `/.erlang.cookie` on the read-only root
  (`Failed to create cookie file '/.erlang.cookie': erofs`), and the lab ends with "the pooler
  exited" and no verdict. Now `rand_alnum 43`, as the node's own cookie has always been
  (`internal/agent/pooler.go` refuses a cookie that does not begin with a letter or a digit).

### 2026-12-02 — Lifecycle with services on: restore, re-key, registry loss, delete

What changed
- Restore: a new step T9s, after the restored cluster's check (T9) and before the route (T11).
  The project's settings as they are now decide, not the restored point:
  - Realtime on: Realtime is enabled again, as on a first enable for a point before it.
  - Realtime off, for a project that once had it (its login's password is stored): Realtime is
    undone. A project that never had Realtime gets no Realtime call.
  - Functions on: Functions is enabled again.
  - Any failure ends the step before the route, so no member is written in front of a service
    that is not there. An enable that Realtime refuses ends the restore as `conflict`.
- Re-key: Realtime's login is one optional line in the platform's verifier list. It is sent
  only while the settings have Realtime on, and only where the login exists (none is created).
  A first boot leaves it out.
- Registry loss: the services round writes a tenant row again for each active project whose
  settings have Realtime on and whose row the key sync last found absent.
  - At most eight projects a round, each under its lock and only with no open operation; one
    project's failure is its own.
  - No read of its own: the registry is read by the key sync at a daemon start, after a write
    and after the platform database was made again.
  - A project with Realtime off is never registered.
- Platform database made again from empty: a running `sp-realtime` is restarted once after the
  registries are provisioned (Realtime makes its registry's tables only at its start). Every
  key set is then read again, and the missing rows are written over the following rounds.
- `op retry` of a service change is refused once a newer operation exists for the project, as
  for a restore. The operator submits the change again.
- Delete and purge ask nothing of the project's cluster for Realtime. `sp-realtime` is asked to
  remove the tenant row only for a project that once had Realtime on; while it runs and does
  not answer, that step fails and is retried. A project that never had Realtime is deleted
  whatever state `sp-realtime` is in.

Retry after a newer operation, the other kinds
- create: safe. Nothing else is accepted for a provisioning project, so no newer operation can
  exist.
- restart: safe. Its stored generation is checked at its steps, so a stale restart is refused
  there.
- delete: safe. A deleting project accepts only the retry of its delete, and every step only
  removes.
- purge: safe. It runs only on a deleted project, and every step only removes.
- settings: safe. It stores its document first and then converges to what is stored, so a
  retry converges to the newest document.
- rekey-login: safe by design. A restore in between sets the stored password; the retried
  re-key then sets the new one (already a documented limit).
- restore: already refused.

Suite
- TestReach83: a lost row is written again after a daemon start; then the platform database is
  made again with `sp-realtime` running, and both rows come back.
- TestReach84 and 85: restore with services, and a rotation with a restore open (layout 2).
- TestReach86: delete and purge of a project with Realtime and Functions on; a project that
  never had Realtime is deleted and purged while `sp-realtime` is paused.

Owed
- Owed once projects have backups by default:
  - Tests 84 and 85, which skip at layout 1. The services job runs 84 and 85 with
    SUPAPACE_BACKUP=1 and the stand-in.
  - A restore of a project whose Realtime was on and is now off (the undo in T9s).
  - A restore of a plain project while `sp-realtime` is paused.
  - A restore that Realtime refuses: it ends `conflict`, and a restore to another point brings
    the project back.
- Tests 83 to 86 and the whole suite on a node with its kernel-module limits (these runs were
  at `LIMITS=0`).

Known limits
- A registry row lost while the daemon runs is found at the next daemon start, or at the
  project's next key-set change. Meanwhile that project's Realtime sockets are refused and
  `project check` fails its `svc-realtime` row; nothing alerts.
- A restore of a project with Realtime on, or once on, needs `sp-realtime` answering to
  complete. Until then the project is not served, and `op retry` continues the restore.
- A delete of a project that once had Realtime waits for `sp-realtime` to answer. Removing the
  row later, so the delete can proceed with Realtime down, is open.
- After the platform database is made again, the pooler's registry is made again by its own
  path; it is not covered here.
- The reaper reports the dashboard's data directory as an orphan on a dashboard node
  (TestReach42, seen with master e32b7f2; not from this change).

### 2026-12-02 — Dashboard: the temporary token, the browser door, the platform address

The token
- Dashboard socket `POST /v1/token`: a service_role token of the assertion's project, 300 s whatever
  the page asks. Issued only under an assertion the gateway marked with the purpose `token` (a member's
  POST of `/api/platform/projects/<ref>/api-keys/temporary`, spelled exactly; its query is not read),
  to owner and developer, and only while Storage, Realtime or Edge Functions is on for the project
  (else 409 `no_service`). read_only: 403. Six a member and project at once, then one every 10 s
  (429); the count is in memory (a daemon restart resets it).
- The member's role and the signing key are read in one statement (`store.MemberSecret`): a removal
  and the rotation it brings are never seen half. Signed with the current service_role key: a
  rotation voids every token issued before it.
- One daemon log line a token issued (`dashboard token issued`: ref, iss, sub, role, exp), never the
  token; none for a refusal or a failed signing. Statements made with a token through the project's
  API are outside the dashboard's statement record (docs/operations.md).
- Studio's token route reads nothing of the request: the page's `authorization_exp` and `claims` are
  ignored. Three upstream callers exist (Storage explorer, Realtime inspector, auth apps), all on
  pages still guarded; no page asks for a token on its load.

What the member sees
- `resolve` answers `services` {storage, realtime, functions}. The overrides route switches off the
  features of each service that is off, and Storage's and Realtime's for read_only, and lists
  `services_off`. A page of a service that is off shows "<Service> is not enabled for this project"
  and the operator's command; the command names the page's project from its host (`hostRef()`),
  never the address, and writes `<project ref>` for anything that is not a ref.
- In this slice the three prefixes are still in the guard list: a page of a service that is on shows
  the guard's notice too ("Not available on this platform yet"). A switch shows after a reload.

The browser door (gateway/dashdoor.go)
- After the session rules: GET `/realtime/v1/websocket` with an upgrade, spelled exactly, on a
  project's dashboard host. Exactly one Origin equal to that host's dashboard origin (case, one
  trailing dot, port 443 ignored; the Host's port compared). Fetch metadata is checked only where
  sent — Mode `websocket`, Dest `websocket` or `empty`, Site `same-origin`, none twice — because
  Chromium sends none on a handshake and Firefox sends Dest `empty` (measured). In Chromium the
  origin compare is therefore the one barrier against a sibling dashboard origin: never loosen it.
- Then the host's project pipeline under its API host name; keys on Host alone. The door adds no
  credential; the relay sends Realtime nothing of the browser's but the query (the accepted key as the
  only apikey).
- An open door socket is judged again every 15 s by the session rules (a valid session of the same
  principal, the same role, issued after the principal's last log-out noted here) and ends at the
  session's expiry: close 1008. A log-out clears the browser's cookies only; the gateway notes each
  log-out of a principal (where it starts and at each hop, in memory) for this.
  The same comparison refuses the open: a log-out shuts the door for every session of that
  principal issued up to that second, on every browser; their pages keep working, and the door
  opens again after a new sign-in (the hop carries no cookie, so it cannot name one browser).
  Not covered: the note is one gateway process's memory, kept seven days, lost at a restart
  (every socket ends with the process). With more than one gateway process, or several nodes
  behind one studio domain, a door socket on a process that saw neither the log-out nor a hop
  stays open until the session's expiry, idle, or a membership change.
- For later slices: Studio's server gets a token under the token purpose only; a server-side
  route that needs one (the Storage pages) is added to the gateway's purpose as a closed list.
- The gateway logs a door socket's open and close (member, project, the close's reason — client,
  upstream, idle, route, session_ended — and duration); never a query, key or cookie.
- A door entry is added in three places together: `doorEntry`, rule 10's exception, and a class row
  with `upgrade`.

The platform address
- gateway `-platform`, `-studio` (passed by the agent): connections made to the gateway's platform
  address serve Studio's address only (403), project hosts only, the closed class list
  `platformClasses` (now `fn`), no upgrade; then the public pipeline unchanged — the key rule, the
  project's rate bucket, the caps. Nothing of the public rules is skipped. Studio's server calls
  nothing over it yet; its first caller (the functions tester) comes with the functions pages.
- Studio is one source to the gateway: its calls share one source's connection cap.

Gates and tests
- `studio/env.tsv` class `refused`: a name never read and never set; gate 60-env fails on a read.
- A route that returns regenerates `studio/prove/paths.json` (gate 45-paths).
- The replay counts the service-off notice as a guarded page's notice only on the three services' pages.

Corrections to the first report
- The class list's mutants: "every class served" on the platform address survived the first unit
  tests; it is killed by `TestPlatformAddress_ClassListIsClosed` (review patch). A door entry by
  prefix or any method survives the door's tests because the pipeline's class row is exact.
- "The door requires one Sec-Fetch-Dest: websocket" was a condition no real browser met; replaced as
  above, with the door opened by a real page in Chromium, Firefox and WebKit.

### 2026-12-02 — Browser harness: room for WebKit's seventeen tabs

- `TestBrowsers_FlowModel_ConcurrentAttempts/*/webkit/seventeen_attempts` failed in 2 of 6 CI runs,
  both variants at step 54 (the first click), `page.click: Target crashed`. Measured on a bare node:
  WebKit with seventeen tabs peaks near 3.6 GiB. The browser container's limit was 2 GiB, so the
  container sat at its limit for ~30 s and passed only because swap took the excess. Every other
  scenario stays at or below 1.8 GiB. The CI logs hold no memory or kernel lines, so the OOM kill
  on the runner is inferred, not seen.
- `test/browser`: the browser container's limit is 4 GiB. `make browser-test` wants a node started
  bare with `NODE_MEM=6`, as CI now starts it.
- CI step "make browser-test": on failure it prints nproc, free -m, the container's limits, the
  node's cgroup limits and events (`oom_kill` counts the browser containers too), and the kernel's
  OOM/segfault lines. The step's exit status is kept.
- No rerun of a crashed engine. If a crash comes back with `oom_kill 0` and no OOM line, that is
  the case for one.

### 2026-12-02 — Dashboard suite: room for WebKit's seventeen tabs

- `TestDash14_SignIn_Browser/webkit/seventeen_attempts` holds the same seventeen WebKit tabs as
  test/browser (peak near 3.6 GiB), but its browser container had a 2 GiB limit. Its CI times
  (23–47 s) are those of paging. The limit is now 4 GiB (`test/reach/dashnode_test.go`).
- CI starts the dashboard node with `NODE_MEM=8`, to leave room beside Studio, the control plane
  and the fixtures. The Makefile default stays 6: raising it would make the svc job 12.
  A local reach-dash run with the browser tests wants `NODE_MEM=8`.

### 2026-12-02 — Dashboard: what a member meets on the way out of a page

- A SQL editor address naming a query the store does not hold (a read_only member's, after a Run)
  opens a new query with "This query was not saved, or no longer exists. A new query is open."
- A Back or Forward that loads a page anew and leaves the router with no match is reloaded once,
  5 s on, unless the session has ended (`lib/back-forward.ts`, called from `getRouter`). Seen in
  WebKit only, for a Run's address: the page's start throws while reading the router's kept state
  ("undefined is not an object (evaluating 't.t=new Map(...)')"). Other Back loads were not tried
  on a node. The cause in the router is not fixed; the reload ends the empty page.
- A refusal 403 `not_a_member` of any client fetch shows the blocking state "You no longer have
  access to this project", with Sign in again, Your projects and Log out, as 401 `login_required`
  shows "You are signed out". Only the client's own fetch helper raises it: an answer a project
  controls (a function's, a stored object's) must not pass through that helper.
- The gateway's page for a navigation without a session from the session page (Back after a
  log-out, or a dropped cookie: the two look the same) names both causes and offers "Sign in again".
- read_only: the empty query list says the queries are not saved; the not-saved toast shows once a
  page load; the table editor's record count uses the count statement without a temporary
  function (a read-only transaction refuses one) and is asked only once the role is known. The
  secret key's empty field says only an owner can reveal it.
- The token route's 409 `no_service` says what must be enabled.
- Browser harness: op `errors` returns the pages' uncaught errors since the last call; suite test
  22 logs them for a Back and judges the Back in every engine where the harness can type.
- Proven on a full-mode node (limits on), DASH=1 SVC=1: TestDash22 (both tests, three engines),
  TestDash10/handlers_bypassed (every served route, the token route included), TestDash14, 23, 24,
  TestDashSession_SecondTabAfterLogOut, TestDashSession_Replay. No token in the gateway's or
  Studio's logs.
- Owed: `build.sh test` does not run upstream's mirrored route tests under `tests/routes/`; nine of
  them fail in four files on this tree (older than this change). A member removed while a page is
  open has no browser test.

### 2026-12-03 — Saga tests: stop the worker before a route write is judged

- `TestRouteWriters_NoneAfterAFailedServiceOperation` failed now and then under load ("control:
  written false, <nil>"; 9 of 200 race runs with a second package's tests as load). An operation's
  row says "done" before its worker releases the project's lock, and `RewriteRoute` takes that lock
  without waiting: a call right after "done", with the worker still running, is refused as busy.
- Tests that call `RewriteRoute` (or anything that takes the lock without waiting) after `waitState`
  stop the worker first. Fixed there and in `TestService_StoppedProject`. 200 race runs of both
  under the same load: no failure. The lock as the cause is read from the code's order, not caught.
- No product change: the operation's own steps write the route before "done", and a writer that
  finds the lock busy is skipped and tried again by the reconciler.

### 2026-12-03 — CI: the bare browser node gets 8 GiB

- One run of `make browser-test` on a runner failed on a single WebKit page load that timed out at
  45 s (`TestBrowsers_TrustTheNodeCA_SecureContext/unlisted/webkit`, step 38) with the bare node
  at its 6 GiB limit for the whole run (`memory.events max 2326`, no kill). The same step passed
  in the two runs before it. CI now starts that node with `NODE_MEM=8`; whether the limit was the
  cause is not proven. If the timeout comes back with room to spare, the test is the place to look.

### 2026-12-02 — layout 2 on request on a development node; the suite names each layout

adminapi, cmd/supapace, test/reach, test/measure, Makefile, .github/workflows/ci.yml.
- The layout default is still 1: a create without the member, and a restart, keep a project
  without backups. Layout 2 is for tests on a development node until backups are scheduled:
  nothing yet takes a second full backup or expires one, so a project at layout 2 keeps its
  first full backup and every WAL segment since in a repository as large as its disk quota;
  when that fills, pushes fail, the spool grows inside the disk quota and the database stops.
- On a development node a create and a restart take a layout member, 1 or 2
  (`supapace project create|restart --layout N`); elsewhere it is refused ("only on a
  development node"). On a restart, 2 raises a project without backups to them, for good — the
  only way a restart raises a layout; 1 for a project at layout 2 is a conflict (never lowered).
- The suite names the layout of every project it creates and of every restart: a restart names
  the project's own layout unless the test asks for another. Projects are at layout 1, except in
  a test that calls needBackups, whose fixtures and projects are at layout 2; needBackups skips
  unless SUPAPACE_BACKUP=1. One fixture pair is on the node at a time (reach-a/b at 1,
  reach-a2/b2 at 2), built again in place of the other, or after a build that failed. A kept
  fixture is reused by name. TestMain fails a run whose first-layout fixtures end at the second.
- With SUPAPACE_BACKUP=1, tests 6, 14 and 49 also take their layout-2 paths (the cluster's
  mounts; the create's steps and the queue; the restore after an image change), and test 32
  creates a project at layout 2 that must end with its first full backup.
- The suite counts a daemon whose binary was installed again (" (deleted)") as running.
- make reach and make reach-dash pass SUPAPACE_WIPE_NODE through: the wiped-node drill runs alone,
  last, in an invocation of its own.
- CI job reach-backup, two legs on nodes with the object-store stand-in: tests 6, 14, 20-26, 28,
  49; then 29-32 and the drill, which must print its PASS. Each leg names its tests and fails on
  a skip or on a test of its list that did not pass, and keeps its logs as an artefact on a
  failure. Every other job keeps layout-1 projects and skips the backup tests.
- test/measure/svc_mem.sh creates its projects at layout 1.
- A quota fill in the suite goes through wantFilled: it must end on the quota (the tool's own
  error text) and fails at once, with exit code and output, when it stopped for another reason.
- The backup legs print the runner's disk, free the tool sets no step uses before the images,
  and print the disk and the node's image sizes on a failure.
Measured (development node without the limit modules, workstation)
- A waited create: 57-105 s at layout 2, 11-14 s at layout 1. Layout 2 adds the stanza (~5 s),
  the first full backup (~25-30 s), the check (~5 s), the record's rebuild and the first copy
  (~6-8 s) and the control plane's segment off-site (~5 s); each job is a container start.
- The backup tests: 3 h 10 min in one run (29: 43 min, 30: 52 min, 14: 32 min).
Known limits
- The wiped-node drill needs a node with the limit modules: after the wipe, recover runs with
  the defaults, which load the limit table.
- A create of a new project lists its empty off-site prefix to rebuild its record (one job),
  and a replication queued while it is still being created is cancelled at pick (one row).
Owed
- The backup schedule (periodic full backups, expiry, checks, the spool drop), then the default
  layout 2 with its documents, help, a create without the member on a node and a whole suite at
  layout 2.
- The controls of the written-ahead backup tests (each fails with its mechanism removed): the
  restore's extension pin, the recovery start's removal at boot, the archive binary's partial
  rule, the restore's push loop, and the controls named by the archive, spool, worker,
  repository, replication and restore tests.

### 2026-12-03 — Backups: the schedule

walname, store (migration 6), bkjob, jobio, bklimit, nodecfg, backup (sched.go, record, lanes, jobspec,
scheduler), saga (restore T4r), adminapi, cmd/supapace, cmd/supapaced, alert, test/reach (test 33),
docs/operations.md, CI.
- What runs: a full a week and a differential (pgBackRest `--type=diff`) on each day between two fulls,
  both at the subject's slot (UTC hour from `backup.hour` or the ref's hash, minute from the hash); an
  expire once more fulls are kept than the node keeps; a check a day and a verify a week. A verify without
  a verdict is asked again a day later. The control plane takes fulls only (its recovery replays from a
  full; recover's label grammar stays full-only).
- Kept fulls: `retention_full` (node file, 1–99) when set; else ceil(retention ÷ 1 week) + 1, 2 at the
  default (on a development day the retention and the week both unscaled), raised to every full that
  stopped inside the retention window plus the newest before it, so that extra fulls (one after every
  restore, forced ones) never shorten the guaranteed window. The restore drill (test 31) found the need:
  three restores' fulls expired the create's full and a restore to an early point failed. The expire job
  gets `--repo1-retention-full=N`, N computed at its launch from the sets then; differentials go with
  their full.
- A restore never chooses a set expired on this node (`backup_set.expired_local_at`, now in ListSets): a
  target only an expired set serves goes off-site by default, and is refused with `--from local` or with
  no off-site store declared. A local restore is refused while an expire of the project runs; at T4r (the
  slot held, before the wipe) it reads its set again and fails final `set_expired` if an expire removed it
  meanwhile. An expire a daemon stop interrupted is the subject's first scheduled job after the start.
- Due times come from the store only (sets, the last success of each kind, jobs), never from memory: a slot
  missed while the daemon was down runs once after the start, after the subject's stagger (at most 30 min,
  by ref hash).
- Written-since rule: a backup or a check is taken only when the archive's newest pushed segment
  (`backup_state.newest_segment`) is more than one segment past the newest set's stop segment (log and
  segment numbers as one count, across timelines; the one segment after a set holds the server's own
  checkpoint after the backup's switch). A verify is taken only when the repository took something since
  the last verify. A project nothing writes to takes no set, no check and no verify, and is not counted
  late; the push that looks for archived segments once a minute is not part of this rule and goes on.
  Nothing is woken: a project asleep (REST stopped for idleness) or stopped keeps its cluster running and
  is backed up by the same rule.
- Worst case of that rule: writes that all land in the one segment after a set, then silence, bring no new
  set, no check and no weekly full, without bound in time. Nothing is lost: the segment is archived and a
  restore replays it.
- Test 33 (one-minute development day) proves the check gating: with nothing written after the full owed at
  a restart, three minutes pass with no backup and no check. Three minutes are shorter than
  `archive_timeout`, so it does not prove the one-segment threshold on a node, nor the verify gating; unit
  tests hold both.
- Scheduled jobs go through the backup lane, one a subject at a time, only for an active project with no
  open operation (checked at submit and again at the pick; a queued one is cancelled when an operation has
  opened). A forced full after a quarantine is recorded as owed before it is submitted: one cancelled at its
  pick by an open operation is asked again once the project is active with no open operation.
- An expire is chosen before a due backup (frees space first; also keeps a short development day from
  giving every pass to a backup).
- Operator view: `project backups` gains `schedule` (hour, minute; backup last/next/type; full, check and
  verify last/next; verify_ok; last_expire; fulls_kept; keep). Node check row `backup-schedule`
  (informational) names subjects whose backup, check or verify is overdue. Page `backup-deadman`: the
  newest set older than 26 h (the control plane: 7 d + 2 h) although written to since; checked hourly. A
  failed verify raises the existing page `repository-damaged`.
- Development only: the node file's `dev_schedule_day` (1m–24h, only with the development marker) scales
  the day and every interval; test 33 uses 1m.
- `bklimit.FullEvery` is now 168 h (was 24 h); OffsiteMinNewer and OffsiteHeldByLocal derive from it.
- Known limits: the count an expire keeps is the store's fulls, not the tool's (a full the tool finished
  and the daemon never recorded shifts it by one); each pass reads up to 200 operations, the settings and
  four last jobs a subject; an expire held for an unreplicated repository is queued again every 10 min; the
  one-minute development day also applies to the control plane and the layout-2 fixtures; the stagger
  holds after every start, not only after a missed slot. No outbound dead-man ping is sent: the dead-man
  is the internal page.

### 2026-12-03 — Realtime inspector over the gateway's door (dashboard slice b)

- Studio patch 0064: the Realtime inspector runs self-hosted for owners and developers as `service_role`,
  over the gateway's browser door on the dashboard's own origin. The token comes from the control plane's
  temporary-key route, lives in memory only, and is renewed below 60 s of its lifetime; a failed renewal
  stops the inspector with a notice.
- The inspector sends over its socket only: the client's HTTP delivery is replaced by a refusing fetch, so a
  broadcast before the join fails visibly and no token travels in an HTTP query.
- Every close the page did not make drops the kept token, so Start listening after a key rotation asks a new
  one. A 1008 close (session ended, member removed or role changed) and any other drop each stop the
  inspector with a notice; it never reconnects by itself.
- Gateway rule 3 on a dashboard host: nothing under `/realtime/` passes but the browser door (404
  `not_found`, before the session rules; the refused address is not logged).
- read_only members get the Realtime notice on the inspector and the Policies page; the token route refuses
  them. Owners and developers see the Policies page; Realtime Settings stays guarded.
- Tests: Studio units (realtime-door, temporary-key cache); gateway unit `TestDashRealtimeAddress_OnlyTheDoor`;
  reach `TestReach86` door rows; browser `TestDash25` in three engines (log-out in another tab, member
  removed, renewal past 300 s, per-source socket cap 32, early broadcast, key rotation, policies, read_only;
  no JWT in browser storage or in the gateway, Realtime and Studio logs).
- Owed for parity: the inspector's role picker (acting as another role or user).

### 2026-12-03 — The wiped-node drill takes B's fixture functions off-site before the wipe

- On a runner test 27 failed after B's restore from off-site: `whoami()` was not in B. Not a
  product fault: the fixture's functions are written after B's create (so after its full) and sat
  in a segment the cluster switches only at `archive_timeout` (300 s) or at a stop. The drill
  waited for A's, the create's and the control plane's segments to be off-site, never for B's. On
  a slow host the 300 s switch came first and a scheduled push and replication carried the
  segment; a fast runner reached B's stop inside the 300 s, the restore's own push archived the
  segment with the stand-in already paused, and the wipe followed two seconds later. The restore
  from off-site then correctly returned everything the store held.
- The drill now switches B's WAL and waits for its push and replication before the restore is
  parked, and after B's restore reads `pg_proc` for the function before it asks the gateway, so a
  miss names its place (the data, or PostgREST's schema cache).

### 2026-12-03 — Backups: the repository quota, the spool drop, restores, the clock, off-site restores

nodecfg, saga (restart R1, create, restore T3, the restore's submit and its gap rule), store, agent, jobio, bkjob (push), backup (sched, record,
scheduler, lanes, runner, fetchplan), alert, bklimit, adminapi, cmd/supapace, cmd/supapaced, test/reach
(tests 34, 35, TestMeasure_RepoSize, TestMeasure_JobStarts), docs/operations.md, docs/measurements.md, Makefile,
CI.
- `repo_quota_factor` (node file, 1–8, default 2): a project's repository quota is factor × disk_quota_mb
  (the replicator's fetch area twice that). A restart (R1) that would put the repository quota below the
  repository's use plus 256 MiB is refused (`quota_below_usage`, naming the smallest disk_quota_mb
  accepted at the factor).
- At 80 % of the repository quota `repo-quota-warn`; at 95 % an expire is taken in place of the backup,
  and `repo-quota-full` (page; its notice names the remedies) once an expire has ended and a later quota
  report is still at 95 %. A push that fails at the repository quota records the host's quota reading, so
  both rules engage when the repository fills between two pushes. A changed factor applies at the
  daemon's restart, the filesystem quota at the project's. `full-failing` (page) when the day's last try of a backup failed. Runbook "A
  project's backup repository at its quota". At 95 % the forced full after a quarantine also waits behind
  the expire.
- Spool drop: disk at 70 %, the spool at 10 % of the disk quota or more, pushes failing (the newest push
  that ran to its own end failed, or none ran for 15 minutes of the daemon's own run: a daemon start is no
  failing push); at most one a project in 6 h and four a node an hour. A queued drop is judged again at
  its pick: once pushes pass it ends cancelled and removes nothing. Recorded as a gap (cause `spool-drop`), notice and page
  `spool-dropped`, a full owed; the page clears with the next full. A failed push's result carries its
  listing's spool figures (entries, bytes, oldest: optional members, bounded, dropped when invalid, never
  read as zero), and the runner records those alone from a failed push, so the drop fires in the cascade a
  full repository starts (test 35). The spool figure is bounded before it is scaled.
- A restore whose replay would cross a spool-drop gap (latest, a target after the chosen set's stop, any
  target of a set whose own WAL was dropped) is refused before anything stops, naming the gap and the
  drop's time, the stop of the newest set before it (certainly reached), the stop of the oldest set after
  it, and the opt-in `project restore REF --to latest --accept-gap FIRST` (API `accept_gap`). The opt-in
  is taken only with latest, only for the gap the replay meets, from a set that stops before it; it is
  kept as a `restore-shortfall` notice; the restore ends at the gap and its result's `shortfall` names the
  last segment replayed and `accepted_gap`. A gap is on a replay's way only when its own timeline (the
  segment name's) is the chosen set's or a later one up to the timeline followed: after a restore that
  ended at or before a gap, the sets of the timeline it started lie past the gap's numbers but are not
  refused. A restore is refused (conflict) while a drop of the project's spool runs, and a drop is picked
  only for an active project with no open operation, so no gap is recorded behind a restore's check.
  Open: commit times per pushed segment would name an exact reachable time at a gap; a set of the gap's
  own timeline restored along a later timeline that forked before the gap is still refused for the
  minutes between the earlier restore's end and its own full's stop (needs the fork position).
- A restore stops the project's running scheduled check, verify or backup at T3, before the cluster (never
  an expire); the job ends `cancelled`, is no failed attempt, pages nothing, and is asked again at once
  after the restore.
- Clock: a wall-clock step of more than ClockLate against the monotonic clock while the daemon runs, or a
  wall time earlier than the last recorded schedule pass, holds the node: no expire and no scheduled
  backup is submitted (checks and verifies go on), one queued is cancelled at its pick, and the page
  `clock-jump` (figure `step_s`) is raised. A daemon that was down, however long, is no jump. The hold ends only with `supapace node
  lift-clock-hold` (POST /v1/node/clock-hold/lift), which clears the page and takes the clock then read as
  the new reference; the pass after a lift does not judge the step, so a lift right after the clock is set
  right stays (a step back is still caught).
- The dead-man pass (with the quota alerts) scales with a development day.
- Store schema 7 (migration_7.sql): `backup_state.repl_due_since`; existing rows due once. Migration 6
  is as on master; a store at 6 migrating to 7 is unit-tested.
- Off-site: a restore's fetch plan holds the chosen set's files and those of the full a differential names,
  no other set's (it took every set recorded before the chosen one, which a weekly full makes grow past the
  repository quota: `fetch_too_large`). The off-site expire plan keeps the full a staying differential
  names (unit level; no job runs the plan). Off-site keeps every set until an off-site expiry exists; the
  docs say what that costs, that nothing on the node depends on it, and that no bucket lifecycle rule
  expiring by age may be set.
- Measured (`TestMeasure_RepoSize`, alone, on a node without the object-store stand-in, whose 2 GiB tmpfs
  cannot hold the load): 940 MiB of rows; a full 300 MiB; a differential after every tenth row was
  rewritten 328 MiB (every page touched); the load's WAL 373 MiB; a forced switch 119 KiB. Factor 2 holds
  unless a project's data nears its disk quota and most pages change daily (docs/measurements.md).

- Proven on a full-mode node with the stand-in: tests 34 (warn at 874 of 1024 MiB; an expire, then
  repo-quota-full at 1002 MiB; no backup at 95 %) and 35 (a gap of 8 segments, page spool-dropped; the
  restore to latest refused naming the gap; with `--accept-gap` the restore ended done, replay through the
  segment before the gap, the rows pushed before it present: a replay ending at a dropped segment ends
  cleanly; then rows written on the timeline that restore started were pushed, a restore to latest with no
  opt-in was taken and replayed them, and a restore to the stop of the newest set before the gap along
  timeline 1 was taken too).
- Idle cost: before a push the daemon reads one name of the subject's spool (opened without following a
  link, nothing in it opened) at each 5 s pass; a spool seen empty is recorded, once a minute, as a push
  that found nothing and starts no job container; a spool that cannot be read or is no plain directory is
  pushed. A replication starts only while `backup_state.repl_due_since` is set (by a push that pushed
  something, a set, a stanza, a done expire, and a push, backup or stanza-create that ended failed or
  interrupted, not one stopped before it ran; cleared by a complete replication that started after it); a
  failed, capped or paused one stays due and is queued again once a minute. A done expire records the
  host's quota report. The replication lag is the age of repl_due_since, shown (and counted by
  `node check`) only while an off-site store is declared. Lag, spool-drop and
  dead-man rules are unchanged: a project whose pushes fail keeps a spool entry. Job starts an hour
  (TestMeasure_JobStarts, 20-minute windows on a full-mode node with the stand-in), before → after: a
  project nothing writes to 30 → 0, the same project asleep 36 → 0, a project written to every 20 s
  36 → 21 (9 pushes, 12 replications). The once-a-minute record of an empty spool changed no job start
  (the empty path starts none either way, and the measured replications all passed): the table holds. After a push job that did not end done the next tick runs a job
  whatever the spool holds, so a failed push's figures (its quota reading) are replaced by a job's own.
- Owed: the off-site expiry job (its credential, the worker job, the runner's record, the schedule rows, a
  node test).
- Released schema files are pinned: `internal/store/released_test.go` holds the sha256 of `schema.sql` and
  of every migration through 7. A schema change is a new migration, and its hash is added there with it;
  a hash already there is never changed.
- A gap's refusal reads both ends of the gap (`internal/saga/restore_gap.go`): a gap whose two ends name
  different timelines is still a gap.

### 2026-12-03 — recover on a host without the flow-limit table's modules

cmd/supapaced (recover), test/reach (test 27), docs/node-install.md.
- `supapaced recover` takes init's `--flow-limits on|off` (default on), with init's meaning: off recovers the
  control plane without the flow-limit table (no `nftables-limit.nft`, no `supapace_limit` table), for a host
  whose kernel lacks `nft_connlimit` or `nft_reject_inet`. Recover reads no node.json for it, a surviving one
  included: the flag is its only input.
- Before it writes or loads anything, recover runs init's kernel-module check (the same function) for its
  setting: a host without a module of the limit table is refused with init's message and the hint
  `supapaced recover --flow-limits off`; a module every node needs is refused without that hint.
- With off the run prints the standing warning (`nodecfg.NoFlowLimitsWarning`, as the node check's row and the
  daemon's start line) and its last line names `supapaced init --flow-limits off`; init then writes
  `no_flow_limits` and the node check carries the `flow-limits` warning row from there on.
- Unit test: off, on and the default against a surviving node.json saying the opposite; the agent's
  configuration, the limit file, the warning and the next-steps line; a value other than on or off is usage; a missing limit-table module refused before any write, naming
  the flag, and recovered with it; a missing bridge module refused either way, the flag not offered.
- Test 27: the LIMITS=0 run passes `--flow-limits off` to every recover; after recover it asserts the limit
  table absent (and `nft check` only on a node with the limits, whose check needs the node file's setting).
- Proven on a node with the stand-in: test 27 in full mode (1378 s) and with LIMITS=0 (1261 s), both passing.
- Test 27 also takes B's fixture functions off-site before the wipe (B's WAL switched, pushed and replicated
  before its restore is parked): on a fast run the segment holding them was pushed only by that restore and
  never replicated before the wipe, so B's restore from the object store correctly had no whoami(). After
  B's restore the function is looked for in the database before the gateway is asked.
- A wipe that finds a container after its removal names each one (name, image, state, created, labels).
- After `recover --flow-limits off` the choice is recorded only by the `init --flow-limits off` that
  follows: until then `supapaced nft check` reports the limit table absent (exit 3) and the host must not be
  rebooted; the install guide says to run that init with the same flag straight after recover. Test 27
  with the limits off asserts it (after recover: check exit 3, no limit table loaded; after init: check
  exit 0). Proven: test 27 with LIMITS=0 passing (1297 s).

### 2026-12-03 — The dashboard's Edge Functions pages

- **Shown, with Edge Functions on, to every member:**
  - the functions' list: name, version, URL, and whether a request needs the project's key;
  - a function's settings;
  - the names of the functions' environment variables. No value is shown to anyone.
- **Hidden.** A function's Code tab, Download and Delete are left out. Typed addresses of the hidden pages show the notice "Not available on this platform yet". The guard on `/functions/new` matches that page alone, so a function named `new` opens; its code page stays guarded. `docs/operations.md` names the command for each:
  - deploying: `supapace functions deploy REF NAME --bundle FILE`;
  - deleting: `supapace functions delete REF NAME`;
  - setting or removing a secret: `supapace functions env set REF NAME=VALUE` and `env unset REF NAME`;
  - a function's code: the node keeps only the deployed bundle;
  - logs and invocations: `supapace project logs REF --container functions`.
- **The dashboard socket's `GET /v1/functions`:**
  - The answer is `{"functions":[{"slug","version","verify_jwt","created_at"}],"secret_names":[...]}`, for any member while Functions is on, and 409 `no_service` otherwise. Nothing of it is kept.
  - Studio checks the names with the store's own rules: the name pattern, and at most 64 KiB in all (the store's environment byte bound). There is no count limit.
  - Studio reads this one answer up to 4 × 64 KiB + 16 KiB; the other socket answers keep the default bound.
- **The tester** is `POST /api/edge-functions/test`, for owners and developers. A read-only member is not offered it, and the gateway refuses it to them.
  - **Destination:** one request to one of the project's functions. It is sent to the gateway's platform address (`SUPAPACE_PLATFORM`, the gateway's address on port 8443), with Host and SNI set to the project's own host name. The certificate is checked against the node's CA, mounted read-only at `/etc/node-ca`.
  - **Function name:** taken from the project's function list. A name the project does not have is refused 404 before anything else is done.
  - **Methods:** GET, POST, PUT, DELETE, PATCH, HEAD and OPTIONS. The path is normalized.
  - **Sizes and deadline:** a request body of at most 64 KiB, a response of at most 1 MiB, and 60 s for the whole call.
  - **Redirects** are shown, not followed.
  - **Headers:** a request that sets `Authorization` or `apikey` is refused. Only these response headers are shown: `Cache-Control`, `Content-Language`, `Content-Length`, `Content-Type`, `Date`, `ETag`, `Last-Modified`, `Location`, `Retry-After`, `sb-error-code` and `Vary`.
  - **Token:** the function is called as `service_role`, with a 300 s token that the server adds and never sends to the page. Row level security therefore does not apply to what the function does with it, and a function that echoes its request headers shows the token to the member, who as an owner or developer can obtain one anyway.
  - **Records:** each call is on the dashboard's statement record twice, with the member, the role, the function's name and the method.
    - `function_test` is written before the request leaves. If it cannot be written, nothing is sent.
    - `function_result` is written after the answer or the failure, with the status. If it cannot be written, the answer is refused 503 `audit_unavailable`, and the function has run all the same.
    - The path below the function, the query, the headers and the body are never recorded.
  - **The token allowance:**
    - The gateway gives the tester's route, spelled exactly, the assertion purpose `test`. The temporary-key route keeps `token`.
    - The socket issues tester tokens from an allowance of their own: 20 at once, then one a second, per member and project, with Edge Functions on. Past it the answer is 429 `tests_limited`, and the sheet says "Too many tests: 20 at once, then one a second".
    - The pages' allowance (six, then one per 10 s, shared with the Realtime inspector) is separate; neither draws on the other.
    - The page shows any other 429 with its status.
  - **The running-test bounds:**
    - The dashboard's server runs at most 4 tests at once per person (whatever the project) and 48 on the node. Past either, it answers 429 `tests_busy` at once, before a token is asked or a record written, and the sheet says "Too many tests running".
    - The count is released however the call ends.
    - The two figures are in the dashboard's limits table, which Studio receives as `tests_per_person` and `tests_on_node` in `SUPAPACE_LIMITS`.
    - Why 48: every test holds a connection from the dashboard's one address to the gateway for up to 60 s, and the gateway closes an address's connections past 64. 48 < 64 keeps the tests under that cap. A check refuses a per-person figure above the node's.
  - **The dashboard's own limits** apply before the function's: 32 dashboard requests at once per project, and the control plane's rate for the project. A function's 64 requests at once cannot be reached through the tester.
- **Tests:**
  - Studio unit tests:
    - the tester's checks, the send cases (deadline, oversize, redirect, certificate options, no timer left behind), and the order of token, records and dial;
    - the records' fields;
    - the socket's names bound (more than 5000 names taken, one byte over refused) and a 5000-name page;
    - the guard;
    - the 429 display;
    - the running-test bounds: a person's 5th refused while another person is served, the 49th refused, and the count released on every way a call ends.
  - Go unit tests:
    - `TestFunctions_ListAndNames`, `TestDashProjects_Functions`;
    - `TestToken_TheTestersOwnAllowance` (both allowances pinned; the 21st refused; the two independent);
    - `TestDashRules_TokenPurpose`;
    - `TestLimits_StudioJSON`, `TestLimits_CheckRefusesEachBrokenNesting`, `TestCaps_StudiosTestsUnderTheSourceCap`;
    - the audit reader's two-record case.
  - Browser `TestDash26_FunctionsPages_Browser`, in three engines:
    - the pages, the notices and the tester's route cases;
    - read_only refused;
    - one `function_test` and one `function_result` per served call;
    - the allowance, from the sheet;
    - 66 calls at once;
    - one person's four slow tests holding the 5th while another member is served;
    - no JWT and no secret value in the gateway, Studio or runtime logs.
- **Measured** (`docs/measurements.md`, "The functions' tester at once"), 66 calls at once from eleven developers of one project, each to a function that answers after 3 s. Two runs:

  | Outcome | Calls |
  |---|---|
  | served | 19 and 19 |
  | refused by the gateway's 32 dashboard requests per project | 34 and 34 |
  | refused `tests_busy` | 6 and 5 |
  | refused by the control plane's rate | 7 and 8 |

  - In the sheet, 21 quick Sends: 20 served, the 21st shown as 429. With slower Sends, about one more is served per second they take.
- **Open:**
  - Owed for parity: deploying, deleting, setting or removing a secret, the code view, logs and invocations in the dashboard.
  - At more than about 30 tests a second from one project, the control plane's per-project rate is met before the tester's allowance. The page then shows that rate's refusal, not the tester's message.
  - Limits keyed by source on the functions route.
  - Whether a key in the query reaches a function.
  - A tester-path case with a trailing slash.
  - The sheet's cases for an empty list and for header and query rows.
  - The shape of a 500 answer.
  - No test holds the order of the read-only refusal against the tester's token allowance.
  - The running count is kept per dashboard server process; the image runs one.

### 2026-12-03 — CI: the services job runs the Edge Functions pages' browser test

- The `svc` job's browser step runs `TestDash26_FunctionsPages_Browser` beside `TestDash23` and `TestDash25`,
  and fails unless each of the three passed.

### 2026-12-03 — Reach tests: catching a short job

test/reach (backup_test.go catchJob and its six callers: tests 20, 23, 24, 27).
- `catchJob(t, kind, within, trigger func() string)`: the trigger starts (or leads to) the job and returns
  the ref. Docker's event stream is read with `--since` a time taken before the trigger runs, so no start
  after the trigger is missed however late the stream attaches. A job that ended before the pause arrived
  is passed over and the trigger runs again (an idle project starts no push of its own); a trigger that
  cannot run twice (the drill's create and restore) fails the test on its second run. The failure counts the
  jobs that started and ended before the pause.
- Test 24's push and its replication, test 20's push and test 23's replication catch after a dozen switched
  segments (several seconds of work for the push and the copy after it).
- Why test 24 failed at 90078a4 (measured there, three runs): after test 24's one switch the first push
  started about 3 s later, long after the old subscription was in place, ran about 150 ms, and the pause
  arrived 55 ms after its start: caught, on that margin. Each later push of the idle project (every
  minute, at +1 m and +2 m) ran about 42 ms against a pause 44 ms after the start: never caught. Within the
  3 minutes only those three pushes start. A runner where the first push is shorter, or the pause slower,
  misses all three. Not a product fault: the pushes ran on time. The CI log holds only the test's line; it
  cannot show the job starts, their lengths or the pause attempts.
- Proven on a full-mode node with the stand-in: test 24 five times in a row, tests 20 and 23 once, all
  passing. Test 27's two catch sites changed in call form only (vet).

### 2026-12-03 — Logs served by the daemon; a deploy's created_at

Supersedes, in the entry "Logs by container: a project's and the node's", "until ops offers them
both routes answer 409 conflict" (the daemon now offers both), and in "Edge Functions: rotation,
the idle stop on a node, the runtime's logs", the open check of the suite (a forged pooler line
naming a project in that project's logs), which is now part of TestReach55.

- supapaced's admin view (ops, and dashOps through it) has Logs and NodeLogs, the label read
  and the closed-list read; `supapace project logs REF [--container cluster|rest|functions]
  [--tail N]` and `supapace node logs --container gateway|pooler|proxy|platform-db` answer 200.
  The 409 "logs are not available on this node" stays for a daemon without them, and the CLI's
  hint for it stays.
- A project's answer holds only containers whose `supapace.ref` label equals the ref and whose
  role is cluster, postgrest or fn; the shared containers are node logs only. Docker is asked
  through its CLI by the daemon (root on the node), only with a ref matching `^[a-z0-9]{20}$`, a
  container from the closed lists and ids from Docker's own listing, after `--`; one bounded,
  timestamped read a container, never followed.
- Bounds as before: tail+1 lines a container, the newest tail kept, 16 KiB a line, 1 MiB an
  answer, time order; two reads at once, 15 s to wait and 15 s to read.
- Control characters: the API removes every C0/C1 control and format character from the text
  (a TAB becomes a space) and the CLI removes them again before stderr. An ESC-started
  sequence shows as its printable rest (`]0;title[31m`) and does nothing to the terminal.
- With no runtime running (functions off, or stopped for idleness) `--container functions`
  answers no lines and the note "functions: no runtime runs …". The runtime's log holds what
  the functions print; it has no line per invocation.
- `store.PutFunction(ctx, ref, *Function)` sets CreatedAt from the inserted row, so `functions
  deploy` answers the stored time instead of the zero time.
- Suite: TestReach88_LogsThroughTheCLI (SVC=1 with DASH=1, for the wire proxy): a function's
  console line with a title change, a colour and a bell, read back through the CLI with no
  control byte in the answer or the listing; a database warning in the cluster's log; B's
  answer has neither; functions off answers the note; the gateway's node log;
  `--container gateway` refused for a project. TestReach55's raising variant checks that its
  forged line naming B is in the pooler's node log and in none of B's project logs.
- A line longer than 16 KiB: the `local` log driver counts 16 KiB pieces for `--tail`, so such a line
  gives fewer lines than asked and its oldest piece may come without its start, with no note; a
  read's standard error is kept up to 64 KiB. Both are in docs/operations.md.
- Open: a line padded to the terminal's width wraps in the CLI's listing and can look like a line
  of its own (the JSON answer is not affected).

### 2026-12-03 — A service enable keeps the settings it does not name

Supersedes, in the entries on the services' switch, any reading that an enable's settings come
from the request alone.

- PUT /v1/projects/{ref}/services/{name} with enabled true, on a service that is already on:
  a setting the request does not name keeps its stored value; a named one is set to the value
  given, false and 0 included (0 is the default of every figure: quota_mb, file_size_limit_mb,
  max_sockets, mem_mb). A first enable, or one after a disable (or after a failed enable,
  which leaves the service off in the settings), takes the defaults for what it does not name.
  Absent and 0 are told apart by the JSON (a missing member vs `0`).
- CLI: each flag is sent only when given, and then as given. `--service-role` is a bool flag
  that takes `=false`; `--max-sockets 0`, `--quota-mb 0`, `--file-size-limit-mb 0` and
  `--mem-mb 0` send 0 (back to the default). `service show REF` gives the settings in force
  once the operation is done; the operation's own answer carries no settings.
- Unchanged: an enable that changes nothing is still queued as a service operation and runs
  its steps (each idempotent) to done; SubmitService still refuses any difference outside the
  one service and a base that is no longer stored. The handler is SubmitService's only
  caller; the saga's service steps work from the target, with no "settings changed" shortcut.
- The same pattern does not occur elsewhere: the settings PATCH merges onto the stored
  document, a restart's `--set` merges onto the stored configuration, and the dashboard
  issuer, a member's role and the node file each set one value.
- Suite: TestAPI_ServiceEnableKeepsUnnamedSettings (each service: first enable, named values,
  an unnamed one kept, false or 0 named, disable, enable again); TestParse_
  ServiceEnableSendsOnlyTheFlagsGiven; TestReach79 enables Realtime with `--service-role`,
  then again with `--max-sockets 37` alone: the cluster keeps the opt-in's membership, the
  service token still joins and the route carries 37 sockets.
- A JSON null names the setting as its default (false, 0), as in the settings document; it is
  not "absent". A null therefore also meets the refusals of a setting sent with enabled false
  and of another service's setting.
- A failed disable leaves the service on in the settings, so the next enable keeps everything,
  the opt-in included; `op retry` continues with the operation's own settings.
- Changed for scripts: a repeated enable no longer resets what it does not name.

### 2026-12-03 — A project check during a REST sleep; TestReach82 waits for the sleep to end

- `project check` reads its host-side rows without the project's lock. `SleepPostgREST`
  writes the route `asleep`, waits for the gateway at that generation, then stops
  (`docker stop -t 10`) and removes `postgrest-<ref>`. A check that falls between the route
  write and the removal fails `rest-container` (`exists, and the project is asleep`, code
  `internal`, CLI exit 1); a check that falls inside a wake (container started, route still
  `asleep`) fails the same row. The next check after the transition passes. Unchanged: the
  check is a snapshot of host facts, and the contract (rows read before and independent of
  the cluster session; `rest-container` fails present on a sleeping project) holds.
- The gateway reports idle REST services and idle runtimes in the same 30 s round; the two
  sleepers (`waker.drain`, `fnWaker.fnSleeper`) take the project's lock in either order.
  When the runtime's stop wins, the REST sleep starts after it, so "runtime asleep" does not
  imply "REST sleep ended".
- Suite: TestReach82's `idle_stop` waits for `waitSleeping` (route `asleep` and no
  `postgrest-<ref>`, within 60 s, the sleep's bound) after the runtime is asleep, then
  requires `project check` and `node check` to pass.

### 2026-12-03 — Realtime: the guard of a subscription's role

internal/bootstrap/realtime.go (ensureRealtimeGuard, EnsureRealtimeGuard, the guard's
constants and read-back; EnableRealtime and EnsureRealtimeGuard report sockets to drop);
internal/agent/realtime.go (guardRealtime in the service round, rtDrop, dropRealtimeSockets);
internal/rtadmin (Client.Reload); internal/agent/spec_svc.go and internal/saga/service.go
(RealtimeSpec.TakeBack); docs/operations.md (`--service-role`).

Why
- Realtime polls a project's database changes in one statement for every subscriber of the
  project, setting each subscription's claims role in turn as its login. One subscription
  whose role the login may not take (service_role without the opt-in, postgres, a role the
  project made) failed every poll: no subscriber of the project received changes while it
  stayed, and the changes of that time were never delivered. Other projects were not
  affected.

The guard (cluster side of the enable)
- realtime.supapace_role_ok(r regrole, refuse boolean) returns boolean: plpgsql, stable,
  owned by supabase_admin, invoker's rights, search_path pg_catalog, pg_temp. r is admitted
  when it exists, is neither supapace_realtime nor supabase_realtime_admin, supapace_realtime
  may SET it, and btrim(r::text, '"') (the name the poll sets) is its name. With refuse, a role
  not admitted raises 42501 "the token's role may not receive database changes".
- Check constraint supapace_rt_role on realtime.subscription:
  CHECK (realtime.supapace_role_ok(claims_role, true)) NOT VALID. It judges every insert and
  every change of claims as stored, after any trigger.
- ensureRealtimeGuard reads the guard back and, only when it differs, runs one query (one
  transaction, on the table's lock): the constraint and whatever routine has the function's
  name and arguments are dropped, the function is made and the constraint added. The function
  is always the one this query made, never one that was there. All or nothing: a routine
  something else depends on, or one of the name whose defaults make the call ambiguous, fails
  it. It reads and changes no row.
- Drift: one line, "realtime.subscription: the guard of a subscription's role is absent or
  differs", in the enabled judgement only (function body, owner, rights, volatility,
  search_path, return type; constraint name, kind, definition, dependency on the function).
  The disable keeps the guard (a leftover like the schema); the disabled judgement does not
  name it. The schema's migration count and hashes are unchanged by it.

What it guards against
- The guard protects a project's subscribers from tokens: a token of a role the login may not
  take, at a subscription or at a token refresh, fails for its own channel alone. It holds
  against the project's roles acting in their own sessions. It does not protect subscribers
  from the project's owner: the realtime tables and functions are owned by Realtime's admin
  role, which Realtime's login acts as, and the owner's code can run in steps Realtime itself
  performs.
- Invariant: no statement of the platform's superuser reads or writes rows of a table that
  Realtime's login owns (realtime.subscription, realtime.messages and the other realtime
  tables). The platform's sessions on a project's cluster run, for Realtime, only DDL on
  objects the platform makes, grants, role changes, session ends and reads of catalogs;
  the one row read is the count of realtime.schema_migrations, owned by supabase_admin. The
  dump is loaded once, into an empty schema. Rows the guard refuses are removed by Realtime,
  as its login.

Rows the guard refuses that are already in place
- EnableRealtime reports drop when it made the guard or took service_role back from a grant
  in place; EnsureRealtimeGuard reports made. The agent then marks the project in rtDrop and
  asks Realtime to reload the tenant (POST /api/tenants/<ref>/reload): Realtime stops the
  project's database-changes processes and drops its sockets; clients reconnect; the first
  subscriber starts the processes again, which removes every subscription row as the login
  before the new subscriptions are made. A refused role then gets its error alone. Order:
  revoke, guard, reload. The drop is owed even when the session that caused it failed
  afterwards: the mark is set inside the session, whatever it answers next. A failed reload
  fails the enable and is tried again by the next enable or service round.
- The take-back is durable through its operation: the saga sets RealtimeSpec.TakeBack from
  the operation's stored base (service_role on before, off in the target), and the enable
  marks the project from it whatever the cluster reports; a step retried after a daemon
  restart reloads again (one extra drop at most). A repeated enable that keeps the opt-in
  off drops nothing.
- Clusters enabled before the guard get it at the first service round after the daemon
  starts (EnsureServices; once a process per project with Realtime on, in phase B, cluster
  running); a project's cluster that takes no session or refuses the guard is a warning,
  asked again 10 minutes later, never the round's error. A round on a project whose guard is
  in place drops no socket. One-off window: rtDrop is in memory for this path; a daemon
  restart between the guard made and a reload that succeeds forgets the mark, and later
  rounds find the guard in place (remedy: disable and enable Realtime for the project).
- Changes made between the drop and a client's new subscription are not delivered to it.

Realtime's answer
- The refused insert or upsert is fatal for that channel: a "system" message, status
  "error", extension postgres_changes, whose text ends in the database's error. No retry, no
  effect on the project's other channels or sockets.
- A token refresh (access_token) to a refused role on a subscribed channel gets the same
  error; the row keeps the previous claims, and the channel keeps receiving what the previous
  token allowed (its row-level security), no more, while the socket stays open and the new
  token stays valid (Realtime does not check the previous claims' expiry).
- Without the opt-in a service_role socket still joins channels (broadcast, presence); only
  its database-changes subscription is refused.

Open
- The owner's own doing: a role revoked from Realtime's reach, or dropped, while a subscriber
  of it is in place stops changes for every subscriber of the project until that socket
  closes, or Realtime is disabled and enabled again for the project.
- Closing the owner's reach into Realtime's steps needs the realtime objects' ownership and
  grants changed, and a node run.

### 2026-12-03 — Functions: a key as the bearer alone; recovery runbook; kernel-module docs

- Gateway, functions route only (`authFn`, internal/gateway/fn.go): a request with no apikey
  (no header, no query parameter) and exactly one `Authorization: Bearer <token>` takes that
  token as its apikey. An anon or service_role key of the project passes and is forwarded as
  the bearer. Any other token is refused as the same apikey would be (`invalid_apikey`:
  another project's key, an unknown kid such as a rotated-out key, a key whose role is not its
  class, not a token). A user (issuer) token alone is `no_apikey`: it still needs the project's
  key beside it, as `apikey`. Unchanged: verify_jwt off (no check), apikey with or without a
  bearer, a non-Bearer Authorization (`no_apikey` without apikey), every other route.
  Upstream (supabase docker/volumes/functions/main/index.ts, VERIFY_JWT) reads only
  Authorization (or sb-api-key). It accepts a user token alone and refuses apikey alone; this
  gateway keeps its key rule in both cases.
- Suite: TestFn_BearerAloneIsTheKey (table; each row names what upstream does; the REST
  route control stays `no_apikey`); TestReach81 `invoke`: S's anon key as the bearer alone
  answers 200, B's as the bearer alone on S 401.
- docs/operations.md: a `restoring` row in the project states, and a Runbooks section
  `Recovery`: a project left restoring by a failed restore, a lost node back from the
  off-site copy (recover, init, offsite set, restore), the daemon that does not start (its
  `serve:` lines), and a project check with drift. Each step comes from a code path or a
  test named there. docs/functions.md: the bearer-alone rule. docs/node-install.md: the
  `lsmod` check, the one-line /etc/modules-load.d/supapace.conf, and what node check
  (`kernel-modules`), the tables' load and make node-up say about a missing module. The node
  check's row already named the module; no code change there.
- Left out of the runbook (no test or code path shows it): recovery without the escrow set or
  with a lost key; a restore whose off-site data is gone; a project served after a
  wiped-node restore; a daemon that fails at
  `resuming operations` or `admin socket` (logged, no remedy in code); repairing cluster drift
  rows.

### 2026-12-03 — The dashboard's Functions and Realtime pages after the end-user pass

- **The Realtime inspector and database changes.** The inspector listens as `service_role`. A project's Realtime serves that role only with `supapace service enable REF realtime --service-role`, and without it a subscriber asking for database changes as that role stops them for every client of the project.
  - The inspector now asks for database changes only where the project has that setting. Elsewhere the "Database changes" switch is off and cannot be turned on, and a notice says why and names the command with the project's ref.
  - The page learns the setting from the control plane: `/v1/resolve` gives the dashboard's server `realtime_service_role` with the other service facts, and Studio's overrides route (which already says which services are off) gives the page `realtime_db_changes`. It is true only for a role the Realtime pages are served to, with Realtime on and the setting present; an unknown or failed read is no.
  - Owners and developers can still make such a subscription by hand with a `service_role` token; the inspector's restraint does not prevent that. The platform's own guard is separate work.
- **Navigation.** Edge Functions and Realtime appear in a project's navigation while the service is on (Realtime not for a read-only member). A service that is off has no entry, as the hosted dashboard does for a switched-off product; a typed address of its pages shows the service notice. Studio's build no longer freezes the two products off. The command menu's "Create…" offers, of the functions, only "Create Edge Function Secret": the editor, command-line and assistant ways lead to pages or tools this platform does not serve, and a typed `?create=cli` opens nothing.
- **The tester sheet.**
  - The dashboard's own refusals are titled "Not sent" (a refused header, the busy and allowance limits, an unknown function) or "The dashboard stopped this test" (the response too long, the 60 s). A failed connection is "The test failed". A test whose result could not be recorded (503 `result_unrecorded`; the function has run) is "The test was sent; its result could not be recorded", and a server error without a code "The test's outcome is unknown". Only the function's answer is "Function responded with N".
  - `tests_busy` says which bound was met: "you have 4 running, 4 per person" or "48 in all".
  - The sheet says that row level security does not apply, that a function echoing its request shows the token, and that a function must begin its answer within 30 s and end within 60 s.
  - A redirect's body tab says "Redirect to X (not followed)".
  - A read-only member sees why there is no Test button.
- **Commands with the ref filled in.**
  - The "Invoke function" cURL snippet carries `apikey`, so a copy works as it stands.
  - Each guarded page names its own command: deploying for the new-function page; the deploy command with the function's name for the code page (the node keeps the bundle, not the source); `supapace project logs REF --container functions` for logs and invocations; `supapace service enable REF realtime [--max-sockets N] [--service-role]` for the Realtime settings.
  - The Secrets page names `functions env set` and `env unset`, the settings page names `functions delete`, and the empty list names `functions deploy`, all with the ref.
- **Other pages.**
  - The platform's own two policies on `realtime.messages` (`supapace_rt_login_ins`, `supapace_rt_login_sel`, matched by exact name so that no project policy is hidden) are not listed, with a note naming them; listing them with Edit and Delete invited breaking the platform's Realtime.
  - "Default secrets" lists the variables the runtime is given: `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_FUNCTION_SLUG`.
  - A closed inspector gives a plain cause before the raw close code (for example 1012: Realtime restarted the project's connections because its keys or settings changed).
  - The JSON editor's worker loads from an absolute address.
  - Docs and Examples links on the Functions and Realtime pages are labelled "Upstream Supabase docs" and "Upstream examples".
- **Docs:** `docs/operations.md` covers the inspector's setting, how clients see the inspector (a presence entry `service_role_N`), the navigation, the sheet's titles and the guarded pages' commands.
- **Tests:**
  - Go: `TestDashProjects_FactsRealtimeServiceRole` (the fact through real service operations: off, on, Realtime off).
  - Studio units: the overrides, the hook, the filter popover, the guarded pages' commands, the cURL snippet, the sheet's titles, the redirect, the default secrets, the policies list, the close causes, and the busy and record-refused cases of the tester route (the second record refused gives 503).
  - Browser, three engines:
    - `TestDash27_InspectorKeepsAppsDatabaseChanges`: an anon app client keeps receiving inserts while the inspector listens; without the setting the inspector shows none and the notice; with it the inspector shows them. It also checks the navigation.
    - `TestDash26`: runs the copied cURL against the node (200, and 401 without its `apikey` line), checks the navigation, the commands and the sheet's titles.
  - The inspector reads the setting anew when it opens and each minute while it is open (in a hidden tab too), and says no until its own read has said yes; a setting withdrawn while it listens rebuilds the channel without database changes.
- **Open:**
  - Until the project's answer to the dashboard arrives (and while it fails), Edge Functions and Realtime show in the navigation whatever the project has; each page still ends in a notice.
  - The command menu's "Create…" page is not passed through the route filter the other commands go through.
  - Up to a minute in which an open inspector may still ask after the setting is withdrawn; no browser case of a page open across a change of the setting.

### 2026-12-03 — What a platform session may name, the job-table check, the two extension pins

- **What a platform session names.** Every statement the bootstrap package sends calls functions and names relations in `pg_catalog` only, unless the statement's row in `TestStatements_NamesOutsideTheCatalogSayWhy` says why the object is the platform's. Present rows: the canary's table, read back before it is written; the auth functions and the pooler's helper, which the statement defines and never calls; the job table, checked under its lock; and Realtime's DDL and migration-table reads. The test reads every constant passed to `execSQL`, `querySQL` or `pipeSQL`. A new statement that names something in `extensions`, `public`, `cron` or any other schema, or calls a function without its schema, fails it. So does a row that no statement needs.
  - The platform no longer resets statement statistics anywhere: not after a superuser session, the backup role's grant, the read-only login, a restore's re-key or restart R6. Platform sessions already send `pg_stat_statements.track=none` and `track_utility=off`, so none of their statements are recorded. The pgsock leak tests prove this (`internal/pgsock/session_cluster_test.go`).
  - `TestReach32_Switch` used to rely on the reset to clear a password statement that the test itself had marked. It now checks that the marked statement stays listed, as a control, and that no other password statement is listed.
  - `sqlDatabaseWideSetting` now calls `pg_catalog.count`.
- **The scheduled-jobs clean-up.** One pass is now eight statements: begin, ending, lock, check, delete, clear, ending, commit. After the exclusive lock and before the delete, `sqlCheckJobs` reads the catalogue only. It confirms that `cron.job` is the scheduler extension's own table:
  - a plain table, not a partition, not an inheritance parent or child, and with no rules;
  - a member of extension `pg_cron` (`pg_depend` type `e`);
  - the table, its schema and the extension all owned by superusers;
  - no role without superuser holding any privilege on the table or its columns other than SELECT;
  - every non-internal trigger calling a C function owned by a superuser.

  If the check fails, the pass ends as if there were no table: the run returns, and nothing is deleted.
  - The drift check `scheduled-jobs` (now in the frozen set) reports "the scheduled-jobs table is not the extension's".
  - The exclusive lock holds what the check read until the commit: `create trigger`, `alter table … owner` and `drop extension` on the table wait for it.
  - A table that is not the extension's has no scheduler reading it, so its rows run nothing as the read-only login.
- **Extension pins.** `pgconf.ExtensionPins()` sets `pgtle.enable_clientauth=off` and `pgtle.enable_password_check=off`. Every start of a project's cluster carries them on the command line: phase A, phase B and recovery, at every layout.
  - `RecoveryExtensionPins` now holds only `cron.launch_active_jobs=off`.
  - `PinnedNames(1|2)` include the two names, and so does `Assert`'s list. The source-file check reports either name when it is not on the command line.
  - Each cluster's argv, and with it its configuration label, changes once. `testdata/layout1.golden` and the recorded cluster digest were re-recorded.
- **Tests:**
  - On the pinned image: `TestSessionCalls_RunNothingOfTheProject`, `TestDeleteReadOnlyJobs_OnlyTheExtensionsTable` (the extension's table; never installed plus a look-alike; dropped and made again), `TestDeleteReadOnlyJobs_TheLockHoldsTheCheck`, `TestJobTableCheck_EachConditionOnTheExtensionsTable`, `TestAssert_ReportsExtensionPinsNotOnTheCommandLine`, `TestExtensionPins`.
  - The pins tests in pgconf start with the extension pins.
  - `TestReadOnlyJobs_SecondEndingEndsASessionOpenedAfterTheFirst` now holds the pass at its lock. A test trigger on the table would now fail the check.
- **After the first cut of this entry:** the job-table check also requires that the session holds the exclusive lock on the relation it read, so the relation checked, locked and deleted from is one. The constants test also reads a statement given as a literal, a schema-qualified cast and a schema-qualified operator. `TestReach30_Restore/rekey_on_restored_content` now asserts that a restored settings file asking for the password check is read as off, from the command line, at the recovery start and at the serving start. On upgrade each project's cluster is re-created once, because its configuration label changes. The Realtime guard is set by one query (`sqlRealtimeGuard`), which has its row in the table of names outside the catalog.

### 2026-12-03 — TestDelete_ServiceLeftoversGo reads after the purge

- The test failed about 1 run in 8 when run alone. A delete queues its purge at its end, and the
  purge runs on its own. The test read the fake agent's calls while the purge might be running. It
  checked every recorded spec of the project for the service members, so a purge that had reached
  PurgeDir and PurgeRepo failed it ("a Disable without every member"). Those calls carry no service
  member, rightly: the settings are cleared by then.
- The fake agent records the method of each spec (`specOf`, beside `specs`; cleared by `reset`).
  The test takes the purge from `e.deleted` and waits for it. It then checks the Disable calls
  only, in full: the delete's `Ds` and the purge's `Ps`, each with every member.
- Product unchanged.

### 2026-12-03 — the dashboard walk's Back runs after the eval returns

- `TestDash22_WalkTwo_Browser`: in `unsaved_query` and `back_after_log_out`, Back was called inside
  an eval (`history.back(), true`). Chromium may destroy the page context before the eval's
  result is read: "Execution context was destroyed", with nothing wrong with the page. Both now
  use `setTimeout(() => history.back(), 0), true`, as `dash_browser_test.go` does.
- `back_after_log_out` then waits for the editor's address to load, and only then reads the page.
  A Back that never navigates now fails at that wait. Before, it would read the signed-out page
  and pass. The content assertions are unchanged.
- `TestDash26_FunctionsPages_Browser`: the copied cURL's control removed only the snippet's `apikey`
  line and expected 401. The project's key opens a function from the `Authorization` line alone,
  so the answer was 200. The control now removes both key lines and expects the refusal.

## 2026-12-03 — the project MCP endpoint (opt-in)

- `POST https://<ref>.<studio_domain>/api/mcp`, MCP only; the twelve `/api/ai/` routes stay refused.
  Off unless node.json `dashboard_mcp` (needs `studio_domain`) AND `supapace service enable REF mcp`;
  either off = 404 at the gateway and at Studio, as before.
- Store migration 8: `mcp_project(ref)`, `mcp_token(id, ref, issuer, subject, role, hash, created_at,
  expires_at, read_only)`, FK to member on delete cascade. `changeMemberTx` deletes a member's tokens on
  any change; `Revoke` deletes the principal's tokens created before its not_before; the project switch
  off deletes the project's tokens. Caps: 4 per member, 32 per project (dashfile), 4096 per file.
- CLI/admin API: `mcp token issue REF --subject S [--issuer I] [--days 1-90] [--read-only]` (token shown
  once, SHA-256 stored), `mcp token list|revoke`; `PUT /v1/projects/{ref}/mcp`, `.../mcp/tokens`,
  `.../mcp/tokens/{id}/revoke`. Issue, revoke and switch are logged (never the token).
- dashfile: optional project member `mcp{tokens[{id, member (index into members), role, sha256,
  read_only, iat, exp}]}`, rendered by dashpush only with both switches on and the member's role equal.
- Gateway (`dashmcp.go`): rule 3 admits raw `/api/mcp` only when the project's `mcp` member exists; the
  MCP rules replace 5–10: one `Authorization: Bearer spmcp_…`, hash looked up in the host's project only,
  unexpired, not before the principal's revocation, role equal (else 401 + WWW-Authenticate), POST,
  same-origin, no upgrade, body cap, per-project in-flight 1, rates `MCPTokenRPS`/`MCPProjectRPS`.
  Assertion purpose `mcp:<id>` / `mcp-ro:<id>` (`dashtok.MCPPurpose`); access line `token_id`.
- dashsock: an MCP purpose is decided in ServeHTTP first: only `/v1/resolve` and `/v1/keys`, own per-ref
  bucket, both switches on (`Facts.MCP`) and the token row read on every call (`Projects.MCPToken`:
  exists, unexpired, iss/sub/role and read-only equal). `resolve` answers `mcp`.
- Studio patch 0073: guard decides the MCP purpose first on the raw path (POST `/api/mcp` only), resolve
  for it never uses or keeps a cached answer, refused while `mcp` is false; the route always passes
  features `database,development,debugging`, refuses a non-object body, read-only = query OR role OR
  `mcp-ro`; the platform has no feedback and no `queryLogs` (`get_logs` refused); audit records carry
  `purpose`. Admin audit reader accepts `purpose`. The socket's `no_mcp` refusal (token expired/revoked
  but still in the gateway's file) is passed on as 404, not 503.
- Reach test waits (`mcpStatusWithin`) for the gateway's reload of the token file before each step.
- Docs: operations.md "The project MCP endpoint".
- studio/record.expect.json: `mcp_chunk_importers` is now `[]`: no server module imports the MCP library statically (the platform module imports only its type; the route loads it on demand).
- studio/env.tsv: the rows LOGFLARE_PRIVATE_ACCESS_TOKEN, LOGFLARE_URL (unset) and the ENABLED_FEATURES_* dynamic row of the MCP platform module are gone: that module no longer reads logs or feature overrides.
- studio/origins.txt and public.tsv: the feedback operations are no longer bundled, so upstream .env NEXT_PUBLIC_SUPABASE_URL is in no server chunk and one more server origin is gone.

### 2026-12-03 — A restore to a time no commit follows ends at the end of the archive; to a set's stop, at the set; three backup tests to the schedule's semantics

pgconf (RecoveryPins), saga (restore submit, T1, T7, T8; the replicate step's bound), backup (the
recover job's parameters; target_not_reached keeps the serve figures), agent (LastReplayed),
bootstrap (LastReplayed), CLI (a done operation's note), bklimit (comments), adminapi (a comment),
docs/operations.md, test/reach (tests 29, 30, 35).
- A restore to a time after the last archived commit (an idle project restored to a few minutes
  ago) failed `target_not_reached` after the wipe: recovery by time stops only at a commit after
  the target. Every archived commit is then before the target, so the end of the archive is the
  state there. When the failed recover job's serve job handed over the archive's newest segment
  of the timeline followed (the push's newest at T4p, else the record's), T7 records the job
  (`end_of_archive`) and starts the recovery once more on the same data directory and timeline
  with no target; T8 reads `pg_last_xact_replay_timestamp()` and the result carries
  `note`: "recovery ended at the end of the archive before the target time; last replayed commit
  T; nothing later is archived", which the CLI prints as its last line. A replay that stopped at a
  missing segment below the newest (it handed over less), a position target, the set's
  consistent point, an accepted gap, and a second start that fails keep the rewind and the old
  failure. The runner now stores the serve job's figures with `target_not_reached`. The
  set's-stop rule below stays: in a gap's case the archive holds segments past the gap, so the
  end-of-archive rule does not apply there.
- A restore whose time target is not after its chosen set's stop (the set is the newest that stopped at
  or before the time, so that is the stop itself, the time a gap refusal prints as certainly reachable)
  recovers to that set's consistent point: `recovery_target=immediate`, last on the command line, not
  emptied before it. Before, recovery by time ended only at a commit after the target; a project that
  wrote nothing between that set and a spool-drop gap had none in the kept WAL, and the restore failed
  `target_not_reached` after the wipe, the project left restoring. The set's stop is kept in the
  restore's parameters at submit (`set_stop`); an operation without it keeps the time target. The recover
  job's target takes `"immediate": true`, alone with its timeline. RecoveryPins refuses it with a time, a
  position or `latest`. Proven against the server: a recovery start with it logs "starting point-in-time
  recovery to earliest consistent point"; with the target moved first it is refused.
- Test 35 makes the case deterministic: after its row it owes a full (SetFullDue; the schedule's next
  pass takes it: the set after the row is certain, where waiting for the day's differential was not)
  and takes the clock hold before the fill, so nothing is written between that set and the gap; the
  gap refusal is kept in its own variable; the clock is held again before the last two restores. It then restores, on
  timeline 1, to that set's stop (the time the refusal printed; the row there) and to the oldest set's
  stop (the row written after it; no table there).
- Test 29 (offsite_outage): the replication lag is the age of what is due, so it is held against the age
  of A's first push in the outage (2 s for whole-second times), and the failure prints the value.
- Test 30 (time_after_the_archive): an idle project restored to two minutes ago ends done, served,
  with its rows and the note.
- Test 30 (concurrent_fetches): the forged record holds the project's repository quota in force, in
  16 MiB rows, plus eight, whatever repo_quota_factor is.
- An operation's replicate step (create's and a switch's first copy, a restore's before the wipe, a
  delete's last) counts its copies against `ReplLoopMax` of the repository quota (`repo_quota_factor`
  times the disk quota), as its doc says; it was given the disk quota. At factor 3 or more a full
  repository needs more copies of 1280 MiB than the disk-quota bound allowed (a 24 GiB repository: 20
  against 18), and the step ended `replication_incomplete` though each copy made progress. At factor 2
  the old bound held by bytes, so nothing changed in practice there.
- The daily upload budget stays twice the disk quota, as `project create --help` says; bklimit's comment
  said twice the repository quota (equal when the two quotas were). A replication that meets the budget
  pauses until the next UTC day, and an operation's replicate step that meets it fails
  `replication_stopped`.
- Proof on the node (final tree): test 35 passes (1321 s; gap 0B..12, 8 segments; restore to latest
  replays through 0A, 1 of 9 rows); a time between the set's stop and the gap is refused at submit
  with the gap conflict and the certainly reachable time. Test 30 time_after_the_archive passes (489 s;
  restore 1m47s, the note with the last replayed commit). Before the change, the idle-project case
  failed `target_not_reached` at T6 after 2m41s, the project left restoring.

### 2026-12-03 — Operator gaps for a first production node

- `scripts/install-node.sh` now sets every host setting `node check` blocks on, persistently: adds `fs.file-max = 9223372036854775807` and, only where the host has 0, `kernel.yama.ptrace_scope = 1` (kept on reruns, a higher value never lowered); refuses a kernel without Yama before writing anything. `process-visibility` (pooler `/proc` hidepid) stays the operator's, documented.
- Release route honours `SP_SVC=1` and pulls the Realtime, Storage and Edge Functions images by digest; source route is `make images PULL_ONLY=1 SVC=1`. Documented in `docs/node-install.md` ("The services' images").
- New docs in `docs/node-install.md`: sizing (measured figures only, the rest "not measured"), the full node file key table, dashboard sign-in (no bundled auth service; redirect URI, token claims, members, DNS/TLS), going back (no downgrade supported), several nodes (independent installations), removing a node. `docs/operations.md`: the alert document and delivery, the dead-man address (stored, not requested by this release).
- Backups wording aligned everywhere: projects on a production node have no backups; layout 2 is development only; the control plane is backed up on every node.
- Tests: `TestInstallScript_SetsTheHostSettingsNodeCheckRequires` (agent), `TestNodeFileDoc_TableNamesEveryKey` (nodecfg), `TestRemovalDoc_NamesEveryInstalledFile` (supapaced), new ptrace/no-Yama subtests in `TestInstallNode_ScratchRoot`, SP_SVC cases in `TestInstallNode_FromRelease`. The CI host-install job pulls with `SVC=1` and asserts the service images by digest and the new sysctl values.
- A rerun of `scripts/install-node.sh` keeps the `kernel.yama.ptrace_scope = 1` line only while the host reads 1: a host raised to 2 or 3 since is neither lowered nor made to fail the run (test: reruns at 2 and 3). The removal steps take Docker's drop-in away first (stopping the tables unit otherwise stops Docker, and Docker's next start brings both units back), and remove from `/etc/docker/daemon.json` only the keys init added. Every script-installed node has the node id `local`; the "Several nodes" section says to tell nodes apart by the alert destination, and not to edit `node_id` after the first start (a second node row makes project creation fail).
- The node file table has a row for `dashboard_mcp`.

### 2026-12-03 — Every project is created with backups; a refused restart puts the stored quota back

- This entry replaces the backups line of the one before it: `adminapi.DefaultLayout` is 2. A create gets layout 2 (`--layout` at a create is taken on a development node only). A restart raises a layout-1 project to layout 2 unless it carries `--layout 1`, which is taken on any node and refused for a project at layout 2. A project of an older release stays at layout 1 until such a restart; `node check` (`real-data-ready`) counts them.
- A create at layout 2 and the raise are refused before anything changes while the repository filesystem lacks room (`repoRoom`, `repoNeedMB`): `409 repository_full` below 256 MiB for a create, below the project's disk usage plus 256 MiB for the raise; `503 repository_unavailable` when the repository root cannot be read.
- Restart S1 sets a larger disk quota before it makes the spool directories and puts the stored one back when S1 itself fails. `quotaBack` does the same when the restart ends failed after S1 and before its own bump (R2 refused for the node's connection ceiling, or its attempts spent there; a project another operation has bumped since is left to that operation): without it the larger limit stayed in force on a served project whose configuration named the old one, and the next restart's R3 would set the old one with the cluster stopped. Test: `TestRestart_RefusedAtTheDrainPutsTheStoredQuotaBack`.
- Restore, as merged with it: the source is decided before the set; a time inside a set's stop second is served from the set before it or refused with the times that are accepted; a running spool drop is refused before the gaps are read; the recover job reads the recovery start's last FATAL or PANIC line (`Agent.RecoveryEnd`) and keeps it in the job's message.
- `docs/operations.md`, "Project check rows", names `service-logins` and `scheduled-jobs`; `TestOperationsDoc_NamesEveryDriftRow` (bootstrap) holds the section to the frozen set. The upgrade section says that the first start of this release re-creates each project's cluster once. `docs/node-install.md` says that an MCP token of a member stored under another issuer is taken.

### 2026-12-03 — Operator questions answered in the docs

- `docs/operations.md`: `project restore` command section (`--to` latest / RFC 3339 with offset / WAL position with optional `lsn:`, `--timeline`, `--from`, `--accept-gap`, refusals); "The off-site store" (`offsite set` flags and store requirements, `offsite show`, `offsite check` rows, record and exit codes); "The escrow set" (`escrow show [--part kek|rest]`, `escrow ack`, when the rest part changes); "The control-plane store" (only `supapaced recover` restores it); "Monitoring" (node/project check, journal, alert documents; dead-man address never requested; no metrics endpoint); new Known limits.
- `docs/node-install.md`: pooler hosts' DNS and certificate (`*.<label>.<domain>`, ports 5432/6543); "Smoke test after install"; node file table corrected (`images` kept across upgrades, `offsite_window_s` read by nothing).
- Storage stated as not built in this release (README, services' images, Known limits): `service enable … storage` ends `not_built`, the gateway serves no `/storage/v1/`.
- Open code gap: Storage is unbuilt while its probe path is unrouted. (The two other gaps found here, the image upgrade and the dead-man request, are closed by the next entry.)

### 2026-12-03 — Pinned-image upgrade and the dead-man request

- `supapaced images upgrade [--dry-run]` moves the node file's `postgres`, `postgrest` and `control_plane` images to the running build's `images.lock`. Refuses: a node-file image the lock does not name (a newer build's, so a downgrade), a lower version, a PostgreSQL major change (data directory format), an image not yet in Docker. Writes the node file only; no-op when nothing moves; the daemon applies it at its next start. Release rule: a lock that moves one of those keys keeps the replaced image as a `<key>@<version>` row.
- Node check row `images` (informational): running containers on another image than the node file names (a project's own image counts as right) and a node file the daemon has not taken yet. Recover rule documented: an escrow set is recovered by the build whose lock pins its control-plane image.
- The dead-man address is now requested every 5 minutes from the alert sender's round, only when the daemon's repair round has ended healthy since the previous request (contained, containers listed, round completed); a failing or stuck round stops the requests. Same outbound rules as alert delivery. The record is in `/run/supapace/deadman.json` and shown by `supapaced alert show`.
- Tests: `TestUpgradeImages_*` (nodecfg), `TestImagesUpgrade_*`, `TestNodeCheck_ImagesRowNamesWhatRunsAnOlderImage`, `TestEnsureActive_MarksAHealthyRound`, `TestAlertShow_DeadmanRequests` (supapaced), `TestDeadman_*`, `TestDeadmanState_SavedAndLoaded`, `TestDeadmanStanza` (alert).

### 2026-12-03 — Image upgrade: history rule enforced, escrow ordering, one writer at a time

- `nodecfg.UpgradeFrom` (`v0.1.0`) is the oldest release an upgrade is supported from. `TestLock_KeepsEveryImageOfAnUpgradableRelease` compares the lock with the lock of every release tag from `UpgradeFrom` on: each `postgres`/`postgrest`/`control_plane` image those named must still be named under the same key (row or `<key>@<version>` history row). It skips outside a checkout with tags and fails in CI without them; the unit CI job now checks out with full history.
- An image the lock does not name is refused with both readings (older than `UpgradeFrom`: step through a release in between; a newer build's: no downgrade; no release's: restore the last node file). Two rows giving one image two versions are a lock error. Only the key's own rows count.
- `recover` accepts a control-plane image that is the lock's own or a same-major history row; `escrow show`/`ack` (and the node check's escrow row) refuse while the node file's control-plane image is neither. So a set always names a build that recovers it, whatever the order of `escrow ack` and `images upgrade`.
- Docs: re-acknowledge after every upgrade, because backups taken after a schema-raising upgrade are refused by an older build.
- `supapaced init` and `supapaced images upgrade`, the only writers of `node.json`, hold a non-blocking lock on `/etc/supapace` for their whole run; the daemon never writes the file.

### 2026-12-03 — An operator-run image upgrade; the dead-man request

- `supapaced images upgrade [--dry-run]` moves the node file's `postgres`, `postgrest` and `control_plane` images to the running build's lock. It refuses an image the lock does not name (a newer build's), a lower version, a major change of postgres or the control plane, and an image not yet in Docker. It writes the node file only; the daemon takes the images at its next start. `init` and `images upgrade`, the node file's only writers, hold a lock on its directory.
- The lock keeps a history row per key. `UpgradeFrom` names the oldest release an image upgrade is supported from; a test compares the lock with every release tag's lock from it on (CI checks out the tags) and fails on a missing row, a major change, or a history row newer than its key's row.
- `recover` accepts a control-plane image that is the lock's own or a history row of the same major; `escrow show` and `escrow ack` refuse any other, so an escrow set always names a build that recovers it.
- `node check` gains the informational row `images`: running containers on another image than the node file's, and a node file the daemon has not taken yet.
- The alert sender makes the dead-man request every five minutes, with the node's stanza, only when the daemon's repair round has ended healthy since the previous request and the sender can read its pending alerts. The health mark uses a monotonic reading. `supapaced alert show` reports the last success, the last failure and why a period made none.
- Docs: the upgrade procedure, the history-row rule, re-acknowledging the escrow after an upgrade, what the dead-man receiver must expect.

### 2026-12-03 — The wiped-node drill holds its jobs inside their deadlines

- `TestReach27_WipedNode` no longer pauses the restore's own push at its start (that push can end before the pause lands, and a restore cannot be asked for twice). It pauses a push of the project made busy by WAL switches, asks for the restore once with `--no-wait`, and waits for `waiting_job` at `T3`: no job of a subject is picked while another of its jobs runs (`pickJob`).
- Pausing a job's container does not stop its deadline: the agent removes a job when its deadline passes (`awaitJob`). The drill therefore pauses the second create's backup last, just before the restore is parked, and fails with a plain message if that pause has lasted to within 30 s of the backup deadline.
- `parkRestore` (test/reach/backup_test.go) is shared with the dashboard membership test, which also checks the project is `restoring` while parked.

### 2026-12-04 — Release v0.3.0

- The escrow document names `v0.3.0` (`supapacedVersion`, cmd/supapaced/escrowcmd.go); it is a constant unless the build sets it at link time, so a release commit moves it.

### 2026-12-04 — An issuer that offers only the authorization-code flow

Three changes so that a standard OpenID Connect issuer can be used: code flow with PKCE for the
dashboard, a default role for user tokens without a `role`, and replacing a project's issuer
key set after its create.

**Dashboard sign-in: `--flow code`**

- `dashboard issuer set` takes `--flow implicit|code` (default implicit; a row of an older build
  is implicit), and for code `--token-url` (required), `--client-secret-file`, `--token-ca`.
  Schema version 9 (`migration_9.sql`) adds `flow`, `token_url`, `client_secret`, `token_ca` to
  `dashboard_issuer`. The command replaces the whole row: a registration set again without the
  secret file has no secret.
- The dashboard file gains one optional last member of `issuer`, `"flow":"code"`; absent for the
  implicit flow, whose file is byte for byte what it was. Nothing else of the code flow is in the
  file: token endpoint, sealed secret and CA stay in the store.
- Who calls the token endpoint: the daemon. The gateway has no route out of the node (F2) and
  that is unchanged; **no nft rule was added**. The gateway asks over the wake socket,
  `POST /v1/code {"code","verifier"}` → `200 {"id_token"}` | `502` refused | `504` no answer
  (`wakesock.CodeHandler`, optional as `FnHandler` is; a handler without it answers 404). The
  request names nothing but the code and the verifier. The daemon's `codeExchange`
  (cmd/supapaced/dashcode.go) reads the stored registration at each call, opens the secret
  (`secrets.OpenNode`, name `adminapi.ClientSecretName`) and calls `tokenep.Exchange`; the
  redirect URI is built from the node's studio domain.
- `internal/tokenep`: one request, https only (checked again at use), no proxy, no redirect
  followed, TLS 1.2+, system roots or the registration's CA alone, 5 s in all, 16 KiB header,
  64 KiB body of `application/json`, no retry, no connection kept. Public client: `client_id`
  in the form. With a secret: HTTP Basic (each part form-encoded), no client in the form. Errors
  are `ErrRefused` (a 4xx, no usable `id_token`) or `ErrUnavailable`, wrapped with a fixed
  reason; nothing the endpoint sent is in one. Caller rule: only the daemon calls it, with a
  registration from the store.
- Bounds: 4 exchanges in flight, at the gateway and in the daemon (the wake socket has 16
  connections; wakes keep 12). At the gateway a fifth waits up to 2 s for its turn
  (`exchangeWait`), so one browser's tabs or several people at once queue. Redemptions are
  paced twice, in this order and both before a code is remembered as sent: per source (an
  IPv4 address, an IPv6 /64) 1 a second with a burst of 10, then all together 5 a second with a
  burst of 20. Beyond a bound: the fixed 503 page. Known limit: five or more addresses can
  still spend the shared bucket (a made-up attempt cookie and state reach the redemption).
  The daemon logs each reason at most once a minute and has no pace of its own.
- The redirect address comes from `dashcfg.CallbackURL(studio domain)` on both sides (gateway
  and daemon); the studio domain is lower-case labels without a trailing dot wherever it is
  read (`nodecfg.ValidDomain`: node file and the gateway's `dash/domain`).
- The PKCE key is HKDF-SHA256 of the assertion key's seed (info `supapace dashboard pkce v1`).
- `--client-secret-file` readable by group or others is refused by the CLI. The secret travels
  as HTTP Basic, each part form-encoded (RFC 6749 2.3.1); `client_secret_post` is not offered.
  Any https token endpoint is taken, private and loopback addresses included (deliberate).
- Gateway (`internal/gateway/dashauth.go`): state `c1.<target>.<a>.<n>.<p>` for the code flow
  (`v1.` stays the implicit one; a state of one flow is none of the other's); nonce
  `SHA-256("c1." R)`; PKCE verifier `b64url(HMAC-SHA256(K, a "." R))` with K derived from the
  assertion key at load, computed again at redemption, stored nowhere; challenge S256.
  The callback of a code-flow issuer is `GET sign-in/-/auth/callback?code&state` (no post), reads
  no cookie and redeems nothing; the relay page posts `code` and `state` to the target's session
  endpoint, which redeems only after the attempt's cookie is there exactly once, then runs
  `jwtx.VerifyID` and the `auth_time` rule unchanged. Each endpoint reads its own flow's field
  only (`code` or `id_token`).
- A code is sent once: `Dashboard.firstUse` keeps the SHA-256 of the last 4096 codes for 20 min
  (oldest forgotten first; lost at a gateway restart, where the issuer's own single use and the
  cleared cookie remain).
- Sign-in causes: sixteen now. `exchange_refused`, `exchange_unavailable`, `code_replayed` are the
  last three counts of the minute's line.
- The client secret is sealed with the node key in the row; `issuer show` says `client_secret`
  `"set"` or `"none"`. It is in no file of the gateway, no log line and no error.

**User tokens without a `role`: the project setting `default_role`**

- `project settings REF --set default_role=ROLE` (settings document member `default_role`; off by
  default, and off is today's refusal `token has no role`). ROLE must be one of the project's
  `user_roles`; the API refuses anything else (400), the settings document refuses a forbidden
  or malformed name, the route file refuses a default that is not in the entry's user roles,
  and the REST rendering refuses one that is not a listed, non-forbidden role.
- Where the role is decided, traced: the gateway verifies every credential in `project.verify`
  and forwards the bearer unchanged; PostgREST verifies it again and takes the role from
  `.role`; Realtime verifies against its tenant row's key set and takes the role from the token;
  the function runtime checks signature and `exp` only; the MCP endpoint has its own tokens.
- Gateway: `jwtx.VerifyOptionalRole` + `jwtx.CheckRoleDefault`. Only an issuer-class key's token
  whose payload has no `role` member gets the default. A `role` that is present in any form
  (also null, "", a number) keeps the old rule; anon and service_role tokens must still name
  their own role; a claimed role that is not listed is refused, never replaced. `jwtx.Verify`
  and `CheckRole` are unchanged for every other caller. The audience check is unchanged.
- PostgREST: `db-anon-role` is rendered as the default role (`pgconf.PostgRESTConfig.NoRoleRole`;
  `anon` when unset). Measured on the pinned image (v16.5) with a stand-in database: a token
  without `role` runs as that role and its claims gain `role` (so `auth.role()` answers it), a
  token with `role: anon` runs as anon, a claimed role is unchanged, `role` null/number/"" is an
  error. **Caller rule this adds:** `db-anon-role` is also the role of a request *without* a
  token, so with the setting on, the invariant "the gateway forwards nothing without a
  credential it verified, and only the gateway reaches port 3000 (B11)" carries more than it
  did. The wake probe (`restReady`, loopback in the container's namespace) reads the status
  line only.
- The settings operation treats the role as REST configuration and route member at once: G2
  drains the route and replaces the container, G4 writes the route with the member. A change of
  the role alone never rewrites the route in place.
- **`default_role` needs an audience list**: the settings API refuses (400) the role while no
  `aud` is set or stored, and the removal of `aud` while the role is set (checked on the merged
  document). Below the API the gateway gives the role to no token of a project without a
  list, whatever the route file says (a settings document stored by an older build or a
  restore reaches the route file unchecked); the route file itself is not refused.
- Who can open the REST port (it matters because a token-less request there runs as the
  default role): only the gateway. B11/B12 are the only accepts of a new connection to port
  3000 and name the gateway as source; a project bridge admits the cluster's port alone (B3);
  a function runtime is routed to public addresses only (F15) and reaches on its bridge the
  gateway's listener and the pooler (B28, B29). Pinned by
  `TestRender_OnlyTheGatewayOpensTheRESTPort` (internal/nft); the node tests of the closed
  lists show it with packets. A function reaches REST through the gateway, with a key.
- Realtime: no default exists there and the gateway cannot add one (it signs nothing). The door
  refuses a token without a role with its own message; a token inside a socket is Realtime's.
- Functions: `verify_jwt` accepts the token when the setting is on; the runtime decides no role.
- Not proven here: the whole path on a node (gateway → PostgREST of a real project with RLS),
  and Realtime's own refusal of an in-socket token without `role`.

**Replacing a project's issuer key set**

- `supapace project issuer set REF --jwks FILE` → `PUT /v1/projects/{ref}/issuer-keys {"jwks"}`.
  Same parser and bounds as create (`adminapi.issuerKeySet`, shared by both). The store's
  `ReplaceIssuerKeys` replaces the issuer-class rows in one transaction and refuses a set that
  holds one of the project's platform keys by kid or by modulus (create checks the kid only),
  a project that is not active, restarting or restoring, and more than 16 keys.
- It is applied by the rotation path, not by a queued operation: `ops.SetIssuerKeys` commits and
  then runs `rotateSteps` (route entry until the gateway serves that generation, REST key set
  with its reload and Realtime's tenant row, function files); the keys' converger repairs a stop
  between steps. No operation kind and no migration were added. Answer `200` with `rotation`, or
  `503 not_in_force` naming the step.
- A token signed by a removed key is refused at the gateway once the command answers without an
  error (`token kid is not a key of this project`); there is no grace period.
- Realtime's copy is written through Realtime's own tenants API (`rtadmin.PutKeys`, the key set
  alone) and read back by SQL; Realtime ends the project's sockets when the set changes, so a
  socket opened with a token of a removed key does not outlive the replacement. The replacement
  leaves one log line (ref and kids); it is no operation.

**One provider for the dashboard and for projects (`--shared-with-projects`)**

- `dashboard issuer set` no longer refuses every key of every project. A project's anon or
  service_role key is refused always, flag or not. A key that is a project's *issuer* key is
  refused unless the request says `--shared-with-projects` (`"shared_with_projects": true`): the
  operator's statement that the same provider signs those projects' users, accepting that
  whoever controls the key can sign anyone in to the dashboard as any member.
- The answer names the projects (`shared_projects`); the row records the acceptance
  (`dashboard_issuer.shared_with_projects`, added to migration 9, which no build had released)
  and `issuer show` reports it. It is recorded only when a project does hold a key of the set,
  and it is of that one registration: every later `issuer set` needs the flag again while a
  project holds the key. The refusal names the flag and the projects.
- The project side is not gated: `project create` and `project issuer set` take the dashboard's
  key as any other; the dashboard's next plain registration is then refused with that message.
- What separates the two when they share a key (one test per direction,
  internal/gateway/shared_issuer_test.go): an application's ID token at the dashboard is
  refused by `VerifyID` (aud must be the dashboard's client, azp too when present; and the
  nonce); the dashboard's ID token on a project API with `default_role` is refused **only** by
  the project's audience list; without a list the gateway gives the default role to no
  token. Both guides say so.

**The code flow in the suite**

- `sp-dashstub issuer` serves the code flow beside form_post, by what the request asks: a page
  whose form is a GET to the redirect URI with `code` and `state`, and `POST /token` (one
  redemption per code, 60 s, the authorization's redirect URI, PKCE S256, the client's id in
  the form or — started with `--client-secret-file` — HTTP Basic alone; the authorization's
  nonce, `max_age`/`auth_time` as before). A second line of the subject file is the `name`
  claim. `login_hint` (with `stub_name`, `stub_auth_time`) is a test client's own
  authentication and leaves the browser's session of the stand-in alone.
- Harness: `SUPAPACE_DASH_FLOW=code` (Makefile `DASH_FLOW=code` on `make reach-dash`) makes
  `dashSetup` register the issuer with `--flow code --token-url https://issuer.<base>:<port>/token
  --token-ca <node CA>`; the issuer's name gets one line in the node's `/etc/hosts` (the node's
  CA signs no loopback address, so the daemon calls the stand-in by name). The suite's own
  sign-in (`signIn`, `dashDrive`, `dashAttempt`) follows the flow: under code the node's daemon
  redeems the stand-in's code. Cases that post an ID token of the test's own making skip under
  the code flow (`dashImplicitOnly`): login_csrf, token_posted_twice, and four subtests of
  `client`; `client/code_flow` runs only under it (sign-in, no cookie, replay, another
  attempt's code, an ID token at both endpoints, callback refusals, `auth_time` after a
  log-out).
- CI: the `dash` job's matrix has `flow`; the unlisted leg runs the whole dashboard suite with
  the code flow, the listed leg its Browser tests with the implicit flow.
- Run on a local node with every table (see "Proven"): the dashboard's tests under the code
  flow, `TestReach50` and `TestReach79`. Not run locally: the suite's other tests under the
  code flow, and the listed-suffix configuration; the CI legs do both.
- A sign-in by the code flow needs the running daemon (it redeems the code): while the daemon
  is stopped a new sign-in answers 503 and is counted `exchange_unavailable`; open sessions go
  on. The implicit flow asks the daemon nothing. In the install guide.

**Proven, and how**

- Commits on `p5/oidc-fit`: 465c2ec code flow; e63df5e default role; 11c6a6e issuer key set;
  7d1f776 a figure in the guide; 3a7d0da `--shared-with-projects`; abda446 queueing of
  redemptions; 2401cdf the stand-in's code flow, the harness setting and the CI matrix; ff6e98e
  the per-source pace (a review patch, three hunks ported); 4e49d37 the audience-list guard;
  67f0209 one redirect address and small review fixes; dabc724 the REST-port pin; abda41f the
  node-level cases; e38acf7 a fixture the issuer-set case of `TestReach79` lacked; a74ab23 the
  daemon limit in the guide and `TestDash17` under the code flow.
- Unit level, each refusal with a control: the code flow's hostile cases (replay, another
  browser's state, mismatched verifier, flows mixed, tokens for another client, issuer, nonce
  or key, `auth_time` after a log-out, a redirecting, oversized, slow, plain-http, untrusted or
  non-JSON token endpoint, one address flooding); the default role on REST, GraphQL, Realtime
  and Functions; the audience-list guard in both directions; the shared-key rule in every
  case; one test per direction for one provider serving both; the issuer key replacement at
  the store, the daemon, the API and the gateway; the stand-in's token endpoint against the
  daemon's own client over TLS.
- Measured on the pinned REST image against a stand-in database: a token without `role`
  (also one shaped like an ID token, `aud` a string or a list) runs as `db-anon-role` and its
  claims gain that role; `role: anon` runs as anon; a claimed role is unchanged.
- On a local node with the flow-limit table, issuer registered with `--flow code` and
  `--token-ca`: every `TestDash*` test passes (398 sign-ins redeemed by the daemon at the
  stand-in over TLS); `TestReach50` with its `default_role` case and `TestReach79` with its
  issuer-set case pass. `TestDash11/typegen` failed once and passed alone: the test uses a
  member within the second the gateway takes to read a new dashboard file, whatever the flow.
- The browser sign-in suite under the code flow: every engine's sign-in cases and every
  engine's log-out run begin with the redemption bucket full (`dashPaceFull`). The suite signs
  in from one address and the gateway paces redemptions per address (ten, one a second), so an
  engine that inherited a spent bucket had a later sign-in answered `503`
  (`TestDash14_SignIn_Browser` two tabs in Chromium, the log-out run in WebKit). The product's
  pacing is unchanged.

## 2026-12-10 — sign-in set-up messages and guide
- `dashboard issuer set`: the issuer's `max_age` / `auth_time` requirement is now a `note:`
  line printed after the daemon accepted the registration. It was a `supapace:` line before
  the request, which read as the cause of any failure (a daemon that was down).
- A file flag that cannot be read (`--jwks`, `--issuer-jwks`, `--client-secret-file`,
  `--token-ca`) is named in the error: `--jwks: open PATH: no such file or directory`; the
  shared helpers `readFile` and `readJWKS` take the flag name.
- `--token-url`, `--authorize-url`, `--end-session-url`: unchanged. The daemon's refusal
  ("token_url must be an https URL ...") is already forwarded in the answer.
- `docs/node-install.md`: open sessions after a member's removal and `dashboard revoke`;
  how to use the stand-in issuer (flags, DER signing key, how the `kid` is formed).
- The backup worker image: `xz-libs` pinned at 5.8.5. Alpine 3.24 replaced 5.8.4 in place and
  `make images` answered `unable to select packages` in every job that builds the image; both
  package lists of `deploy/worker/Dockerfile` resolve again on the locked base.

## 2026-12-10 — sign-in after an outage, log-out wording, token audience reason
- Code flow: reloading the session page of a sign-in begun while the token endpoint was down
  re-sent the relay post without its login cookie (cleared by the first answer), so the gateway
  showed "did not keep the sign-in cookie". A re-sent post whose code the gateway already took
  now gets "This sign-in step has already been used", linking to a clean attempt; nothing is
  redeemed or verified for it, and a cookie-less browser still gets the retry and the cookie page.
- A code-flow session post that cannot redeem for now (paced, daemon down, no exchange) answers
  `303` to `/-/auth/unavailable` on the same host: a GET 503 page whose reload posts nothing again
  and whose Try again link starts a new attempt. Counts, cookie clearing and pacing are unchanged.
- Signed-out page: says the sign-in page's session ended and the projects logged out of are
  signed out "in this browser", true for a log-out from either host and never unconditional. The guide says `dashboard revoke`
  ends every session of a person (the copied-cookie sentence of that day is replaced by the
  server-side log-out below).
- `member add`: the reinstated-session line is a `note:` worded as a condition (no removal record).
- A user token refused for its audience is answered `token audience is not accepted by this
  project`, as other refusals name theirs. Guide: the stand-in's subject file and its TLS certificate.

## 2026-12-11 — wake socket directory mode, node check `wake-socket`
- The daemon made the wake socket's directory with `MkdirAll(0755)`, which the unit's
  `UMask=0077` turned into `0700`: the gateway (uid 65531, no capabilities) could not traverse
  it, so every code-flow sign-in ended `exchange_unavailable` and no sleeping project woke,
  with nothing in the daemon's log. The start now sets the directory `0755` explicitly and puts
  right an existing one (`ensureWakeDir`); every other directory a container of another uid
  reads was already set explicitly (agent `ensureDir`, `dashsock.Listen`).
- `node check` gains `wake-socket` (non-blocking): fails when uid 65531 cannot traverse the
  directory or open the socket, with the remedy. Documented in operations.md; the install
  smoke test checks it and, with the code flow, signs in once.
- The test node's daemon now runs under `umask 077` as the shipped unit does (node-init.sh);
  before, it inherited the container's `0022`, which hid the defect.
## 2026-12-11 — functions changes in force on return; drift hold re-read before a reload
- `functions env set`/`unset`, `deploy` and `delete` (and the key rotation's functions step)
  return only once the gateway serves the route entry they wrote (`writeFunctions` waits with
  `waitGateway`, at most `fnGatewayWait`); a gateway that does not load it is an error, not a
  silent success.
- The header secret file `gw` may carry a second line: the secret of the generation the
  gateway was last given (`FunctionsSpec.PrevGen`). Only an environment change and a delete set
  it; a key rotation's render never does. The runtime's main accepts it, in constant time, until
  `PREV_GRACE_MS` (5 s) after the file's write (its mtime), then refuses it again. Every request
  is decided on the file read for it (no secret cached from an earlier read), so a secret the file
  no longer names, a rotated-away one included, is refused from the write on. Before, a
  request carrying the previous generation's secret while the gateway's 1 s reload lagged the
  file was refused `403 forbidden` (a socket `502`).
- Drift check: the reload reads the drift hold again under the ruleset lock
  (`nft.EnsureRulesUnless`, `nft.ErrHeld`), so a hold taken while a check is under way stops its
  reload. The suite's `driftHold` takes and releases the ruleset lock once after making the file:
  when it returns no check that missed the hold is still reloading. The hold's rules (who may
  create it, `DriftHoldMax`, removed at every start) are unchanged. Not hold-aware by design: a
  daemon start (removes the hold, then loads) and the off-site resolver's `InstallSet` (a real
  change of the egress set, only when the declared endpoint's addresses change).
- CI: every job that runs a node uploads, on failure, the whole daemon log and the gateway's
  log (`docker logs sp-gateway`) as a 7-day artifact beside the console tail. They hold only
  the run's throwaway node values: the daemon never logs keys or environment values, the
  gateway's access lines carry no cookie, token, query or body, and no repository secret
  reaches a node job.
## 2026-12-10 — dashboard log-out ends the session on the server
- Sign-in gives each browser an id (`__Host-sp-browser`, sign-in host, 30 days, set again at every
  callback); the relay posts it as `browser` and every session token carries it (`bid`, required).
  Sessions made by an older build are refused: every person signs in once more after the upgrade.
- Log out records (issuer, subject, browser, not_before = now + 1) in the gateway's memory at once,
  so a copied session cookie of that browser is refused on every host of the node, including hosts
  past the chain's 16, before the log-out page answers; a door socket of that browser closes within
  15 s. Other browsers of the person (a ninth within a log-out's life ends them all), and MCP
  tokens, are untouched. Only a member's validly signed
  session (or an expired one not yet ended, issued under 8 h ago) records one; a hop records nothing.
- The gateway sends the record to the daemon on the wake socket (`POST /v1/logout`, one in flight,
  2 s); the daemon stores it (store v10, table `browser_logout`; 8 browsers per person, then one
  row for every browser; 4,096 rows) and writes it into the dashboard file (`logged_out`). Rows live
  8 h and a minute; a not_before more than that ahead is refused by the socket, the store and the
  gateway's load of the file. Not acknowledged: kept pending in gateway memory, resent every 5 s;
  the signed-out page says the node has not recorded it yet. Lost if the gateway is re-created
  first (an upgrade that changes it): `dashboard revoke` is the durable answer.
- The signed-out page states an outcome (recorded, pending, refused) only on a 60 s outcome token
  the start host signs (`dashtok.Outcome`, its own label), passed through the hops as `o`, of the
  browser whose id cookie the page is shown; otherwise one neutral sentence. Query flags select
  nothing.
- `dashboard show` gains `log_outs`; the sign-in line counts `log_out`, `log_out_pending`,
  `log_out_folded`, `log_out_full`. `dashfile.MaxBytes` is 80 MiB (the file at every cap, log-outs
  included). A gateway-only downgrade with log-outs in force freezes its table: never run one.
- A log-out's not_before is one second past the later of now and its own session's issue time: a
  session made in the second of an earlier log-out of its browser is issued a second ahead, and a
  log-out with it in that second ends it too. An expired cookie starts a log-out only when issued
  less than the longest session (8 h) ago: a revocation's row lives no longer, so a revoked copy
  never starts one. With the default 8 h sessions an expired cookie starts none; with shorter ones
  it may until 8 h after its issue.
- Later hardening: record only on a top-level navigation; coalesce the daemon's file rewrites of
  several log-outs.
## 2026-12-12 — install guide: the path to a production node, ports, renewal, sign-in failures
- `docs/node-install.md`: build prerequisites and the full source sequence (`make build`,
  `make studio` then `make images PULL_ONLY=1 DASH=1`, `SVC=1`, `POOLER=1`); `nofail` on both
  fstab lines and what the daemon does without a data volume (blocking quota rows, control-plane
  database refused, exit and restart every second); what "separate filesystem" means (another
  device: two partitions of one disk pass); repository sizing worked example, `replicator`
  named as `repo-capacity` names it; `--ack-escrow` for sessions without a terminal, output to a
  root-only file; `--dev` is one-way: remove, re-make both filesystems, reinstall; new
  "Ports and firewalls" (inbound 443/80/5432/6543, outbound needs, node tables are not a host
  firewall, `node check` does not see other firewalls); new "Renewing certificates" (the node
  renews nothing; `supapaced init` with the new pairs, gateway re-created within 60 s, in-flight
  requests cut); apport and `core_pattern` after reboot; a sign-in failure table (page, counted
  cause, usual cause); members are matched on `iss` and `sub` only, the node shows no `sub`;
  smoke test: a throwaway key set, create progress on stderr; removal: `docker rm -fv`, what
  stays, a clean-host check, data filesystems still hold the old node's data.
- `node check` row `core_pattern` names the usual cause and the remedy in its detail.
- `docs/functions.md`: a bundle may be built on the node. README's docs line lists the new sections.
## 2026-12-12 — operator gaps: subject on the non-member pages, certificate row, mount ordering, apport
- Gateway: the picker of a principal of no project and the `not_a_member` page of a dashboard
  host show the verified session's `sub` (escaped, `<code>` with `overflow-wrap:anywhere`, at
  most 255 bytes as `dashtok` bounds it) and one sentence for the operator; nothing else shows
  it. `Dashboard.refuseTo` carries it; rule 6 calls it. Tests: `dashsubject_test.go`.
- `node check` row `certificates` (not blocking): the served leaves (`tls/`, studio's and
  pooler's where configured) readable, valid and more than 30 days from expiry; the detail
  names file, names, days and the renewal step; a development node says so.
- `supapaced.service` and Docker's drop-in: `RequiresMountsFor=` both data paths (a path that
  is no mount point requires only the mounts above it).
- Install script: masks `apport.service` where present and not already masked and stopped
  (row `core_pattern`). `systemd-coredump` untouched: its pipe comes from a sysctl file the
  install's `90-supapace.conf` overrides.
## 2026-12-12 — gateway row says why; install refuses taken ports
- `node check` row `gateway`: when `sp-gateway` is not running, the detail appends the last
  `EnsureGateway` error (`Agent.gwErr`, cleared by a success; Docker's message only, one line, 300
  bytes); a host port in use adds the `ss -ltnp` remedy. Tests: `nodecheck_certs_test.go`.
- `scripts/install-node.sh`: refuses when something listens on TCP 443 or 80 (`ss`, else a bash
  connect probe), unless the `sp-gateway` container exists (a rerun). Tests: `install_ports_test.go`.
- Review fix: the port is read from the whole Docker message (Docker 28+ wording exceeds the
  300-byte cap; the userland proxy's names the port before `bind`); lines join with a space; the
  row's `sp-gateway absent` carries the error too.
## 2026-12-13 — dashboard admins: store, file, wake-socket member change, CLI
- Store v11, table `dashboard_admin` (issuer, subject, added_at; at most 64, `dashfile.MaxAdmins`):
  `AddAdmin` (ErrConflict when present, at the cap or for a bad principal), `RemoveAdmin`
  (ErrNotFound), `ListAdmins`, `IsAdmin`; `DashboardTable.Admins`. `migration_10.sql` pinned.
- Dashboard file: optional last member `admins` ([{iss, sub}], absent when empty; strict, no
  duplicate principal). `dashpush` renders it. `MaxBytes` still holds at every cap (79.5 MB).
- Wake socket `POST /v1/member` (`MemberChange` of six string members, each once, exact
  spelling; `MemberResult`; 403 not_admin, 404 no_project / not_member, 409 busy, 503 containment
  / unavailable; `MemberBound` 45 s on both sides, the listener's write timeout raised to it).
- Admin API: the member add and change lifted into `api.add` / `api.change`, which the HTTP
  routes and `adminapi.MemberChanger` (the daemon's `MemberHandler`, wired as `backend.member`)
  both call; HTTP answers unchanged; the log lines carry `by` (`operator`, or the admin's
  `iss sub`); an add now logs `member added`. `MemberChanger` reads `IsAdmin` first at every
  call, then the project (live, this node), then add / set-role / remove with the CLI's defaults;
  not_in_force becomes `in_force:false`; a 409 is `busy` (a full project included).
- Root socket: `GET /v1/dashboard/admins`, `POST /v1/dashboard/admins` (a widening: `grant()`),
  `POST /v1/dashboard/admins/remove`; each pushes the file. CLI `supapace dashboard admin
  add|remove|list`. Docs: operations "Dashboard admins".

## 2026-12-13 — the sign-in host's project page and its access module (gateway)
- `internal/gateway/dashpicker.go`: the new page (own style and script, admitted by hash).
  `GET /` fills `pickerData`; a dashboard admin (`dashTable.admins`, from the file's `admins`)
  gets the access module and `form-action 'self'`, anyone else `'none'`. `?done=<code>` shows
  fixed words to an admin only.
- `internal/gateway/dashadmin.go`: `POST /-/admin/member` on the sign-in host: method, form type,
  4 KiB; Origin of the sign-in host and `Sec-Fetch-Site` same-origin when sent; session; form
  token (SHA-256 of the session cookie's value, constant-time); admin; fields; one change in
  flight; `ChangeMember` over the wake socket (`SetMemberChange`, wired in `cmd/gateway`); 303 to
  `/?done=<code>#access`. One log line per change; causes `admin_change`, `admin_token`,
  `admin_not_admin`. A project host forwards the path as any other `/-/` path.
- Tests: `dashadmin_test.go`; old picker markup assertions updated; `inlineRE` reads tags
  attribute by attribute (a quoted value is no attribute name).

## 2026-12-13 — dashboard member change: one at a time, MemberWait, unclean-end log lines
- `fnWaker.memberSlot`: one wake-socket member change at a time (TryLock; a second is `busy`
  before the backend is called; held until the change returns). Root-socket routes untouched.
- `wakesock.MemberWait` = MemberBound + 5 s: the client's wait. The listener answers at
  MemberBound and may write until MemberBound + 2 s.
- `MemberChanger.ChangeMember` logs a warning for a change committed but not in force (cause: the
  not_in_force message) and for a failure other than the five refusals; actor and target as
  `%q %q`; `by` in the member lines is quoted the same way.

## 2026-12-13 — the project page in the dashboard's theme; its font; review fixes
- `pickerStyle`: the dashboard's light and dark theme values resolved to plain colours (its
  semantic tokens at the pinned commit), its control sizes, badges and cards. `pickerPolicy`
  adds `font-src 'self'` (form-action stays last); `pagesPolicy` is the other pages' again.
- `internal/gateway/dashfont.go`, `fonts/inter.woff2` (+ `OFL-inter.txt`): `GET /-/font/<name>`
  on the sign-in host, no session, `font/woff2`, cached a day; any other name 404. The heading
  and code families are not shipped (system fallbacks).
- The grant form's options name the project and its ref; a grant or role change with a space at
  an end of the subject or issuer is `invalid` (a removal is not); the gateway waits
  `wakesock.MemberWait`; the search's empty line counts every match; `inlineRE` reads any tag name.

## 2026-12-13 — public gate: reviewed binary files
- `scripts/public-binary.txt`: `<sha256 hex>  <path>` per line, `#` comment lines and blank
  lines; read from the index for `--staged` and `--tree` and from the newest commit for
  `--range`, as `scripts/public-allow.txt` is (`listFile`), never from the work tree. A
  malformed line or a path listed twice fails the check, and so does a line naming no regular
  file of that index or commit with the listed sha256 and a NUL byte (`loadBinary`; B17–B20):
  what is left unscanned is always a file of that tree.
- A blob's content is not scanned when its path is listed, the sha256 of its bytes is the
  listed one, it holds a NUL byte and it does not start with a UTF-16 byte-order mark, which
  is text the gate decodes (`checker.reviewed`; B21, B22); otherwise it is scanned as before.
  Path names are judged by every rule always. In `--range` a listed path's blob is never
  marked as scanned, so the same bytes at an unlisted path are still judged.
- Each line states that the file is a third-party binary taken unmodified from a named public
  source. Tests: `TestBinaryFile`, `TestReviewed`; `scripts/test-check-public.sh` B01–B16.
- `listFile` takes the index or tree entry of the path itself: a file under a directory named
  `scripts/public-binary.txt` or `scripts/public-allow.txt` is neither list (B11b–B11d).

## 2026-12-13 — the project page's heading and code fonts
- `internal/gateway/fonts/manrope.woff2` (latin, weights 200–800) and `source-code-pro.woff2`
  (upright, weights 200–900): the dashboard's heading and code fonts as its source tree ships
  them, unmodified, listed in `scripts/public-binary.txt`; licences `OFL-manrope.txt` and
  `OFL-source-code-pro.txt` (SIL OFL 1.1, upstream texts). `www.adobe.com` in the allow file
  (the latter's copyright line).
- `dashfont.go`: `fonts` serves `inter.woff2`, `manrope.woff2`, `source-code-pro.woff2`; any
  other name 404. `pickerStyle`: an `@font-face` for Manrope and for "Source Code Pro"; the
  policy's style hash follows the style (`cspHash`).
- Release archive (`scripts/dist.sh`, `internal/release/dist_test.go`) carries the two
  licences; `docs/node-install.md` names them and the three font paths.
- Tests: `TestFonts` (the three names, each served with its type and cache header, same-origin
  and cross-site requests, faces in the style); `TestDash28_AdminAccess_Browser` checks the
  three fonts load and that the heading and a project's ref use Manrope and Source Code Pro.

## 2026-12-14 — public gate: addresses at reserved top-level domains in content
- In a blob's content (`checker.rules`, the blob scan) an e-mail address whose whole domain
  ends in `.test`, `.example` or `.invalid`, case ignored, is no e-mail finding
  (`reservedMail`); every other match of the line still is one. Path names, messages, header
  lines and author/committer/tagger identities keep the rule as before (`checker.line`,
  `identity`). The host-name and deny-list rules see the line unchanged; the host rule never
  refused names under these TLDs. Tests: `TestRules_ReservedMailInContent`; script E02–E02i.

## 2026-12-14 — contracts for e-mail labels, sign-in reports and invitations
- `internal/mailaddr` (standard library only): `Form(s) (string, bool)` — 3 to 254 bytes of
  printable ASCII (0x21–0x7e), exactly one '@', not first or last; ASCII letters lowered —
  and `MaxBytes` 254. `dashfile.Email` / `dashfile.MaxEmailBytes` are its exported names;
  `jwtx`, `dashtok` and `wakesock` import `mailaddr` and stay free of the file's packages.
- Dashboard file: `Member.Email`, `Admin.Email` (optional last members, absent when empty, in
  `Email` form); `Project.Invites` ([{iss, email, role, exp}], optional after `mcp`; principal
  iss, e-mail in its form, role owner|developer|read_only, exp > 0, no repeated (iss, email);
  `MaxInvites` 64 a project, `MaxInviteRows` 4,096 the file). `MaxBytes` 80 → 120 MiB: the
  file at every cap is 117.6 MB (`TestCaps_WorstCaseFromTheConstantsFitsMaxBytes`). An older
  gateway refuses a file with these members: daemon and gateway are upgraded together.
- `jwtx.IDClaims.Email`: the `email` claim in its form, "" when absent, not a string, not an
  address or `email_verified` is false or "false"; never fails the token.
- `dashtok.Session.Email` (`email`, last, absent when empty, in its form); old sessions verify.
- Wake socket: `POST /v1/seen` (`Seen{iss, sub, email}`, exactly the three, at most 1 KiB;
  204 | 503 unavailable; `SeenHandler`, absent → 404; `SeenBound` 3 s, `SeenWait` 4 s;
  `Client.Seen`). `MemberChange.Email` (optional member): exactly one of sub and email, the
  e-mail in its form, else 400. `MemberResult.Result` also `invited` and `cancelled` (both
  sides, `memberResults`).
- Caps fixtures: the gateway's `capsWorstFile` carries member and admin e-mails and 4,096
  invitations (115.9 MB); `TestDashTable_AtTheCaps_GatewayHeap`'s bound 128 → 256 MiB (the
  read buffer alone is the file's size; measured 150–234 MiB, the heap's mapped size moves in
  large steps).

### 2026-12-14 — directory of sign-ins, invitations, member changes by e-mail (store schema 12)
- Store schema 12 (`migration_12.sql`; `migration_11.sql` pinned in `released_test.go`):
  `person(issuer, subject, email, seen_at)`, pk (issuer, subject), unique (issuer, email);
  `invite(ref → project on delete cascade, issuer, email, role, by_issuer, by_subject,
  created_at, expires_at)`, pk (ref, issuer, email); by_* both null = the operator. Functions in
  `internal/store/person.go`: `RecordPerson` (exclusive table lock; hand-over deletes the other
  subject's row; at `MaxPersons` 16,384 the oldest-seen non-member non-admin row goes, none →
  not stored), `PersonByEmail`, `PutInvite` (replace; `dashfile.MaxInvites` a project and
  `MaxInviteRows` a node → ErrConflict; FK → ErrNotFound), `DeleteInvite` (role "" any; expired
  rows deleted in the same committed transaction even when none matched), `PersonInvites`
  (oldest first), `ListInvites`. `InviteTTL` 7 days; every read filters `expires_at > now()`.
  `Member.Email`, `Admin.Email` (last fields, read by a left join on person) and
  `TableProject.Invites`; `dashpush` renders them (`Exp` = expires_at, unix seconds, floor).
  `TestPush_AtTheCapsStillParses` is back to ≥ 90 % of `MaxBytes` (115.9 MB measured).
- `adminapi`: `MemberChanger.change` → admin check → `live` → writer → by e-mail: issuer must be
  the dashboard's; role "" → `DeleteInvite` → cancelled / ErrNotMember; directory hit → `ensure`
  (the one add/change path, results as before); miss → `grant()` → `PutInvite` → invited (ErrConflict
  → ErrBusy via `memberError`). `ApplyInvite(ctx, inv, sub)`: project gone (not found, other node,
  deleting/deleted/purged/aborted) → delete; else `ensure`, then delete (role-matched, so a
  replacement survives an older run); membership is committed before the delete. Root socket:
  `POST /members` takes `email` (exactly one of subject/email) → doc with `result` and `email`,
  or `{ref, issuer, email, role, result:"invited", dashboard_generation}`; `GET
  /v1/projects/{ref}/invites`; `POST /v1/projects/{ref}/invites/remove {email[, issuer]}`;
  `POST /v1/dashboard/admins {email}` (directory only, else 404); lists carry `email`.
- Daemon: `fnWaker.Seen` (`cmd/supapaced/dashseen.go`) validates, ignores another issuer, records,
  starts one run per (issuer, e-mail) (a report during a run sets `again` with the latest
  subject). The run pushes when the label changed, then applies invitations oldest first, each
  waiting for `memberSlot` (now a 1-slot channel: `ChangeMember` still try-sends, busy at once)
  within `MemberBound`, stopping when the directory gives the address to another subject; a
  failure keeps it and logs one warning with %q-quoted strings. Runs use the wake socket's ctx and
  `d.bg`. Expired invitations leave the file through the push converger's next round.
- CLI: `member add REF --email E --role R` (result word on stderr), `member invites REF`,
  `member uninvite REF --email E [--issuer]`, `dashboard admin add --email E`; list rows show the
  address. Recovery report line names invitations (`test/reach/recovery_test.go`'s `reportLine`
  follows). docs/operations.md: "Dashboard e-mail addresses and invitations", upgrade-together note.

### 2026-12-14 — gateway: e-mail in the session, sign-in reports, the Team page
- `signedIn` signs `dashtok.Session.Email` from `jwtx.IDClaims.Email` and, when it is not
  empty, reports the sign-in (`wakesock.Seen{iss, sub, email}`) through `Dashboard.SetSeen`
  (`cmd/gateway` passes the wake-socket client): best effort, bounded by `seenWait`
  (`wakesock.SeenWait`, a variable for tests); an error is counted as the sign-in cause
  `seen_unavailable` (appended last to the sign-in line), never shown.
- Sign-in host routes: `GET /` the projects only, for everyone, `form-action 'none'`, no form;
  `GET /team` (`signIn.picker(query, true)`) for a dashboard admin, `form-action 'self'`; a
  signed-in non-admin gets `303 /`; without a session the answers of `/`, the login's return
  being `/team`. Project hosts have no `/team`.
- `POST /-/admin/member`: checks and their order unchanged; the form takes exactly one of
  `subject` and `email` (`dashfile.Email` form, else `invalid`; with `email` the `issuer`
  field is not read and `MemberChange.Iss` is "", the node's issuer); answers
  `303 /team?done=<code>`; codes `invited` and `cancelled` (in force; `pending` otherwise).
  The log line of a change by e-mail names `e-mail` in place of issuer and subject.
- Pages (`dashpicker.go`): one template, style and script for both, admitted by hash; top bar
  (node, "Signed in as" e-mail/name/subject, Log out), a sidebar of inline SVG icons that the
  script folds (`localStorage` `sp-nav`; open without script), ≤ 640 px a strip. `/team`
  (`teamData` in `dashadmin.go`): one row per (issuer, subject) over admins and members, by
  e-mail, the unlabelled last by subject; access chips highest role first, two shown and
  "+n more"; YOU/ADMIN/earlier-issuer tags; unexpired invitations with a cancel form. Sheets by
  `:target` only: `#invite` (role cards, project, e-mail) and `#p-<n>` per person (one form a
  project, the 0009 cost texts); ids are fixed or `p-<index>`, never file text. Without an
  e-mail in the session `/` keeps the subject footer and the old empty text.
- Tests: `dashteam_test.go` (session e-mail and reports, a failing or silent daemon, posts by
  e-mail and their refusal order, `memberChange`), `TestTeamPage_*` and `TestPicker_Email` in
  `dashadmin_test.go`; the pinned page and Location tests moved to `/team`.
- Sign-in reports in flight are capped at `maxSeenSends` (4, node-wide): a sign-in over the cap
  sends none and counts `seen_skipped` (appended last to the sign-in line), so wakes never wait
  behind reports on the wake socket; its invitations wait for the person's next sign-in, which
  the empty projects page says (reload, then log out and sign in again).
- The sheets' forms and role selects are `autocomplete="off"`: a reload never puts back, by
  position, a value of another row; each select shows the stored role.

### 2026-12-14 — an invitation written while its person signs in
- `api.invite` (`internal/adminapi/invites.go`) writes an invitation, then reads the directory
  again: a person whose sign-in was recorded between the directory's miss and the write (their
  run may have read the invitations before this one was there) is given the role at once
  through `ensure` (granted, changed or unchanged; the add or the change drops the
  invitation), by `MemberChanger.change` and by `addByEmail` alike. Test:
  `TestByEmail_SignedInWhileInvited` (the sign-in arrives at the containment check).

### 2026-12-14 — the narrow top bar; the source upgrade stops the daemon first
- `pickerStyle` (`internal/gateway/dashpicker.go`), ≤ 640 px: "Signed in as …" takes its own
  line below the brand (`order:1;flex-basis:100%`) and Log out stays at the right of the first
  line; the address is never cut. Wider layouts are unchanged.
- `docs/node-install.md`, "Upgrading": the source steps now stop the daemon before
  `make images` and start it last, as the release steps do — a running daemon re-creates the
  gateway within 60 s of its image changing, which would run a new gateway against an old
  daemon.

### 2026-12-14 — CI: a run lasts as long as its longest job
- A run took about 175 minutes: 13 of unit tests that every node job waited for, then the
  longest node job (reach-backup's second leg, 159: tests 29 and 30 take 58 and 53).
- `.github/workflows/ci.yml`: the node jobs need `public` only; reach-backup has five legs
  (06/14/20–26; 28/33/34/35/49; 29; 30; 31/32 and the wiped-node drill, `drill: true`); dash's
  unlisted configuration has two parts that together name every test once (`-test.run
  '^TestDash'`, `-test.skip '^TestDash'`), the listed one is the part `browser`; svc has the
  parts `suite` and `browser`; artefact and concurrency names carry the part. A tag's push
  runs no reach-backup, dash or svc job (master's run on the same commit has them).
- The host job removes the hosted image's third-party package lists before `apt-get
  update` (the distribution's `ubuntu.sources` stays): one of them answering 403 failed the
  whole update.

### 2026-12-14 — dashboard resolve: the project's pooled host, user and ports
- `dashsock.ResolveAnswer` has four optional members, present together only when the server's
  `PoolerLabel` is set (the node's pooler label; set before `Serve`, empty means none):
  `pooler_host` (`poolcfg.Host(domain, label, ref)`, as `project connection` prints it),
  `pooler_user` (`<login>.<ref>`), `pooler_session_port` (`poolcfg.SessionPort`) and
  `pooler_transaction_port` (`poolcfg.TxnPort`). Every member role gets them, whatever the
  purpose (names and ports only); without a label, and from an older daemon, none is present.
- `dashsock.Login(role)` is the one role→login mapping: `postgres` for owner and developer,
  the read-only login for read_only, "" otherwise. `adminapi`'s connection uses it and keeps
  only the login→secret map. Test: `TestResolve_PoolerMembers_OnlyWithALabel`.

### 2026-12-14 — the dashboard's connect sheet: Server, Direct and ORM
Patches 0074–0081 (`0074-context-pooler-in-resolve-and-settings`, `0075-connect-server-direct-orm-tabs`,
`0076-connect-password-note-by-login`, `0077-context-pooler-host-in-project-domain`,
`0078-connect-prisma-tls-errors-cli-export`, `0079-connect-deployment-mode-unknown-not-cli`,
`0080-connect-password-note-every-direct-type`, `0081-connect-databases-failure-jdbc-quoted-export`).
This entry supersedes the connect-sheet sentence of "Studio: one project per origin, what is
hidden" (2026-12-01): the sheet offers Framework, Server, Direct and ORM.

Contract (control plane → Studio's server, the resolve answer). Optional members, all four or
none: `pooler_host` (`<ref>.<label>.<domain>`, the domain being that of `api_url`), `pooler_user`
(`<login>.<ref>`, the login of the member's role class: `postgres` for owner and developer,
`supabase_read_only_user` for read_only), `pooler_session_port`, `pooler_transaction_port`
(distinct integers 1–65535). `checkResolve` refuses a partial set, a host of another project or
domain or a deeper name, a login of the other class and equal ports (503 `project_unavailable`, as
any malformed answer). None = a node without a pooler, also an older control plane, and a cache
entry written before them. `ResolveAnswer` and the context carry them.

To the browser. One place: the project settings answer's `pooler`
(`{host, user, session_port, transaction_port}` or `null`, `projectPooler()` in
`lib/api/self-hosted/settings.ts`). Names and ports only. `db_host`, `db_port` and `db_user` of the
settings and databases answers are unchanged (still the API host, 5432, `postgres`); no client
string off the hosted platform is built from them.

The sheet (`components/interfaces/ConnectSheet/`), when not on the hosted platform:
- `useAvailableConnectModes` → `SELF_HOSTED_CONNECT_MODES` (framework, server, direct, orm);
  the MCP command stays removed (0046). Description "Choose how you want to connect to this project".
- `useDeploymentMode` reads a pending or failed deployment-mode answer as self-hosted (upstream
  read it as the CLI, whose strings name the database's own host and login).
- `useSelfHostedPooler({enabled})` → `{pooler, isError, retry}` from the settings answer
  (`poolerOfSettings`): `pooler` undefined while loading or failed, null without a pooler; asked
  only while the sheet is open. `PoolerUnavailable` renders a loader, `NO_CLIENT_ENDPOINT_TEXT`,
  or `AlertError` with subject `POOLER_ERROR_TEXT` ("Could not read this project's connection
  details") and a "Try again" button. Direct also waits for the databases answer:
  `DatabasesPending` gives its failure the same line and retry (refetching the databases).
- Direct and ORM with a pooler: `poolerUri` =
  `postgresql://<user>:[YOUR-PASSWORD]@<host>:<port>/postgres?sslmode=verify-full`
  (`PASSWORD_PLACEHOLDER` is `[YOUR-PASSWORD]` off-platform). Methods session and transaction only
  (a restored `direct` reads as session). The parameter list adds `sslmode`; the .NET form says
  `SSL Mode=VerifyFull`. Prisma (`forPrisma`) uses `sslmode=require&sslaccept=strict` instead
  (its engine reads verify-full as prefer), the transaction URL with `pgbouncer=true`; Drizzle keeps
  verify-full. Without a pooler both tabs show only `NO_CLIENT_ENDPOINT_TEXT`.
- Notes: `PasswordEncodingNote` on every Direct type and on Prisma/Drizzle: `DATABASE_PASSWORD_NOTE`
  for owners and developers, `READ_ONLY_PASSWORD_NOTE` for a read-only member. `RootCertificateNote`
  ("psql and other libpq clients need a root certificate for verify-full: set
  `PGSSLROOTCERT=system` (libpq 16 or later) or the path of your CA bundle.") under every Direct
  type except JDBC, and in the CLI export. JDBC gets no line: the variable is libpq's.
- The agent skills step is dropped from Direct and ORM off the hosted platform; Framework keeps it.
- Server: steps `server/keys-install` (`npm install @supabase/supabase-js`), `server/keys-env`
  (`SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`), `server/keys-client` (the
  `createClient(…, { auth: { persistSession: false, autoRefreshToken: false } })` snippet and the
  row-level-security sentence). The service_role row reuses `useRevealedSecret({id:'service_role'})`
  and `useCanRevealKeys`: an owner's click asks `api-keys/service_role?reveal=true`, the value is
  cleared after `AUTO_HIDE_MS` (10 s); others read `OWNER_ONLY_TEXT` (0060's wording), which wraps
  (`KeyRow isNote`), and get no button. Values carry `data-connect-prompt-ignore`: a copied prompt
  names the variables, never a value. Upstream's `@supabase/server` steps stay for the hosted
  platform only.

The table editor's CLI export (`components/grid/components/header/ExportDialog.tsx`) off the hosted
platform: `psql "postgresql://<login>.<ref>@<pooler host>:<session port>/postgres?sslmode=verify-full"
-c '<COPY …>' > '<table>_rows.csv'` and `pg_dump -d "<same>" --table='<schema>.<table>' … >
'<table>_rows.sql'`; without a pooler `PoolerUnavailable` replaces both tabs. `shellQuote` single-quotes
the statement, the table pattern and the output file (on every platform), so a table name is never
shell text. Other renderers of `db_host`/`db_user`/5432 checked: the delete-project backup
instructions and the pooling-modes modal render only on the hosted platform; the connection popover
asks the databases only there; the DuckLake form's `host:5432` is a placeholder.

Tests: `__tests__/SelfHostedConnect.test.ts`, `__tests__/SelfHostedTabs.test.tsx` (URI, PSQL,
JDBC, .NET, Python, parameters, notes, Prisma and Drizzle exact strings, read-only login),
`__tests__/ConnectSheet.selfhosted.test.tsx` (the sheet on Direct with MSW answers: pooler, none,
loading, failure and retry of settings and of databases, a held-back deployment mode),
`ExportDialog.test.tsx` (pooler, none, a table named as shell text), `content/server/keys-env/content.test.tsx`,
`lib/api/self-hosted/settings.pooler.test.ts`, pooler cases in `dash-socket.test.ts`,
`hooks/misc/__tests__/useDeploymentMode.test.ts`; upstream's tests of the self-hosted strings, the
methods, the skills step and `lib/warehouse.test.ts` (the literal placeholder) are changed to match.
Known limit: upstream's `WarehouseTab.test.tsx` still asserts `[YOUR-DATABASE-PASSWORD]` off-platform;
the build does not run it (the warehouse tab is not offered), and its line names a host the public
gate refuses in an added line.

### 2026-12-14 — the connect sheet's end-to-end tests (TestDash30)
- `test/reach/dash_connect_test.go`. `TestDash30_ConnectSheet` checks, over HTTP, the settings
  answer's `pooler` for the owner, developer and read_only of A. The test wants exactly
  `{host, user, session_port, transaction_port}` with the member's login on a node with a pooler
  label, and null or absent otherwise. None of the sheet's six reads holds A's database password,
  A's service key, the read-only login's issued password (pooler node), or a connection string
  with a password.
- `TestDash30_ConnectSheet_Browser`, in Chromium, opens the sheet by its query
  (`?showConnect=true&connectTab=direct|orms|server&method=…&framework=prisma|drizzle`):
  - **owner:** the four tabs; the Direct and ORM strings, or the no-endpoint sentence; Server's
    reveal; the auto-hide, within 7–13 s; a Copy prompt holds no key (the clipboard is replaced in
    the page). Each GET `/api/` answer the page read is fetched again and searched.
  - **developer and read_only:** the refusal, with no reveal button; the member's login in Direct.
  - **`the_string_connects`** (pooler node only, `needPooler`): the owner's two strings, with
    `project connection --role owner`'s password in place of `[YOUR-PASSWORD]`, are parsed by pgx
    and dialled at the pooler's ingress. TLS is verified under the string's host against the
    node's CA. Each runs `select 1`; the password is masked in a failure.
- Strings: the note is checked by login (the read-only login's own sentence for a
  read_only member, on Direct and ORM). Prisma's strings must be exactly
  `?sslmode=require&sslaccept=strict[&pgbouncer=true]`; Direct and Drizzle stay verify-full. The
  root-certificate line must sit under Direct. A developer's owner-only sentence must not be cut:
  no leaf element showing it has `scrollWidth > clientWidth`. Subtest `export_cli` (owner) opens
  the table editor's "Export table via CLI" for a scratch table. It wants `psql "<pooler session
  string without password>"` and `pg_dump -d "<same>"`, or the no-endpoint sentence, and never
  `@<ref>.<domain>` or `-h <ref>.<domain>`. `the_string_connects` dials Direct's verify-full
  strings only: pgx would send Prisma's `sslaccept` to the server as a runtime parameter.
- Other types: the owner's Direct also opens the PSQL and JDBC types. Each wants the
  pooler's host, the login and the password note, and never the API host as a database host. The
  root-certificate line must show for PSQL and must be absent for JDBC. `export_cli` wants
  single-quoted `-c 'COPY (…'`, `--table='public.<t>'` and output files.
- `dashWalkRun` also returns a `requests` step's list.
- CI: the `dash` job has a third configuration, `pooler` (`make_args: POOLER=1`, `NODE_MEM=8`).
  It runs only `^TestDash30_` and fails unless both tests and `the_string_connects` passed. The
  two other configurations run the tests in the no-pooler state.

### 2026-12-14 — the service key for developers; the database password from the dashboard
- Reveal: `gateway/dashrules.go` rule 9 sets purpose `reveal` for an owner's **or a developer's**
  exact `GET /api/v1/projects/<ref>/api-keys[/<id>]?reveal=true`. `dashsock` `/v1/keys` adds
  `service_role_key` for owner or developer under `reveal` (read_only never); the release line
  `dashboard service key released` carries `role`. The stand-in socket mirrors it. Tests:
  `TestDashPurpose_OnlyTheTwoRequests`, `TestDashProxy_AssertionVerifiesAndCarriesThePurpose`,
  `TestKeys_ServiceKeyOnlyForOwnerOrDeveloperWithReveal`, `TestSocketStub_AnswersFromTable`,
  `dashpurpose_parity_test.go`, `dbpassword_parity_test.go`, `stub_parity_test.go`.
- A developer's exit: the rotation rule is unchanged (`members.go`: an owner's exit rotates by
  default, `--rotate-service-key` for anyone). `stillValidSentence` is set for an owner whose key is
  kept ("which this owner could read", or "which this member can still read" for an owner lowered
  to developer) and for a developer removed or lowered to read_only without a rotation ("which this
  developer could read"; `service_key` stays `unchanged`). The CLI prints `still_valid` in the
  `unchanged` case and keeps its older line for a daemon that sends none. The wake socket's
  `MemberResult` has `key_kept` (omitted when false; the client takes 2 members, or 3 with
  `key_kept: true`, so an older gateway reads a kept-key answer as no answer: upgrade both
  together); `MemberChanger` sets it from the change's document. The gateway maps it to
  `?done=changed_key|removed_key|pending_key`, whose words name `supapace project rotate-key
  <project ref> --service`. Picker texts: owner "can reset its database password", developer "can
  reveal the project's secret key"; the developer's cost text says the key stays valid.
- Database password, gateway: rule 9 matches `PATCH` of `api/platform/projects/<ref>/db-password`
  on the decoded, lower-cased path segments, so any spelling is refused for a non-owner (developer
  `403 owner_only`, "Only an owner of this project can do this."; read_only at rule 8, `403
  read_only`); only the exact spelling with no query carries purpose `dbpass` (dashtok's
  allow-list). Its body is held to `dbPasswordBody` = 1 KiB (413 `body_too_large`).
- `dashsock` `POST /v1/db-password` (`dbpassword.go`), the socket's one body route: the common
  checks (a declared body over `MaxPasswordBody` = 1024 is 413 before the assertion; an MCP purpose
  is 404 `no_mcp`), then purpose `dbpass` (403 `not_allowed`), role owner (403 `not_owner`),
  `Server.DBPassword` and `Server.Contained` both set (503 `unavailable`), `Contained()` (503
  `containment`), `PoolerLabel` (409 `no_pooler`), the body (`ReadPassword`: one object, one member
  `password` spelled exactly, a string, nothing after; 413 `body_too_large`, 400 `bad_request`),
  `PasswordOK` (`MinPassword` 32 to 128 bytes of 0x21–0x7e, at least `MinDistinct` = 8 different;
  400 `bad_password` with `PasswordRule`, the one sentence of the rule). The minimum is for a
  generated password: the read-only login can read `pg_authid` verifiers (`pg_read_all_data`), so
  the dashboard generates the password and shows it once, then `SetDBPassword`:
  `ErrPasswordInUse` 400 `password_in_use`; `ErrBusy` 409 `busy` whose message names the cause
  (`busyMessage`: plain `ErrBusy` another operation; `PasswordBusy{Queued, Settle}` a password
  change open or queued, the wait in minutes from `Settle`; `ErrNotActive`); `ErrUnknownOutcome`
  503 `unknown_outcome` (logged); `ErrNotMember` 403 `not_a_member`; else 503 `unavailable`. 202
  `{"operation_id":N}`. Refusals with words are `PasswordRefusal` `{code, error, message}`, every
  message printable ASCII of at most 512 bytes (`TestDBPassword_EveryRefusalsMessage`). One log
  line `dashboard database password set` (ref, iss, sub, role, operation); never the password.
- `saga` `dashProjects.SetDBPassword`: unwraps the DEK, refuses `ErrPasswordInUse` when the password
  equals another platform login's stored secret (constant-time; `distinctFromPostgres`), seals it
  under `pg.postgres.password`, and calls `store.SubmitChosenRekey`; maps `ErrRekeyOpen` /
  `ErrRekeyQueued` to `PasswordBusy` with `settleTime()` (`RekeySettle` = 615 s unless a dev node
  shortened it), `ErrNotActive`, other `ErrConflict` to `ErrBusy`, `ErrCommitUnknown` to
  `ErrUnknownOutcome`, `ErrNotFound` to `ErrNotMember`.
- `store.SubmitChosenRekey`: one transaction under the project row lock: the member's role (owner,
  else `ErrNotFound`); refused, nothing written, for an open operation (`rekey-login`:
  `ErrRekeyOpen`; other kinds: `ErrConflict`), a project not active (`ErrNotActive`), a queued
  re-key of the login (`ErrRekeyQueued`). Then it upserts the `.next` row (a `.next` that no open or
  queued re-key will take, left by a failed one, is replaced), an `issuance` row (`postgres`,
  `owner`, `asked_by` = `dashboard <iss> <sub>` quoted ASCII, at most 255 bytes) and the operation
  `rekey-login` `{"login":"postgres","chosen":true}`. The commit runs detached from the caller's
  deadline for at most `chosenCommitWait` = 1 s (within the socket's 2 s write timeout): a made
  commit is answered as made; a sent commit with no answer (neither a server error nor
  safe-to-retry) is `ErrCommitUnknown`. No migration.
- `rekey-login` with `chosen`: L1 keeps the stored `.next` and fails final without one; L3 calls
  `PromoteNextSecret(…, keepQueued=true)`, so a re-key queued beside it stays queued and runs after
  with its own password. L1 of a re-key without `chosen` first calls `store.DropChosenNext`, which
  deletes `.next` when the newest earlier `rekey-login` of that login has `chosen` true (its value,
  not the key's presence). `store.RetryOperation` refuses (409) a `rekey-login` once a newer re-key
  of the same login exists, so a failed reset's retry can neither adopt nor undo another's
  password; while it is the newest, retry finishes it with its own `.next`. A failed reset at any
  step followed by a new reset ends with the cluster and the stored secret both the new password
  (`TestChosenRekey_AFailedResetAtEachStep`, L1–L5). Other tests: `store/chosen_test.go`,
  `store/chosen_parity_test.go`, `saga/chosen_test.go`, `saga/chosen_parity_test.go`.
- `cmd/supapaced` `dashSocket` sets `DBPassword` when the worker's projects implement it and
  `Contained` to `!ag.ContainmentFailed()` read at each call (`TestDashSocket_DBPasswordCapability`).
- `sp-dashstub socket`: `/v1/db-password` with the same refusals, order and messages; an MCP
  purpose is 404 `no_mcp`; the password `In-Use-Password-1-In-Use-Password-1` is refused
  `password_in_use`; a
  project's table entry may hold `db_password` (`unavailable`, `containment`, `no_pooler`, `busy`,
  `unknown_outcome`) in place of the node's and the store's answers (`busy` with the
  another-operation words); accepted passwords get increasing operation ids; no re-key, no body
  logged.
- `docs/operations.md`: "The service_role key and the database password in the dashboard",
  including why the password is generated, how a failed reset shows and ends, the queued re-key's
  window after an owner's removal, and `op retry`'s re-key rule.
- CLI (`cmd/supapace/main.go` `refused`): a non-2xx answer, and a wait whose operation can no
  longer be read, print `supapace: refused: STATUS CODE: MESSAGE` on stderr, the body still on
  stdout (`TestCLI_RefusalOnStderr`). Before, a `project delete` refused 409 while a member
  change's re-key was running (not yet settling) exited 1 with an empty stderr. A command with
  notes of its own (`call.notes`: the member, invite, issuer and admin commands, `op show`,
  `project reset-password`, `service show`, `dashboard show`, the logs) gets the line when its
  notes wrote nothing (`said`); the line is written by `say`, so it is one sanitised line of
  bounded length whatever the message holds (`TestCLI_RefusalNeverSilent`).

### 2026-12-14 — the dashboard: a developer reveals the key; an owner sets the database password

Patches `0082-keys-developer-reveal-copy-db-password` through `0088-dbpassword-generated-only`;
gate `studio/gates/65-devtools.sh`.
The connect-sheet series 0074–0081 is unchanged.

- Key: an owner or a developer may reveal and copy the service_role key; a read_only member reads
  `REVEAL_ROLES_TEXT` ("Only an owner or developer of this project can reveal this key", in
  `lib/member-role.ts`), and a refused reveal toasts `REVEAL_REFUSED_TEXT`. `dash-socket.ts`
  `checkKeys` accepts `service_role_key` for role owner|developer under purpose `reveal` only.
  The Server tab has no auto-hide: a revealed key stays until the same control hides it or the
  component unmounts (tab change, sheet closed). The Server tab and the API keys page have a copy
  control (`useRevealedSecret().fetchUnshown`): one reveal request per click, the key not shown and
  not kept; a refused or ungranted copy throws, so the clipboard is left as it was and "Copied" is
  not shown. No reveal request on load.
- Database password: `PATCH /api/platform/projects/<ref>/db-password`
  (`lib/api/self-hosted/db-password.ts`, body exactly `{"password":string}`, ≤ 1 KiB,
  `application/json`) calls the socket's `POST /v1/db-password` `{"password"}` through
  `dbPassword()` in `dash-socket.ts`, which refuses before sending unless role owner and purpose
  `dbpass` (in `assertion.ts` PURPOSES) and the password holds the control plane's rule
  (`dbPasswordAllowed`: `^[\x21-\x7e]{32,128}$` and at least 8 different characters; refused
  with `DB_PASSWORD_POLICY`, "The password must be 32 to 128 characters long, each a printable
  ASCII character other than a space, with at least 8 different characters.").
  Answers: 202 `{operation_id}` → 200 `{"message":"ok"}` and `dropProject(ref)` (the memory and
  disk resolve caches; a resolve in flight is not cancelled); 400 bad_password, 409
  busy|no_pooler, 400 password_in_use, 403, 503 → same status, the socket's message as sent if
  printable, ≤ 512 chars and free of the password (fallbacks: `DB_PASSWORD_POLICY`,
  `DB_PASSWORD_IN_USE`, …); 404 other than `not_here` → 501 `not_available` "Resetting the
  database password is not available on this node."; no answer, a 202 without `operation_id`, or
  the control plane's 503 `unknown_outcome` → 503 `unknown_outcome` (`DB_PASSWORD_OUTCOME_UNKNOWN`:
  the password may or may not have been changed) and `dropProject(ref)`. The password is in no
  log, error, URL or cache key.
- UI: upstream's `ResetDbPassword` panel on Database Settings off the hosted platform when the
  settings answer has a pooler (`SelfHostedDbPassword.tsx`); the owner gets upstream's dialog,
  others read "Only an owner of this project can reset the database password." Off the hosted
  platform the dialog takes no typed password, because the project's read-only login can read the
  cluster's password verifiers, so a chosen password could be guessed offline from them: on open
  it holds `generateDbPassword()` (`lib/database-password.ts`: 40 characters of A-Za-z0-9 from
  `crypto.getRandomValues`, a byte ≥ 248 drawn again so no character is likelier, drawn again
  until the rule holds), shown in a read-only field with a copy control and "Generate another",
  no strength meter, under `GENERATED_NOTE` ("The new password is generated. Copy it now: it is
  not shown again after this dialog closes.") or, on the Direct tab, `GENERATED_NOTE_IN_SHEET`
  ("The new password is generated. It stays in the connection strings below until this sheet
  closes."); the confirm button reads "Reset database password", and the dialog sends only a
  password that holds the rule (`lib/database-password.ts` mirrors it, with the same sentence).
  The hosted platform's dialog is upstream's. A success toasts `DB_PASSWORD_RESET_STARTED`
  ("Database password reset started. Connections using the old password end within seconds.").
  The mutation has `gcTime: 0`; on success and on every close the dialog clears the password and
  calls the mutation's `reset()`, and it does not close while the request is pending, so the
  password is held only in the dialog's state and the mutation's variables while it is open. The Direct tab offers
  the reset to an owner; the new password is held in that component's state (upstream's
  temporary password) until the sheet closes, inserted by `buildConnectionStringWithPassword` with
  `encodeURIComponent` plus `!'()*` encoded (a password that cannot be encoded is not inserted);
  psql carries none and shows no "New password shown" line. `DATABASE_PASSWORD_NOTE` reads "A
  project owner sets the database password under Database Settings; a project's owners and
  developers share it."
- Records: `routes.tsv` row for the route (PATCH, served); `session.tsv` the settings request of
  `/project/{ref}/database/settings` for each role; `prove/paths.json` regenerated (additions
  only); `prove/secrets.sh` proves developer reveal, read_only never, and section 6 the password
  route (refusals before sending, size, strict body, the 32-character and 8-different rule, one
  send for an owner
  under `dbpass`, the stand-in's `password_in_use` and `unknown_outcome`). Gate 65-devtools fails
  the image build when its output holds `tsqd-main-panel` or `tsqd-queries-container`, string
  literals of TanStack Query's devtools panel module (the panel shows mutation variables).
- Limit: while the gateway and the daemon are of different versions during an upgrade, a reset is
  answered with a refusal (403 or 401), not with the "not available on this node" text.
- Limit: between the cluster's switch to the new password and the promotion of the stored secret,
  every SQL statement of the dashboard fails, and each logs a line, until the promotion; after it
  pg-meta's existing re-resolve and single retry heals the next statement, without a sign-out.

### 2026-12-14 — end-to-end tests of the key and the database password (TestDash31–33)
- `test/reach/dash_parity_test.go`. The dashboard's sentences are named constants
  (`dashPolicyText`, `dashResetDone`, `dashResetOwnerOnly`, `dashNewPasswordShown`,
  `dashGeneratedNote`, `dashGeneratedNoteSheet`, `dashStillReadable`); a busy refusal is asserted by its cause
  (`dashBusySettling`, `dashBusyQueued`), never by its minute count. `dashRevealRoles` replaces
  the owner-only sentence in `dash_connect_test.go`.
- `TestDash31_KeyReveal` (HTTP): both reveal routes give an owner and a developer the project's
  key with `no-store`, and the API takes it; a read_only member's answers hold no key of a role
  other than anon. `forged`: a developer's session on another project's host; forged
  assertions (another project's reveal; a read_only reveal on the single-key route; `dbpass` for a
  developer, 403 `owner_only`, and a read_only member, 403 `read_only`); an owner's PATCH with a
  query (403 `not_allowed`); other spellings of the route for a developer and a read_only member
  (`%2D`, letter case: 403; a trailing slash, `//`, `%2F`, `./`: the gateway's own 400
  `bad_request`); a body over 1 KiB (owner 413). `socket`: `/v1/db-password` under the wrong
  purpose, a non-owner, a claimed role, another project, an assertion ten minutes old; on a node
  without a pooler 409 `no_pooler` (also over the gateway, `no_pooler`, stored password unchanged).
- `TestDash31_KeyReveal_Browser`: owner and developer — no reveal request on the API keys page's
  or the Server tab's load; the copy control makes one reveal request and puts the key on the
  (replaced) clipboard without showing it; Reveal makes one; in the sheet the key stays past 12 s
  and is hidden by Hide, a tab change and the sheet closed and reopened. `refused_copy`: a
  developer lowered to read_only while the page is open clicks copy; the one reveal is refused
  and the clipboard keeps what it held. read_only: the sentence, no Reveal, no copy control.
- `TestDash32_DBPassword_Browser`: no pooler — no panel, no reset in the Direct tab. Pooler
  (`needPooler`), two scratch projects:
  - `connect_sheet`: the dialog's generated password (the next entry); Cancel forgets it; one
    PATCH; the toast; the sheet shows it percent-encoded in both modes until it closes; the shown strings connect (pgx at the pooler ingress, TLS
    verified); no storage, cookie, cache or reloaded answer holds it. Then the common checks, a
    second reset at once (409 `busy`, settling cause; the dialog shows the message), a developer
    removed at once, the reset's operation done (one ~10 min wait), a reset still busy for the
    removal's re-key, and that re-key's password new: neither the chosen one nor the first.
  - `database_settings`: developer 403 `owner_only`, read_only 403 `read_only`, owner 400
    `bad_password` (31 and 129 characters, a space, non-ASCII, seven different characters) and
    400 `password_in_use` (the read-only login's password, never printed), nothing changed and
    the read-only login still logging in; the panel as developer and read_only; a reset asked
    while the project is stopped (accepted; after the start the new password logs in, the old one
    is refused, `project connection` prints it, a further reset is busy with the settling cause);
    when its operation ends, the owner's generated password from the dialog is accepted (the busy
    window, measured once) and the common checks hold for it.
  - Common checks (`dashResetChecks`): the old password refused on both pooler ports within 30 s
    (a refused port is not tried again, `pooler-unban` after), the new one logs in on both,
    `project connection` prints it (compared, never printed), the owner's SQL door answers within
    60 s without a new sign-in, the newest `issuance` row `dashboard "<iss>" "<sub>"`, the daemon's
    log line, and no password in the daemon's log, `op show` or Studio's log.
- `TestDash33_DeveloperExit` (scratch): a developer removed and one lowered, by the CLI and from
  the Team page, are told the key stays valid with the rotate command; an owner lowered to
  developer with the key kept reads "which this member can still read"; the key they revealed
  still passes; removed with `--rotate-service-key` it is refused.
- `dashSessionPages` opens the Connect sheet's Server tab by its address
  (`?showConnect=true&connectTab=server`); `dashTemplate` keeps a page's query. `studio/session.tsv`
  re-recorded with `TestDashSession_Record -dash.session-out`: 16 added rows per role for that
  page, all served, none a reveal; no other row changed.
- Changed on purpose: TestDash10 (a developer's reveal carries the key), TestDash16 (key in an
  owner's or a developer's reveal), TestDash28 (`changed_key`; `dashDoneNotice` knows
  `changed_key`/`removed_key`, `dashChange` wants the stays-valid sentence for them), TestDash30
  (no auto-hide; a developer has Reveal; read_only reads the new sentence; the new password note).
- Removing or lowering an owner or developer re-keys the project's shared `postgres` login, so
  the fixture password read at the suite's start goes stale: `sqlAs` as postgres retries once
  with `pgPassword` (the node's current one, kept in the fixture pair) on an authentication
  failure, and logs that it did; TestDash21's proxy check asks `pgPassword`. Also changed on purpose: TestDash18 warms
  A's developer entry again after the removal (the re-key drops A's cache entries), TestDash13's
  `restore_parked` waits out the member changes' re-keys first, the first and the one the
  later changes queued behind it (a restore is refused until the last ends, about 11 minutes
  each), TestDash29 wants `changed_key` for a developer lowered to read_only, TestDash19 knows
  the `65-devtools` gate.
- CI: the `pooler` configuration runs `^TestDash3[0-2]_` and its step names the new tests.

### 2026-12-15 — TestDash32 on the generated-only reset dialog
- The dialog has no typed entry: a read-only "New password" field holding 40 letters and digits,
  its copy control, "Generate another" and the confirm "Reset database password"
  (`dashResetInput`, `dashResetAnother`, `dashResetConfirm`, the last button of that name: the
  Direct tab's opener has the same one). `dashGeneratedNote` and `dashGeneratedNoteSheet` are
  the two dialogs' notes; `dashPolicyText` says 32 to 128.
- `connect_sheet`: the field is read-only and an editing command or a paste from the page leaves
  it unchanged (`dashTypeInto`); "Generate another" gives a different value, which the copy
  control puts on the (replaced) clipboard; nothing is sent before the confirm; Cancel and open
  again gives another value. The confirmed value (read from the field) is the one the strings
  show in both modes until the sheet closes, connects, and passes the common checks; the
  storage checks look for it through `window.__gen` (`dashStorageExpr` takes a page expression).
- `database_settings`: the rule's refusals over the route are 31 and 129 characters, a space,
  non-ASCII and seven different characters, each otherwise 32+; `password_in_use` needs the
  read-only login's password to be 32+ (the test says so if not). The stopped project's reset
  uses `dashPW` (41 characters with ``@ : / ? # % & + ! ' ( ) * "``); after the start the
  session and transaction strings, encoded as the sheet would show them, connect. The dialog
  part checks its note, the read-only field and "Generate another" before the confirm.

### 2026-12-15 — a member's removal keeps the shared `postgres` password by default
- `adminapi/members.go` `change(…, sk, db, …)`: `db` is `default`, `keep` or `rotate`, like `sk`.
  On a removal or lowered role (with the credentials capability and a pooler label, as before) the
  former role's login is re-keyed when `db == "rotate"`, or when the login is the read-only one and
  `db != "keep"`; the `postgres` login (owner, developer) is otherwise kept. Wire: set-role and
  remove take `keep_db_password` and `rotate_db_password` (bools); both true → 400 `bad_request`
  "keep_db_password and rotate_db_password exclude each other". `db_password` keeps its shape
  (`kept: true` now the postgres default). A kept `postgres` password of a member who no longer uses
  that login (removed, or lowered to read_only) adds `db_still_valid` (`dbStillValidSentence`,
  naming the dashboard's "Reset database password" and `supapace project reset-password REF --login
  postgres`) to the answer and to the change's log line (`db_still_valid=`); an owner lowered to
  developer gets none. The Team page (`admins.go`) passes `"default"`.
- CLI `member set-role|remove`: `--keep-db-password | --rotate-db-password`, refused together before
  sending (usage error, exit 2); the answer's `db_still_valid` is printed in place of the kept line.
  Help text states both defaults.
- Tests: `members_dbpass_test.go` (defaults by login, both fields, the Team page path),
  `members_rekey_test.go` (now asks `rotate_db_password` where it expects a submit),
  `cmd/supapace/creds_test.go` (`TestCLI_KeepDbPassword`, `TestCLI_DBStillValid`).
- Docs: `operations.md` Trust notes and the Team page paragraph.
- Team page and wake socket: `wakesock.MemberResult.DBStillValid` (`db_still_valid`, 1–1024
  printable ASCII) is answered only on `/v1/member/2`; `/v1/member` never carries it, so a v0.7.0
  gateway reads a new daemon's answer (`TestMember_DBStillValidCrossesOnlyTheNewPath`). The client
  asks `/v1/member/2` and, on an exact `404 {"code":"not_found"}` (an older daemon), asks
  `/v1/member` once (`TestMember_OlderDaemon`). The client accepts `key_kept` (true) and
  `db_still_valid` each optional, nothing else. `MemberChanger` copies the admin API's
  `db_still_valid`. The gateway appends `_db` to the outcome code (`changed|removed|pending`
  [`_key`]`_db`), whose fixed text adds `textDBKept`; the page never shows the daemon's words. The
  Manage access sheet: `textCostIntro`, `textDBKnown` in `textCostOwner` / `textCostDeveloper`;
  `textCostReadOnly` unchanged (`TestTeamPage_CostTexts`, `TestTeamPage_Notices`,
  `TestAdminMember_Outcomes`).

### 2026-12-15 — the dashboard: the generated database password shown whole
- Patch `0089-dbpassword-generated-shown-whole`: off the hosted platform the reset dialog's
  read-only "New password" field takes a row of its own (`containerClassName="w-full"`, monospace
  `text-xs`), so all 40 characters show beside its Copy control without overlap; "Generate
  another" is on the row below. Labels, texts and the field's `aria-label` are unchanged.
  `ResetDbPassword.selfhosted.test.tsx` checks that the field's group spans the row and does not
  hold "Generate another".

### 2026-12-15 — end-to-end tests of the kept postgres password (TestDash34)
- A member's removal or lowered role keeps the shared `postgres` password unless the change asks
  `--rotate-db-password`; the read-only login is still re-keyed unless `--keep-db-password`.
- `TestDash34_RemovalKeepsPassword` (`dash_keep_test.go`, scratch): on a node with a pooler, a
  developer removed by the CLI's default and from the Team page (`removed_key_db`) leaves the old
  password connecting on both pooler ports and makes no operation; the CLI's answer has
  `db_password.kept` and `db_still_valid` naming "Reset database password"; an owner lowered to
  developer keeps it without `db_still_valid`; both flags are refused (CLI exit 2, admin API 400
  `bad_request` over its socket, `adminPost`), and so is `--rotate-db-password` on a change that
  keeps the role (400 `bad_request` "rotate_db_password goes with a removal or a lowered
  role"), with the member and the password unchanged;
  `--rotate-db-password` refuses the old password at the pooler within 30 s; a read_only
  member's removal re-keys the read-only login (queued behind that rotation, up to ~11 min).
  Without a pooler the answer names no database password and no operation is made.
- `memberDoc` decodes `db_password` and `db_still_valid`. `dashDB` is an outcome code with
  `_db` on a node with a pooler; `dashDoneNotice` knows the `_db` codes; `dashChange` wants the
  kept-password sentence for `_db` codes and none otherwise, and takes any `pending*` answer.
  TestDash28, TestDash29 and TestDash33 expect `changed_key_db` / `removed_key_db` on a pooler
  node. TestDash29 reads the Manage access sheet's cost entries (`dashCostOf`): Owner and
  Developer say the password this person knows stays valid, Read-only that its password is
  replaced.
- TestDash32's removal right after a reset asks `--rotate-db-password` (its queued re-key is
  the proof). Both reset dialogs measure the generated password's field (`dashFieldFits`): no
  overflow, the copy control clear of the value's text, "Generate another" on a row below.
- `sqlAs`'s retry with the node's current password now fires only after a rotation a test
  asked for; it still logs a line when it does.
- CI: the `pooler` configuration runs `^TestDash3[0-4]_` and its PASS check names TestDash33 and
  TestDash34 too.

### 2026-12-15 — test nodes re-key with a short settle time (make node-up SETTLE)
- `make node-up` passes `SETTLE` (default 90 s) to the node as `SP_REKEY_SETTLE_S`; `node-init.sh`
  writes it into the node file's `rekey_settle_s` on first boot, right after `supapaced init --dev`
  (the key goes before the indented file's last `}`; the file stays 0600). `SETTLE=0` leaves the
  key out: the built-in 615 s. Every node `make node-up` starts is a development node, CI's
  included, so the daemon honours it; `reach-host` (also `--dev`) has no pooler and no re-key wait.
- `rekeySettle(t)` (helpers_test.go) reads the node's value (the built-in `saga.RekeySettle` unless
  the node is a development node with the key set); `settleBound(t)` is it plus 5 minutes. The waits
  for a re-key's end use it: TestPool_ResetPasswordCutsTheOldOneOnBothPorts,
  TestPool_QueuedRekeySubmittedByAPass, TestDash32's two pollOp, TestDash34's read-only rotation,
  and the re-keys before restore_parked (2 × settleBound + 5 min). With 615 s each bound is at least
  the fixed one it replaced.
- The checks made inside a settle window need it to outlast them: TestDash32's last ones came 13 s
  (the removal queued behind the reset) and 10 s (the busy refusal after the stopped project's
  reset) into it on a local pooler node (RECORD lines name both times and the node's settle time);
  90 s leaves a slow runner several times that.
