# Operations

The operator's day on one node: the CLI, project and operation states, the checks, and what to
do when something is wrong. Every example below was taken from a test node (`make node-up`,
domain `sp.test`); refs, ids and times are that node's. On a host installed with
`scripts/install-node.sh` the CLI is `/usr/local/bin/supapace`; in the test node run it as
`docker exec sp-node /opt/supapace/bin/supapace …`.

## The CLI contract

- Run it as root on the node: it talks to `/run/supapace/admin.sock` (root only, 0600).
- **stdout holds exactly one JSON document** — the body of the last API response, byte for
  byte — or nothing. Progress, summaries and hints go to stderr. Scripts read stdout only.
- A mutation (`create`, `restart`, `delete`, `purge`, `abort`, `op retry`) is accepted with
  `{"ref","operation_id"}`, then the CLI polls the operation every 500 ms until it is `done`,
  `failed` or `aborted` and prints the operation. `--no-wait` prints the acceptance at once.
- Polling tolerates an unreachable daemon for 2 minutes, then prints the last body and says
  the operation continues on the node. An interrupt (SIGINT, SIGTERM) while waiting prints the
  newest body and exits 130; before the answer arrives it says the request may already have
  been accepted.
- Flags may come before or after the ref or id. `supapace <command> --help` prints that
  command alone; a usage error prints the error and a pointer to `--help`.
- Times are RFC 3339 UTC to the second; lists are `[]`, never `null`.

Exit status:

- `0` success;
- `1` an API error, an operation that ended `failed` or `aborted` (for `project abort`,
  `aborted` is the success), a check with `"ok": false`, or the daemon could not be reached
  (`cannot reach /run/supapace/admin.sock: … (is supapaced running?)` or `(run as root)`);
- `2` usage, or an argument that cannot be read;
- `130` interrupted while waiting (the operation continues on the node).

API errors are `{"code":…,"message":…}`:

- `bad_request` (400; 413 for a body over 128 KiB) — a field or setting refused, with the
  accepted form in the message;
- `bad_ref` (400) — a ref is 20 characters of `a-z` and `0-9`;
- `ref_exists` (409) — a ref is never reused;
- `node_full` (409) — the admission ceiling, with the figures;
- `not_found` (404) — no such project, operation, or keys destroyed or not yet issued;
- `conflict` (409) — the project's state or an open operation does not allow it; the message
  names the open operation;
- `containment_failed` (503) — every mutation while the node is not contained;
- `internal` (500) — always the message `internal error`; the daemon logs the cause.

## Commands

### `project create`

```
supapace project create --name NAME --issuer-jwks FILE [--ref REF] [--user-role ROLE]...
                        [--disk-quota SIZE] [--no-wait]
```

- `--name`: 1 to 64 letters, digits, spaces, `.`, `_` or `-`, starting with a letter or digit.
- `--issuer-jwks`: the public key set of the issuer that signs your users' tokens: 1 to 16
  RSA signing keys of 2048 to 4096 bits, each with a `kid`. No private key material.
- `--ref`: 20 characters of `a-z0-9`; generated when omitted; never reused.
- `--user-role`: a role user tokens may claim (repeatable, at most 16; reserved and platform
  roles are refused). The list replaces the default `authenticated`: add
  `--user-role authenticated` if tokens with that role must keep working. The platform does
  not create the roles: create each in the project's database and grant it to `authenticator`.
- `--disk-quota`: MiB, or a number with suffix `m`, `g` or `t`; default `8g`, from `1g` to
  `16t`. The cluster's memory is fixed at 512 MiB.

What a new project gets, besides its database, REST API and keys: **backups** (layout 2, the
`"layout":2` of its configuration). Its cluster archives every WAL segment into a spool
inside its own disk quota; the daemon pushes the spool into the project's repository on the
repository filesystem, whose quota is `repo_quota_factor` (default 2) times the disk quota
(16 GiB at the default `8g`); the create takes the first full backup and a check, and copies
both off-site when an off-site store is declared, before it ends `done` (a waited create
takes one to two minutes instead of about 12 s). From then on the schedule below runs on its
own. There is no way to create a project without backups, or to take a project's backups
away: `--layout 1` is accepted at a create only on a development node, for tests. A create
is refused at once, with nothing made (`409 repository_full`, naming the repository
filesystem, its free MiB and the 256 MiB a new repository needs), while the repository
filesystem has less than 256 MiB free. What is measured is the filesystem that holds the
repository root, `/var/lib/supapace/repo`, whatever is mounted there: a node whose
repository is a separate disk must have it mounted before a create. A root that is absent or
cannot be read refuses the create (`503 repository_unavailable`, naming the path and the
error), and likewise the raise below.

```
$ supapace project create --name demo --issuer-jwks /root/issuer.jwks
operation 1: running, after step 2
operation 1: running, after step 3
operation 1: running, after step 4a
operation 1: running, after step 7
operation 1: running, after step 9
supapace: project qg6zivyo8iazv6bzkb5r: its url, keys and CA: 'supapace project keys qg6zivyo8iazv6bzkb5r'
{"id":1,"ref":"qg6zivyo8iazv6bzkb5r","kind":"create","state":"done","step":"12","attempts":1,
 "epoch":1,"generation":1,"last_error":"","created_at":"2026-11-18T19:37:26Z",
 "updated_at":"2026-11-18T19:37:40Z"}
```

(JSON wrapped here for reading; the CLI prints one line.) Admission is checked before any row
is written: a refused create (`node_full`) burns no ref. With `--no-wait`:

```
$ supapace project create --name scratch --issuer-jwks /root/issuer.jwks --no-wait
supapace: project ff28roktc6kx72erl1lb is being created; follow it with 'supapace op show 7'; …
{"ref":"ff28roktc6kx72erl1lb","operation_id":7}
```

### `project list [--state STATE]...`, `project show REF`

```
$ supapace project show qg6zivyo8iazv6bzkb5r
{"ref":"qg6zivyo8iazv6bzkb5r","name":"demo","state":"active","generation":1,"applied_gen":1,
 "uid":700000,"subnet_index":0,"config":{"disk_quota_mb":8192,"mem_mb":512,"guc":{},"layout":2},
 "user_roles":["authenticated"],"created_at":"2026-11-18T19:37:26Z","deleted_at":null,
 "purge_after":null,"url":"https://qg6zivyo8iazv6bzkb5r.sp.test",
 "ca_cert":"/etc/supapace/ca/ca.pem","disk_used_bytes":2624581632}
```

`disk_used_bytes` is what the project's disk quota charges now (the filesystem's own
accounting for the project's uid, not a figure from the database); it is `null` when it cannot
be read within 5 s, and for a project not placed yet, `purged` or `aborted`.

`project list` prints `{"projects":[…]}` with the same objects without `disk_used_bytes`,
tombstones (`purged`, `aborted`) included unless `--state` filters (repeatable; an unknown
state is refused).
`state` is the lifecycle state, not health: use `project check`. `ca_cert` is the path of the
node CA's certificate when that CA signed the gateway's certificate (a development node),
otherwise `null`.

### `project keys REF`

```
$ supapace project keys qg6zivyo8iazv6bzkb5r
{"ref":"qg6zivyo8iazv6bzkb5r","anon_key":"eyJhbGciOiJS…","service_role_key":"eyJhbGciOiJS…",
 "postgres_password":"…","url":"https://qg6zivyo8iazv6bzkb5r.sp.test","ca_cert":"/etc/supapace/ca/ca.pem"}
```

- `anon_key` — for client applications, sent as the `apikey` header (or query parameter) on
  every request; row-level security applies.
- `service_role_key` — for trusted servers only; it bypasses row-level security.
- `postgres_password` — the database role `postgres`, for schema changes. No database port is
  published; open psql inside the cluster container (it prompts for the password):
  `docker exec -it -e PSQL_HISTORY=/dev/null pg-REF psql -h 127.0.0.1 -U postgres`.
- User tokens: RS256, signed with a key of the issuer set; header `kid` of that key; claims
  `role` (one of the project's `user_roles`: `authenticated` unless `--user-role` was
  given), integer `exp` in the future, optional `sub`
  and `nbf`; at most 8 KiB; sent as `Authorization: Bearer TOKEN` together with the anon key.
  [User tokens](#user-tokens-the-key-set-the-audiences-and-the-role) has the whole rule, and
  what to set for an issuer whose tokens carry no `role`.

`not_found` "the project's credentials are not issued yet" before step 7 of the create;
"… destroyed when it was purged or aborted" afterwards.

### User tokens: the key set, the audiences and the role

There is no sign-in service in the platform: a project trusts the key set of one OpenID
Connect issuer, given at its create (`--issuer-jwks`). The gateway accepts a user's token —
`Authorization: Bearer TOKEN`, with the anon key as `apikey` — when all of this holds, and
answers `401 invalid_token` with the reason otherwise:

- it is at most 8 KiB, signed RS256 by a key of the set, and its header names that key's `kid`;
- `exp` is an integer in the future; `nbf`, when present, is at most 30 s ahead;
- `role` names one of the project's user roles (`user_roles` of `project show`). A token
  without a `role` is refused (`token has no role`) unless the project has a `default_role`
  (below);
- when the project has an audience list, `aud` (a string or a list) holds one of its entries
  (`token audience is not accepted by this project` otherwise; the list is not shown).

The REST service verifies the same token again against the same key set.

**Audiences.** `supapace project settings REF --set aud=AUD[,AUD…]` (at most 8, each 1 to 255
printable characters; an empty value removes the list and with it the check). Many issuers sign
the tokens of all their clients with one key. With such an issuer the signature does not say
which application a token was made for: a token the issuer gave any other client verifies
against the same key set, on this project and on every other project registered with it. **The
audience list is then the only thing that separates one project from another, and from the
issuer's other clients.** Set it, on every project that shares the issuer, to the audience
the issuer writes for that project's own client (for an ID token, the client id).

**An issuer whose tokens carry no `role`.** Many issuers have no such claim.
`supapace project settings REF --set default_role=ROLE` names the role such a token is served
as; `--set default_role=` turns it off again. Off is the default.

- ROLE must be one of the project's user roles; anything else is refused. To use a role the
  project was not created with, there is no setting: the list is fixed at create.
- It applies to tokens signed by the issuer's keys and to nothing else. The anon key and the
  service_role key are unaffected: each carries its own role and no other.
- A token that does carry a `role` keeps the rule above: a role the project does not list is
  refused, never replaced by the default. So is a `role` that is present without being a
  non-empty text (`null`, a number, `""`).
- REST and GraphQL: the request runs as ROLE, `auth.role()` answers ROLE, and `auth.uid()` and
  `auth.jwt()` read the token as for any other.
- Edge Functions: a function with `verify_jwt` accepts the token, and what the function sends
  on to the project's API with it is served by the same rule.
- A request without any token never reaches the REST service, which would run it as ROLE too:
  only the gateway can open that port — the firewall admits no other source, not the
  project's database server, not a function's runtime, not another service — and the gateway
  forwards nothing without a key it has verified. Code deployed as a project function calls
  the project's API through the gateway, with a key, like any other client.
- Realtime: **not served.** Realtime takes the role from the token itself and has no default,
  so the gateway refuses a token without a role on `/realtime/v1/` (`token has no role, which
  Realtime requires`). A token sent later inside a socket is checked by Realtime alone, which
  requires the claim. Use tokens that carry a role there, or the anon key.
- **It needs an audience list, and the API enforces that.** An ID token is the usual token
  without a `role`, and with a one-key issuer every client's ID token would otherwise be
  served as ROLE here. `--set default_role=ROLE` is refused (`400 bad_request`) unless `aud`
  is set, in the same command or already stored, and `--set aud=` is refused the same way
  while `default_role` is set; remove both in one command (`--set default_role= --set aud=`).
  The gateway holds the same rule on its own: for a project without an audience list it gives
  ROLE to no token, and a token without a `role` is answered `token has no role`.
- The change is a settings operation: the project's REST service is restarted with it, and the
  project answers `503 project_restarting` for the few seconds that takes.

**Replacing the key set.** When the issuer rotates its signing keys, give the project the new
set before the issuer signs with a key the project does not know, or its users are refused
(`token kid is not a key of this project`):

```
$ supapace project issuer set REF --jwks issuer-jwks.json
{"ref":"…","issuer_keys":"replaced","kids":["2026-12"],"rotation":{"gateway":"done","rest":"done","functions":"…"}}
```

- The file is checked as at create: 1 to 16 RSA signing keys (RS256, 2048 to 4096 bits,
  exponent 65537), each with a `kid`, none with a private member. A key that is one of the
  project's own platform keys, by `kid` or by value, is refused. Keys of another type or for
  encryption are left out.
- It replaces the whole set. While the issuer publishes the old and the new key side by side,
  the file should hold both: save the document at the issuer's `jwks_uri` and give that.
- **A token signed by a key that is no longer in the set stops being accepted** at the
  gateway as soon as the command answers without an error, and every request passes the
  gateway first. The REST service, Realtime (which alone checks a token sent inside an open
  socket) and the function runtime each hold a copy of the set; `rotation` says what was done
  there (`done`, or what is still owed and why; `rest` covers Realtime's copy), and the daemon
  brings a copy that is behind up to date in its next rounds. There is no grace period: leave
  a retired key in the file for as long as tokens it signed should work.
- Realtime's copy is written through Realtime's own interface, and Realtime ends the project's
  open sockets when its key set changes: a socket opened with a token of a removed key does
  not outlive the replacement. Clients reconnect and present a token again.
- The project must be `active`, `restarting` or `restoring`. The anon and service_role keys are
  not touched (`project rotate-key` replaces the service key).
- An answer `not_in_force` (exit 1) means the new set is stored and a copy is not yet
  replaced; `rotation` names it and the daemon finishes in its next rounds. Run the command
  again to see where it is: an equal set is replaced by itself.

**One provider for projects and for the dashboard.** A project may trust the same key the
dashboard's sign-in trusts; nothing is asked on the project side. The dashboard side then needs
the operator's word: from the moment a project holds a key of the dashboard's set as its issuer
key, `supapace dashboard issuer set` is refused without `--shared-with-projects`, and the
refusal names the flag and the projects (see the install guide's sign-in section for what the
flag asserts). The signature separates nothing between clients of one key, so the checks that
do are these: a dashboard ID token sent to the project's API is refused by the project's
audience list, and by nothing else — list the application's client id there
(`--set aud=APP_CLIENT_ID`), never the dashboard's, and never leave the list empty beside a
`default_role`; an application's ID token sent to the dashboard is refused by the dashboard,
which takes only tokens whose `aud` (and `azp`) is its own client id and whose `nonce` is of
a sign-in the browser began there.

### `project check REF`

Served for `active` and `restarting` projects only (otherwise `conflict`). It reads the
project's host-side facts, then opens one session to its cluster (within 75 s):

```
$ supapace project check qg6zivyo8iazv6bzkb5r
{"ok":true,"drift":[]}

$ supapace project check qg6zivyo8iazv6bzkb5r         # PostgREST container killed
{"ok":false,"code":"internal","message":"host-side: rest-container: postgrest-qg6zivyo8iazv6bzkb5r not running",
 "drift":[{"name":"rest-container","detail":"postgrest-qg6zivyo8iazv6bzkb5r not running"}]}
```

See [project check rows](#project-check-rows) for codes and names.

### `project restore REF --to TARGET [--timeline N] [--from local|offsite] [--accept-gap SEGMENT] [--no-wait]`

Replaces the project's data with its state at TARGET, from its backups (`project backups REF`
shows the window a restore may target). The forms accepted, as the API checks them:

- `--to` (required, at most 64 bytes):
  - `latest` — the end of the archive;
  - a time in RFC 3339 **with its offset**: `2026-11-18T10:43:32Z` or
    `2026-11-18T12:43:32+02:00` (fractional seconds are accepted); a time without an offset
    is refused;
  - a WAL position `X/Y` of 1 to 8 hexadecimal digits each (`0/16B3748`), with or without the
    prefix `lsn:` (stored as `lsn:0/16B3748`).
- `--timeline N` — the timeline to follow, 1 to 2147483647, and one the project has
  recorded; without it, the newest recorded timeline.
- `--from local|offsite` — read the backup set from the node's repository or from the
  off-site store. Without it, the node's repository; a point only an expired set covers, or
  a backup older than the project's seeding from the off-site store, is read off-site only
  (refused with `--from local`, or when no off-site store is declared).
- `--accept-gap SEGMENT` — only with `--to latest`: a segment name of 24 hexadecimal digits
  (upper case), the first segment of a spool-drop gap as the refusal of a plain restore
  names it (see `spool-dropped` under [the schedule](#backups-the-schedule)).

Refusals, before anything stops: `bad_request` for a malformed flag; `out_of_window` (409)
for a target outside the window, with the window's bounds in the answer; `conflict` for a
project that is not `active`, `restarting` or `restoring`, a project without backups, no
completed backup yet, or a timeline that is not recorded. An accepted restore runs as an
operation (exit 0 at `done`); what happens to the project meanwhile and the ways on after a
failure are in [recovery](#recovery).

### `project restart REF [--set KEY=VALUE]... [--no-wait]`

Applies a new configuration and restarts the project's containers (about 8 s; clients get
`503 project_restarting` meanwhile). Settings: `disk_quota_mb=MIB` (1024 to 16777216),
`max_connections` (16–400), `shared_buffers` (16 MB to 40 % of 512 MB),
`effective_cache_size`, `work_mem`, `maintenance_work_mem`, `archive_timeout` (30–3600 s),
`cron.max_running_jobs` (1–32). Without `--set` it restarts with the current configuration.

Scheduled jobs (`pg_cron`) run in background workers, as the role that scheduled them and
with that role's rights; they need no connection or password. `cron.max_running_jobs` is the
number of jobs that run at once (default 2); a job due while that many run waits for one to
end. Parallel queries draw on the same pool of background workers; a job that finds none
free is recorded as failed and runs again at its next scheduled time. A project running
before this release takes this up at its next restart.

```
$ supapace project restart qg6zivyo8iazv6bzkb5r --set max_connections=120 --set disk_quota_mb=4096
operation 2: pending, before its first step
operation 2: running, after step R0
…
operation 2: running, after step R4
{"id":2,"ref":"qg6zivyo8iazv6bzkb5r","kind":"restart","state":"done","step":"R5","attempts":1,
 "epoch":1,"generation":2,"last_error":"","created_at":"2026-11-18T19:38:41Z","updated_at":"2026-11-18T19:38:49Z"}

$ supapace project restart qg6zivyo8iazv6bzkb5r --set shared_buffers=9GB
{"code":"bad_request","message":"shared_buffers = \"9GB\": want kB/MB/GB, 16MB to 40% of 512MB"}
$ supapace project restart qg6zivyo8iazv6bzkb5r --set fsync=off
{"code":"bad_request","message":"setting \"fsync\" cannot be set; see 'supapace project restart --help' for those that can"}
$ supapace project restart jophro8uhcsuff93nbhy --set disk_quota_mb=1024
{"code":"quota_below_usage","message":"disk_quota_mb 1024 is below the project's usage of 2504 MiB plus the 256 MiB a clean cluster start needs; the smallest accepted value is 2760"}
```

A value starting with `0` followed by a digit or letter is refused (the server would read it
as octal or hex). The merged configuration is checked against the generation it was read
from: two restarts merged from the same base cannot drop each other's settings (the second is
a `conflict`). A new `disk_quota_mb` must be at least the project's current usage (rounded up
to MiB) plus 256 MiB, the room a clean cluster start needs; otherwise the restart is refused with
`quota_below_usage` (exit 1), and again by the restart's step R1 if the usage grew in between
(the operation then ends `failed` after step R0 with nothing changed). A cluster that stopped
at its quota needs more, see [the quota runbook](#a-project-at-its-disk-quota). A restart
whose stop/start step (R3) or health check (R4) fails is rolled back, see
[restart outcomes](#restart-outcomes).

#### The image, the outbound option and IO limits

Three more members of the configuration, each applied by the same restart (and each stored
with it, so later restarts keep it):

- `--image NAME@sha256:DIGEST` — the cluster's image. Admitted only when the node's image lock
  names it (on a development node also a local build labelled `supapace.pg_version`), it is
  present in the node's Docker, its version is of the same major as the project's current image,
  and the platform knows that version's settings baseline; each refusal (`conflict`, nothing
  submitted) says which. The version is stored beside the image (`image_version` in `project
  show`'s `config`). To go back, restart with the previous image. A restart onto an image that
  does not come up healthy is rolled back to the previous configuration, image included.
- `--outbound on|off` — the cluster gets a second network through which it opens connections
  to public IPv4 addresses: not the metadata address, no private range, no address of the node
  (so not its own API or pooler where the node holds that address), no other project's
  containers. It reaches public IPv4 addresses over TCP only; UDP, ICMP, other protocols and
  IPv6 are dropped. Nothing outside can open a connection to the cluster through it. Its names
  resolve through the node file's `outbound_dns` (one to three public IPv4 resolvers): the
  container engine's resolver forwards a lookup from the cluster's own network to them over UDP
  port 53, the one UDP the cluster may send. Without `outbound_dns` such a cluster reaches
  addresses but resolves no names (`node check`, row `outbound-dns`, says so). The engine's
  resolver also answers the names of the node's other projects with the option. At most 4096
  tracked flows per cluster, lookups included (on a node with the limit table). Turning it on is
  refused (`conflict`, naming the subnet) when the node's egress subnet (`egress_subnet` in the
  node file, default `10.212.10.0/24`: 252 projects) has no free address; the count is of every
  project that has the option or a restart open that turns it on. `op retry` of a failed
  restart that turned it on is checked the same way.
- `--io KEY=VALUE` (repeatable) — the cluster's limits on the device of the projects
  filesystem: `read_bps` and `write_bps` in MiB a second (1 to 4096; `1g` is 1024), `read_iops`
  and `write_iops` in operations a second (100 to 100000). A key not given keeps its value
  (defaults 128 and 64 MiB/s, 2000 and 1000 operations). The limits are written after every
  start; `project check` (row `io-limits`) reads them back.

What each costs: every one is a restart — about 8 s during which the REST API answers
`503 project_restarting`, the pooler's sessions of the project are cut and database sessions
end when the cluster stops. Nothing else of the project changes: its pooler tenant is
registered again only if its pool settings differ (they do not), its services' routes stay,
and an Edge Functions runtime keeps running. A stopped project stays stopped (the members are
stored and take effect at its start); a sleeping project's REST service is started by the restart and
sleeps again after its idle period.

```
$ supapace project restart qg6zivyo8iazv6bzkb5r --outbound on --io read_bps=256 --io write_iops=500
$ supapace project restart qg6zivyo8iazv6bzkb5r --image example/postgres@sha256:0000…
{"code":"conflict","message":"image refused: image example/postgres@sha256:0000… is not present in the node's Docker: …"}
$ supapace project restart qg6zivyo8iazv6bzkb5r --io read_iops=50
{"code":"bad_request","message":"io.read_iops: 50 is outside operations a second (100 to 100000)"}
```

### `project delete REF [--no-wait]`, `project purge REF [--no-wait]`

```
$ supapace project delete qg6zivyo8iazv6bzkb5r
…
{"id":5,"ref":"qg6zivyo8iazv6bzkb5r","kind":"delete","state":"done","step":"D5",…}
$ supapace project show qg6zivyo8iazv6bzkb5r      # excerpt
{…"state":"deleted",…"deleted_at":"2026-11-18T19:47:02Z","purge_after":"2026-11-25T19:47:02Z",…}
$ supapace project purge qg6zivyo8iazv6bzkb5r
…
{"id":6,"ref":"qg6zivyo8iazv6bzkb5r","kind":"purge","state":"done","step":"P5",…}
```

Delete removes the route and both containers and keeps the data, the keys and the uid; the
purge is queued at `purge_after` (now + the node's retention, 168 h). There is no restore
command in this release: during the retention the data is on disk under
`/var/lib/supapace/projects/<ref>/` and `project keys` still answers. `project purge` runs the
queued purge now: keys destroyed first, then the rendered files and the data; the row stays
as a `purged` tombstone and the uid is never reused.

For Realtime a delete (and the purge after it) asks nothing of the project's cluster, which is
removed anyway, and asks `sp-realtime` to remove the tenant row only of a project that once had
Realtime on. While `sp-realtime` runs and does not answer, that step fails and is retried
(`op retry`); a project that never had Realtime is deleted whatever state `sp-realtime` is in.

### `project abort REF [--no-wait]`

Gives up a create that has not completed (project `provisioning`) and undoes what it did:

```
$ supapace project abort ff28roktc6kx72erl1lb
{"id":7,"ref":"ff28roktc6kx72erl1lb","kind":"create","state":"aborted","step":"1","attempts":0,…}
$ supapace project abort qg6zivyo8iazv6bzkb5r
{"code":"conflict","message":"project is active; abort applies only to a create in progress; an active project is removed with delete"}
```

### `op list [REF]`, `op show ID`, `op retry ID [--no-wait]`

```
$ supapace op list qg6zivyo8iazv6bzkb5r
{"operations":[{"id":1,"ref":"qg6zivyo8iazv6bzkb5r","kind":"create","state":"done","step":"12",
 "attempts":1,"epoch":1,"generation":1,"last_error":"","created_at":"2026-11-18T19:37:26Z",
 "updated_at":"2026-11-18T19:37:40Z"}]}
$ supapace op retry 1
{"code":"conflict","message":"operation is done; only a failed operation can be retried"}
```

`op list` is newest first. `op show` prints one operation; `step` is the last step completed
(`""` before the first). `op retry` puts a `failed` operation back in the queue; it continues
from its step. A `restore` or a `service` change is retried only while it is the project's newest
operation, a `rekey-login` only while it is its login's newest re-key (409 otherwise).

### `node check`

```
$ supapace node check
{"ok":true,"containment_failed":false,"checks":[{"name":"nft","ok":true,"detail":""},
 {"name":"docker-version","ok":true,"detail":""},…,
 {"name":"core_pattern","ok":true,"detail":"informational (dev-mode): kernel.core_pattern pipes core dumps to a helper (usually …)"},
 …,{"name":"docker-firewall-backend","ok":true,"detail":"iptables"},
 {"name":"control-plane-db","ok":true,"detail":""},{"name":"gateway","ok":true,"detail":""}]}
```

Exit 1 when any row fails. See [node check rows](#node-check-rows).

### `service enable REF SERVICE [settings]`

Enabling a service that is already on changes only the settings named (`--service-role=false`,
or `0` for a figure, which means its default) and keeps the others; a first enable, or one after a
disable, takes the defaults for those not named; `supapace service show REF` gives the settings
in force once the operation is done. "On" is what `service show` says: a service whose first
enable failed is not on — `supapace op retry` continues that enable with the settings it was
given, a new `service enable` starts from the defaults — and one whose disable failed still is,
with its settings.

Auth takes its settings as `--set KEY=VALUE`, `--secret KEY=FILE` and `--clear-secret KEY`: see [Auth](#auth).
The node's default mailer is `supapace node smtp set|show|clear` ([the node's mailer](#the-nodes-mailer)).

## Project states

| State | Allows |
|---|---|
| `provisioning` | `show`; `keys` once issued; `abort` |
| `active` | `show`, `keys`, `check`, `restart`, `delete` |
| `restarting` | `show`, `keys`, `check`; failed restart: `op retry`, `restart`, `delete` |
| `restoring` | `show`, `keys`; failed restore: `op retry`, `restore`, `delete` ([recovery](#recovery)) |
| `deleting` | `show`, `keys`; `op retry` of its failed delete |
| `deleted` | `show`, `keys`, `purge` (also runs by itself at `purge_after`) |
| `purged`, `aborted` | `show` (tombstone; keys destroyed, ref never reused) |

`restart` and `delete` also need no open operation on the project, and a project still pending
adoption after a daemon start refuses them with `conflict` "not yet adopted" (for up to one
repair round).

## Operation states

- `pending` — queued; `running` — the worker has it; `aborting` — a create being undone.
- `done`; `failed` — stopped at `step` after five failed attempts, nothing undone; `aborted` —
  a create undone, or a restart rolled back.

A step that fails is retried after 2, 5, 15 and 30 s; the fifth failure ends the operation
`failed`. The CLI then prints `supapace: operation N failed after step S: <last_error>` and
the ways on: `op retry N`, for a create also `project abort REF`, for a restart also
`project restart REF --set KEY=VALUE` and `project delete REF`. `last_error` is
`<code>: <message>`; codes: `internal`, `timeout`, `peer`, `conflict`, `bad_request`,
`node_full`, `containment_failed`, `assertion`, `epoch_divergence`, `stale_generation`,
`quota_below_usage`, and `rolled_back` on an aborted restart. `conflict`, `bad_request`,
`quota_below_usage`, `assertion` and
`epoch_divergence` end an operation at once; `node_full` sends a create straight to its
compensation; a containment refusal waits (requeued every 10 s, not counted) while the node
is `containment_failed`. A daemon restart in the middle of an operation counts as an attempt;
the worker resumes it after the restart.

### Restart outcomes

- `done` — the new configuration runs at the new generation.
- `failed` after step R0, `last_error` `quota_below_usage: …` — the usage grew past the new
  quota's bound after the restart was accepted. Nothing was changed; restart again with at
  least the value the message names.
- `aborted`, `last_error` `rolled_back: the project runs its previous configuration at
  generation N; the restart to generation M was rolled back because its stop/start step
  failed: …` (R3) or `… because its health check failed: …` (R4) — the restart rolled forward
  to generation N = M + 1 with the previous configuration (disk quota included). The CLI exits
  1. The project is `active`; fix the cause and restart again. `generation` of the operation
  stays M.
- **A project left `restarting`:** the rollback fails too (its cluster does not start or does
  not pass its health check either, for example a damaged data directory), or the drain (R2)
  fails five times. The operation ends `failed`, the project stays `restarting` with its route
  draining (clients get `503 project_restarting`), and `last_error` says so and names the
  three ways out:

  ```
  $ supapace project restart jophro8uhcsuff93nbhy --set max_connections=100
  …
  supapace: operation 4 failed after step R2: internal: pg-jophro8uhcsuff93nbhy is not running
  after docker start; the project stays restarting at generation 5 with its route draining: once
  the cause is removed, 'supapace op retry 4' continues this restart; 'supapace project restart
  jophro8uhcsuff93nbhy --set KEY=VALUE' replaces it with other settings; 'supapace project
  delete jophro8uhcsuff93nbhy' removes the project
  ```

  Read the cluster's log (`docker logs pg-REF` on the node, raw tenant output) and remove the
  cause. Then either `supapace op retry ID` (after a failed rollback it continues the rollback
  and ends `aborted`, `rolled_back`; after a drain that failed five times it continues the
  restart forward and ends `done`), or a new `project restart REF --set …`, merged onto the
  configuration the project is at (it runs every step from R0; for example a larger
  `disk_quota_mb`), or `project delete REF`, which needs no running cluster. The configuration
  the project is at is the failed restart's, so a new restart that fails at R3 or R4 rolls
  back to that configuration, one that never ran, and if that does not start either leaves
  the project `restarting` again with the same ways out. Only one of them can be open at a
  time; a failed restart that a newer restart superseded ends in a `conflict` if retried. Each
  R4 attempt waits up to 120 s for the server to accept a login.

## Node check rows

`node check` (and every daemon start, and every drift tick while the node is flagged) reports
one row per condition. A **blocking** row that fails at daemon start makes the node
`containment_failed`, and while the node is flagged every blocking row must pass before the flag
clears. A row that starts failing while the node runs normally is only reported (`ok: false`,
exit 1): fix it before the next daemon start, which would otherwise flag the node.

- `nft` — our two tables present and as last loaded, bridge-netfilter switches off. See
  [drift after an nftables upgrade](node-install.md#drift-after-an-nftables-upgrade); run
  `supapaced nft check` for its exit code.
- `docker-version` — Docker 26.1.3 or later. Upgrade Docker.
- `daemon.json` — our address pool, `ipv6: false`, the `local` log driver with `max-size` and
  `max-file`, no `userland-proxy` or `icc` key, and no network with inter-container traffic
  off. Restore the file (`supapaced init` rewrites it) and restart Docker.
- `live-restore` — Docker's live-restore off.
- `docker-seccomp` — Docker's seccomp on with a profile other than `unconfined`.
- `docker-networks` — only the platform's networks and Docker's defaults, drivers `bridge`,
  `host` or `null`, no macvlan or ipvlan interface besides the uplinks. Remove the foreign
  network or interface (a node is dedicated).
- `uplinks` — the recorded and default-route interfaces exist and are not bridges.
- `quota-accounting`, `quota-enforcement` — the projects mount is XFS with user and project
  accounting and user-quota enforcement. Remount with `usrquota,prjquota`.
- `ptrace_scope` — `kernel.yama.ptrace_scope` at least 1 (the install sets 1 where the host
  had 0).
- `kek` — `/etc/supapace/kek` is a root-owned regular file, 0400, 32 bytes. Restore it from
  the escrow ([install](node-install.md#supapaced-init)).
- `platform-members` — on the `platform` network only the gateway at its address and each
  project's PostgREST at its own address, each dropping every capability. Remove the foreign
  member (`docker network disconnect`).
- `core_pattern`, `br_netfilter`, `file-max`, `protected-hardlinks`, `kernel-modules` —
  host-global settings the install sets ([prerequisites](node-install.md#prerequisites));
  informational on a development node. `core_pattern` failing after a reboot: a service
  rewrote it at boot (Ubuntu's `apport`, which the install masks, or another); disable that
  service and run `sysctl -p /etc/sysctl.d/90-supapace.conf`. `process-visibility` (a node with a pooler label: the
  host's `/proc` mount option, which is the operator's) fails without blocking.
- `docker-firewall-backend`, `drift-hold` — informational, never failing. `drift-hold`
  appears only while the file exists: `present, age Ns: drift check and project repairs
  paused`, or `stale, ignored: age Ns, honoured below 900s`.
- `backup-schedule` — informational, never failing: the subjects whose scheduled backup,
  check or verify is overdue (see [the schedule](#backups-the-schedule)).
- `real-data-ready`, `backup-lag`, `repo-capacity` — informational, never failing.
  `real-data-ready` is `yes`, or `no:` and its reasons, among them `N active projects still at
  layout 1 (not archived, not backed up)` (projects of an older release, until their restart:
  [the upgrade](#a-project-without-backups-after-an-upgrade)) and `repository filesystem
  overcommitted`. `repo-capacity` sums the quotas that can fill the repository filesystem —
  every project's repository quota, the control plane's, and twice the largest project's for
  a fetch — against its size and free space; past the size it says `overcommitted by N MiB`.
  Overcommitting is allowed (a repository holds what its project's data and changes need, not
  its quota), but a filesystem that fills fails every project's pushes at once: give it room,
  or lower `repo_quota_factor`.
- `images` — informational, never failing: running containers on another image than the
  node file names for them (a project's own image counts as its right one), and whether the
  node file names other images than the daemon started with; see
  [upgrading](node-install.md#upgrading).
- `control-plane-db`, `gateway` — the platform containers run with this daemon's
  configuration (and the gateway at its addresses). They **fail without blocking**: `ok` is
  false and the exit code 1, but the node stays contained; the repair round re-creates them
  within 60 s. While `sp-cp-db` is down, every CLI call but `node check` answers
  `internal error` (`node check` shows `control-plane-db`: `sp-cp-db not running`); running
  projects keep serving. While `sp-gateway` is not running, its detail carries the daemon's last
  start error (`sp-gateway not running: …`); for a host port already in use it names the
  remedy: find the listener with `ss -ltnp 'sport = :443'` and stop it; the daemon retries every
  minute.
- `wake-socket` — the gateway's uid (65531) can reach the daemon's wake socket: the directory
  `/var/lib/supapace/platform/wake` traversable by it (root `0755`) and the socket in it
  `root:65531 0660`. It **fails without blocking**. While it fails every dashboard sign-in of
  the code flow ends on "Sign-in is not available at the moment" (`exchange_unavailable`) and
  no sleeping project wakes, and the daemon logs nothing (no request reaches it). Remedy:
  `systemctl restart supapaced`, whose start sets both modes; a row still failing after it
  means something else changes them.
  The row reads the host's path; the gateway holds the directory as it was when its container
  started. After removing or replacing that directory by hand, restart the daemon and then
  `docker restart sp-gateway`, or wakes fail while the row passes.
- `certificates` — every certificate the node serves (`/etc/supapace/tls/cert.pem`, and the
  studio's and the pooler's on a node with them) is readable, valid now and for more than 30
  days. It **fails without blocking**, naming the file, its names and the days left (or that it
  has expired, is not yet valid, or cannot be read): renew as
  [renewing certificates](node-install.md#renewing-certificates) says. On a development node
  the detail says the certificates are the node's own CA's, which `supapaced init --dev`
  re-issues.

The top-level `containment_failed` is the daemon's flag, which the drift timer clears (see
below), not a re-evaluation of these rows.

## Project check rows

Host-side rows, read first, from Docker, `state.json` and the route file:

- `cluster-container` — `pg-<ref>` exists, runs, and is the container `state.json` records
  (labels, init pid and start time, network and address);
- `rest-container` — `postgrest-<ref>` exists, runs, with the desired labels on exactly its
  two networks at its addresses;
- `route` — the project's route is `active` (`no route: requests answer 404`, or `route
  draining: requests answer 503`).

Then one session to the cluster. The `code` of a failed check: `peer` (the socket's peer is
not the recorded process), `timeout` (a bound was hit), `internal` (anything else, including a
failing host-side row with a passing session: message `host-side: <row>: <detail>`). The
remaining drift rows compare the cluster with what the platform expects: `presence`,
`superuser`, `attributes`, `memberships-reserved`, `memberships-dangerous`,
`role-settings`, `schema-acl`, `event-triggers`, `auth-functions`, `configuration`,
`source-file`, `hba`, `service-passwords`, `service-logins` (a node with a pooler: the
pooler's manager role and its helper) and `scheduled-jobs` (a relation named `cron.job` that
is not the scheduler extension's own table; the clean-up of the read-only login's scheduled
jobs leaves such a table alone). **The drift list is advisory**: it describes that
project only, it is not a security signal, and nothing on the node acts on it after the
create. Failing host-side rows are repaired by the next repair round (within 60 s).

## Backups: the schedule

Every project (layout 2, what a create gives; a project of an older release is raised by
its first restart, see [the upgrade](#a-project-without-backups-after-an-upgrade)) and the
control plane are backed up by the daemon on its own. What runs, and when:

| Kind | When | What it does |
|---|---|---|
| push | every 60 s, when the spool holds an entry | copies the archived WAL from the spool into the repository |
| full backup | once a week, at the project's slot | a full set; the create takes the first |
| differential | on every day between two fulls, at the slot | a set of what changed since the newest full |
| expire | after a full, once more full sets are kept than the node keeps | removes the oldest full sets with their differentials and the WAL only they need |
| check | once a day, when something was written since the newest set | proves that archiving works end to end |
| verify | once a week, when the repository took something since the last | reads the whole repository against its checksums |

- The **slot** is a time of the day (UTC): the project's `backup.hour` and a minute taken from
  its ref. Without `backup.hour` the hour is taken from the ref too, so that projects spread
  over the day. The control plane takes a full a week and no differential: its recovery
  replays its archive from a full set.
- A backup is taken at the slot only when something was written since the newest set (the
  archive holds more than one segment past the set's stop segment: the one right after it holds
  the server's own checkpoint after the backup). A check is taken by the same rule, and
  a verify only when the repository took something since the last one. A project nobody
  writes to takes none of these — no set, no check, no verify — and its schedule is not
  counted late for it. Nor does it take a push or a replication: at each scheduler pass (5 s) the daemon
  reads the names in the project's spool (no file is opened) and starts a push job only when
  there is one; a spool it sees empty is recorded, once a minute, as a push that found nothing
  (the push time moves on, so no push lag is shown). A replication job is started after a push that pushed something, a backup
  or the stanza's creation, and on the minute while the off-site store is behind (a replication
  that failed, stopped at a cap or waited for the upload budget); never after a push of nothing.
  The replication lag shown (`project backups`, `replication.lag_seconds`) is how long the
  repository has held something the off-site store has not, 0 when it holds nothing more;
  with no off-site store declared none is shown, and `node check` counts none over the
  replication threshold.
  A spool the daemon cannot read, or that is not a plain directory, is pushed as before.
  A project that writes and whose segments do not reach the repository keeps an entry in its
  spool: its push job runs every minute, and the push lag, the spool drop and the dead-man
  page see it as before. What a project writes into that one segment — in the first minutes
  after a backup — and nothing after is archived and restored from the archive, but brings no
  new set, the week's full included, until the project writes again. A project asleep (its
  REST service stopped for idleness) or stopped (`project stop`) keeps its cluster running
  and is backed up by the same rule; nothing is woken for a backup.
- A scheduled job runs only for an active project with no open operation; one queued before
  an operation opened is cancelled when it would start. At most one scheduled job of a
  project is queued or running at a time, and a backup is tried at most three times a day.
- Every due time is computed from the store's records (the sets, the last success of each
  kind, the jobs), never from the daemon's memory: a slot missed while the daemon was down is
  taken once after it starts, a project's stagger (up to 30 minutes, by its ref) later.

Settings (node file, `/etc/supapace/node.json`; a daemon restart takes them):

- `retention` (default `168h`) — the recovery window the backups guarantee: the node keeps
  `retention ÷ 1 week`, rounded up, plus one full sets — two at the default — with the
  differentials and WAL they need. Since a full is taken once a week, the window actually
  kept is between one and two weeks at the defaults. Extra fulls (the one after every restore,
  a forced one) never shorten it: every full that stopped inside the window, and the newest
  one before it, is kept too; what bounds the repository's growth is its quota, with an
  expire first at 95 % of it (runbook: "A project's backup repository at its quota").
- `retention_full` (default unset) — the number of full sets kept, instead of the count from
  `retention` (1 to 99), even when that leaves a window shorter than `retention`.
- `dev_schedule_day` (development nodes only, unset by default) — a duration from `1m` to
  `24h` that replaces the schedule's day, for tests: every interval scales with it.
- `repo_quota_factor` (default `2`, 1 to 8) — a project's repository quota is this many times
  its disk quota. A project takes a new factor at its next restart (the daemon reads it at
  its own restart; until the project's, `project backups` shows the old quota); a restart whose
  repository quota would shrink below the repository's usage plus 256 MiB is refused
  (`quota_below_usage`, naming the smallest `disk_quota_mb` accepted at the factor).

**Off-site, nothing expires yet.** The expire above removes sets from the node's repository
only; the off-site store keeps every set and every WAL segment ever copied to it until an
off-site expiry exists (it does not in this release). Its cost grows by about one full a week
for each project with backups, plus that week's differentials and WAL; nothing on the node
depends on it — no quota, no schedule, no alert counts what the bucket holds. A restore from
off-site fetches only the chosen set (and, for a differential, the full it names) with the WAL
it needs, so a growing bucket does not grow a restore. **Do not set a bucket lifecycle rule
that removes or expires objects by age**: no such rule is proven to keep the full a kept
differential needs, and removing one makes that differential, and every point in time after
it up to the next full, impossible to restore from off-site.

A restore to a point only an expired set covers is taken from the off-site store (refused
with `--from local`, or when no off-site store is declared); a
restore from the node's repository is refused while an expire of the project runs, and fails
with `set_expired`, before the data directory is touched, when its set was expired while it
waited for its slot. An expire a daemon stop interrupted is run again before any other
scheduled job of its project. A restore stops the project's running scheduled check, verify
or backup before it stops the cluster (an expire is let finish); a job stopped so ends
`cancelled`, is no failed attempt and pages nothing, and is asked for again once the restore
has ended.

A restore to a time stops at the first commit after that time: nothing after the time is ever
applied. Any time after the last archived commit (an idle project restored "to two minutes
ago", or to a time since which nothing was written) has no commit after it, from the node's
repository or from the off-site store alike; once its replay has taken every segment the
archive holds of the timeline followed (from off-site, after the fetch has been widened until
it does) and the server reports that its recovery ended before the target, the recovery is
started again, once, on the same data directory and timeline without a target, and ends at the
end of the archive, which is the state at that time. The first start's end costs the restore
none of its attempts. The restore ends
`done`, and its result (`op show`, and the command's last line) says so: `recovery ended at the
end of the archive before the target time; last replayed commit TIME; nothing later is
archived`. That commit's time is read before the restore ends: a commit after the target time,
or a time that cannot be read, is a failed attempt, and the restore starts over from its set.
A replay that stopped at a missing segment below the archive's newest, a restore to a position
(`lsn:`), or a second start that fails too are failures as before. A time equal to the stop of
the set the restore starts from ends at that set's consistent point. A set's stop is recorded
to the second, so a time inside the second a set stopped in is restored from the set before
it, replayed forward; with no set before it, the restore is refused at once, naming the set's
stop, and the next second unless a spool-drop gap refuses it, as the times that can certainly be
reached (a set whose own WAL a gap holds is not named: the refusal then gives the times the
backups cover, from the stop of the oldest set that can be reached to the last push).

Per project, a setting that needs no restart:

```
supapace project settings REF --set backup.hour=3     # 03:mm UTC
supapace project settings REF --set backup.hour=      # back to the hour from the ref
```

`project backups REF` shows the schedule under `schedule`: `hour` and `minute` of the slot;
for `backup` (the newest set, any type, and the type of the next), `full`, `check` and
`verify` the last success (`last`, null when there was none) and when it is next due
(`next`; a time not after now is due at the daemon's next pass, once something was written
since the newest set); `verify_ok` (the last
verify's verdict), `last_expire`, `fulls_kept` and `keep` (the count the node keeps).

Alerts and notices of the schedule:

- `backup-deadman` (page) — a project's newest set is older than a day and two hours (the
  control plane's: a week and two hours) although it was written to since. Read
  `project backups`: the notices name the failing backup (`backup-failed`); fix its cause.
  The page clears at the next hourly pass after a set is taken.
- `repository-damaged` (page) — the last verify found the repository damaged: its sets may not
  restore. The verify job's message is in the daemon's log. Keep a dump of the project's data
  meanwhile; no command takes a full on demand in this release, the next weekly full does.
  The page clears at the next verify that passes.
- `backup-failed` (notice) — a backup job ended failed; the schedule tries again an hour
  later, at most three times a day.
- `full-failing` (page) — the day's three backup jobs were taken and the last failed; none
  is submitted until the next day (UTC). The notices name the failures; the usual cause is
  a full repository (below). The page clears the next day, or at a backup that ends done.
- `spool-dropped` (page) — the project's disk was at 70 % of its quota, its spool of
  archived WAL held at least 10 % of it (as the last push listed it — a failed push reports
  its listing too), and its pushes were failing (the newest push failed, or none ran for 15
  minutes), so the daemon removed the WAL segments from the spool (never a
  history file or a backup label) to keep the database writable. The archive has a gap there:
  `project backups` lists it under `gaps` (cause `spool-drop`); no backup set taken before it
  reaches a point inside or after it (its WAL is gone). A restore whose replay would cross the
  gap is refused before anything stops; the refusal names the gap (its first and last
  segment and the drop's time), the stop time of the newest set before it (a time the restore
  certainly reaches: a time target equal to a set's stop ends recovery at that set's
  consistent point, whether or not anything was written after the set), the stop time of the
  oldest set after it if one exists (both among the sets the restore's source holds), and,
  while the newest of those sets stops before the gap, the line that restores up to it:
  `project restore REF --to latest --accept-gap FIRST`. That
  opt-in is taken only with `--to latest`, only naming the gap the replay meets, and only
  from a set that stops before the gap (a set whose own WAL was dropped reaches nothing); it is
  kept as a `restore-shortfall` notice. Such a restore ends at the gap by itself: its result's
  `shortfall` names the last segment replayed and `accepted_gap`; what was written after the
  gap, up to the next set, is not in it. Otherwise restore to the time the refusal names, or
  wait for the full that is taken at once (within the day's three tries; none while the
  repository is at 95 % of its quota) and restore from it. At most one drop a
  project in six hours, and four on the node an hour. Fix why the pushes failed (usually a
  full repository, below); the page clears when a full set is taken.
- `repo-quota-warn` (warn) and `repo-quota-full` (page) — the project's repository at 80 %
  and at 95 % of its quota; see the runbook "A project's backup repository at its quota".
- `clock-jump` (page, subject `node`, figure `step_s`) — the node's wall clock stepped more
  than an hour against its monotonic clock while the daemon ran, or read earlier than the last
  schedule pass (a daemon that was merely down, however long, is no jump). The node is then
  held: no expire and no scheduled backup runs on it (one queued is cancelled when it would
  start; checks, verifies, pushes and operations go on), because a set labelled by a clock
  ahead makes the tool refuse every later set until that time, and an expire would count its
  window from the wrong day. The hold does not end by itself. Set the clock right (check the
  time source), then run `supapace node lift-clock-hold`: it lifts the hold, clears the page,
  and takes the clock then read as the new reference; the schedule resumes at the next pass.
  A machine suspended or paused for more than an hour reads as a jump too (the monotonic
  clock does not run meanwhile), and so does a clock that reads earlier at the daemon's start
  than at its last pass, by however little: confirm the clock, then lift.

The node check's `backup-schedule` row names the subjects whose backup, check or verify is
overdue (`<ref> backup+check`), or says that none is. It never fails.

## The off-site store

Backups are taken into the node's own repository; a declared off-site store receives a copy
of every set and every WAL segment. Without one, a lost node loses its projects. The store is
an S3-compatible object store reached over HTTPS, declared with one command, as root, offline
(nothing is sent to the store; running it again replaces the declaration):

```sh
supapaced offsite set --endpoint https://<store-host> --region REGION \
    --projects-bucket BUCKET_P [--projects-prefix P] --projects-write-keys F --projects-read-keys F \
    --cp-bucket BUCKET_C [--cp-prefix P] --cp-write-keys F --cp-read-keys F \
    [--virtual-host] [--ca-file ca.pem]
supapaced offsite show       # the declaration without any secret, and its state
```

- `--endpoint`: `https://host[:port]`, nothing more (no path, query or user information);
  only `https`.
- `--region`: required; requests are signed (signature version 4) for it.
- Buckets: names of 3 to 63 characters of `a-z`, `0-9`, `-` and `.`. Two buckets, one for the
  projects' copies and one for the control plane's: the check below fails when one bucket
  serves both. A prefix, when given, is put before every key (at most 256 bytes, no empty,
  `.` or `..` segment).
- Addressing: path style (`https://host/bucket/key`) by default; `--virtual-host` addresses
  `bucket.host`.
- Credentials: four files, one per bucket and use, each holding exactly two lines — the
  access key, then the secret key, without spaces. Each bucket takes a write credential and a
  separate read-only one. Credentials are never taken on the command line; the declaration is
  stored sealed under the node key (`/etc/supapace/offsite.sealed`).
- `--ca-file`: a PEM bundle used in place of the system's roots for the endpoint.

`offsite set` exits 0 having written the declaration, 1 on a refusal (one line on standard
error), 2 on usage. It removes the record of the previous check. `offsite show` prints the
state — `undeclared`, `partial` (after a recovery, until `offsite set` gives the four
credentials again) or `declared` — with the endpoint, region, addressing, buckets and
prefixes and whether each credential is present. The running daemon takes a new declaration
without a restart.

**What the store must offer** is what `supapaced offsite check` proves, bucket by bucket. It
needs a declared store; it works with the daemon running or stopped. It resolves the
endpoint, admits those addresses in the node's firewall, and runs one probe job per bucket
(projects first, then the control plane's) in the worker image, holding that bucket's two
credentials only; a probe writes under `<prefix>/.probe` and nowhere else. It prints the
record on standard output and stores it as `/etc/supapace/offsite.check`:

```json
{"at":"2026-01-01T10:00:00Z","endpoint":"https://<store-host>",
 "rows":[{"bucket":"projects","name":"versioning","ok":true,"detail":"status Enabled"},…]}
```

Rows, for each bucket (`projects`, then `cp`):

- `versioning` — bucket versioning is `Enabled`;
- `default-lock-compliance` — an object the write credential writes carries a default Object
  Lock retention in `COMPLIANCE` mode, retained into the future;
- `read-only-cannot-write` — the read credential reads that object and cannot write;
- `write-cannot-delete` — the write credential can neither delete a version nor place a
  delete marker;
- `write-can-abort-multipart` — the write credential can abort a multipart upload it opened;
- `projects-credential-cannot-reach-control-plane-bucket` (and the other way round for `cp`)
  — the credential can neither list nor write the other bucket;
- `conditional-create`, `conditional-create-multipart` — a create of an existing key is
  refused (`If-None-Match`), for a plain upload and for a multipart one;
- `checksum-enforced` — a body with a wrong `Content-MD5`, and one with a wrong signed
  SHA-256, are each refused with `400`;
- `region-checked` — a request signed for another region is refused;
- `lifecycle-noncurrent-rule-present`, `lifecycle-abort-incomplete-rule-present` — the
  bucket has an enabled lifecycle rule that expires noncurrent versions, and one that aborts
  incomplete multipart uploads (a rule that expires current objects by age is not wanted: see
  "Off-site, nothing expires yet" above).

A probe that left no result is one row `probe` with `ok` null. Exit status: 0 when every row
is ok; 1 when any is not (`not passed: N of M rows are not ok` on standard error; the record
is written all the same), or when the check could not run (no record); 2 on usage. A check
interrupted by a signal writes no record. The node check's `offsite` row shows the state and
the last check's summary; a record made for another endpoint than the one declared does not
count. Replication does not wait for a passed check: a declared store is used at once.

### The escrow set

`supapaced recover` (a node lost, [recovery](#recovery)) needs the escrow set: two parts,
`kek` and `rest`, given as files (`--escrow KEK_FILE --escrow REST_FILE`), or the whole set as
one file. Both hold secrets: keep them offline, apart from the node, as you keep the node key.

```sh
supapaced escrow show [--part kek|rest]   # prints the whole set, or one part
supapaced escrow ack                      # prints the rest part, then records it as held
```

Both run as root, with the daemon running or stopped, and need the control-plane database
answering. They refuse until an off-site store is declared and the daemon has made the
control plane's first backup (`the control plane has no backup stanza yet`).

- **Which build recovers it:** the set names the build that showed it, and that build
  recovers it. `recover` takes a set whose control-plane image is its lock's own, or an older
  image its lock keeps as a history row of the same major version (the build's image, of the
  same major and never older, starts on that data directory). A set acknowledged before an
  upgrade and recovered with the older build it names starts that build's older minor version
  on a backup the newer one wrote; PostgreSQL keeps one on-disk format within a major
  version, but acknowledge again after every upgrade (below) so that this does not happen. `escrow show` and `escrow ack` refuse while the node file's
  control-plane image is neither (`run supapaced images upgrade first`), so a set
  acknowledged after a new binary is installed but before `images upgrade` is still one its
  build recovers.
- **Acknowledge again after every upgrade.** A recovery restores the control plane's newest
  backup, and a backup taken after an upgrade that raised the control-plane store's schema
  is in that schema: an older build refuses it (`store: schema version N, this build knows
  M`), so a set acknowledged before such an upgrade, which names the older build, no longer
  recovers the node. The `rest` part changes with the build's schema, so the node check's
  `escrow` row asks for the acknowledgement.
- **The `kek` part** never changes on a node (its key is never replaced): store the output of
  `escrow show --part kek` once. The 64 hex digits `supapaced init` shows are the node key
  itself, for putting `/etc/supapace/kek` back; `recover` takes the part, not those digits.
- **The `rest` part** changes whenever what `offsite set` declares for the endpoint or the
  control-plane bucket, the control plane's backup incarnation, the control-plane or worker
  image, or the store's schema version changes — so after an upgrade that brings a new worker
  image or a new schema too. Store it, then run `escrow ack`: it shows the
  part again (it refuses when standard output is the null device) and records its hash. A
  part that is already the acknowledged one is neither shown nor recorded again.

The node check's `escrow` row says `acknowledged for control-plane incarnation N`, or what is
missing (`run 'supapaced escrow show', store the set, then 'supapaced escrow ack'`);
`real-data-ready` lists `escrow set not acknowledged` until it is.

### The control-plane store

The control plane (the node's own database: projects, operations, keys, members) is backed up
by the daemon like a project, into its own repository and, when a store is declared, into the
control-plane bucket. Its one restore is `supapaced recover`, on a host that holds nothing
(see [recovery](#recovery)). There is no command that restores the control plane alone on a
running node, and a file copy of its data directory is not a backup of it (the one copy this
page describes is the move [back to an older
build](#the-control-plane-databases-move-and-going-back-to-an-older-build), on the same
node); `supapaced recover` refuses a host that still has an `sp-cp-db` container or a
control-plane data directory holding anything.

## Runbooks

### A project at its disk quota

Symptoms: writes fail with `Disk quota exceeded`. When the server cannot write its WAL it
restarts its own processes and runs crash recovery inside the container; for those seconds
REST answers `503` with `PGRST000` ("the database system is not accepting connections") and
`project check` answers `ok: false`. In a test it served again after about 8 s with the data
consistent.

Before that, at 90 % of the quota, the daemon makes new sessions of the project's database
read-only by default; a write in such a session fails with

```
ERROR:  cannot execute INSERT in a read-only transaction
```

(`UPDATE`, `CREATE TABLE` and the rest likewise). It is a default, not an enforcement: a
direct session that was open before keeps its value (clients of the pooler come back on
connections that carry the default), and a developer who needs to delete data to make
room starts a read-write transaction (`begin read write;`, or `set default_transaction_read_only
= off;` for the session) and drops or deletes as usual — the quota itself stays the hard limit.
The daemon checks the usage about once a minute (the host's quota accounting) and removes the
default once the usage is below 80 % of the quota, after space was freed or the quota raised:
new sessions write again within about a minute. While it is set, `node check`'s `alerts` row
lists `disk-soft` for the project, and the alert goes to the declared destination.

Look at the usage: `disk_used_bytes` of `project show`, or on the node (uid from `project
show`; excerpt):

```
$ xfs_quota -x -c 'report -u -n -h' /var/lib/supapace/projects
User ID      Used   Soft   Hard Warn/Grace
#700000     988.9M      0     1G  00 [------]
```

Then either free space (the developer drops data; space is returned at once:
`drop table` took the example from 1005 MiB to 503 MiB) or raise the limit:

```sh
supapace project restart REF --set disk_quota_mb=2048
```

The new quota is applied with the cluster stopped (R3), so it also helps a cluster that cannot
start at its current quota: in a test, a project at its quota whose cluster exited at every
start (`FATAL: could not create lock file "postmaster.pid": Disk quota exceeded`) was `done`
and served again 9 s after `project restart REF --set disk_quota_mb=4096`.

A quota below the current usage plus 256 MiB (the room a clean cluster start needs) is refused and
nothing is changed; the message names the smallest accepted value:

```
$ supapace project restart jophro8uhcsuff93nbhy --set disk_quota_mb=2900
{"code":"quota_below_usage","message":"disk_quota_mb 2900 is below the project's usage of 2859 MiB plus the 256 MiB a clean cluster start needs; the smallest accepted value is 3115"}
```

A cluster that stopped at its quota (killed, or after a failed write of WAL) replays up to 1 GiB
of WAL (`max_wal_size`) at its next start, before its first checkpoint, and can need that much
more space: give it at least its usage plus 1280 MiB. A restart to less (the bound accepts it)
can fail at its stop/start step and roll back to the old quota, which is below the usage: the
project is then left `restarting` with its newest restart `failed`, and the way out is a new
restart with a sufficient quota (`project restart REF --set disk_quota_mb=…`).

### A project's backup repository at its quota

A layout-2 project's repository (its sets and archived WAL) has its own quota on the
repository filesystem: `repo_quota_factor` (default 2) times its disk quota. `project backups
REF` shows the use under `quota` (`repo_used_mb`, `repo_quota_mb`). The daemon compares the
two at each push's quota report (a push that fails at the quota, and an expire, report too):

What the operator sees, in order: the alert `repo-quota-warn` (warn) from 80 %; from 95 %
the page `repo-quota-full`, the schedule's expire in place of a backup, and `node check`'s
`backup-schedule` row naming the project's backup as overdue; at 100 % `project backups REF`
shows push failures (`repository_quota`) and a growing `spool_entries`/`spool_bytes`, and
the project's disk usage (`project show`, `disk_used_bytes`) grows by its spool until a push
succeeds again. The marks:

- From 80 %: alert `repo-quota-warn` (warn). It clears below 80 %.
- From 95 %: no scheduled backup is submitted (a backup would fail at the quota and leave
  partial files); an expire runs first, which removes what retention no longer needs. If
  a quota report after that expire still says 95 % or more, the page `repo-quota-full` is
  raised, and its notice says what to do. It clears below 95 %, and the schedule takes its
  backups again.
- At 100 % pushes fail (`repository_quota`, notice `repo-quota-full`): archived WAL stays
  in the project's spool, on its disk quota, until there is room.

The remedies, one of:

```sh
supapace project restart REF --set disk_quota_mb=16384   # the repository quota grows with it
```

or a larger `repo_quota_factor` in the node file (then a daemon restart, and a restart of
the project, which applies it), or a shorter `retention` (or `retention_full`) in the node
file, so that the next expire keeps fewer full sets. Expiry keeps every full that stopped
inside the retention window plus the newest one before it; the quota, with the expire first
at 95 %, is what bounds the repository's growth. A busy project needs room for two fulls,
up to six differentials and up to two weeks of WAL at the defaults; docs/measurements.md has
the measured sizes.

### The daemon restarts or is upgraded

Restarting or upgrading the daemon does not restart projects. At start it drains every route
for a moment (clients may see `503 project_restarting` for one to two seconds), adopts every
running tenant container whose configuration still matches, and re-activates the routes; an
upgrade that changes a container's arguments, rendered files or seccomp profile restarts that
container once, cleanly. In a test, `kill -TERM` of the daemon left the cluster's start time
unchanged; the new daemon served after about 2 s and logged `adopted ref=… generation=4`.
Operations in progress resume after the restart.

The daemon and the gateway of a node are upgraded together when a release changes the dashboard
file: an older gateway refuses a file with members it does not know and keeps the last one it
read. The release that adds dashboard e-mail addresses and invitations (store schema 12) is one.

### A project without backups, after an upgrade

A project created by a release without backups (or by this release's development node with
`--layout 1`) is at layout 1: no archiving, no backup. Upgrading the daemon leaves it at
layout 1 (the first start of this release re-creates each project's cluster once, whatever
its layout: every cluster's arguments gained two settings), and `node check` (row
`real-data-ready`) counts it: `no: N active projects still at layout 1 (not archived, not
backed up)`. **The operator's upgrade step is one restart of each such project**, at a time
of their choosing:

```sh
supapace project list --state active          # those whose config has no "layout" member
supapace project restart REF                  # no flag: the restart raises it to layout 2
supapace project restart REF --layout 1 ...   # a restart that keeps it without backups
```

Any restart without `--layout 1` raises such a project, including one made for a setting,
the image, the disk quota or the IO limits. `--layout 1`, on any node, restarts a project at
layout 1 and keeps it there: use it when a restart must not turn backups on yet. It is
refused for a project at layout 2: there is no way back to a project without backups.

The raise is refused at once, with nothing changed and the project serving (`409
repository_full`), while the repository filesystem has less room free than the project's
data (its disk usage, the most its first full set can take; a full is about a third of it,
docs/measurements.md) plus 256 MiB for the pushes that follow. The refusal names the
filesystem, what is free, what is needed and the `--layout 1` restart.

A restart of a layout-1 project raises it to layout 2, for good (no restart lowers a layout),
with nothing else changed. Its steps, as `op show` reports them while it runs: `S1` makes the
project's spool and repository directories and its stanza passphrase while the project still
serves (a larger disk quota given with the same restart is set first, for a project with no
room left for the directories, and the stored one put back if `S1` fails); `R2` to `R5` are
the usual restart (about 8 s of `503 project_restarting`), the
cluster now archiving; then, with the project serving again, `S2` grants the backup role,
`S3` creates the stanza (at most 180 s), `S4` takes the first full backup (at most 300 s plus
1 s per 20 MiB of the disk quota: 710 s at `8g`), `S5` the check (at most 180 s), `S6` the
first off-site copy when a store is declared (at most 300 s). The operation ends `done` after
them: on the test node, for a project of 61 MiB, 64 s in all, of which the API answered `503`
for about 4 s. The data is untouched (the cluster restarts as at any restart; the backup
reads it). If a backup step fails, the operation ends `failed` with the project serving at
layout 2 and no set; the next `project restart REF` takes the first backup again. Before
raising many projects, check `repo-capacity`: each adds its repository quota to the sum.

If the repository filesystem fills after the raise, the project keeps serving: its pushes
fail (`repository`, or `repository_quota` at the project's own quota), the archived WAL
stays in its spool on its disk quota, and its backups fail (`backup-failed`, then the pages
`full-failing` and `backup-deadman`). When the spool holds 10 % of the disk quota with the
disk at 70 % of it, the daemon drops the spool to keep the database writable: page
`spool-dropped`, and a gap in the archive. Give the filesystem room; the next push takes
what the spool holds.

### The control-plane database's move, and going back to an older build

The first start of a build that archives the control-plane database moves that database from
`/var/lib/supapace/cp/data` to the projects filesystem, `/var/lib/supapace/projects/cp/data`;
the old tree is kept as `/var/lib/supapace/cp/data.moved` and the node is stamped
(`/var/lib/supapace/cp/initialised`). The socket and the access files stay in
`/var/lib/supapace/cp`. From then on the daemon refuses to start the database when the stamp
exists and the data directory holds none: it never creates an empty database over a projects
filesystem that is not mounted, not the one the database was on, or empty. Check the mount;
if the data is lost, recover the control plane.

**Never run a build older than this one on a node whose control-plane data has been moved:** it
knows only the old path and would create a new, empty control-plane database there, without
the node's projects. To go back to an older build, with the daemon stopped (`systemctl stop
supapaced`):

1. `docker stop -t 30 sp-cp-db && docker rm sp-cp-db`;
2. as root, copy the current database back: `cp -a /var/lib/supapace/projects/cp/data
   /var/lib/supapace/cp/data` (not `data.moved`, which is the state at the move and lacks every
   change since);
3. move `/var/lib/supapace/projects/cp/data` and `/var/lib/supapace/cp/data.moved` out of the
   way (keep them until the older build serves), and remove `/var/lib/supapace/cp/initialised`;
4. install and start the older build.

A later upgrade then moves the database again.

### `containment_failed`

Meaning: the node could not show that its containment holds — the firewall tables are wrong
and a reload did not fix them, the check could not run three times in a row, a platform
network is wrong, or a blocking node-check row fails (at daemon start, or while flagged).

What the node does, at once: every route drains, every tenant is cut off from its networks
and stopped (clusters with their 45 s grace period, a clean shutdown; PostgREST containers
killed), every mutation answers `503 containment_failed`, the worker takes nothing. Reads,
`project check`, `node check` and the admin socket keep working; `project show` still says
`active` (the lifecycle state). The log says, for example:

```
level=ERROR msg="drift: firewall tables wrong; reloading" err="nft: supapace table absent: table inet supapace"
level=ERROR msg="drift: reload" err="nft: load: …"
level=ERROR msg="drift: containment failed; draining every route and stopping every tenant" err="…"
```

```
$ supapace node check            # excerpt
{"ok":false,"containment_failed":true,"checks":[{"name":"nft","ok":false,
 "detail":"nft: supapace table absent: table inet supapace"},…]}
$ supapace project create --name x --issuer-jwks /root/issuer.jwks
{"code":"containment_failed","message":"the node's containment is not verified; mutations are refused until it is (see 'supapace node check')"}
```

How the node leaves it: fix what the failing rows name (`supapaced nft check` and its exit
code for the tables). The drift timer re-runs the checks every 10 s while flagged; the first
tick on which the tables and every blocking row pass clears the flag (`drift: containment
shown again; adopting the pending projects`), and the repair round starts every project
again. In a test with a broken rules file: flag set within 10 s of the fault; after the file
was restored, the flag cleared within 4 s and the project served again 3 s later. A daemon
restart re-evaluates everything at start.

### Recovery

Four situations, each with what to run, what to expect and when to stop.

**A project left `restoring` by a failed restore.** The failed restore's message ends with the
ways on, chosen by how far it got (`TestRestore_FailureNote*`):

- data directory unchanged: `supapace op retry N` continues the restore; `supapace project
  restore REF --to latest` brings the project back as it was; `supapace project delete REF`
  removes it;
- data directory already replaced by this restore: `op retry N` continues; the state before it
  is `project restore REF --to latest --timeline T` when the message names that line; or
  `project delete REF`;
- nothing of the project on this node yet (a replaced node): `op retry N` continues, or
  `project delete REF`;
- failed at its first step: the route may still be serving the old data; `op retry N` or
  `project delete REF`.

The project is not served while it is `restoring`, and `project check` answers `conflict`
for it. A new restore takes over the failed one and a delete is accepted; a restart is not
(`TestSubmit_WalkOfFailedOperations`). Both are accepted even before the project is adopted
after a daemon start. Remove the cause before `op retry`: it continues from its step.
**Stop, and do not retry,** when the error code is `conflict`, `bad_request`, `assertion` or
`epoch_divergence` (these end the operation at once and come back the same), or when the
answer is `repository quota full` for a `restoring` project (a restoring project takes no
restart to raise its quota: delete it, or restore another point).

**A node lost: projects back from the off-site copy.** On a new host, installed as in
[node-install](node-install.md) but without `supapaced init`, as root:

1. `supapaced recover --escrow KEK_PART --escrow REST_PART` (add `--worker-image-archive F`
   when the worker image is not on the host). Exit 0: done; 1: refused or stopped, with one line
   on standard error; 2: usage. It refuses before writing anything when anything on the host is
   not the escrow document's (another key, endpoint, bucket or control-plane image; an
   `sp-cp-db` container; a data directory that holds something), and it holds the daemon's
   lock for the whole run.
2. A stop at a **shortfall** names the newest segment fetched and the segment replay reached:
   what lies between them is lost. Run again with `--accept-shortfall` only once you accept
   that loss. A **denial** ("the store denies this recovery") is not passed by that flag:
   stop and look at the object store. Do not run anything else instead. A stopped or
   interrupted run is run again as it was: it removes what the stopped run left. Until it
   finishes, the daemon refuses to start and says `run supapaced recover again`.
3. The report gives the recovered point (set, reached segment, new epoch). Memberships,
   invitations, dashboard admins, session revocations and service keys are as of that point: review
   `supapace member list` and `supapace member invites` per project and `supapace dashboard admin
   list`, and rotate where needed. The directory of e-mail addresses is as of that point as well:
   until a person signs in again, `--email` names whoever held the address then. Creates in progress were undone. Its last line is
   the next step: `supapaced init` (with `--flow-limits off` when recover had it), start the
   daemon, `supapaced offsite set` with all four credentials.
4. Before `offsite set`, creates answer `off-site store partly declared`; operations open at
   the loss end `failed` (a create `aborted`) with `recovered: …`. After it, restore each
   project: `supapace project restore REF --to latest --from offsite` (or `--to TIME`).

`TestReach27_WipedNode` drills these steps on CI. The drill passes through recover, the
shortfall, init, `offsite set` and the restore of one project to a time and of another to
its end.

**The daemon does not start.** The unit restarts it every second, so it keeps restarting
rather than staying down. Read why with `journalctl -u supapaced -n 50`: the first
`level=ERROR msg="serve: …"` line names the step.

- `serve: refusing to start … another supapaced serve is running` — a second daemon (or a
  `recover`) holds the lock; it touched nothing (`TestBoot_SecondDaemonTouchesNothing`).
- `serve: control-plane database` followed by `a control-plane restore is marked on this
  node` — run `supapaced recover` again (`TestBoot_AMarkedRestoreSaysRunRecoverAgain`).
- `serve: control-plane database` without that line, on a node whose database moved — see
  [the database's move](#the-control-plane-databases-move-and-going-back-to-an-older-build):
  check the projects filesystem's mount. **Never** clear the stamp to get past it: that is
  how an empty database would replace the node's.
- `serve: image files`, `serve: control-plane store`, `serve: resuming operations`,
  `serve: admin socket` — the step and its error, as logged; fix the cause it names.

Failing tables do not stop the start: the daemon starts flagged `containment_failed`, with
every tenant stopped (see above). If Docker does not start, the tables' unit has failed
(`systemctl status supapace-nft`, `supapaced nft check`): see the node-install guide's
modules and limit-file notes.

**A project check shows drift.** `supapace project check REF` (for `active` and `restarting`
projects):

- A failing host-side row (`cluster-container`, `rest-container`, `route`) is repaired by
  the next repair round, within 60 s: check again after a minute before acting.
- A project that is asleep or waking: for under a second, and at most 60 s,
  `rest-container` can fail while the project goes to sleep (the route already `asleep`, the
  container not yet removed) or wakes. Check again.
- Still failing after a round: a running container that is not adoptable or is off its
  network is handled only at the next daemon start or containment clear
  (`systemctl restart supapaced`; the projects are not restarted). A route left `draining` by
  a failed operation of an `active` project is not restored by the round: `op list REF`
  shows the failed operation; `op retry` it.
- The cluster rows (`presence`, `superuser`, … `service-passwords`) are advisory: nothing
  on the node acts on them after the create.
  They describe what was changed inside the project's database. Do not retry the check
  expecting them to clear.

### The drift hold (a test hook)

`/run/supapace/drift-hold` is how the end-to-end suite keeps the drift timer from acting while
it builds scratch networks on purpose. While the file is younger than 15 minutes the drift
timer skips its ticks (`drift check skipped: hold file present, age Ns`) and the repair round
skips project repairs (`repair: drift hold present (age Ns); project repairs paused this
round`); adoptions and the platform containers' repair go on. An older file, or one dated in
the future, is ignored, and every daemon start removes it. The node-check row reads
`present, age Ns: drift check and project repairs paused`. Outside the suite, take the hold
only to stop or replace a tenant container on purpose while the daemon runs (otherwise the next
round starts it again). It also suspends the firewall drift check: keep it as short as the
work, refresh it within 15 minutes only if needed, and remove it afterwards.

## Edge Functions

The guide for developers is `docs/functions.md`. For the operator:

- A project's runtime is a container of role `fn` with the project's ref label, on the network `edge`. The
  platform finds it by its labels only. A container that holds a runtime's name without those labels is never
  adopted or removed: the runtime's create then fails, loudly, until the operator removes that container.
- The daemon's round keeps the runtime of every live project with functions that is neither stopped nor asleep,
  restarts one that ended (10 s, doubling to 10 min, between restarts; exit 137 is out of memory) and raises one
  alert `fn-runtime-failing` after three restarts in a row. It removes the runtime of every project that is
  stopped, deleted or has functions off. A runtime that serves nothing for 400 s + 5 min is stopped; the next
  request starts it again (its answer waits for the start, about 2 s). The round leaves the runtime of a
  project whose functions are asleep to that stop and start, which hold the project's lock: one left running by
  a stop that failed stays until the project's next request and idle period. It also leaves the runtime of a
  project with an open operation (its steps start and remove it) or whose specification cannot be read.
- The gateway sits on `edge` too, at a fixed address, with its default route on the ingress network. It serves
  the project API alone there, on port 443, for the runtimes (`SUPABASE_URL`); it reads the functions' header-secret
  key from `<platform>/gateway/fn/key`, which the first enable writes.
- Deployed bundles live in the project's directory (in its disk quota): the current version of each function
  and the one before.
- A service-key rotation (`supapace project rotate-key`, or a member change that rotates) brings the function
  files to the new key after the REST key set: the environment's generation is raised, so the next request runs
  with the new `SUPABASE_SERVICE_ROLE_KEY` and a `verify_jwt` function accepts the new key and refuses the old. A
  sleeping runtime is not woken. The answer's `rotation.functions` says `done`, `unchanged`, `skipped: not
  enabled` or `owed`; an owed one (the project busy, or the daemon stopped in between) is done by the next round,
  which compares the rendered keys with the stored ones. While it is owed the functions hold the old key: the
  gateway and the REST service refuse it, but a function that checks its callers against its own variable still
  accepts it. A failed gateway or REST step is never reported as owed: the answer is then "not in force".
- `supapace project logs REF --container functions` reads the runtime's log (found by its labels): what the
  functions print; with no runtime running, a note and no lines (see Logs).
- `fn_idle_stop_s` in the node file shortens the idle period, on a development node only (the `dev-mode`
  marker beside node.json); on any other node it is ignored.

## Auth

A project's Auth is its own sign-in server (the upstream Auth server, one container per project) behind
`https://<ref>.<domain>/auth/v1/`: e-mail and password, magic links, anonymous users and external providers,
with the users in the project's `auth` schema. It is off until enabled, on a node with a studio domain and the
services' images ([the services' images](node-install.md#the-services-images)). The project's external issuer
keeps working beside it.

```sh
supapace service enable REF auth --set SITE_URL=https://app.example.test \
    --set SMTP_HOST=smtp.example.test --set SMTP_ADMIN_EMAIL=no-reply@example.test \
    --set SMTP_USER=mailer --secret SMTP_PASS=/root/smtp-pass
supapace service show REF        # .auth: settings in force, secrets_set, mailer, signup, confirmation, applied
supapace service disable REF auth
```

- `--set KEY=VALUE` gives a setting of the table below; `--secret KEY=FILE` a secret one, read from a file that
  only its owner can read (`chmod 600`; one trailing newline is ignored). A secret is refused on the command
  line, is never printed, and is in no operation, log line or answer: `service show` names under `secrets_set`
  the secret settings that hold a value. `--clear-secret KEY` removes a stored secret.
- The same command on a project whose Auth is on changes the settings named and keeps the others, a secret not
  named included. It is a `service` operation like the first enable (`supapace op list REF`): the server reloads
  its settings and is not restarted. A reload or restart starts the server's in-memory mail counters again:
  each change of a project's Auth settings resets its count toward `RATE_LIMIT_EMAIL_SENT` and
  `SMTP_MAX_FREQUENCY`. It is refused (`conflict`) while another operation of
  the project is open.
- A setting that is refused is named, and nothing is changed: a key that is not in the table, a value outside
  its bounds, an enabled provider without its client id or secret, an `SMTP_HOST` without `SMTP_ADMIN_EMAIL`.
- The admin API takes the same: `PUT /v1/projects/{ref}/services/auth` with
  `{"enabled":true,"settings":{KEY:value,…},"clear_secrets":[KEY,…]}` (a secret sent empty, or left out, keeps
  its stored value); `GET /v1/projects/{ref}/services` reads `.auth`.
- `service disable REF auth` removes the server, its signing key, its database login's password and every
  stored setting and secret. The `auth` schema — the users — stays. A later enable starts from the defaults
  with a **new signing key**: every access token the project's Auth issued before is refused from then on.
  That is how the signing key is rotated. **Sessions are not ended by it**: the refresh tokens stored in the
  `auth` schema stay, and a client still holding one exchanges it for a new session under the new key. To end
  every session, delete the rows of `auth.sessions` and `auth.refresh_tokens` (in the SQL editor, or `psql` as
  the project's owner login). For one user, with the service_role key: delete the user, or ban them
  (`ban_duration` through `PUT /auth/v1/admin/users/<id>`): a banned user's refresh token is refused.

### Settings

A key is the hosted platform's name of the setting. Every other key is refused by name.

| Key | Meaning | Default |
|---|---|---|
| `SITE_URL` | The application's address: where mail links and provider sign-ins return when the request names no redirect | `http://localhost:3000` |
| `URI_ALLOW_LIST` | Comma-separated redirect addresses allowed beside `SITE_URL`, no space after a comma. Each needs a scheme and `://` (`https://`, `http://` or an app's own, lower case) and its host and port written out: the upstream wildcards (`*`, `**`, `?`) are taken in the path only, so `https://app.example.test/**`, `http://localhost:3000/**` and `myapp://callback` are accepted and `https://*.example.test/**`, `myapp://**` and `http://[::1]:3000/` are refused (list each host; use `127.0.0.1` for IPv6 loopback) | empty |
| `DISABLE_SIGNUP` | `true`: no new users sign up (existing users sign in; the admin API still creates and invites) | `false`; see below |
| `EXTERNAL_EMAIL_ENABLED` | Sign-in and sign-up by e-mail | `true` |
| `EXTERNAL_ANONYMOUS_USERS_ENABLED` | Anonymous sign-in | `false` |
| `MAILER_AUTOCONFIRM` | `true`: a new e-mail address is confirmed without a mail | `false`; see below |
| `JWT_EXP` | Lifetime of an access token, seconds (30 to 604800) | `3600` |
| `PASSWORD_MIN_LENGTH` | Shortest password (6 to 72) | `6` |
| `MAILER_OTP_EXP` | Lifetime of a mail link or code, seconds (60 to 86400) | `3600` |
| `SMTP_HOST` | The project's own mail server; set, the project sends through it and not through the node's mailer | empty |
| `SMTP_PORT` | `465` or `587` | `587` |
| `SMTP_USER` | The mail account | empty |
| `SMTP_PASS` | Its password (secret) | none |
| `SMTP_ADMIN_EMAIL` | The sender's address; required with `SMTP_HOST` | empty |
| `SMTP_SENDER_NAME` | The sender's name | empty |
| `SMTP_MAX_FREQUENCY` | Seconds between two mails to one user (1 to 86400) | `60` |
| `RATE_LIMIT_EMAIL_SENT` | Mails an hour, the whole project (1 to 100000); at most 30 through the node's mailer | `30` |
| `EXTERNAL_<P>_ENABLED` | Sign-in through provider P | `false` |
| `EXTERNAL_<P>_CLIENT_ID` | The client id the provider issued; required when enabled | empty |
| `EXTERNAL_<P>_SECRET` | The client secret (secret); required when enabled | none |
| `EXTERNAL_<P>_URL` | `AZURE`, `GITLAB`, `KEYCLOAK` only: the provider's address (the tenant, the self-hosted instance or the realm), `https` only; required for `KEYCLOAK` | empty |

P is one of `AZURE`, `BITBUCKET`, `DISCORD`, `FACEBOOK`, `GITHUB`, `GITLAB`, `GOOGLE`, `KEYCLOAK`,
`LINKEDIN_OIDC`, `NOTION`, `SLACK_OIDC`, `TWITCH`, `ZOOM`. The platform fixes the rest (keys, database address,
the issuer `https://<ref>.<domain>/auth/v1`, the providers' return address).

**Not in this release, and switched off in every project's server**, whatever a client or a holder of the
service_role key asks: sign-in by phone and SMS, by a wallet (Solana, Ethereum), by SAML single sign-on, by
passkey, and by any provider not listed above (custom OAuth and OIDC providers included); the server acting as
an OAuth server; hooks; SCIM; multi-factor authentication (enrolment and verification of every factor kind:
one-time codes, phone, WebAuthn, recovery codes); captcha; linking of identities by the user. Mail templates
are the server's own.

**Mail and the defaults.** With a mailer — the project's own (`SMTP_HOST`) or the node's — sign-up is open and
a new address must be confirmed by mail, as on the hosted platform. **With no mailer** a confirmation mail
cannot be sent, so e-mail confirmation is off (`MAILER_AUTOCONFIRM` is in force as `true`) and **sign-up is
closed** unless the project's stored settings say both `DISABLE_SIGNUP=false` and `MAILER_AUTOCONFIRM=true` —
the project asked in so many words for sign-up without confirmation, which lets anyone sign up with an address
nobody verified. `DISABLE_SIGNUP=false` alone does not open it: a project that had sign-up open with
confirmation and then loses its mailer (its `SMTP_HOST` emptied, the node's mailer cleared) has sign-up closed
until it gets a mailer again or sets both. `service show` says which case holds: `mailer` (`project`, `node
default` or `none`), `signup` (`open` or `closed`) and `confirmation` (`required` or `off`), and shows the
settings as they are in force.

**A stored secret does not follow a new address.** A change of `SMTP_HOST`, `SMTP_PORT` or `SMTP_USER` on a
project with a stored `SMTP_PASS`, or of a provider's `EXTERNAL_<P>_URL` with a stored `EXTERNAL_<P>_SECRET`,
must give the secret again in the same command (or clear it with `--clear-secret`): otherwise it is refused,
the secret named, and nothing is changed. The rule is the same for the CLI, the admin API and the dashboard: a
secret that cannot be read back is never sent to a place it was not entered for.

**External providers.** Register at the provider the return address
`https://<ref>.<domain>/auth/v1/callback`, then give the client id and secret:

```sh
supapace service enable REF auth --set EXTERNAL_GITHUB_ENABLED=true \
    --set EXTERNAL_GITHUB_CLIENT_ID=… --secret EXTERNAL_GITHUB_SECRET=/root/github-secret
```

The application's own return address must be `SITE_URL` or an entry of `URI_ALLOW_LIST`.

### The node's mailer

One SMTP account of the node, for every project whose own settings name no `SMTP_HOST`:

```sh
supapace node smtp set --host smtp.example.test --port 587 --user mailer \
    --password-file /root/node-smtp-pass --from no-reply@example.test --sender-name "Example"
supapace node smtp show          # never the password
supapace node smtp clear
```

The password is read from a file only its owner can read and is stored sealed with the node key; no answer or
log line has it (admin API: `GET`, `PUT`, `DELETE /v1/node/smtp`). A project sends at most 30 mails an hour
through it, and e-mail confirmation is on while it does (`MAILER_AUTOCONFIRM` is in force as `false`: the
Auth server counts its mails against that limit only while it asks for confirmation); a project that wants
sign-up without confirmation names an SMTP host of its own. Setting, replacing or clearing it reaches the projects that use it at the daemon's next round
(every 60 s; a project with an open operation after that operation): until then `service show REF` reports
`auth.applied: false`, and already shows the mailer, sign-up and confirmation that will hold. Clearing it
leaves such projects with no mailer: confirmation off and sign-up closed, as above. A project is never shown
the node's account: its settings read shows `mailer: node default` and its own SMTP settings empty.

### What the gateway serves

`/auth/v1/…` takes the project's `apikey` (the anon or the service_role token) like every other path, except
what a browser reaches with no credential: `GET /auth/v1/verify` (the link of a mail), `GET` and `POST
/auth/v1/callback` (a provider's return), `GET /auth/v1/authorize` (the start of a provider sign-in), and `GET
/auth/v1/.well-known/jwks.json` and `/auth/v1/.well-known/openid-configuration` (public keys). The admin API
(`/auth/v1/admin/…`, `/auth/v1/invite`) takes the service_role key only. The server limits sign-up, sign-in
and mail per client address; the gateway gives it the connection's peer address and drops what a client sends
in its place. A token of the project's Auth is accepted on REST, Realtime and Functions with the role
`authenticated` only.

### Rotation, restore, stop, delete

- A service-key rotation (`supapace project rotate-key`, or a member change that rotates) gives the Auth
  server the new keys after the function files: `rotation.auth` is `done`, `unchanged`, `skipped: not enabled`,
  `skipped: the project is stopped` or `owed`. Until the server has them its admin API refuses the new
  service_role key, so an owed Auth step makes the answer `not_in_force` with Auth named; the daemon's next
  round does it. User tokens are not affected: the signing key does not change. A step is owed when an
  operation of the project is open, or when the node's upkeep holds the project for longer than the rotation
  waits (30 s for all its steps together; the upkeep holds a project for moments).
- `supapace project issuer set` replaces the external issuer's keys alone: the Auth signing key stays.
- A restore removes the server and enables it again on the restored database with the settings and secrets
  in force, before the project's route is written. The users are those of the restored database. Tokens
  issued before the restore stay valid until they expire (`JWT_EXP`), also for a user the restored database
  no longer has — the REST service checks a token's signature, not the user. To end them all at once, disable
  and enable Auth (a new signing key).
- `project stop` removes the server and `project start` starts it again with the same key and settings. A
  project whose REST service sleeps keeps its Auth server.
- `project delete` and `project purge` remove the server, its files, its key and every secret.
- Stop, delete and purge ask nothing of the project's database for Auth, so each goes on over a database that
  is broken or does not answer. The password of the server's database login is removed by `service disable
  REF auth` and after a restore alone, where a database that refuses is reported.
- A restore of a project whose Auth is off disables Auth once more on the restored database: a database from
  the time Auth was on would otherwise bring back the password of the server's login.
- The daemon's round (every 60 s) starts a server that ended, raises the alert `auth-server-failing` (a
  warning, once) when a server has ended after each of three starts in a row — read
  `docker logs auth-<ref>` — and removes the server of a project whose Auth is off or that is
  stopped. A project with an open operation is left to that operation.

### Trust notes

- **Who can make a user token.** Whoever holds the project's Auth signing key, and the server itself for
  whoever passes a sign-in the project's settings allow. The key is made on the node at enable, stored sealed
  in the control-plane store like the project's other secrets, and given to the server in a file only the
  server's user can read; it is in no command line, environment listing or log. Root on the node can read it,
  as it can every project secret. A token signed with it carries the role `authenticated` and no other: it
  can never be `service_role`.
- **The service_role key is the admin API's key.** Whoever holds it creates, changes and deletes users and
  reads them. It is checked twice: by the gateway and by the server.
- **Who can read the users.** `auth.users` (e-mail addresses, password hashes, provider identities) is read by
  the database's superuser-level roles, by the server's own login `supabase_auth_admin`, and by whoever holds
  the database password or the service_role key through SQL they are allowed — that is the project's owners
  and developers. Row-level security on your own tables does not hide `auth.users` from them.
- **A read-only member can act as the project's end users.** The read-only login reads every table of the
  database, the `auth` schema included: the sessions' refresh tokens and the password hashes. A refresh token
  read there is exchanged at `/auth/v1/token` for a user's access token. On a project with Auth, give the
  `read_only` role only to people you would trust with every end user's account.
- **Open sign-up.** With sign-up open anyone on the internet can become an `authenticated` user of the
  project. Policies written `to authenticated` then admit them: write policies on the user's id
  (`auth.uid()`), not on the role alone. Without confirmation (`MAILER_AUTOCONFIRM=true`, or no mailer and
  sign-up opened) an address proves nothing about who signed up.
- **Outbound.** An Auth server reaches public IPv4 addresses only, on TCP 443 (providers), 465 and 587
  (mail), and the node's resolvers for names; nothing else. A mail server on port 25 (or 2525) is therefore not
  reachable, which is why `SMTP_PORT` takes 465 or 587 alone; nor is a private, link-local or node address, or
  an address reached over IPv6 only. An `SMTP_HOST` or provider address that resolves to a private address
  does not work.
- **Secrets on the way in.** A secret given to the admin API is in the request body on the node's admin
  socket; the CLI reads it from a file and never takes it as an argument. The dashboard's settings write is
  an owner's or a developer's alone.

## Dashboard log-out and revoke

- A member's or a dashboard admin's Log out ends, on the server, the dashboard sessions of the browser it ran in, on every
  dashboard host of the node, at once: a copied session cookie is refused. It does not end the member's
  sessions in other browsers, nor the member's MCP tokens
  ([dashboard sign-in](node-install.md#dashboard-sign-in)).
- `supapace dashboard show` counts the browser log-outs in force (`log_outs`). Each lives as long as the
  longest session (8 h and a minute), then goes; at most 8 browsers of one person, then one record for
  every browser of that person, and 4,096 records on the node.
- A log-out made while the daemon is down is kept by the gateway and sent when the daemon is back; the
  signed-out page says at that moment that the node has not recorded it yet. It is lost if the gateway is
  restarted or re-created first, which an upgrade that changes the gateway does. The gateway's sign-in line
  counts these under `log_out_pending`. When such a person fears a copied cookie, or a device is lost, or a
  person is removed from every project and should lose any session at once, run
  `supapace dashboard revoke ISSUER SUBJECT`: every session of that person in every browser, and the
  person's MCP tokens made before it, end; it survives every restart.

## Dashboard admins

- `supapace dashboard admin add --subject SUB [--issuer ISS]` makes a person a dashboard admin of this
  node; `--issuer` defaults to the dashboard issuer. `dashboard admin add --email E` names a person of
  the dashboard issuer by the address of their sign-in, and only one who has signed in to the dashboard
  before: anyone else is refused with "nobody has signed in to the dashboard with this e-mail address
  yet". `dashboard admin remove --subject SUB [--issuer ISS]` undoes it, and `dashboard admin list`
  shows them, with the address of each one's latest sign-in when known. At most 64. Adding one is
  refused while the node's containment is not verified; removing one never is.
- Signed in on the sign-in host, an admin has the Team page (`/team`): every person who is a member
  of a live project of the node or an admin, with their access, and the pending invitations. There the
  admin can add a member by e-mail address, change a member's role or remove a member. Each is the same change as
  `member add`, `member set-role` and `member remove` without their flags: the same refusal of an add
  or a raised role while containment is not verified, the same service-key rotation when an owner stops
  being one, and the same defaults for the database password the former role used (the `postgres`
  password kept, the read-only login's changed). An admin cannot
  create or delete projects or manage admins, and the page shows no key.
- An admin can make anyone an owner or a developer of any project, itself included, and an owner or
  a developer can reveal that project's service_role key; an admin can also remove or lower an owner,
  which rotates that key. Removing or lowering a developer does not rotate it: the page then says that
  the key stays valid and names the command that rotates it (see
  [The service_role key and the database password in the dashboard](#the-service_role-key-and-the-database-password-in-the-dashboard)).
  Name as admins only people trusted with every project of the node.
- The daemon takes the gateway's word for who is signed in. While at least one admin is listed,
  whoever controls the gateway can make these changes in a listed admin's name, on every live
  project of the node; with no admin listed the daemon takes no member change from the gateway,
  except that it applies a pending invitation to the person the gateway reports as signed in with
  its address (see [Dashboard e-mail addresses and invitations](#dashboard-e-mail-addresses-and-invitations)).
- An admin is listed under the issuer it was added with. After `dashboard issuer set` names another
  issuer nobody signs in as an admin of the old one, but the row stays listed and counted: remove it.
- The node checks, at every change, that the person is an admin at that moment: an admin removed with
  `dashboard admin remove` is refused from the next change on.
- The node makes one dashboard change at a time: a second, sent while one runs, is refused as busy
  and can be sent again. The command line is not held by it.
- Each change is logged by the daemon's `member added` or `member changed` line, whose `by` is
  `operator` for the command line and the admin's issuer and subject, each quoted, for the dashboard.
  A dashboard change that is saved but not yet in force logs a warning `dashboard member change:
  committed, not yet in force` with what is still owed; one that fails for another reason than a
  refusal logs `dashboard member change failed` with its cause. Both name the admin, the project and
  the person changed.

## Dashboard e-mail addresses and invitations

- Each dashboard sign-in of the dashboard issuer is reported by the gateway to the daemon with the
  `email` claim of the ID token (none when the token has none, or carries an `email_verified` that is
  not true). The
  daemon keeps a directory: each person (issuer and subject) with the address of their latest sign-in,
  letters compared in lower case. An address belongs to one person of the issuer at a time: when
  another person signs in with it, it moves to them. Access stays with the person (issuer and
  subject); the address is a label and a way to name them. A person who never signs in again keeps
  the address of their last sign-in. The directory keeps at most 16,384 people; when full, the one
  seen longest ago who is neither a member nor a dashboard admin makes room, and with none such the
  sign-in is not recorded (their invitations are still applied).
- `supapace member add REF --email E --role ROLE` names a person of the dashboard issuer by address.
  One in the directory is given the role at once, as `member set-role` with its defaults: stderr says
  `granted`, `changed` or `unchanged`. Anyone else is **invited**: stderr says `invited`, and the
  project's invitation of that address is in force for **7 days**. One invitation per address and
  project; a new one replaces it (role and expiry). **No mail is sent**: tell the person to sign in to
  the dashboard with that address. When they do, the daemon applies each of their invitations, oldest
  first, one change at a time, through the same change as `member add` and `member set-role`
  (containment included): a member at another role is given the invitation's role. An invitation is
  deleted once applied, when the person already holds that role, or when its project is gone. One
  that cannot be applied (containment not verified, another failure) is kept and tried again at the
  person's next sign-in; the daemon logs `dashboard invitation not applied; kept for the person's next
  sign-in` with the project, the person, the address and the cause. An applied one logs `dashboard
  invitation applied`, and the change's own `member added` or `member changed` line has
  `by="operator's invitation"` or `by="invitation of "ISS" "SUB""`.
- `supapace member invites REF` lists a project's pending invitations (address, role, who wrote it,
  expiry); `supapace member uninvite REF --email E` cancels one. A dashboard admin can invite and
  cancel from the dashboard as well. Expired invitations are not shown or applied and are deleted at
  the next change. `supapace dashboard issuer set` with another issuer deletes every pending
  invitation, since an invitation names a person of the dashboard issuer; setting the same issuer
  again, for new keys, keeps them. The directory's rows of the earlier issuer stay.
- An invitation is checked when it is written: by a dashboard admin then, or the operator. An admin
  removed later does not take back the invitations they wrote: those still apply until they expire
  or are cancelled; review `member invites` after removing an admin.
- At most 64 pending invitations a project and 4,096 a node, as the dashboard file carries; one more
  is refused (busy on the dashboard, `conflict` on the command line). Writing one is refused while
  containment is not verified; cancelling one never is.
- What the address is worth: it is the issuer's statement in the ID token, passed on by the gateway,
  and the daemon takes the gateway's word for it, as it does for who is signed in. Whoever controls
  the gateway can therefore, whether or not an admin is listed:
  - report a sign-in of a person of their choice with any address: a pending invitation of that
    address, written by an admin or by the operator, is then applied to that person;
  - move an address in the directory to a person of their choice, so that the next grant to that
    address goes to that person: an admin's from the Team page, and the operator's `member add
    --email` and `dashboard admin add --email`, which name whoever the directory holds for the
    address (the latter makes that person a dashboard admin). `--subject` names a person
    without the directory;
  - show wrong addresses beside people, and read every address the dashboard file carries (those of
    members, admins and pending invitations).

  With no admin listed, no invitation pending and no `--email` command run, none of this gives
  access: the directory only labels. It comes on top of the changes a controlled gateway can make
  in an admin's name while an admin is listed (see Dashboard admins).
- An issuer that gives an address to someone else moves only the pending invitations of that address
  (at most 7 days old) and the directory's label: memberships stay with the person who holds them.
  Invitations and the `--email` forms are only for an issuer whose users cannot set their own `email`
  claim; an address is taken only when the token's `email_verified` is absent, `true` or `"true"`.
- Where addresses are kept: in the control-plane database (the directory and the invitations, and
  so in its backups and their off-site copies); in the dashboard file the gateway reads, which on
  the host only root can reach; in the person's own session cookie (signed, not encrypted, and not
  readable by a page's scripts); and in log lines, the daemon's for an invitation written, cancelled,
  applied or not applied and for a failed change by e-mail, and the gateway's line of a change by
  e-mail. A sign-in report logs nothing, and the gateway's counters carry no address.

## The dashboard's temporary token

- While a service that needs one — Storage, Realtime or Edge Functions — is on for a project, an owner or a
  developer signed in to the project's dashboard can obtain a `service_role` token of that project, valid for
  300 s; the dashboard's pages of that service use it. It can be asked for again (six at once, then one every
  10 s, per member and project). The functions' tester asks one per test, on an allowance of its own (twenty
  at once, then one a second, per member and project, with Edge Functions on); neither allowance draws on the
  other. A read-only member is given none; with no such service on the request is
  refused (409).
- For its 300 s the token is a credential of the project's API as the service key is. It ends at its expiry and
  with a rotation of the service key (`project rotate-key`, or a member change that rotates).
- Only its issue is logged: the daemon's line `dashboard token issued` names the project, the member, the role
  and the expiry, never the token. Statements made with the token through the project's API are outside the
  dashboard's statement record.

### The Realtime inspector

- With Realtime on, an owner or a developer can use the dashboard's Realtime inspector (join a channel, see
  its broadcasts, presence and database changes, broadcast a message). It acts as `service_role`, with the
  token above, over the gateway's browser door on the dashboard's own address; the page renews the token
  before it ends and keeps it in memory only.
- Database changes are shown only for a project whose Realtime serves `service_role` tokens (`service enable
  REF realtime --service-role`). Realtime serves a project's subscriptions to database changes together: without
  that opt-in a `service_role` subscription would stop them for every client of the project. Without it the
  inspector shows broadcast and presence only, and its filter says why and names the command. The inspector
  reads the setting anew when it opens and each minute while it is open; the dashboard's server keeps a project's answer up to 60 s, so a change reaches an open inspector within about two minutes. This is the inspector's own restraint,
  a convenience and not a boundary: an owner or a developer holding a `service_role` token can make such a
  subscription by hand.
- The project's clients on a channel the inspector joins see it as a presence member named after its role
  (`service_role_` and a number).
- The inspector stops, and says so, when the member's session ends (a log-out in any tab of that browser), when the member is
  removed or their role changes (within the gateway's 15 s re-check), when the connection drops for another
  reason (with that reason), or when no new token can be had. It does not reconnect by itself; Start listening
  begins again, with a new token (the old one may have ended with a rotation of the project's keys).
- It sends over its socket only: a message sent before the channel is joined fails and says so. On a dashboard
  address the gateway passes nothing under `/realtime/` but the browser door.
- A read-only member is shown that Realtime is not available to them, on the Policies page too: a
  `service_role` socket could broadcast to the project's clients. The Policies page is served to an owner and a
  developer; the Settings page is not.
- Not yet: acting as another role or user in the inspector to try policies (the hosted dashboard's role
  picker). Meanwhile a client of the project with that user's key and session tries them.

### The Edge Functions pages

- Edge Functions and Realtime are in the project's navigation while the service is on (Realtime not for a
  read-only member, whose pages it would not serve); a service that is off has no entry, as the hosted
  dashboard does for a product that is switched off, and a typed address of its pages names the operator's
  command that enables it. The command menu's "Create…" offers, of the functions, only a new secret; the
  ways to create a function are the command line's (`supapace functions deploy`).
- With Edge Functions on, every member sees the project's functions (name, version, URL, whether a request
  needs the project's key) and the names of their environment's variables; no value is shown, to anyone.
- An owner or a developer can test a function: the dashboard's server sends one request to one of the
  project's functions, to the gateway's platform address under the project's own host name, as `service_role`
  with the token above, which it adds itself and never sends to the page (a request that sets `Authorization`
  or `apikey` is refused). The method is one of GET, POST, PUT, DELETE, PATCH, HEAD and OPTIONS; the body is at
  most 64 KiB, the response at most 1 MiB; the function must begin its answer within 30 s (the platform answers 504
  `upstream_timeout` then) and the whole call ends within 60 s; a redirect is shown, with its target, not followed; of
  the response's headers only `Cache-Control`, `Content-Language`, `Content-Length`, `Content-Type`, `Date`,
  `ETag`, `Last-Modified`, `Location`, `Retry-After`, `sb-error-code` and `Vary` are shown. The call counts
  against the function's limits as any other caller's, and before them against the dashboard's own: at most 32
  of a project's dashboard requests at once, and the control plane's rate for the project. A 429 from the
  tester may be the dashboard's limit, not the function's; a burst of tests meets it well before a function's
  64 at once (see [measurements](measurements.md#the-functions-tester-at-once)). Tests that are running count
  apart: at most 4 of one person (whatever the project) and 48 on the node, since each holds a connection from
  the dashboard's one address to the gateway, which closes that address's connections past 64; another test is
  refused at once, 429 `tests_busy`, whose message says which bound was met ("you have 4 running, 4 per
  person" or "48 in all"), before a token is asked or anything is recorded. The sheet titles what the
  dashboard refused before sending "Not sent", and a call it cut (the response too long, the 60 s) "The
  dashboard stopped this test"; only the function's own answer is shown with its status. Each test asks a new token on
  the tester's own allowance above: after twenty in a row a member's next test is refused 429 ("Too many
  tests") until a second has passed, the other members of the project and the member's own pages are not held
  back, and each test is one `dashboard token issued` line. The sheet says to wait a moment. The function is called as `service_role`, so row level security does not apply to what it does
  with that token; a function that echoes its request's headers shows the token to the member, who as an owner
  or a developer can obtain one anyway; the sheet says both. Each call is on the
  dashboard's statement record twice, with the member, the role, the function's name and the method: kind
  `function_test` before the request leaves (if it cannot be written, nothing is sent), and kind
  `function_result`, with the status, after its answer or its failure; never the path below the function, the
  query, a header or the body. If the second record cannot be written the answer is refused 503
  `result_unrecorded`, and the function has run all the same; the sheet titles it "The test was sent; its
  result could not be recorded". A read-only member is not
  offered the tester, is told it needs the developer or owner role, and is refused it.
- Not in the dashboard yet; each page shows that it is not available and names the command, with the project's
  ref filled in:
  - deploying a function: `supapace functions deploy REF NAME --bundle FILE`;
  - deleting one: `supapace functions delete REF NAME`;
  - setting or removing a secret: `supapace functions env set REF NAME=VALUE` and `env unset REF NAME`;
  - a function's code: the node keeps only the deployed bundle, so the source stays in your own repository;
  - a function's console output: `supapace project logs REF --container functions` (the runtime logs no line per
    invocation).

### The connect sheet

The dashboard's Connect button opens "Connect to your project" with four tabs. It never shows a
database password, a connection string with a password, or the service_role key without a member's click.

- Framework: the client libraries, with the project's API URL and its anon key.
- Server: `npm install @supabase/supabase-js`; `SUPABASE_URL`, `SUPABASE_ANON_KEY` and
  `SUPABASE_SERVICE_ROLE_KEY`; a `createClient` for a server. The service_role key is shown to an owner
  or a developer who clicks its Reveal; a read-only member is told the key is not available to that
  role. A copied prompt holds none of the three values.
- Direct and ORM (Prisma, Drizzle), on a node with a pooler label: the pooler's two modes,
  `postgresql://<login>.<ref>:[YOUR-PASSWORD]@<ref>.<L>.<domain>:<port>/postgres?sslmode=verify-full`
  with the session port 5432 and the transaction port 6543, the login of the member's role (`postgres`
  for an owner or a developer, `supabase_read_only_user` for a read-only member). An owner sets the
  `postgres` login's password from the dashboard (see below), or the platform's operator issues it
  (`supapace project connection REF --role ROLE`); owners and developers share it. The read-only
  login's is issued by the operator only. Prisma's strings
  carry `sslmode=require&sslaccept=strict` in place of `sslmode=verify-full` (its engine checks the
  certificate only that way), the transaction one with `pgbouncer=true`. Except for the JDBC type, Direct
  adds: psql and other libpq clients need a root certificate for `verify-full`: set
  `PGSSLROOTCERT=system` (libpq 16 or later) or the path of your CA bundle.
- Direct and ORM on a node without a pooler label: "This node has no database endpoint for clients.
  Connections from outside the node are not available here." If the settings request (or, on Direct,
  the databases request) fails, one line and a Try again button replace the strings.
- The table editor's "Export table data via CLI" runs `psql` and `pg_dump` against
  `"postgresql://<login>.<ref>@<pooler host>:5432/postgres?sslmode=verify-full"`, or shows the same
  sentence on a node without a pooler label. The statement, the table and the output file are
  single-quoted for a POSIX shell.

The pooler's host, login and ports reach the dashboard from the control plane's answer for the
member's request; a control plane that names no pooler is read as a node without one.

A node given its pooler label after projects were made on it (`supapaced init --pooler-label`, see
[node installation](node-install.md)): restart the daemon (`systemctl restart supapaced`), which
names the pooler from its next start; a member's sheet shows the strings within about a minute
of it. A project made before the label has no pooled path until it is restarted once (`supapace
project restart REF`). Until then its sheet shows the strings all the same, and they cannot be
used: `supapace project connection REF` answers `this project has no pooled path yet: restart
it once`.

## The service_role key and the database password in the dashboard

### Who may reveal the service_role key

- An owner or a developer of a project may reveal its service_role key in the dashboard (the API keys
  page and the Connect sheet's Server tab); a read-only member may not. Each reveal is one click, one
  request and one daemon log line `dashboard service key released` naming the project, the member's
  issuer and subject, and the role. The gateway marks only an owner's or a developer's exact reveal
  request; the control plane checks the member's stored role again before it answers; the page's
  own check comes last and decides nothing.
- The key does not expire and bypasses row level security. A developer now holds what an owner held.
- An owner's removal or demotion rotates the key by default (`--keep-service-key` keeps it, and the
  answer's `still_valid` says what stays usable). A developer's removal, or a developer lowered to
  read_only, does not rotate it (`--rotate-service-key` does): the command's answer and the Team
  page say that the key, which this member could read, stays valid until the operator rotates it with
  `supapace project rotate-key REF --service`. An owner lowered to developer with the key kept is
  told the key, which this member can still read, stays valid. Rotating breaks the project's own
  server-side clients until they take the new key (`supapace project keys REF`).
- Upgrade the gateway and the daemon together: an older gateway beside this daemon shows "Nothing was
  changed" on the Team page for a developer's removal that did happen. The kept database password
  does not break the answer (the daemon tells only a gateway that asks on its newer path, and a
  newer gateway asks an older daemon's path when it has no newer one), but the page's words are the
  gateway's and the change is the daemon's: an older gateway beside this daemon still says that the
  database password an owner or a developer was given is replaced, and it is kept; a newer gateway
  beside an older daemon says it stays valid, and that daemon replaces it. `supapace op list REF`
  shows whether a `rekey-login` ran.
- After a change on the Team page that leaves an owner's or a developer's database password valid,
  the outcome adds: "The database password this person knew stays valid: an owner can change it
  with "Reset database password" under Database Settings in the dashboard." Before the change, the
  Manage access sheet says the same of the owner and developer roles.

### Resetting the database password from the dashboard

- Who: an owner, on a node with a pooler label, from Database settings or the Connect sheet's Direct
  tab. The browser generates the password and shows it once; it travels from the browser to the
  server and never back, and the dashboard never shows the current one.
  Developers and read-only members see that only an owner can reset it; the gateway refuses their
  request (a developer's `403 owner_only`, a read-only member's `403 read_only`), and the control plane
  refuses any request that does not carry the gateway's mark for an owner's reset and the stored role
  owner.
- What: the `postgres` login's password, which owners and developers share. The read-only login's
  stays the operator's (`supapace project reset-password REF --login supabase_read_only_user`).
- The rule: 32 to 128 characters, each printable ASCII other than the space (`0x21` to `0x7e`), at
  least 8 of them different; and not the password of another of the project's platform logins.
- Why generated: the project's read-only login can read the password verifiers in `pg_authid` (it is
  a member of `pg_read_all_data`), so a read-only member can guess a typed password offline. The
  dashboard therefore sets a generated password and the control plane refuses anything under 32
  characters. It cannot tell a random value from one that is not: a caller of the route who sends a
  32-character value that is not random weakens their own project.
- What it does: the daemon stores the chosen password sealed with the project's key, records who set
  it, and submits the same `rekey-login` operation as `project reset-password`, which uses that
  password instead of making one. New logins with the old password are refused within seconds, every
  session of the `postgres` login (every owner's and developer's, the dashboard's own included) is
  ended, the pooler's sessions of the project reconnect, and the sessions are ended again about ten
  minutes later. Everything that connects with the old password, a project's own server included,
  stops working until it is given the new one. The dashboard's own editor works again by itself
  within about a minute.
- Refused, with nothing changed: while the node's containment is not verified (503 `containment`); on
  a node without a pooler label (409 `no_pooler`); a password that breaks the rule (400
  `bad_password`) or is another platform login's (400 `password_in_use`); and 409 `busy`, whose
  message names the cause: an operation of another kind open (a restart, a restore…); a password
  change open, running or in its second termination, so a new password is accepted about eleven
  minutes (the settle time) after the previous one began; a re-key of that login queued by a member
  change; the project not active. A reset is never queued.
- `503 unknown_outcome`: the daemon sent the commit and had no answer, so the password may have been
  set and its operation may be running; the dashboard tells the owner to try the new password before
  resetting again. A commit the database made is answered 202, even when the request's time ran out
  while it committed.
- A member change that asks for a re-key of the `postgres` login while a dashboard reset is under way
  is queued, as it is beside any open operation, and runs after it with a password of its own: the
  owner's chosen password never stands in for it. A dashboard reset whose operation failed is not
  adopted later either: the next re-key of the login makes its own password.
- A reset that fails: its `rekey-login` operation ends `failed` after its attempts, the reconciler
  raises `rekey-pending` (`failed_postgres`) and `supapace op list REF` shows it. Depending on the step
  it reached, the cluster may already have the chosen password while the control plane still stores
  the old one, so the dashboard's editor and anything given the new password may fail until it ends.
  The owner sees the reset accepted, then the old password refused or not, as the step reached; a new
  reset is accepted. It ends when a newer re-key of the login completes: the owner's next reset (its
  operation replaces the abandoned password and runs every step, so the cluster and the stored
  password are both the new one), or the operator's `supapace project reset-password REF --login
  postgres` (a password of its own). While the failed operation is still the login's newest re-key,
  `supapace op retry ID` finishes it with the owner's password; once a newer re-key of the login
  exists, `op retry` refuses it (409), so it can neither adopt nor undo another's password.
- The record: an `issuance` row of the control-plane database with the login `postgres`, the role
  `owner` and `asked_by` = `dashboard "<issuer>" "<subject>"`, written in the same transaction as the
  operation; the daemon's log line `dashboard database password set` names the project, the member and
  the operation. The operator follows it with `supapace op show ID` and sees it in `supapace op list
  REF`. The password is in no log line, answer, error or operation result.

### Trust notes

- Developers hold what owners hold: a long-lived key that passes the gateway and bypasses row level
  security. A departed developer's copy stays valid until the operator rotates it
  (`supapace project rotate-key REF --service`); the removal says so.
- An owner's chosen password passes through the gateway, which ends TLS, and the dashboard's server on
  its way to the daemon, as a revealed key passes back. Whoever controls the gateway or the dashboard's
  server during a reset learns that password. The daemon is the only part that stores it.
- One owner's reset ends every owner's and developer's database sessions and invalidates the password
  they hold.
- A member change's re-key of the `postgres` login (one asked with `--rotate-db-password`; the
  default keeps the password) queued behind a dashboard reset runs only after that reset's second
  termination. For about the settle time (eleven minutes) the password set by an owner who was
  removed meanwhile stays valid at the pooler; `supapace op list REF` shows the open `rekey-login`.
  If that reset's operation fails after the cluster took the password, the queued re-key is
  submitted a quarter-hour after the failure, and the password stays valid until then: the
  reconciler raises `rekey-pending` (`failed_postgres`), and `supapace project reset-password REF
  --login postgres` replaces it at once.
- When a queued re-key later replaces a password set from the dashboard, the dashboard does not
  announce it: the operator's `supapace project connection REF --role ROLE` is the source of the
  current one.
- A removal or a lowered role keeps the shared `postgres` password by default, as the hosted
  platform does: every application using it keeps working, and the answer's `db_still_valid` says
  that the password the member knew stays valid and how to change it. A removed owner or developer
  who kept a copy can still connect through the pooler with it, as `postgres`, with every right that
  login has (reading and changing all data, the schema included) and from anywhere the pooler is
  reachable; the dashboard is cut off (and a removed owner's service_role key rotated; a
  developer's stays valid, as above), the database is not. To cut it off, change the
  password: `supapace member remove REF --subject SUB --rotate-db-password` (or `member set-role
  … --rotate-db-password`) with the change, or afterwards an owner's "Reset database password"
  under Database Settings or the operator's `supapace project reset-password REF --login
  postgres`; every application then needs the new password. The Team page follows the same
  defaults and has no choice of its own. A read-only member's removal still changes the read-only
  login's password unless `--keep-db-password` is given. On a node without a pooler label no
  password is issued and nothing changes.

## The project MCP endpoint

A project's dashboard host can serve one MCP endpoint, `POST https://<ref>.<studio_domain>/api/mcp`,
for an assistant that speaks MCP over HTTP. It is off unless both switches are on; with either off
the path answers 404 as it always has, and the twelve assistant routes under `/api/ai/` stay refused
whatever the switches.

- **The node's switch**: `"dashboard_mcp": true` in `node.json` (it needs `studio_domain`), then a
  daemon restart. Off again drops every project's endpoint from the gateway at once; the tokens stay
  stored, and turning it back on brings them back. Revoke them first when that is not wanted.
  A control-plane restore brings back the tokens revoked since its backup: revoke them again.
- **The project's switch**: `supapace service enable REF mcp` (no settings), `supapace service disable
  REF mcp`. The disable deletes the project's tokens. A project restore leaves its tokens and
  its switch as they are: they are kept in the node's store, not in the project's database.

### Tokens

```
supapace mcp token issue REF --subject SUB [--issuer ISS] [--days N] [--read-only]
supapace mcp token list REF
supapace mcp token revoke REF ID
```

- The operator issues a token on a member's behalf; the member does not sign in for it. Its role is
  the member's role at issue. `--read-only` fixes it read-only: its statements run as the project's
  read-only login whatever the member's role or the client asks. Prefer it for agents.
- The answer's `token` (`spmcp_` and 43 characters) is shown once. The node keeps its SHA-256 only,
  in its store and in the gateway's dashboard file; it is never logged and never in a URL.
- It lasts `--days` (1 to 90, default 30). It ends at its expiry, at `mcp token revoke`, when the
  member's role changes or the member is removed, with `dashboard revoke` of the member, and with
  either switch off. A token outlives the member's sign-in: leaving the identity provider ends
  sessions, not tokens; remove the member or revoke. A change of the dashboard issuer ends sessions
  the same way and leaves the tokens of the members it was set for.
- A token that has ended is refused from its next request on: the control plane is asked on every
  request, before the gateway has read the change. A request under way finishes.
- At most 4 tokens per member and 32 per project (409 beyond; revoke one). `mcp token list` shows
  each token's id, member, role, read-only flag and expiry, never the token.

### The client

```json
{
  "mcpServers": {
    "supapace": {
      "type": "http",
      "url": "https://<ref>.<studio_domain>/api/mcp",
      "headers": { "Authorization": "Bearer spmcp_..." }
    }
  }
}
```

The token goes in the `Authorization` header only. The project is the host's: a token of another
project is refused (401), and a tool call that names a project is refused: the tools take none.
A 401 carries `WWW-Authenticate: Bearer`, on which some clients look for OAuth metadata under
`/.well-known/`; the node serves none, and the client falls back to the header it was given.

### What the tools do

| Tool | |
|---|---|
| `list_tables`, `list_extensions`, `list_migrations`, `execute_sql`, `generate_typescript_types`, `get_advisors` | statements through the dashboard's one path to the database, as the member's login (the read-only login for a read-only token or member) |
| `apply_migration` | the same; not listed for a read-only token, a read-only member or `?read_only=true` |
| `get_project_url`, `get_publishable_keys` | the project's API URL and its anon key; never the service key |
| `get_logs` | refused: the endpoint serves no logs |

Nothing else: no documentation search, no feedback, no account, branch, function, storage or secret
tools, and no call off the node. `?features=database,development,debugging` narrows the tools to those
groups; any other group is refused (400). `?read_only=true` is the client's own choice and protects
nobody from a leaked token or a steered agent; `--read-only` at issue does. Read-only means the
read-only login's rights, not a guarantee beyond them.

`execute_sql` marks its result as untrusted data; the other tools return names, comments and
definitions the database chose, unwrapped. Rows and comments written by the application's users reach
the agent either way: treat every result as untrusted input to the agent. What the agent then does
with its other tools is the client's to bound; here a read-only token bounds it to reading.

### Limits

One request per project in flight (another meanwhile is refused 429), so a statement place of the
project is always the dashboard's; 5 requests a second per token and 20 per project (twice that as a
burst). A request is one JSON-RPC message (a batch is refused, 400) of at most the dashboard's body
size, and each statement has the dashboard's size, time and result bounds.

### What is logged

- The daemon: `MCP endpoint of a project switched by the operator`, `MCP token issued by the
  operator` (project, member, token id, role, read-only, expiry) and `MCP token revoked by the
  operator` (project, token id).
- The gateway's access line of each request names the token's id (`token_id`) and the member.
- The dashboard's statement record (`supapace project audit REF`): each statement of the endpoint
  with `purpose` `mcp:<id>` or `mcp-ro:<id>`, beside the member, role and login; dashboard
  statements have no `purpose`.

## Monitoring

What exists: `supapace node check` (exit 0 or 1, one JSON document of rows, [node check
rows](#node-check-rows)) and `supapace project check REF`, for a probe to run on a schedule of
your own; the daemon's journal (`journalctl -u supapaced`, [logs](#logs)); and the alert
documents the daemon posts to a declared destination ([alerts](#alerts)); and the dead-man
request, which the daemon makes every five minutes only while its node round is healthy, so
that a stopped daemon, a failing round or a lost node shows as requests that stop coming:
have the receiving service page on their absence. There is no metrics endpoint.

## Alerts

Alerts and notices (the pages and warnings named on this page) are rows in the control
plane until a destination is declared; then the daemon posts each one there. Declare it, as
root, with addresses read from files (an address may carry a token in its path or query: it
is never printed or logged beyond its scheme and host):

```sh
supapaced alert set --url-file dest.url [--ca-file ca.pem] [--deadman-url-file deadman.url]
supapaced alert test      # delivers one document of code "test"; records that it arrived
supapaced alert show      # the addresses (scheme and host), and "alert gate for real data"
```

Each file holds one address of at most 2,048 printable ASCII characters,
`https://host[:port][/path][?query]` with no user information and no fragment (a development
node also takes `http://127.0.0.1:port/…`). `--ca-file` replaces the system's roots with a PEM
bundle of at most 512 KiB, for both addresses. A new declaration is used from the daemon's
next round; no restart.

**The destination** receives `POST` with `Content-Type: application/json` and
`User-Agent: supapaced`, over TLS 1.2 or later, without a proxy and without
following a redirect; it must answer within 10 s. Any `2xx` is a delivery; the body is not
read. Every 15 s the daemon sends what is owed, at most 64 documents a round, and stops the
round at the first failure (the next round tries again). A row is owed when it is raised or
its count grows, at most once an hour per row; a page that clears sends nothing. The
document:

```json
{"node":"local","subject":"<ref>","code":"disk-soft","severity":"warn","count":3,
 "first_at":"2026-01-01T10:00:00Z","last_at":"2026-01-01T11:00:00Z","figures":{}}
```

- `node` — the node file's `node_id` (`local` on every node the install script sets up: give
  each node its own destination path or query if several post to one place);
- `subject` — `node`, `cp` (the control plane) or a project's ref;
- `code` — one of a fixed list (`internal/alert/alert.go`, the severities table); a row whose
  code or subject is not of that form is sent as `unlisted-code`, severity `page`, subject
  `node`;
- `severity` — `warn` or `page`;
- `count`, `first_at`, `last_at` — how often and when the condition was seen (RFC 3339, UTC);
- `figures` — at most 16 named integers, names `[a-z][a-z0-9_]*`, `{}` when none.

Nothing else is ever in a document: no text a project, a repository or a log supplied.

**The dead-man address** is a template holding `{stanza}`; a request to it is a `GET` of the
template with `{stanza}` replaced by `[a-z0-9][a-z0-9-]{0,62}`, under the destination's rules
(answer `2xx` within 10 s). The daemon requests it every five minutes, with the stanza
`node_id` (or `node` when `node_id` is not of that form), only when its node round — the
repair round, every 60 s — has ended healthy since the previous request: the node contained,
its containers listed, the round run to its end — and the alert sender's last round could read
the pending alerts (a control-plane database that does not answer delivers no alert, so it
stops the requests too). A round that fails, or that stops coming, stops the requests; that absence is the signal, so the receiver must alert when a request
does not arrive (a check-in service with a period of more than five minutes; allow for a
round or two). A failed request is not retried before the next period and raises nothing on
the node. `supapaced alert show` gives the last request that succeeded, the last that failed
with its reason (scheme and host only), and why the last period made none; the record is
kept in `/run/supapace` and starts empty at every boot. The `backup-deadman` page above is a
separate, per-project signal. Declaring the address is also part of the gate for real data
that `alert show` reports — a destination, a dead-man address and a delivered test.

## Logs

- The daemon: one text line per event on stderr, which systemd puts in the journal
  (`journalctl -u supapaced`; bounded by the journal's own settings). In the test node it also
  goes to `/var/log/supapaced.log`, emptied at node start and cut to its last 4 MiB above
  8 MiB before each daemon start. Text from Docker or a cluster is sanitised and capped at
  1 KiB; no key, password or secret is logged.
- Operation lines: `step done`, `step failed` (with `final`, and `retry_in` when retried),
  one `operation finished` per ending (outcome `done|failed|aborted|rolled_back`, step,
  attempts, duration). Repair lines: `repair: started`, `repair failed; route draining,
  retried at the next round`, `repair failed; retried at the next round` (the ref lock was lost; no
  route written), `adopted`, `advisory cluster check …`, `cluster drift`.
- Through the daemon: `supapace project logs REF [--container cluster|rest|functions] [--tail N]`
  and `supapace node logs --container gateway|pooler|proxy|platform-db [--tail N]`. A project's
  answer holds only the containers labelled with its ref (without `--container`, all three,
  merged by time); the shared containers are node logs only. The answer holds the newest
  `--tail` lines (1 to 1000, default 100). A line is at most 16 KiB and an answer at most 1 MiB of
  text, oldest first; every cut is a note, but one: `--tail` counts what Docker recorded, and Docker
  records a line over 16 KiB in pieces of 16 KiB that each count as a line, so with such lines the
  answer can hold fewer lines than asked, and its oldest line can lack its start. One read of a
  container holds at most 4 MiB of its standard output and 64 KiB of its standard error; over that,
  fewer lines are read, and a note says how many. A project whose function runtime is not running
  (functions off, or stopped for idleness) answers no lines and the note `functions: no runtime runs …` when
  `--container functions` is asked. stdout is the JSON answer; stderr lists `CONTAINER TIME |
  TEXT` with every control character removed, so a container's text cannot move the cursor,
  change the title or start a line of its own. Two reads run at once; a read waits at most 15 s
  for its turn and takes at most 15 s; nothing is followed.
- Containers: Docker's `local` log driver, 10 MiB × 3 files per container (`daemon.json`).
  `docker logs pg-<ref>` prints raw bytes the tenant controls, terminal escape sequences
  included (pipe it through `cat -v`); a project that raises its own statement logging can put
  its users' tokens there.

## Known limits

- Storage is not built in this release: `supapace service enable REF storage` ends `failed`
  (`not_built`; `conflict` on a node that cannot run the services or lacks their images, which
  is checked first), and the gateway serves no `/storage/v1/` path (a request with the
  project's key is answered `404 not_found`).
- No metrics endpoint ([monitoring](#monitoring)).
- The control plane is restored only with `supapaced recover`, on a host that holds nothing
  ([the control-plane store](#the-control-plane-store)).
- No major version upgrade of PostgreSQL, for projects or the control plane: `supapaced
  images upgrade` refuses it.
- No restore of a deleted project, one node (see
  [several nodes](node-install.md#several-nodes)).
- Every project is backed up: no create without backups, and no way to remove a project's
  backups or its repository quota short of deleting it.
- Ports and address ranges are fixed; the admission ceiling counts 768 MiB per project, and
  the node's connection ceiling (2,144) holds at most 28 projects at the default
  `max_connections`, fewer above it, whatever the memory: the next create is refused with
  `409 node_full` ("… connections through the proxy; a project needs 72"). The ceiling
  is the node file's `proxy_max_conns`, written into the store at every daemon start.
- The repair round does not re-check running containers: an unadoptable or disconnected
  running container is handled at the next daemon start or containment clear. A route left
  draining by a failed operation of an active project is not restored by the round. A cluster
  that exits at every start is re-created once per round. While the store is unreachable a
  dead container's route stays active.
- The 256 MiB a new disk quota must leave above the usage is what a clean cluster start
  needs, not a guarantee: a cluster that stopped at its quota needs its usage plus 1280 MiB,
  and a rollback restores the previous quota without that check. A restart whose rollback
  fails too leaves the project `restarting` and unserved until `op retry`, a new `project
  restart` or a `project delete` of it succeeds.
- `--user-role` replaces the default role `authenticated` instead of adding to it.
- A blocking node-check row that starts failing while the daemon runs is reported, not acted
  on, until the next daemon start.
- A database-level setting a project makes on itself can lock out its own sessions and its
  PostgREST (for example a preload library that does not exist, or read-only transactions by
  default). The platform's own sessions override those settings and keep working, but this
  release has no operator command to reset them.
- The two `pg_tle` hooks `pgtle.enable_password_check` and `pgtle.enable_clientauth` are held
  off for every project, so the platform's own logins and passwords never pass through project
  code; setting either has no effect.
- A configuration include of a FIFO or a very large file in a project makes that project's
  checks end in a timeout or an error (only that project); restarts then fail at R4.
- `node.json` or a key that does not load makes the daemon exit before any containment step;
  running tenants and routes stay as they were while systemd restarts it every second.
- Upstream response bodies pass through the gateway unchanged: PostgREST's connection errors
  can show the project's private cluster address. An oversized request header block gets a
  plain-text `431` (HTTP/1.1) or a stream reset (HTTP/2).
- A purge whose task fails leaves the project's uid without quota limits until the purge
  completes (no tenant container exists by then); a completely full projects filesystem needs
  the operator to free space.
- `service enable REF realtime --service-role` lets Realtime serve a project's `service_role`
  tokens database changes too (row-level security does not apply to them); it is off by
  default, and an enable without it takes it back. Without it a `service_role` socket can
  still join channels, but its database-changes subscription is refused: that channel gets
  an error ("the token's role may not receive database changes") and nothing else changes.
  The same holds, with or without the flag, for a token whose role Realtime may not act as
  (`postgres`, a role the project made itself, a role that does not exist); every other
  subscriber of the project keeps receiving changes. A token of such a role sent on a channel
  already subscribed (a token refresh) gets the same error, and the channel keeps receiving
  what its previous token allowed. This refusal guards a project's subscribers against
  tokens, not against the project's owner.
- Taking `--service-role` back, and the first daemon start of a version with this refusal on
  a project whose Realtime was already on, drop every Realtime socket of that project once
  (Realtime's reload of the project): clients reconnect and subscribe again, and a
  `service_role` subscriber then gets the error above. Database changes made between the
  drop and a client's new subscription are not delivered to it. A take-back retried after a
  failure drops the sockets again, after a daemon restart too. If the daemon stops during
  that first start before the drop, no later start makes it: disable and enable Realtime for
  the project. A role the project's owner revokes or drops while a subscriber of it is in
  place stops database changes for every subscriber of the project until that socket
  closes, or until Realtime is disabled and enabled again for the project.
- Realtime is one shared container for every project of a node that has it on. A process of
  it is killed past a 64 MiB heap (that project's socket, channel or database connection,
  not the others); the container's memory as a whole (2 GiB) and its CPU have no bound per
  project: a project that drives Realtime at its limits slows or, past the container's
  memory, restarts it for every project. Message payloads shared between processes do not
  count against the heap cap.
- A Realtime disable while `sp-realtime` is not running leaves the project's tenant row in
  Realtime's registry (inert: the route and the login are gone); one while the project's
  cluster is not running, or does not take the platform's session, leaves the cluster's
  Realtime login able to log in until the next enable or disable (the project check's `svc-realtime` drift row names it). The database
  address, port and password a tenant row names are written at the enable only.
- A service-key rotation reaches Realtime with the REST key set: the same step writes the
  project's key set to Realtime, which then closes the project's sockets (clients reconnect)
  and refuses the old key; a write that fails makes the rotation answer "not in force" and
  is repeated by the daemon's rounds. While `sp-realtime` is not running nothing is written:
  the first round after it runs writes it.
- Realtime's janitor drops the partitions of a project's `realtime.messages` older than 72
  hours, about every four hours, for the projects connected since its last pass, each on its
  own (a project whose database does not answer skips its own pass only).
- A restore enables the project's services again on the restored database before the project
  is served; the settings as they are now decide, not the restored point (Realtime off for a
  project that once had it on is undone the same way; a project that never had it is not
  touched). With Realtime on that step needs `sp-realtime` answering: while it does not, the
  restore does not complete, the project is not served, and `op retry` continues it. A
  restored database Realtime cannot be enabled on (its `realtime` schema is neither empty nor
  the pinned one, or holds objects in the schema's way) ends the restore as `conflict`:
  restore to another point — a service cannot be switched off while a project is restoring.
- A tenant row that Realtime's registry loses while the daemon runs is not found at once: the
  registry is read at a daemon start and when a project's key set changes, never each round.
  Meanwhile that project's Realtime sockets are refused and `project check REF` fails its
  `svc-realtime` row ("the project is not registered with sp-realtime"); other projects are
  not affected. `systemctl restart supapaced` has the row written again within the daemon's
  first rounds (at most eight projects a round).
- A platform database made again from empty (its data gone) restarts a running `sp-realtime`
  once it is provisioned: Realtime makes its registry's tables only at its start. Every
  project's row is then written again over the following rounds, eight a round; meanwhile
  those projects' Realtime sockets are refused.
