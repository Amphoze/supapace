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
state is refused). On a node of a fleet `--state` also takes `parked`, `moved`, `importing` and
`fenced`.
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
from its step.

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

### `fleet store probe`

Checks whether a bucket can hold the ledger of a fleet of nodes: a record of signed objects
that is created, never overwritten or deleted. It runs on the operator's machine and talks to the
object store only, not to a daemon; it changes nothing on a node. Give it the two credentials
the ledger would use: one that writes (`--write-keys`) and one that only reads (`--read-keys`),
each a file of two lines, the access key then the secret key.

```
$ supapace fleet store probe --endpoint https://s3.example.test --bucket ledger \
    --write-keys ledger-write.keys --read-keys ledger-read.keys
{"ok":true,"rows":[{"name":"versioning","ok":true,"detail":"status \"Enabled\""},…]}
```

| Row | Passes when |
|---|---|
| `versioning` | versioning is enabled on the bucket |
| `create-race` | 20 times (`--rounds`), 16 conditional creates (`If-None-Match: *`) of one key at once, each on a connection of its own: exactly one accepted, the others refused with 412 or 409, and a read back returns its body as the key's only version |
| `read-after-create` | 20 times, a key created is fetched and its version listed at once, on another connection, with the read credential |
| `oldest-version` | after a second, unconditional put of a key, the first stays its oldest version, and two are listed |
| `ledger-read` | the read credential gets and lists versions and is refused a write |
| `no-version-delete` | neither credential can delete a version or place a delete marker (both answered 403, the version kept) |
| `no-expiry` | no enabled lifecycle rule expires objects or noncurrent versions (with one, a second version put at a key would remove the first in time). A rule that only aborts incomplete uploads passes; a setting the write credential may not read is a warning |
| `default-lock` | never fails. A default retention lock on the bucket is a warning, printed on stderr: under it nobody, the bucket's administrator included, can remove a version put at a key before the lock ends. Use the bucket without one. A bucket with object lock enabled and no default retention is a warning too (a writer that may set retention can lock what it puts). A write credential that may not read the bucket's lock setting, on a store that shows no lock headers to it, is a warning too: check the bucket yourself |

Exit 0 when every row passes, 1 otherwise, with one line on stderr per failed row saying what to
change, for example `fleet: this object store cannot hold a fleet ledger: row "create-race": 3 of
16 concurrent creates of one key were accepted in round 7 (exactly one must be). Use one bucket at
one site, without multi-site replication.` A store whose credentials may delete fails
`no-version-delete`: remove those rights, or deny `s3:DeleteObject` and `s3:DeleteObjectVersion`
by a bucket policy where the store's credentials cannot express it. The probe's objects, a few
dozen of a few bytes, stay under `.probe/` in the bucket (neither credential may delete them).
Requests are path style; `--addr IP:PORT` (repeatable) dials those addresses instead of resolving
the endpoint's name, `--ca FILE` trusts a private CA, `--region` defaults to `us-east-1`.

### Enrolling nodes in a fleet

Several nodes can be enrolled in one fleet. The fleet's record is a signed ledger in a bucket
that no node can write: only the operator's machine (the coordinator) holds the credential that
writes it. [The architecture](architecture.md#several-nodes-the-fleet) says what a fleet is and
what each node trusts; [fleet operations](#fleet-operations) has the runbooks. A node in a fleet
serves, backs up and restores its projects as before; creating a project and finishing a
restore also wait for the ledger.

What to prepare (the bucket, its credentials, one certificate for every node, the transfer
credential) is in [a fleet of nodes](node-install.md#a-fleet-of-nodes).

1. On the operator's machine, with a ledger-write and a ledger-read credential for the bucket:
   `supapace fleet root init --dir DIR --fleet NAME --endpoint … --bucket … --write-keys FILE
   --read-keys FILE` (a store behind a private CA: add `--ca CA.pem`; `--addr IP:PORT` to dial
   an address instead of resolving the name). The store probe must pass; it can take minutes
   and says on stderr every 30 seconds that it still runs. `DIR` (0700) then holds the root's key
   (`root.key`), the two credentials and the fleet's file; the command prints the root's public
   key. Keep `root.key` offline; put it back in `DIR` to enrol a node.
2. On each node, as root, with its off-site store declared, the daemon running and a
   credential of its own that only reads the ledger in a file: `supapaced fleet init --fleet
   NAME --name NODE --root-pub KEY --ledger-endpoint … --ledger-bucket … --ledger-read-keys FILE
   --public-addr IP` (a store behind a private CA: add `--ledger-ca-file CA.pem`). `--public-addr`
   is the address the node's `*.<domain>` record points at: a move's DNS records are made from it. Through the node's ledger job it shows that the credential reads the
   ledger and that a create, a put, a delete marker and the delete of a version below `.probe/`
   (the store probe of step 1 leaves some) with it are refused there; a credential that can
   write the ledger or delete from it (or one that cannot be shown not to) is refused, and the
   node is left outside the fleet. It prints the node's enrolment request (`supapaced fleet identity` prints it again).
   Remove the keys file afterwards.
3. `supapace fleet root enrol --dir DIR --request FILE --out ENROLMENT` signs it.
4. `supapace fleet node add --dir DIR --enrolment ENROLMENT --exec "COMMAND"`, where COMMAND
   (run without a shell) reaches `supapace fleet-rpc` on the node, for example an SSH key whose
   forced command it is (the test suite uses `docker exec -i NODE …`); fleet-rpc carries only the
   requests the fleet commands use (enrolment, ledger sync, create, list and the move's), never a
   project's keys, connection strings, members, delete or restore. The admin socket is root's, so the key is one of root's
   `authorized_keys`, and its line must begin `restrict,command="…/supapace fleet-rpc"`, so that
   the key runs that command and nothing else (`restrict` also turns forwarding off, which a
   forced command alone leaves on). The node behind COMMAND must answer the request the enrolment was signed from: a
   request changed on its way to the root, or a node whose off-site store was declared again
   since, is refused, and so is an added node whose location is no longer its enrolment's.
   It publishes the enrolment after the store probe, the node's own probe (it reads the ledger;
   neither its ledger credential nor its write credentials can write the ledger) and, in both directions with every
   node the ledger enrols, a probe that neither node's write credentials can write the other's
   location. The enrolled nodes are read from the ledger; one whose channel `DIR` does not hold
   (`nodes/NODE.json`) refuses the add, and one declared lost is left out and named. A node probes another's location only as the root's enrolment of that node names
   it. A failed row names what failed.
5. `supapace fleet node list --dir DIR` shows each node, its enrolment's state, whether it is
   declared lost, and its backup location. An enrolment key with more than one version is
   reported; its oldest version stays the enrolment.
6. A node that already serves projects signs claim 1 for each `active` project at its next
   start, and keeps the claims for the coordinator. Run `supapace fleet ledger sync --dir DIR`:
   it lists the refs and publishes them once you type `yes`. The node takes a project into the
   fleet only once it reads its own claim back as valid; until then the project is served as
   before and is not listed by `fleet project list`. A ref whose key already holds another
   node's claim, or an object that is not valid, stays outside the ledger: the node keeps
   serving it and logs `fleet: the ref is another node's in the ledger; the project stays
   outside it` at each start.

Keep copies of `/etc/supapace/fleet.json` and `/etc/supapace/fleet.sealed` with the node's
escrow set: they are not part of it. A node whose membership file or sealed key does not load
serves none of its claimed projects, and a node given a new key is a new node.

## Fleet operations

Every `supapace fleet …` command runs on the operator's machine against the coordinator's
directory (`--dir DIR`). stdout holds one JSON document; progress, notes and refusals go to
stderr. Exit 0 is done, 1 refused or failed, 2 usage. On the nodes, follow what a command
started with `supapace op list REF` and `supapace op show ID`.

### Creating, listing and deleting projects

The fleet's views (`fleet project list`, `fleet node list`) exist on the coordinator only. On a
node, `supapace project list` lists that node's rows, which include projects it no longer
serves: `moved` (moved away; its files kept until the move is confirmed and `purge_after`
passes) and `aborted` (an import that was wiped, or a create the ledger refused).

```
supapace fleet project create --dir DIR --node NODE --name NAME --issuer-jwks FILE [other flags of project create]
supapace fleet project list   --dir DIR
supapace fleet ledger sync    --dir DIR [--yes]
supapace fleet ledger check   --dir DIR
```

- **`fleet project create`** creates the project on NODE (every flag of `project create` but
  `--no-wait`), publishes its claim 1 (`owners/<ref>/1.claim`) as soon as the node holds it,
  and waits for the create to end. It prints `{"node","key","epoch":1,"project":{…}}`. On the
  node the create signs the claim at step `10f`, before the route, and waits until it reads
  the claim back as valid and its own; an unreadable ledger is a wait, never a failure. If
  another node's claim 1 of the same ref is valid, the create ends `aborted` with `ref_taken`
  and publishes nothing: create again. Interrupted (exit 130), or after `node NODE unreachable
  for 2m0s`, the create goes on waiting on the node: publish its claim with `fleet ledger sync`.
- **`fleet project list`** prints every project of the ledger: `owner` and `epoch` (the last
  valid claim), `deleted`, `released_to`, `state` (`valid`, or `invalid`, `unknown`, `absent`
  with a `reason` when no owner can be named), and `movable` (`yes`, `no (storage)`, or
  `unknown` when the owner did not answer), and `name`, the project's name as its owner
  answers (absent when the owner did not answer, and for a deleted project). Owners are listed also while their node is
  down. A project's identity is its ref: names are not unique, and two nodes (or one node,
  after a move) may hold projects of the same name. Use the ref in every command.
  Per node, its free capacity (`admission`) as it answers, or `error`.
- **Delete** stays a root command on the node: `supapace project delete REF`. The tombstone is
  signed in the transaction that marks the project `deleted`, and the command prints
  `supapace: deleted on this node; run supapace fleet ledger sync to record it for the fleet`.
  The project carries the alert `fleet-tomb-unpublished` until the tombstone is published.
  An aborted create whose claim was stored signs a tombstone too.
- **`fleet ledger sync`** publishes, for every node, the create claims and tombstones it holds
  unpublished. Create claims are listed first and published only after you type `yes`
  (`--yes` for scripts); tombstones are published without asking. A move's claims and
  releases are printed `not published: KEY (…)`: only `fleet move` publishes them. Exit 1 when a
  node did not answer, a token was refused, or create claims were left unpublished.
- **`fleet ledger check`** lists every version in the bucket that is not valid or lies beyond
  its key's first, with its version id. `"object": true` marks the version the key reads as:
  never remove that one (a tombstone removed un-deletes its project). It removes nothing: give
  the list to the bucket's administrator. Exit 1 when anything is listed or a version was not
  read (`state: unknown`: run it again). The store probe's own small objects
  (`.probe/fleet-<16 hex>/<race|rac|old|lr|del|lock>-<n>`, written by `fleet store probe`,
  `fleet root init` and every `fleet node add`; no ledger credential may delete them) are not
  listed: one line on stderr counts them, and `"probe_versions"` in the answer. Any other key
  below `.probe/` is listed like every other.

### Moving a project

**When.** To run a project on another node of the fleet. The project is offline from the
source's stop until the target serves it, for about the time of a restore. Its API address,
keys and secrets are kept; you change its DNS record.

**Before `plan`**, write `DIR/nodes/SOURCE.transfer.keys`: two lines, the access key then the
secret key, mode `0600`, of a credential that can only read SOURCE's projects location (the
read-only credential of SOURCE's off-site projects bucket, `--projects-read-keys` of its
`supapaced offsite set`, or a second one with the same rights). The
target fetches the project's backups with it; it stays sealed on the target until the import
ends. Without the file, `plan` refuses with `DIR/nodes/SOURCE.transfer.keys: write the
read-only credential of SOURCE's projects location there`.

The source is never named: it is the node whose claim on REF is the highest valid one. Every
move command takes `--dir DIR --ref REF --to TARGET`.

1. **Plan.** It changes nothing.

   ```
   supapace fleet move plan --dir DIR --ref REF --to TARGET [--drop-members] [--redeploy-functions]
   ```

   It checks that the source owns REF and no tombstone exists; that the release at the
   source's epoch N and the claim at N+1 are absent; that both nodes are enrolled and not
   declared lost, with the same base domain, image and architecture; that the target's store
   schema is not older than the source's, it offers what the project uses (Realtime, functions,
   pooler, MCP) and has a free slice; that the target admits the project now, by the rule its
   import applies (the memory, processes and connections the project's row holds against the
   target's ceilings: a refusal names the shortfall, such as `TARGET cannot admit REF: admission
   ceiling reached: 4 projects hold 3072 of the node's 3072 MiB; a project needs 768 MiB`); that
   the project is `active` with no owed duty, a backup
   set completely off-site and a record of at most 262,144 rows; that the transfer credential
   file exists. It prints `{"ref","from","to","epoch","estimate":{"set","record_rows",
   "repo_used_mb","disk_used_mb","time":null},"notes":[…]}`: the backup set that will travel, the
   record's rows, and the sizes of the project's backup repository and data in MiB. It gives no
   time estimate (`time` is `null`). The notes say that the project is offline while it moves,
   that earlier points in time stay in the source's location, and that you own the DNS records.
   Every refusal is printed at once, one line each.

2. **Start.**

   ```
   supapace fleet move start --dir DIR --ref REF --to TARGET [--drop-members] [--redeploy-functions]
   ```

   It asks no confirmation: the project is offline from the source's `move-out` in this command
   until the target's `import-promote` serves it, and abort or give-back takes the move back.

   It runs the plan's checks (the target's admission among them, before the source stops
   serving: a target that cannot admit the project ends the command with the project untouched),
   asks the target for an offer, and has both nodes read the move's
   keys. Any key either node cannot read, or that is not as expected, and the move does not
   start: the project is still served and the target discards its offer. Then, in order: the
   source's `move-out` (**the project is offline from here**), the bundle and the record from
   the source to the target through `DIR/spool/` (files `0600`, removed after each transfer),
   the target's `import`, a check that the target is held where the source stopped, a last
   ledger read by both nodes, the source's release (committed on the source, then published),
   the target's `import-promote` and its claim, published while it waits for it. It ends with
   `{"ref","from","to","epoch","state":"active","wildcard","dns":[…],"unread":[…]}` and on
   stderr `change the records in "dns", then run supapace fleet move confirm`, or, when `dns` is
   empty (the target is the wildcard's node), `no DNS record to change: run supapace fleet move
   confirm`.

   Each step is named on stderr as it begins (`… parks REF (offline from here) …`, `carrying the
   bundle and the record …`, `… imports REF …`), and a step that waits on a node's operation says
   every 30 seconds where that operation is. Stdout carries only the final JSON. Interrupted
   (Ctrl-C) or cut short by a node that stops answering, `start` and `resume` say where the
   project is left, as each node answers then, and what ends the move: `REF is parked on SOURCE
   and importing on TARGET` with `it is offline: supapace fleet move resume … finishes the move, or
   supapace fleet move abort … serves it on SOURCE again` (after a committed release: `resume` or
   `give-back`). When the source does not answer, where the project is there is unknown: the
   command says what it last asked of the source and advises `resume` once the source answers
   (and `abort` only when it had not asked the release). Exit 130 after an interrupt, 1
   otherwise. A project already on TARGET is refused with the project untouched: `REF is already
   on TARGET: it was created there`, or, after a move to it, `REF is already on TARGET: its claim
   at epoch N+1 is the ledger's owner`.

   Capacity is checked twice: by `plan` and `start` before the source stops serving, and again
   by the target's `import`, since room can be taken in between. When the import refuses
   (`node_full`), the project is already offline: `start` says `TARGET's import ended, which a
   resume does not run again` and advises only `fleet move abort`, which serves it on the source
   again. Free room on the target, or choose another node, then start again.

   Interrupted while `TARGET starts REF and signs its claim` (the source's release is
   committed), the target's `import-promote` waits, its project not served, until its claim is
   in the ledger (`supapace project show REF` on the target says `importing`, and its
   `import-promote` stays open). The coordinator publishes that claim, so the target waits for
   you: run `fleet move resume` to finish the move (it publishes the claim and the target starts
   serving), or `fleet move give-back` to serve it on the source again (the target signs its
   give-back instead and wipes its import). Either is safe; until you run one, the project is
   offline.

3. **Publish the DNS records** in `dns`: one per address of the target's enrolment, name
   `<ref>.<base domain>`, type `A` or `AAAA`, TTL 60. `wildcard` names the node the wildcard
   record points at; a project on that node needs no record of its own. `supapace fleet dns
   list --dir DIR [--wildcard NODE]` prints the records of every project at any time.

4. **Confirm**, once the records are changed and the target's own full backup is replicated:

   ```
   supapace fleet move confirm --dir DIR --ref REF --to TARGET [--yes]
   ```

   Before the source removes anything it asks you to type `yes` (`--yes`: without asking, for a
   script); any other answer removes nothing and exits 1.

   It needs the target's claim valid in the ledger, the project `active` there, no release of
   the target's for REF in the ledger, and a backup set of the target's off-site. Then the
   source's `move-cleanup` removes the project's cluster and files. It prints
   `{"ref","node":TARGET,"cleaned":SOURCE}`. The coordinator reads the claim and the release
   itself; "active" and "off-site" are the target's own answers. A target that lies here
   gains an outage, never a loss or two servers. Until `confirm`, the project's memory,
   connections and slice stay reserved on the source, so a give-back never fails for capacity;
   the cleanup frees them. The source keeps the row and the keys until its retention date and
   answers `503` for the host until then.

**How to tell it worked.** `supapace fleet project list --dir DIR` shows the target as owner at
epoch N+1. On the target, `supapace project show REF` says `active`. On the source it says
`moved`.

**When it stops halfway.** Each command can be run again. Interrupt a command with Ctrl-C; one
move command per ref runs at a time from a directory (`DIR/locks/<ref>.lock`), so a second,
`abort` included, is refused with `another fleet move of REF is running from DIR` until the
first ends. Then choose:

- **`resume`** goes on from wherever the move stopped: a channel that failed, a coordinator
  that died, a node restarted. It never parks the source or asks for an offer again. When the
  target's import is not the current attempt's, it carries the bundle and record again and
  runs a new import.

  ```
  supapace fleet move resume --dir DIR --ref REF --to TARGET
  ```

- **`abort`**, only before the source's release is committed. The source resumes the project
  first, without waiting for the target; once it is back, the target is told to wipe its
  import. If the target does not answer, its import wipes itself 24 hours after its offer. It
  prints `{"ref","node":SOURCE,"state":"active","target_wiped":true|false}`. If the ledger does
  not answer whether a release exists, abort stops: try again, or use the override below on
  the source. After the release it refuses with `REF's release is committed: the move goes
  forward (fleet move resume) or back (fleet move give-back)`.

  ```
  supapace fleet move abort --dir DIR --ref REF --to TARGET
  ```

  When the target refuses the wipe, abort still ends with the source serving the project and
  `"target_wiped": false`, and says on stderr what follows. A target with an operation of the
  project open answers `conflict`: `… TARGET keeps its import of REF, which SOURCE serves
  again: fleet move abort again retries the wipe`. Any other failure ends with `… an import
  that no release names wipes itself after 24 hours`.

- **`give-back`**, after the release and before the target serves the project. The target
  records that it will not serve the project and releases it back; the source claims epoch
  N+2 and starts from its kept files at the move's point. It prints
  `{"ref","node":SOURCE,"epoch":N+2,"state":"active"}`. Run again at any point, it finishes
  what is left. Nothing was acknowledged on the target, so nothing is lost.

  ```
  supapace fleet move give-back --dir DIR --ref REF --to TARGET
  ```

After the source's release, the source does not serve the project again by itself: a
`move/resume` answers `released`. The project comes back to the source only by a give-back
before the target serves it, or by a new move after. A give-back is refused once a cleanup of
this move began (the cleanup may have removed the files it starts from).

A promotion that ends with `conflict` because a wipe of the import was queued first is reported
as `… the move is aborted on TARGET, whose import is being wiped: running this again does not
help (after a committed release: fleet move give-back)`. The release is committed by then. Once
the target's wipe has ended, run `fleet move give-back`: the target signs its claim and its
release of the wiped import's epoch, the source takes the project back from its kept files, and
the command prints `{"ref","node":SOURCE,"epoch":N+2,"state":"active"}`.

**On the source**, a move is these operations:

| Operation | Steps | Ends with the project |
|---|---|---|
| `move-out` | `M1` checks; `M2` parked, route draining; `M3` clean stop, control data and stop position read; `M4` push until the spool is empty; `M5` replicate; `M6` final segment in the off-site record with its version id (else back to `M4`); `M7` record written, bundle sealed | `parked` |
| release (no operation: one transaction) | the release signed and stored | `moved` |
| `move-resume` | `R1` (a give-back only) claim of epoch N+2 signed; `R2` the gate; `R3` the gate again, then the cluster started and served (an abort, or a give-back) | `active` |
| `move-cleanup` | `K1` the target's valid claim read; `K2` cluster and files removed, never the keys; `K3` retention date set, purge queued | `moved`, kept until the retention date |
| `purge` (at the retention date) | keys destroyed, route entry removed, slice freed | `purged` |

A parked project answers `503` at every door. A moved project's route entry stays `draining`
until the purge, so an old client gets `503`, never another project's data.

**On the target:**

| Operation | Steps | Ends with |
|---|---|---|
| `import` | `I1` bundle and ledger checked; `I2` placed; `I3` fetch from the source's location; `I4` seed; `I5` restore of the set; `I6` replay to the record before the signed position, then stop | `done`, result `{"ready":true,…}`; nothing started, nothing claimed |
| `import-promote` | `P1` the release checked; `P2f`, `P2h` only after a failed promotion; `P2` promotion; `P2k` re-key; `P2s` start; `P2v` services; `P3` claim signed and read back valid; `P4p`–`P4s` push, replicate, check, full backup, replicate; `P5` gate, row `active`, route | the project served |
| `import-wipe` | `W1` everything of the project removed; `W2` its keys destroyed | `aborted` (or `moved` after a give-back) |

The target shows the project `importing` from the moment its rows are written. A ledger that
does not answer makes the promotion wait; there is no override for it. A failed `import` or
`import-promote` is retried in place by `fleet move resume`. An import that no release in the
ledger names is wiped 24 hours after its offer, with its key and the transfer credential; one
whose release the ledger shows naming the target is kept, and while the ledger does not answer
nothing is wiped. The wipe keeps the import's epoch: if the source had committed its release
before the wipe, `fleet move give-back` still gives the project back, as after a promotion
refused by a wipe (above).

### When the ledger is unreachable, slow, or names another owner

A node reads the ledger for each project it holds a claim for:

- at the daemon's start, before the project is started (every route is draining at start);
- at the first round after the start, then every hour, for every active project;
- every minute, for a project started by the override below, until the ledger answers.

A read that takes more than 30 seconds counts as not answered. At the daemon's start a claimed
project's route stays draining until its read ends, so with the ledger unreachable or hanging a
restart keeps each claimed project answering `503 project_restarting` for up to those 30
seconds (measured: about 31 s; the projects are read in parallel, as many at once as the
daemon adopts), then serves it with `fleet-ledger-unreadable`.
The bound is what lets a node that was declared lost, or whose projects were moved, stop
before it serves: it is not shortened.

To see a node's open alerts without an alert destination, run `supapace node check` on the
node: its row `alerts` lists every open alert by code and subject (fleet alerts included), and
the daemon's log (`journalctl -u supapaced`) has a line for each. There is no separate alert
list command.

| The ledger says | At start | At the hourly check |
|---|---|---|
| the node may serve the project | started; its fleet alerts cleared | served; its fleet alerts cleared |
| a valid release, tombstone, claim of the next epoch, or this node's declaration | not started; `fenced`, page alert `fenced` | `fenced`, page alert `fenced` |
| nothing (unreachable or slow) | **served** when the row belongs to the store's current control-plane epoch, warn alert `fleet-ledger-unreadable`; held back, and retried every round, when the row is from before a control-plane recovery and has not passed the gate since | nothing changes |
| the node's own claim is missing or not valid | served (same epoch rule), warn alert `fleet-own-claim` | warn alert `fleet-own-claim` |
| an object that is not valid at one of the keys | decides nothing; warn alert `fleet-reported` with the count; the log names the keys | the same |
| the stored claim is not of this node's key, or the node is in no fleet | not started; page alert `fleet-foreign-claim` | page alert `fleet-foreign-claim` |
| (no read) the membership file or sealed key does not load | not started; page alert `fleet-node-key` | nothing checked; page alert `fleet-node-key` |

**A fenced project** has its route set draining at once (its host answers `503`, code
`project_restarting`). Its `fence` operation then removes its pooler tenant, stops its function
runtime and its PostgREST, and stops the cluster; a step that keeps failing is retried, and the
cluster is stopped regardless. Nothing is deleted: data, backups, keys and settings stay. An
operation of the project queued before the fence ends `failed` with `fenced` and runs no step.
A fenced project stays `fenced`: check `fleet project list` for the node that owns it now.

What to do about each alert:

- `fleet-ledger-unreadable`: check the node's egress to the ledger's endpoint and its
  ledger-read credential. The project is served meanwhile; the alert clears at the next read.
- `fleet-own-claim`: run `supapace fleet ledger sync` (an unpublished claim), then
  `supapace fleet ledger check`.
- `fleet-reported`: run `supapace fleet ledger check`; the bucket's administrator removes the
  versions it names.
- `fleet-foreign-claim`: this node's store holds a project another key claimed. Find the owner
  with `fleet project list`. Do not copy control-plane stores between nodes.
- `fleet-node-key`: put `/etc/supapace/fleet.json` or `/etc/supapace/fleet.sealed` back from
  the node's backup. Claimed projects stay down until both load; until then the node also
  refuses every change with `503 ledger_unreadable` and starts nothing.
- `fenced`: the project is served, or was deleted, elsewhere. Nothing to do on this node.
- `fleet-resume-unchecked`: the override below was used; it clears once the ledger answers.
- `fleet-tomb-unpublished`: run `supapace fleet ledger sync`.

Severities: `fenced`, `fleet-foreign-claim`, `fleet-node-key` and `fleet-resume-unchecked` page;
`fleet-ledger-unreadable`, `fleet-own-claim`, `fleet-reported` and `fleet-tomb-unpublished` warn.

### The override: `supapaced fleet resume REF --ledger-unreadable`

**When.** A project waits on this node for a ledger read, the ledger's store is unreachable,
and the project must serve now: a project parked by a move that was given up before its
release, or a restore waiting at its end. On the node, as root:

```
supapaced fleet resume REF --ledger-unreadable
```

It asks you to type `not declared lost`. That is the one fact the node cannot check: that it
was not declared lost and that no other node has claimed the project meanwhile. If either is
so, two nodes serve the project and what this one acknowledges from then on is lost. It then
prints the operation that goes on, the ledger keys it could not check, and `an alert is
raised; the project's ledger keys are read again at every check until the ledger answers`. The
page alert `fleet-resume-unchecked` is raised; the first read that says another node owns the
project fences it.

**When it is the wrong tool.** It refuses, with nothing changed:

- `ledger_answers`: the ledger answers this node. Use `supapace fleet move abort`, or wait for
  the restore.
- `released`: the project's release is stored. The move goes forward (`fleet move resume`) or
  back (`fleet move give-back`); nothing else serves it here again.
- `node_lost`: the node holds its own valid loss declaration.
- `conflict`: the node holds a loss declaration of itself that is not valid; the project is
  `fenced`; it has no claim; or it is neither parked nor a restore waiting at its end.

It is a root command on the node only: no coordinator can ask for it.

### What a restore's end waits for

On a fleet node a restore of a claimed project ends through the gate, at step `T10g`, after its
full backup and its replication. Pass: the restore finishes. Wait: the restore waits and tries
again; a wait on an unread key is passed by the override above, a wait on the node's own claim
never. Fence: the project becomes `fenced` and the restore fails `fenced`. Foreign: the restore
fails `foreign_claim`.

### What a restart waits for

A restart of a claimed project whose row is from before a control-plane recovery and has not
passed the gate since (a project left `restarting` by a restart the recovery failed) asks the
gate before its first step, at every attempt, also after `op retry`; so do a settings change
and a service change (enable or disable) of such a project. Pass: the restart goes on
and the project counts as passed. Wait: nothing is started; the restart waits and tries again.
Fence: the project becomes `fenced` and the restart fails `fenced`. Every other restart asks
nothing: a restart with the ledger unreachable works as before. Until such a project passes,
the periodic rounds start neither its function runtime nor its shared services, whatever its
state, and no route write outside the gated paths makes its route active. Two such projects
keep their shared services: one being restored (`restoring`), because its restore enables them
before it asks the gate, and one served through the override above while the ledger is unread.

### A lost node

This release has no command that declares a node lost, and no command that hands a lost
node's projects to another node. The backups in the lost node's off-site location remain. A
node rebuilt with `supapaced recover` is not restored as a fleet member: its fleet identity
(`fleet.json`, `fleet.sealed`) is not part of the escrow set. Keep copies of both with the
escrow set.

A node that reads a valid declaration of itself keeps it and serves none of its claimed
projects from then on. It starts nothing and keeps nothing running, whatever a project's state
or owner epoch:

- at every round of its check (each minute) it stops every project's cluster, PostgREST and
  function runtime;
- its start and its repair pass leave every project down, and a request does not wake one;
- every operation asked of it (a create, a restart, a settings change, a restore, a delete, a
  retry) is refused with `409 node_lost`, `this node is declared lost in its fleet: it starts no
  project`;
- an operation already queued ends failed with `node_lost` before a step, and so does a restore
  under way when it reaches its end.

Only a purge, a fence, a move's `move-out` and `move-cleanup` and an import's wipe still run
(and are retried): each stops or removes what is here and signs nothing. An attempt that was already starting a project when the declaration
was read finishes; the next round of the check stops it. A node learns its declaration only
through a ledger read it makes for one of its projects.

A give-back the node signed and stored before its declaration is still answered afterwards
(nothing is signed anew), so the coordinator can publish it; it and another node's later claim
write the same ledger key, and the ledger keeps one. A give-back not signed before the
declaration is refused with `409 node_lost`, as is any claim, release or tombstone.

Whether the node is declared lost is read from its store at every ask, start and round. When that
read fails (the store errors, or a membership file that is there does not load) the answer is
unknown, never "not lost": an ask is refused with `503 ledger_unreadable`, an operation is put
back in the queue without counting an attempt, and the round (adoption, functions, services)
starts nothing. A node in no fleet reads nothing for this.

### Refusals in fleet flows

Coordinator refusals print `supapace: VERB: …`; a node's refusal is quoted as `the node
answered 409: {"code":…}` followed by what to run next. An operation's code is its
`last_error` in `supapace op show ID`.

| Code or message | Where | Meaning | Run next |
|---|---|---|---|
| `KEY could not be read (REASON): try again`, `NODE could not read KEY` | coordinator | the ledger, or that node's read of it, did not answer; nothing changed | the same command once it answers |
| `KEY holds an object that is invalid: run fleet ledger check` | coordinator | a squatted key blocks the move | `fleet ledger check`; the bucket's administrator removes it |
| `another fleet move of REF is running from DIR` | coordinator | one move command per ref at a time | wait for it, or Ctrl-C it, then run yours |
| `the coordinator's directory: …` | coordinator | DIR, `DIR/locks/` or `DIR/spool/` is not writable; no node was asked | make DIR writable |
| `REF's owner epoch is N: the ownership-change ceiling is reached` | coordinator | the owner epoch is 34 or more | none: the project stays on its node |
| `… DIR/nodes/SOURCE.transfer.keys …` | coordinator | the transfer credential file is missing | write it |
| "Objects are on the node's disk and in no backup. This project uses Storage: …" | coordinator | the project uses Storage | none: not movable in this release |
| "Function bundles are on the node's disk and in no backup. …" | coordinator | the project has deployed functions | pass `--redeploy-functions`; deploy them again on the target |
| "Each node serves the dashboard of its own projects. The two nodes trust other dashboard issuers: …" | coordinator | the issuers differ | pass `--drop-members` |
| `TARGET's store schema N is older than SOURCE's M` | coordinator | the target runs an older release | upgrade the target first |
| `… has no backup set completely off-site …` | coordinator | no set is fully replicated | wait for the next replicated full backup |
| `TARGET's import of REF is not held where SOURCE stopped: …` | coordinator | the replay did not stop at the signed position; nothing was released | `fleet move abort`, then start again |
| `REF's release is committed: …` | coordinator | abort after the release | `fleet move resume` or `fleet move give-back` |
| `… a give-back follows a committed release (before it: fleet move abort)` | coordinator | give-back before the release, after an abort, or with no move under way | `fleet move abort` (nothing to do when the source is `active`) |
| `TARGET's claim at epoch N+1 is not valid yet: confirm after the move` | coordinator | confirm too early | `fleet move resume`, then confirm |
| `TARGET released REF to SOURCE …: the move is not confirmed` | coordinator | a give-back is under way | `fleet move give-back` |
| `no move of REF is under way on SOURCE: fleet move start` | coordinator | nothing to resume | `fleet move start` |
| `ref_taken` | create, take-back | another node holds that claim | create again (new ref); `fleet ledger check` for a take-back |
| `fenced` | create, restore, restart, settings, service, promotion, an operation queued before a fence | a valid object gives the project to another node | none on this node |
| `foreign_claim` | create, restore, promotion, move-out | the stored claim is not this node's key's | find the owner (`fleet project list`) |
| `not_in_fleet` | any node route | the node is in no fleet | `supapaced fleet init`, then enrol it |
| `node_lost` | any operation but a purge, a move's cleanup or an import's wipe; a queued one | this node stores its own valid loss declaration: it starts no project | none on this node |
| `epoch_ceiling` | source, target | the owner epoch is 34 or more (a target refuses an offer for epoch 35 or more; no node signs past epoch 35) | none |
| `not_adopted`, `not_claimed` | source preflight | the daemon has not adopted the project since its start, or the project has no claim in the ledger | wait a round; `fleet ledger sync` |
| `bad_target` | `move-out` | the offer names this node as the target | `fleet move abort` |
| `peer_refused` | node probe (`fleet node add`) | a peer given is not another node the fleet's root enrolled | check `DIR/nodes/` and `fleet node list` |
| `not_active`, `open_operation`, `read_only`, `readonly_cleanup`, `rekey_pending` | source preflight | the project is busy or owes a duty | let it finish, then plan again |
| `storage` | source preflight | the project uses Storage | none |
| `no_backups`, `no_set`, `offsite_<state>` | source preflight | no backup set completely off-site, or the off-site store is not in order | fix the store; wait for a replicated full backup |
| `set_unpinned` | source preflight, `move-out` | rows of the off-site record carry no version id or hash | take a new full backup, let it replicate, plan again |
| `record_too_large`, `bundle_too_large` | source | over 262,144 rows, or a bundle over 8 MiB | none in this release |
| `not_shut_down`, `stop_position` | `move-out` | the cluster did not stop cleanly at a segment's first record | `fleet move abort`, then start again |
| `not_parked` | source | resume or release of a project that is not parked | nothing to do |
| `released` | source | the release is stored | `fleet move resume` or `fleet move give-back` |
| `no_claim` | `move-cleanup` | the target's valid claim is not in the ledger | finish the move, then confirm |
| `given_back` | `move-cleanup`, target wipe | the project was released back to the source | `fleet move give-back` |
| `ledger_answers` | override | the ledger answers | `fleet move abort` |
| `ledger_unreadable` | target | a read the request rests on was not answered (the coordinator tries ten times, six seconds apart); `503` when whether the node is declared lost could not be read | the same command once the target reads the ledger, or its store |
| `import_wiping` | target | an earlier import is still being wiped (also tried ten times) | the same command once that wipe ended |
| `released_here` | target | a wipe or new offer while the source's release names this node | `fleet move resume` or `fleet move give-back` |
| `claim_signed` | target wipe, offer | the target signed its claim for the import and keeps it | `fleet move resume` or `fleet move give-back`, as the coordinator prints |
| `not_released` | target give-back | the source has not released the project | `fleet move abort` |
| `no_import` | target | no offer of this node for the project | `fleet move start` |
| `source_not_enrolled`, `location_mismatch` | target offer | the offer's source or location is not its enrolment's | check the source's enrolment and `DIR/nodes/` |
| `release_not_valid`, `claim_not_valid`, `not_owner` | target | the ledger does not support the request | `fleet ledger check`, then `fleet move abort` |
| `bundle_refused`, `record_missing`, `no_record`, `no_offer`, `no_bundle` | `import` | the bundle or record is damaged, missing or not this attempt's | `fleet move abort`, then start again |
| `TARGET cannot admit REF: …` | `fleet move plan`, `start` | the target's admission, asked before the source stops serving | free room on the target or choose another node; nothing to undo |
| `node_full` | `import` | no admission room, uid or slice on the target (taken since the check) | `fleet move abort`, then free room or choose another node |
| `stanza_mismatch` | `import` | the source's stanza is not the project's first | none: not movable in this release |
| `replay_short` | `import` | the replay did not stop where the copy is held | `fleet move resume`; if it fails again, `fleet move abort` |
| `no_release`, `release_mismatch` | `import-promote` | no valid release, or one naming another node or attempt | `fleet move resume`; for another attempt's release naming this node, `fleet move give-back` |
| `claim_lost` | `import-promote` | another object is the valid claim of the next epoch | `fleet ledger check` |
| `conflict` | any | the state or an open operation does not allow it; the message says which | `fleet move plan` |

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
| `parked` | `show`; a fleet node's source of a move, not served: `fleet move abort` or the move goes on |
| `moved` | `show`; released to another node, not served; purged by itself at its retention date after `fleet move confirm` |
| `importing` | `show`; a move's target, not served until its promotion |
| `fenced` | `show`; a valid ledger object gave the project to another node; not served |

`restart` and `delete` also need no open operation on the project, and a project still pending
adoption after a daemon start refuses them with `conflict` "not yet adopted" (for up to one
repair round). On a fleet node a project claimed in the fleet and still pending adoption also
refuses a service change and a password change with the same `conflict`; a member's removal or
demotion is taken as always (the re-key it submits does not wait).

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
for a moment (clients may see `503 project_restarting` for one to two seconds; on a fleet node
whose ledger does not answer, up to about 30 seconds, see below), adopts every
running tenant container whose configuration still matches, and re-activates the routes; an
upgrade that changes a container's arguments, rendered files or seccomp profile restarts that
container once, cleanly. In a test, `kill -TERM` of the daemon left the cluster's start time
unchanged; the new daemon served after about 2 s and logged `adopted ref=… generation=4`.
Operations in progress resume after the restart.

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
   session revocations and service keys are as of that point: review `supapace member list`
   per project and rotate where needed. Creates in progress were undone. Its last line is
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

## Dashboard log-out and revoke

- A member's Log out ends, on the server, the dashboard sessions of the browser it ran in, on every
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

### In a fleet

- This release has no command that declares a node lost and no command that hands a lost
  node's projects to another node; the backups in its off-site location remain.
- A node rebuilt with `supapaced recover` is not restored as a fleet member: its fleet identity
  (`fleet.json`, `fleet.sealed`) is not part of the escrow set. Keep copies of both with the
  escrow set.
- A project lives on one node and is not redundant: a node's loss is an outage for its projects.
- A project that uses Storage cannot be moved.
- Deployed functions do not move: the project has none on the target until you deploy them again.
- One backup set travels with a move, the newest one completely off-site; points in time before
  it stay in the source's location and cannot be restored from the target.
- A move goes from an older release to a newer one, never back.
- A project can change owner 33 times: a move is refused at owner epoch 34 and above.
- `fleet move plan` prints the project's set, record rows and sizes, not a time.
- A sealed bundle is at most 8 MiB and a record at most 262,144 rows and 96 MiB.
- The transfer credential is static and stays sealed on the target for the life of an import.
- A node reads at most 4 versions of a ledger key, while the coordinator judges 16: four versions
  that are not valid, put ahead of a loss declaration, hide it from that node alone; `fleet ledger
  check` names them and the bucket's administrator removes them.
- A moved project's host answers `503` with the code `project_restarting` until its purge; the
  code is untrue and harmless.
- Scheduled jobs of the project may have run on the target before a give-back and run again on
  the source.
- A moved project's memory, connections and slice stay reserved on the source until `fleet move
  confirm`.
- A give-back is refused once a cleanup of the move began.
- One move command per ref runs at a time from a coordinator's directory, so `fleet move abort`
  is refused while a `start` or `resume` of that ref is running; interrupt it first.
- The per-ref lock does not reach across directories: run one coordinator directory per fleet.
- Every move command needs the coordinator's directory writable, and checks it before it asks
  any node anything.
- After the source's release, the move goes forward (`fleet move resume`) or back (`fleet move
  give-back`); a target's promotion waits for the ledger, and no override exists for it.
- A target that answers falsely to `fleet move confirm` gains an outage, never a loss or two
  servers.
- A slow or unreachable ledger never stops a project of the current control-plane epoch: it is
  served, with the alert `fleet-ledger-unreadable`.
- After a control-plane recovery, a project row that has not passed the gate since stays down
  while the ledger is unreadable.
- With the ledger unreadable, a machine put back from a snapshot older than its own release
  serves the project until the ledger answers, with no bound.
- A create on a fleet node waits without bound for the ledger; abort it with `supapace project
  abort REF` if it must not.
- A fenced copy of a project cannot be deleted in this release: it stays stopped and holds its
  disk until a later release adds a local purge.
- An operation that was running when a fence was decided can set the route active once more
  before the fence operation drains it.
- A daemon stopped during a give-back's start, whose operation is not retried, leaves the
  project's cluster for the operator.
- Dashboard sign-in stays per node and works as on a single node, whichever sign-in flow the
  node uses; a revocation on one node does not reach another.
- `fleet dns list` takes the wildcard's node to be the first enrolled by the store's listing
  time, which moves when an enrolment key gets a second version: name `--wildcard` when in doubt.
