# Measurements

What the first release measures, how, and the results. This page fixes each method; the
figures come from runs on the machine stated below. No host name or address is recorded, only
the machine's class (CPU count, memory, kernel and Docker versions, whether it is the test node
or a host install). A figure marked **still open** has not been measured yet.

Machine for every figure on this page (2026-11-19): the test node container on a workstation —
24 cores (one recent x86-64 laptop-class processor), 31 GiB of memory, Linux
7.0, Docker 29.2 on the workstation and 29.10 inside the node; the node container is limited to
4 GiB and its project file system is a loop-backed XFS image.

## Cluster memory (`test/measure/cluster_mem.sh`)

Question: how much memory one project's cluster container uses idle and under a busy
workload, against its 512 MiB limit.

Method:

1. A node (`make node-up`) with one active project created with the defaults; then
   `supapace project restart REF`, so that the run starts on a new container.
2. `make measure` (parameters `REF`, `IDLE`, `LOAD`, `CLIENTS`, for example
   `make measure IDLE=300 LOAD=300`). Defaults: 300 s idle, then 300 s of load with 72
   concurrent sessions. Ctrl-C stops the run: the target sends TERM to the script in the node,
   which removes the client container and the database.
3. Phases: start; `IDLE` seconds untouched; `pgbench -i` (scale 10, about 160 MiB); `LOAD`
   seconds of load. The script reads the cgroup v2 files of `pg-<ref>`. During the idle and
   load phases it samples `memory.current` and the `anon` line of `memory.stat` every second
   and reports each phase's highest values (`max_cur`, `max_anon`), with the readings at the
   end of the phase (`current`, `anon`, `file`) and `memory.peak` (`peak_all`).
4. The load is `pgbench` from the cluster image, built-in scripts `tpcb-like` (read/write)
   and `select-only` weighted 3:7, `-j 4`, as the role `postgres` in a database of its own
   (`sp_measure`, dropped at the end). The client runs in its own container in the cluster's
   network namespace, so its memory is not charged to the cluster.

Reading the results: `file` is page cache, which the kernel reclaims under pressure, so
`memory.current` close to the limit after data has been read is expected; `anon` is the
servers' own memory, and the figure to compare between idle and load. `memory.peak` is the
highest value since the container started and is never reset during the run (a reset needs
Linux 6.12 and a file descriptor kept open between the reset and the read, which the script's
shell cannot do): after `pgbench -i` it already includes the page cache that run filled, so
`peak_all` says nothing about the load phase alone; the sampled `max_cur` does, at a one-second
resolution. A shortened run (`IDLE=10 LOAD=15`) checked that the script works; its figures are
not results.

Two runs, each on a project created with the defaults and restarted, the only active project
on the node (run 2 on a second project, after run 1's was deleted and purged):

| Reading (MiB) | Run 1 | Run 2 |
|---|---|---|
| `current` at start | 62 | 62 |
| `max_cur`, `max_anon` over 5 idle minutes | 78, 11 | 89, 11 |
| `max_cur`, `max_anon` under 72 sessions | 512, 131 | 512, 131 |
| `file` at the end of the load | 338 | 338 |
| transactions per second, failed transactions | 3,351, 0 | 4,192, 0 |

Under load `memory.current` reaches the 512 MiB limit and stays there: the rest is page cache
(`file`), which the kernel reclaims; the servers' own memory (`anon`) peaks at 131 MiB with 72
sessions, about a quarter of the limit. No run was killed for memory and no transaction
failed.

## Operation times

Question: how long the operator waits for a create (with the two-phase first boot), a
restart and a delete.

Method: on a freshly started node, ten `supapace project create` in sequence, each with its
own issuer key set; the node admits four projects, so from the fifth on the oldest project is
deleted and purged before the next create. Then five `supapace project restart` of one project
without changes. The time is the wall time of the CLI call, from its start to its `done`
(the CLI waits for the operation), read inside the node from `/proc/uptime` (10 ms steps).

| Operation | Runs | Median (s) | Worst (s) |
|---|---|---|---|
| `project create` | 10 | 21.1 | 36.7 |
| `project restart` | 5 | 5.0 | 6.0 |
| `project delete` | 6 | 3.3 | 4.5 |
| `project purge` (right after the delete) | 6 | 2.3 | 4.5 |

The ten creates took 29.1, 27.2, 36.7, 23.1, 25.1, 19.1, 16.1, 15.1, 8.5 and 8.5 s, in that
order: the first creates on a freshly started node are the slowest.

## Daemon start

Question: how soon a restarted daemon answers on its admin socket and routes every project
again, without restarting any tenant container.

Method: four active projects; `kill -9` of `supapaced serve`, which the node's supervisor
starts again after one second. Measured inside the node from the moment the new
`supapaced serve` process is first seen (polled every 20 ms): until a `supapace project list`
answers, and until the route file, rewritten after the start (every route is set draining at
start), lists every project active again. Three runs.

| Reading | Run 1 | Run 2 | Run 3 |
|---|---|---|---|
| start → admin socket answers | 0.34 s | 0.37 s | 0.36 s |
| start → every route active | 1.02 s | 1.05 s | 0.99 s |

## Idle memory of the platform's own processes

Question: what the platform itself uses on a node at rest.

Method: four active projects, untouched for five minutes; `memory.current` (and the `anon`
line of `memory.stat`) of each container's cgroup. The daemon runs in the node's own
supervisor cgroup together with other processes, so its figure is its resident set
(`VmRSS`, and `RssAnon`) instead.

| Process | `memory.current` (MiB) | `anon` (MiB) |
|---|---|---|
| gateway (`sp-gateway`) | 11.4 | 4.1 |
| control-plane database (`sp-cp-db`) | 113.7 | 12.7 |
| one PostgREST container | 6.1 | 5.5 |
| daemon (`supapaced serve`), resident set | 20.8 | 8.3 |

For comparison, one idle cluster container read 63.9 MiB (`anon` 11.4) at the same moment.

## Gateway capacity

Question: the gateway's memory at its limits, against its 768 MiB container
(`GOMEMLIMIT=460MiB`).

Method: the gateway at its connection and in-flight limits (2,048 connections, 64 per source;
2,048 proxied requests in flight, 128 per project), with request bodies up to the 8 MiB cap,
over HTTP/1.1 and HTTP/2; the container's `memory.peak` read as above. The repository has no
script for this run yet. The constants are in `internal/gateway/server.go` and `limit.go`.

| Reading | Value |
|---|---|
| `memory.peak` at the limits | still open |
| an 8 MiB upload at 100 ms and 200 ms round trip | still open |

Still open because the run needs what the repository does not have: a load client that holds
2,048 connections over HTTP/1.1 and HTTP/2 from at least 32 source addresses (64 per source)
and streams 8 MiB bodies; an upstream stand-in that keeps 128 requests per project in flight
(PostgREST answers them too quickly to hold them); and a delayed link for the 100 ms and 200 ms
round trips, which needs a traffic-control queueing discipline on the host.

## Hostile clusters against Realtime (`TestReach87_HostileClusterBehindTheProxy`)

Question: whether projects whose cluster misbehaves can kill the node's shared Realtime or slow
another project's Realtime, through the wire proxy's realtime class at its stated number of
simultaneous attackers (three).

Method: a node started with `DASH=1 SVC=1` (10 GiB). Project B with Realtime on keeps one socket
open on a channel it joined with self-broadcast and sends one broadcast at a time, timing the
echo. Three other projects with Realtime on have their cluster replaced by a fake server
(`sp-probe fakepg`) at the cluster's own address, with the cluster's flags, mounts and labels;
Realtime reaches it only through the wire proxy, as it reaches any cluster. Each attacker opens a
socket that subscribes to Postgres Changes, so Realtime opens its connections and its stream to
the fake. Each way of misbehaving runs 60 s with the three attackers at once. Checked: the
Realtime container is never re-created or restarted (id, start time, restart count); every one of
B's round trips is echoed within 10 s; B's 95th percentile stays under the larger of 500 ms and
five times its own at rest (measured first in the same run, at the same pace); Realtime stays
under 80 % of its 2,048 MiB limit and within 96 MiB an attacker of its size at rest. Controls,
counting only the connections that log in as Realtime (the project's own PostgREST reaches the
fake too, directly): at least one fake was reached and, in the rows after login, at least one
fake was asked something after the login (otherwise the row proves nothing). Where the proxy ends
the connection itself, its log must say so: the message cap (the 1 GiB message, the 64 MiB row),
a message before the login is complete (the flood), the SCRAM iteration count — and for that one
no fake may receive a client-final message from Realtime. The other rows have no such check: for
the endless result the proxy logged no cut at the byte window of one response (12 MiB) in three
runs — the connection ends before the window is reached, apparently from Realtime's side; the
cause was not traced, and this row does not show the window (the proxy's own tests do); the
parameter-status flood stays under the class's count caps of one response and is passed
on; the both-ways copy is refused above one stream a project and paced within it; a server silent
before login is ended at the proxy's login deadline of 10 s unless Realtime gives up first; a
server silent after login is not the proxy's to end. Recorded besides: Realtime's log volume and
the writes of Realtime's registry database during the 60 s, which is what an attacker's own
tenant failing costs the others.

Run 2026-12-02, same machine class as above; the node without its kernel-module limits
(`LIMITS=0`). B at rest, at the loop's pace (a memory reading and 200 ms after each round trip):
95th percentile 1.26 ms over 40 round trips; Realtime 289 MiB.

| Fake server | B p95 (ms) | B max (ms) | Realtime peak (MiB) | Log in 60 s (KiB) | Proxy's cuts |
|---|---|---|---|---|---|
| authentication message announcing 1 GiB | 1.23 | 1.61 | 292 | 39 | 105 |
| one 64 MiB row after login | 1.22 | 1.67 | 299 | 156 | 35 |
| rows under the message cap, without end | 1.22 | 2.40 | 304 | 194 | — |
| a both-ways copy streaming without end | 1.20 | 3.14 | 305 | 211 | — |
| a notice flood before login | 1.21 | 2.64 | 306 | 38 | 100 |
| a parameter-status flood after login | 1.18 | 2.91 | 308 | 254 | — |
| never answers | 1.22 | 1.53 | 277 | 38 | — |
| never answers after login | 1.24 | 2.16 | 278 | 70 | — |
| SCRAM iteration count of ten million | 1.17 | 1.51 | 277 | 34 | 101 |

Every row: no round trip of B lost (277 to 280 per row), the Realtime container unchanged, no
attacker's socket ended by Realtime, no write in Realtime's registry, every fake reached by
Realtime and, after login, asked by it; for the SCRAM row no client-final message from Realtime.
Under attack B reads the same as at rest. Realtime's memory stays within 20 MiB of its size at
rest. No row reaches Realtime's heap cap, and none is built to: the endless result ends before the
proxy's byte window is reached (see above), and this fake's both-ways copy is not a stream
Realtime decodes. A stream of well-formed replication messages without end — what the heap cap
is for — is not among the rows. What three failing tenants cost the others is log volume only, at
most 260 KiB a minute. An earlier run on a node with its limits (the five rows after login, before
the checks of the proxy's log) gave the same figures; the four rows before login have not run on
such a node.

## The functions' tester at once

Question: what limits the dashboard's tester of Edge Functions, against a function's 64 requests at
once per project.

Method: `TestDash26_FunctionsPages_Browser` (subtest `at_once`), on the test node of 2026-12-03 (the
machine above, the node container limited to 8 GiB): 66 tester calls at once, six from each of eleven
developers of one project, each to a function that answers after 3 s; after the bound on running
tests (at most 4 of one person, 48 on the node), measured again the same day (the first of two runs in
brackets).

| Outcome | Calls |
|---|---|
| served (each on the dashboard's statement record twice) | 19 (19) |
| refused 429 by the gateway: the project's 32 dashboard requests at once | 34 (34) |
| refused 429 `tests_busy`: the person's 4 running tests | 6 (5) |
| refused 429 by the control plane's rate for the project | 7 (8) |

Before the bound on running tests the same calls gave 19 served, 34 refused by the gateway and 13 by
the control plane's rate.

The tester's limits are the dashboard's own, in front of the function's: a function's 64 at once is
not reachable through it. That cap is proven by the functions' own suite.

## Shared-tier memory (`test/measure/svc_mem.sh`)

Question: the node's working set with 28 projects and every service on, against the sum of the
limits admission counts.

Method: `make measure-svc` (parameters `N`, `WARM`, `HOLD`, `KEEP`) on a node whose
`mem_alloc_mb` is raised by hand so that it admits the projects and their services. The script
creates `N` projects (default 28), enables Realtime and Functions on each, deploys one function,
opens one Realtime socket per project through the gateway (joined to a channel, a heartbeat every
25 s) and calls each function once a minute, so every runtime stays awake. After `WARM` seconds it
samples every running container's cgroup every 5 s for `HOLD` seconds. The working set is
`memory.current` minus the `inactive_file` line of `memory.stat`. It reports, per kind of
container (clusters, PostgREST, function runtimes, each shared container) and in total, the sum of
the limits and the highest sampled sums of working set and of `anon`, with the node's
`MemAvailable` before and after.

| Reading | Value |
|---|---|
| sum of limits, 28 projects, every service on | still open |
| highest working set | still open |

## A project's backup repository (`TestMeasure_RepoSize`)

Question: what one project puts in its backup repository for about 1 GiB of table data — a
full, a differential, the WAL of loading it and a day of forced segments — and whether the default
`repo_quota_factor` of 2 is enough.

Method: `make node-up SP_OFFSITE=0`, then `make reach SUPAPACE_BACKUP=1 SUPAPACE_MEASURE=1
REACH_ARGS="-test.run '^TestMeasure_RepoSize\$\$'"`, alone (the object-store stand-in's 2 GiB would
not hold the load). One project of disk quota 4 GiB on a development day of one minute: an
idle forced segment switch; three million rows of 128 random hex characters and 128 repeated
ones, loaded in three pushed parts; a full; every tenth row rewritten; the differential
against that full. Sizes are the repository's files (compressed, as pgBackRest stores them).
Run 2026-12-02, the machine above.

| Reading | Value |
|---|---|
| database size after the load | 986 MB (940 MiB) |
| full set | 300 MiB |
| differential after every tenth row was rewritten | 328 MiB |
| WAL of the load, as archived | 373 MiB |
| one idle forced segment, as archived | 119 KiB |
| a day of such segments (288 at `archive_timeout` 300 s): the ceiling, see below | 34 MiB |

Reading: a full of this data is a third of its size on disk. A differential holds every page
changed since its full, and rewriting one row in ten touches every page of the table: it is as
large as the full (larger, by the new row versions). At the defaults (two fulls kept, a
differential on each of the six other days, the WAL between) a project that rewrites most of its
pages daily therefore keeps about two fulls and up to six differentials of that size: 8 × 300
MiB plus its WAL, 2.5 GiB or more for 1 GiB of data — within factor 2 of a disk quota of 2 GiB
or more, but not of a disk quota that the data fills. **Factor 2 is enough unless a project's
data nears its disk quota and most of its pages change every day**; such a project meets
`repo-quota-warn` and, at 95 %, an expire in place of its backup (runbook: "A project's backup
repository at its quota"), and the remedy is a larger `repo_quota_factor` or a shorter
retention. A project whose changes touch few pages keeps differentials of those pages only.

The last row is a ceiling, not a measured day: the test forces one segment switch and counts it
288 times. PostgreSQL switches a segment at `archive_timeout` only when the cluster wrote WAL
that matters since the last switch, so a cluster nothing writes to archives no segment at all,
and one written to in every five minutes archives at most this much beyond its own WAL. What
a project's own services and extensions write while no client does was not measured.

## Backup job containers an hour (`TestMeasure_JobStarts`)

Question: how many backup job containers (push, replicate) a project costs an hour when nothing
writes to it, when it is asleep, and when it is written to, before and after the daemon skips
the push of an empty spool and replicates only what is due off-site.

Method: `make node-up` (full mode, with the object-store stand-in), then `make reach
SUPAPACE_BACKUP=1 SUPAPACE_MEASURE=1 REACH_ARGS="-test.run '^TestMeasure_JobStarts\$\$'"`.
The fixture pair at layout 2: A untouched, B written to (one row) every 20 s. Two windows of 20
minutes each, the second with A asleep (`rest_idle_stop_s` 1); job containers started counted
per project from the engine's events (label `supapace.role=job`), scaled to an hour. Before:
the schedule's part (i) with its review fixes; after: this release. Run 2026-12-03, the
machine above.

| Project | Before | After |
|---|---|---|
| nothing writes to it | 30 (15 push, 15 replicate) | 0 |
| asleep | 36 (18 push, 18 replicate) | 0 |
| written to every 20 s | 36 (18 push, 18 replicate) | 21 (9 push, 12 replicate) |

Reading: before, every subject took a push job each turn of the push lane whether or not its
spool held an entry, and each done push a replication — the lane, shared by the node's
subjects, ran a project's push about every 3 to 4 minutes, not every minute. After, a project
nothing writes to (asleep or not) starts no job at all; one being written to starts a push only
when a segment is archived and a replication while the off-site store is behind (a replication
that started before the newest push leaves it behind, so the next tick queues another: hence more
replications than pushes). The scheduled backup, check and verify jobs are not counted here (a
day's cadence, none fell in the windows).
