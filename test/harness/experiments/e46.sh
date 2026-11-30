# shellcheck shell=sh disable=SC2154 # run after lib-pool.sh, which sets the lab's variables
# e46.sh — the pooler's traffic through the wire proxy, functional half:
#   1. the hop: with the proxy (pgcap, the class "pooler" of the node's table)
#      between Supavisor and three clusters, logins in both modes are served
#      and each cluster sees the pooler's server connections from the proxy's
#      address on its slice, and none from the pooler itself;
#   2. a restart of the proxy under live pooled sessions: every
#      transaction-mode client session still answers afterwards without any
#      action, new logins in both modes are served, no circuit breaker opens,
#      and the time until every check holds is recorded; what a session-mode
#      client (whose server connection is its session) sees is recorded.
# The latency and throughput figures are not measured here.
#
# It loads none of the node's tables (no kernel module is needed) and uses no
# outside client, so it runs without pool-lab.sh, on a bare node started with
# make node-bare POOLER=1 (which loads the pooler's and the proxy's images):
#   k=/var/lib/sp-exp/pool; docker exec sp-x sh -c "mkdir -p /var/lib/sp-exp && mkdir -m 0700 $k"
#   docker cp internal/agent/seccomp/default.json sp-x:$k/seccomp.json
#   { printf 'SV_IMAGE=%s\nOUT_NODE_IP=- OUT_CLIENT_IP=- OUT_SUBNET=- CONNLIMIT=absent KIT=%s\n' \
#       "$(docker exec sp-x docker images --digests --format '{{.Repository}}@{{.Digest}}' supabase/supavisor)" $k
#     cat test/harness/experiments/lib-pool.sh test/harness/experiments/e46.sh; } |
#     docker exec -i sp-x sh -c "cat > $k/run.sh"
#   docker exec sp-x sh $k/run.sh

PGCAP=$P-pgcap PGCAP_IP=10.212.0.6 POOL_PORT=24096
LIVE=40 # seconds each live session runs a statement a second

# The tenant's server is the proxy's port of the cluster's slice, not the
# cluster (lib-pool's tenant_body names the cluster itself).
tenant_body() {
	printf '{"tenant":{"db_host":"%s","db_port":%d,"db_database":"postgres","ip_version":"v4",' "$PGCAP_IP" $((POOL_PORT + $1))
	printf '"require_user":false,"enforce_ssl":true,"auth_query":"SELECT * FROM supapace_pooler.get_auth($1)",'
	printf '"default_pool_size":5,"default_max_clients":100,"allow_list":["0.0.0.0/0"],'
	printf '"feature_flags":{"named_prepared_statements":true},'
	printf '"users":[{"db_user":"supapace_pooler","db_password":"%s","pool_size":5,"mode_type":"transaction","is_manager":true}]}}' \
		"$(secret "mgr$1")"
}

# The proxy's table: one class, "pooler", its one peer the pooler's platform
# address, a slice entry of 70 (a 120-connection cluster's allowance) for each
# cluster; in the parser's canonical form.
pgcap_table() {
	printf '{"listen":"%s","project_block":"10.213.0.0/16","slice_prefix":26,"max_conns":2144,"preamble_ms":2000,' "$PGCAP_IP"
	printf '"classes":[{"name":"pooler","port_base":%d,"peers":["%s"],"conns_per_peer":0,"cancels_per_project":2,' "$POOL_PORT" "$POOLER_IP"
	printf '"cancels_per_peer":0,"cancel_ms":5000,"conns_per_second":7,"conns_burst":70,"refusals_max":48,'
	printf '"copy_buf_bytes":16384,"sock_buf_bytes":16384,"message_bytes":0,"window":"none","window_bytes":0,"stream":null,'
	printf '"dial_ms":3000,"auth_ms":10000,"wall_ms":0,"scram_iter_min":1,"scram_iter_max":32768,'
	printf '"param_status_max":64,"row_fields_max":1664,"notices_max":64,"drop_notices":false}],'
	printf '"slices":{"0":{"pooler":70},"1":{"pooler":70},"2":{"pooler":70}}}'
}

lab_pgcap() {
	mkdir -p "$KIT/pgcap"
	pgcap_table >"$KIT/pgcap/pgcap.json"
	chmod 0755 "$KIT/pgcap" && chmod 0444 "$KIT/pgcap/pgcap.json"
	docker create --name "$PGCAP" --label supapace.test=1 --cap-drop ALL --security-opt no-new-privileges --read-only \
		--memory 464m --memory-swap 464m --pids-limit 64 --ulimit nofile=4096:4096 \
		--sysctl net.ipv4.ip_forward=0 --sysctl net.ipv6.conf.all.disable_ipv6=1 \
		--network "$P-plat" --ip "$PGCAP_IP" -v "$KIT/pgcap:/etc/pgcap:ro" supapace-pgcap:local >/dev/null
	for _k in 0 1 2; do docker network connect --ip "$(slice "$_k" | awk -F. '{printf "%s.%s.%s.%d", $1, $2, $3, $4 + 4}')" "$P-proj$_k" "$PGCAP"; done
	docker start "$PGCAP" >/dev/null
	sleep 1
	pgcap_running || { docker logs "$PGCAP" 2>&1 | tail -5 >&2; die "the proxy did not start"; }
}
pgcap_running() { [ "$(docker inspect -f '{{.State.Running}}' "$PGCAP" 2>/dev/null)" = true ]; }
judge() { if [ "$1" = 1 ]; then res PASS "$2" "$3"; else res FAIL "$2" "$3"; fi; }

# from_addrs INDEX: the client addresses of the cluster's sessions of the manager
# and of postgres, with their counts.
from_addrs() {
	echo "select coalesce(string_agg(a || ' ' || n, ', '), 'none') from (select host(client_addr) a, count(*) n from pg_stat_activity
		where usename in ('postgres', 'supapace_pooler') and client_addr is not null group by 1 order by 1) x" | asadmin "$1"
}
proxy_ip() { slice "$1" | awk -F. '{printf "%s.%s.%s.%d", $1, $2, $3, $4 + 4}'; }

# live NAME INDEX PORT: a client session that runs one statement a second for
# LIVE seconds; the CLI's file /tmp/live-NAME has a line per answer.
live() {
	PGPASSWORD=$(password "$2" postgres) docker exec -d -e PGPASSWORD "$CLI" sh -c \
		"i=0; while [ \$i -lt $LIVE ]; do echo \"select 'ok', \$i;\"; sleep 1; i=\$((i + 1)); done |
		psql '$(conninfo "$2" postgres "$3" 127.0.0.1)' -X -At -v ON_ERROR_STOP=0 >/tmp/live-$1 2>&1; echo \"rc=\$?\" >>/tmp/live-$1"
}
# lived NAME: waits for the session's end; prints "<answers> <errors> <answered after the restart> <rc>".
lived() {
	_lw=0
	until docker exec "$CLI" grep -q '^rc=' "/tmp/live-$1" 2>/dev/null; do
		_lw=$((_lw + 1))
		[ "$_lw" -le $((LIVE + 120)) ] || die "live session $1 did not end"
		sleep 1
	done
	docker exec "$CLI" awk -v r="$RESTART_I" -F'|' '$1 == "ok" {n++; if ($2 + 0 > r) after++; next}
		/^rc=/ {sub(/rc=/, ""); rc = $0; next} NF {e++}
		END {printf "%d %d %d %s\n", n, e, after, rc}' "/tmp/live-$1"
}

scan_start
PG_IMAGE=$(pinned_image supabase/postgres)
CP_IMAGE=$(pinned_image postgres)
lab_nets
_pids=
for _i in 0 1 2; do
	lab_cluster "$_i" &
	_pids="$_pids $!"
done
# shellcheck disable=SC2086 # a list of pids
wait $_pids || :
for _i in 0 1 2; do [ "$(docker inspect -f '{{.State.Running}}' "$P-pg$_i" 2>/dev/null)" = true ] || die "cluster $_i did not start"; done
lab_meta
lab_tls
lab_secrets
lab_pgcap
lab_pooler
# The pooler reaches the registry on slice 3 and the clusters through the proxy only.
for _k in 0 1 2; do docker network disconnect "$P-proj$_k" "$SV"; done
lab_cli
for _i in 0 1 2; do
	_st=$(register "$_i")
	case $_st in 200 | 201) ;; *) die "registration of tenant $_i answered $_st" ;; esac
done
say "lab up: three clusters, the proxy at $PGCAP_IP (images $PG_IMAGE, $SV_IMAGE, supapace-pgcap:local), three tenants"

step "1. the hop"
ok=1 detail=
for _i in 0 1 2; do
	for port in 5432 6543; do
		pq "$_i" postgres "$port" 127.0.0.1 'select 1' || { ok=0; detail="$detail cluster $_i port $port: $PQ;"; }
	done
done
[ "$ok" = 1 ] && detail="6 of 6"
judge "$ok" "logins of three projects in both modes served through the proxy" "$detail"
ok=1 detail=
for _i in 0 1 2; do
	a=$(from_addrs "$_i")
	detail="$detail cluster $_i: $a;"
	case " $a" in *" $(proxy_ip "$_i") "*) ;; *) ok=0 ;; esac
	case " $a" in *" $POOLER_IP "* | *" $POOLER_ING_IP "*) ok=0 ;; esac
done
judge "$ok" "each cluster sees the pooler's connections from the proxy's slice address alone" "$detail"

step "2. a restart of the proxy under live pooled sessions"
# Warm each pool: five transaction-mode clients for a few seconds.
for _i in 0 1 2; do
	PGPASSWORD=$(password "$_i" postgres) docker exec -e PGPASSWORD -e PGSSLMODE=verify-full -e PGSSLROOTCERT=/ca.pem -e PGHOSTADDR=127.0.0.1 "$CLI" \
		sh -c "echo 'select 1;' >/tmp/one.sql; pgbench -n -f /tmp/one.sql -T 3 -c 5 -j 5 -h $(ref_of "$_i").$ZONE -p 6543 -U postgres.$(ref_of "$_i") postgres" >/dev/null 2>&1 ||
		die "warming project $_i failed"
done
for _i in 0 1 2; do
	live "t$_i" "$_i" 6543
	live "s$_i" "$_i" 5432
done
sleep 10
before=$(for _i in 0 1 2; do printf 'cluster %s: %s; ' "$_i" "$(from_addrs "$_i")"; done)
res RECORDED "server connections before the restart" "$before"
breakers0=$(docker logs "$SV" 2>&1 | grep -ci 'circuit' || :)
RESTART_I=$(docker exec "$CLI" awk -F'|' '$1 == "ok" {n = $2} END {print n + 0}' /tmp/live-t0)
t0=$(now_cs)
docker restart -t 10 "$PGCAP" >/dev/null
pgcap_running || die "the proxy did not come back"
restart_cs=$(($(now_cs) - t0))
# Every check until all hold, within 60 s: a new login in each mode to each project.
back=0 w=0
while [ "$back" = 0 ] && [ "$w" -le 60 ]; do
	back=1
	for _i in 0 1 2; do
		for port in 5432 6543; do pq "$_i" postgres "$port" 127.0.0.1 'select 1' || back=0; done
	done
	[ "$back" = 1 ] || { sleep 1; w=$((w + 1)); }
done
back_cs=$(($(now_cs) - t0))
res RECORDED "the proxy's restart (docker restart -t 10)" "$((restart_cs / 100)).$((restart_cs % 100)) s"
if [ "$back" = 1 ]; then res PASS "new logins of every project in both modes served after the restart, no action taken" "all six within $((back_cs / 100)).$((back_cs % 100)) s of the restart's start"; else res FAIL "new logins of every project in both modes served after the restart, no action taken" "not within 60 s: $PQ"; fi
ok=1 detail=
for _i in 0 1 2; do
	r=$(lived "t$_i")
	detail="$detail t$_i answers/errors/after/rc $r;"
	# shellcheck disable=SC2086 # four words
	set -- $r
	[ "$3" -ge $((LIVE - RESTART_I - 15)) ] && [ "$4" = 0 ] || ok=0
done
judge "$ok" "every live transaction-mode client session still answers after the restart" "$detail"
detail=
for _i in 0 1 2; do detail="$detail s$_i answers/errors/after/rc $(lived "s$_i");"; done
res RECORDED "live session-mode client sessions across the restart" "$detail"
breakers=$(($(docker logs "$SV" 2>&1 | grep -ci 'circuit' || :) - breakers0))
if [ "$breakers" = 0 ]; then res PASS "no circuit breaker opened" "0 new log lines naming one"; else res FAIL "no circuit breaker opened" "$breakers new log lines naming one: $(docker logs "$SV" 2>&1 | grep -i 'circuit' | tail -2 | tr '\n' ' ' | cut -c1-300)"; fi
after=$(for _i in 0 1 2; do printf 'cluster %s: %s; ' "$_i" "$(from_addrs "$_i")"; done)
res RECORDED "server connections after the restart" "$after"
res RECORDED "the proxy's own log across the restart" "$(docker logs "$PGCAP" 2>&1 | tail -4 | tr '\n' ' ' | cut -c1-400)"
if pooler_running; then res PASS "the pooler kept running" "never restarted"; else res FAIL "the pooler kept running" "it exited"; fi

finish E46
