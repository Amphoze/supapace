#!/bin/sh
# svc_mem.sh — a node's memory with many projects, every service on.
# A test-node tool: it runs as root inside a node (make measure-svc, or by hand):
#
#   docker exec -i [-e VAR=VALUE]... NODE sh -s < test/measure/svc_mem.sh
#
#   N      projects to create (default 28)
#   WARM   seconds after the last socket opened before sampling (default 120)
#   HOLD   seconds of sampling (default 300)
#   KEEP   1: leave the projects in place at the end (default: delete and purge)
#
# The node must admit N projects with their services: set mem_alloc_mb in
# /etc/supapace/node.json by hand first and restart the daemon (the script
# prints the sum of the limits it needs and stops if the node refuses a
# project or a service).
#
# Each project gets Realtime and Functions, one function (deployed without
# token check), one Realtime socket through the gateway that joins one
# channel and sends a heartbeat every 25 s, and one function call a minute
# (its runtime stays awake). Readings: every running container's cgroup v2
# files, every 5 s over HOLD; the working set is memory.current minus the
# inactive_file line of memory.stat (what the kernel cannot reclaim without
# swapping). Per kind of container: the sum of the limits, and the highest
# sampled sum of working sets and of anon. The node's MemAvailable before
# the projects and at the end is printed beside them.
#
# No HTTP client is in the node: the socket and the calls are written by hand
# over openssl s_client, verified against the node's CA.
set -eu
PIDFILE=/run/sp-measure.pid
echo $$ >"$PIDFILE"
trap 'rm -f "$PIDFILE"' EXIT
trap 'exit 130' INT TERM

N=${N:-28}
WARM=${WARM:-120}
HOLD=${HOLD:-300}
KEEP=${KEEP:-0}
CLI=${CLI:-/opt/supapace/bin/supapace}
[ -x "$CLI" ] || CLI=supapace
CA=/etc/supapace/ca/ca.pem
DIR=/tmp/sp-svcmem

log() { echo "svc_mem: $*" >&2; }
die() {
	log "$*"
	exit 1
}
field() { sed -n "s/.*\"$1\":\"\\{0,1\\}\\([^\",}]*\\).*/\\1/p" | head -n 1; }

DOMAIN=$(field domain </etc/supapace/node.json)
ALLOC=$(field mem_alloc_mb </etc/supapace/node.json)
DEV=$(ip -4 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)
ADDR=$(ip -4 -o addr show dev "$DEV" | sed -n 's/.* inet \([0-9.]*\).*/\1/p' | head -n 1)
[ -n "$DOMAIN" ] && [ -n "$ADDR" ] && [ -r "$CA" ] || die "node domain, address or CA not found"
IMAGE=$(docker image ls --format '{{.Repository}}:{{.Tag}}' | grep '/edge-runtime:' | head -n 1)
[ -n "$IMAGE" ] || die "the function runtime image is not on the node"
avail() { awk '$1 == "MemAvailable:" { print int($2 / 1024) }' /proc/meminfo; }

refs=''
pids=''
cleanup() {
	for p in $pids; do kill "$p" 2>/dev/null || :; done
	if [ "$KEEP" != 1 ]; then
		for r in $refs; do
			"$CLI" project delete "$r" >/dev/null 2>&1 || log "project $r was not deleted"
			"$CLI" project purge "$r" >/dev/null 2>&1 || log "project $r was not purged: it is left on the node"
		done
	fi
	rm -rf "$DIR" "$PIDFILE"
}
trap cleanup EXIT

rm -rf "$DIR"
mkdir -p "$DIR/src"
chmod 755 "$DIR" "$DIR/src"

# The issuer: one RSA key; its public set in JWKS form.
openssl genrsa -out "$DIR/issuer.key" 2048 2>/dev/null
b64url() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
n=$(openssl rsa -in "$DIR/issuer.key" -noout -modulus | sed 's/^Modulus=//' | xxd -r -p | b64url)
printf '{"keys":[{"kty":"RSA","kid":"svcmem","use":"sig","alg":"RS256","n":"%s","e":"AQAB"}]}\n' "$n" >"$DIR/issuer.jwks"

# The function: answers "ok".
echo 'Deno.serve(() => new Response("ok"));' >"$DIR/src/index.ts"
chmod 444 "$DIR/src/index.ts"
docker run --rm --pull never --label supapace.test=1 --network none --read-only --tmpfs /tmp \
	--cap-drop ALL -e DENO_DIR=/tmp/deno -v "$DIR/src:/src" "$IMAGE" \
	bundle --entrypoint /src/index.ts --output /src/bundle.eszip --checksum sha256 >/dev/null ||
	die "bundling the function failed"

# tls HOST: a connection to the gateway as HOST, stdin to it, its answer to stdout.
tls() { openssl s_client -quiet -verify_return_error -CAfile "$CA" -connect "$ADDR:443" -servername "$1" 2>/dev/null; }

# frame TEXT: one masked text frame (mask 0, so the payload is as written).
frame() {
	len=${#1}
	if [ "$len" -lt 126 ]; then
		printf "\\201\\$(printf %o $((128 + len)))\\0\\0\\0\\0%s" "$1"
	else
		printf "\\201\\376\\$(printf %o $((len / 256)))\\$(printf %o $((len % 256)))\\0\\0\\0\\0%s" "$1"
	fi
}

# socket REF ANON: one Realtime socket kept open (heartbeats) until killed.
socket() {
	{
		printf 'GET /realtime/v1/websocket?apikey=%s&vsn=1.0.0 HTTP/1.1\r\nHost: %s.%s\r\n' "$2" "$1" "$DOMAIN"
		printf 'Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n'
		printf 'Sec-WebSocket-Key: c3ZjbWVtc3ZjbWVtc3ZjbQ==\r\n\r\n'
		sleep 2
		frame '{"topic":"realtime:m","event":"phx_join","payload":{"config":{}},"ref":"1","join_ref":"1"}'
		i=2
		while :; do
			sleep 25
			frame '{"topic":"phoenix","event":"heartbeat","payload":{},"ref":"'$i'"}'
			i=$((i + 1))
		done
	} | tls "$1.$DOMAIN" >"$DIR/sock-$1" &
	pids="$pids $!"
}

# call REF: one function call; prints the status line.
call() {
	printf 'GET /functions/v1/hi HTTP/1.1\r\nHost: %s.%s\r\nConnection: close\r\n\r\n' "$1" "$DOMAIN" |
		tls "$1.$DOMAIN" | head -n 1 | tr -d '\r'
}

need=$((N * (512 + 512)))
avail0=$(avail)
log "$N projects; node mem_alloc_mb $ALLOC; their cluster and runtime limits alone sum to $need MiB"
log "MemAvailable before: $avail0 MiB"

i=0
while [ "$i" -lt "$N" ]; do
	i=$((i + 1))
	# Without backups: the services' memory is measured, not a backup's job containers.
	out=$("$CLI" project create --name "svcmem-$i" --issuer-jwks "$DIR/issuer.jwks" --layout 1) || die "create $i: $out"
	r=$(echo "$out" | field ref)
	[ -n "$r" ] || die "create $i: no ref in $out"
	refs="$refs $r"
	for s in realtime functions; do
		"$CLI" service enable "$r" "$s" >/dev/null || die "service enable $r $s refused (mem_alloc_mb?)"
	done
	"$CLI" functions deploy "$r" hi --bundle "$DIR/src/bundle.eszip" --no-verify-jwt >/dev/null || die "deploy to $r failed"
	anon=$("$CLI" project keys "$r" | field anon_key)
	socket "$r" "$anon"
	st=$(call "$r")
	log "project $i $r: call $st"
done
log "warming ${WARM}s"
sleep "$WARM"
for r in $refs; do
	grep -q '"status":"ok"' "$DIR/sock-$r" || log "socket of $r: no join reply"
done

# kind NAME: the row a container is counted in.
kind() {
	case $1 in
	pg-*) echo clusters ;;
	postgrest-*) echo postgrest ;;
	fn-*) echo runtimes ;;
	*) echo "$1" ;;
	esac
}
# sample: one line per container: kind limit_mib ws_mib anon_mib.
sample() {
	docker ps --format '{{.Names}}' | while read -r c; do
		pid=$(docker inspect -f '{{.State.Pid}}' -- "$c" 2>/dev/null) || continue
		cg=/sys/fs/cgroup$(sed -n 's/^0:://p' "/proc/$pid/cgroup" 2>/dev/null) || continue
		[ -r "$cg/memory.current" ] || continue
		awk -v k="$(kind "$c")" -v cur="$(cat "$cg/memory.current")" -v max="$(cat "$cg/memory.max")" '
			$1 == "inactive_file" { inact = $2 } $1 == "anon" { anon = $2 }
			END { printf "%s %d %d %d\n", k, (max == "max" ? 0 : max / 1048576), (cur - inact) / 1048576, anon / 1048576 }' \
			"$cg/memory.stat"
	done
}

: >"$DIR/max"
t=0
while [ "$t" -lt "$HOLD" ]; do
	if [ $((t % 60)) -eq 0 ]; then
		for r in $refs; do call "$r" >/dev/null & done
	fi
	sample | awk '{ l[$1] += $2; w[$1] += $3; a[$1] += $4 } END { for (k in l) { print k, l[k], w[k], a[k]; L += l[k]; W += w[k]; A += a[k] } print "all", L, W, A }' >>"$DIR/max"
	sleep 5
	t=$((t + 5))
done
wait_calls=$(call "$(echo $refs | cut -d' ' -f1)")
log "a call at the end: $wait_calls"

printf '%-14s %10s %12s %10s\n' kind limit_sum max_ws_sum max_anon
awk '{ l[$1] = $2; if ($3 > w[$1]) w[$1] = $3; if ($4 > a[$1]) a[$1] = $4 }
	END { for (k in l) printf "%-14s %10d %12d %10d\n", k, l[k], w[k], a[k] }' "$DIR/max" | sort
open=0
for p in $pids; do kill -0 "$p" 2>/dev/null && open=$((open + 1)); done
printf 'MiB; %d projects, %d sockets open at the end; MemAvailable %d before, %d now; sampled every 5 s over %d s\n' \
	"$N" "$open" "$avail0" "$(avail)" "$HOLD"
