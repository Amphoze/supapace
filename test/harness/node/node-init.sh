#!/bin/sh
# Boot sequence of the test node (PID 1), in the order a real node boots:
#   0  fresh /run (tmpfs, as on a real boot); boot counter
#   1  loop-backed XFS with user and project quotas at /var/lib/supapace/projects,
#      and the repository filesystem (user quota, nosuid, nodev, noexec) at
#      /var/lib/supapace/repo
#   2  supapaced init, first boot only, with SP_REKEY_SETTLE_S (make node-up SETTLE)
#      as the node file's rekey_settle_s unless it is 0; the object-store stand-in
#      declared  (full)
#   3  supapaced nft load before dockerd; table record  (full)
#   4  dockerd; docker load the cached images it lacks; /run/sp-node-ready
#   5  supervisor loop: supapaced serve, again after 1 s, never while
#      /run/sp-hold exists (full)
# SP_NODE_MODE=bare, or full without bin/supapaced, runs steps 0, 1 and 4 only.
# SP_RELEASE=1 (make node-up RELEASE=DIR): the node is given an unpacked release at
# /release and nothing else (no build directory, no image cache). Before any step
# the release is checked as scripts/install-node.sh checks it (its daemon's own
# line, then `supapaced images verify`); its binaries are installed; in step 4
# its images are loaded (`supapaced images load`) and the pinned ones pulled
# (its scripts/cache-images.sh --pull-only) instead of loading the cache's.
#
# node-init.sh declare-offsite (docker exec, after the harness has copied the
# stand-in's files in) runs only the declaration of step 2.
set -eu

BIN=/opt/supapace/bin
# The host's build directory, mounted read-only. Nothing runs from it: the
# binaries are installed into $BIN, root-owned (the daemon's job launcher
# mounts its own executable into job containers only when it is root's).
BUILD=/opt/supapace/build
# A release (SP_RELEASE=1): its bin/ is the build directory.
REL=/release
if [ "${SP_RELEASE:-}" = 1 ]; then
	BUILD=$REL/bin
fi
STATE=/var/lib/sp
PROJECTS=/var/lib/supapace/projects
REPO=/var/lib/supapace/repo
S3=$STATE/s3
log() { echo "node-init: $*" >&2; }

# docker stop (and a TERM during boot): the supervisor loop, then the daemon
# (waited for), then the nested containers and dockerd, then the XFS mount.
loop_pid='' dockerd_pid=''
stop() {
	trap - TERM INT
	[ -z "$loop_pid" ] || kill -TERM "$loop_pid" 2>/dev/null || :
	# BusyBox matches -x against the full command line only with -f.
	pkill -TERM -x -f "$BIN/supapaced serve" || :
	while pgrep -x -f "$BIN/supapaced serve" >/dev/null; do sleep 0.2; done
	if [ -n "$dockerd_pid" ]; then
		docker ps -q 2>/dev/null | xargs -r docker stop -t 10 >/dev/null 2>&1 || :
		kill -TERM "$dockerd_pid" 2>/dev/null || :
	fi
	wait
	! mountpoint -q "$REPO" || umount "$REPO" || :
	! mountpoint -q "$PROJECTS" || umount "$PROJECTS" || :
	exit 0
}

# The object-store stand-in beside the node (make node-up) is declared when its
# files are here and the node has no declaration yet, through the daemon's
# own command. A daemon binary without `offsite` answers it with 2 (an unknown
# subcommand): such a node runs without a declaration.
declare_offsite() {
	[ -e "$S3/endpoint" ] || return 0
	s=0
	out=$("$BIN/supapaced" offsite show 2>&1) || s=$?
	case $s in
	0) ;;
	2)
		log "supapaced has no offsite subcommand: the object-store stand-in is not declared"
		return 0
		;;
	*)
		log "supapaced offsite show failed: $out"
		return 1
		;;
	esac
	printf '%s\n' "$out" | grep -q '"state": "undeclared"' || return 0
	"$BIN/supapaced" offsite set --endpoint "$(cat "$S3/endpoint")" --region us-east-1 --ca-file "$S3/ca.pem" \
		--projects-bucket sp-projects --cp-bucket sp-cp \
		--projects-write-keys "$S3/projects-write.keys" --projects-read-keys "$S3/projects-read.keys" \
		--cp-write-keys "$S3/cp-write.keys" --cp-read-keys "$S3/cp-read.keys" >&2
}

# install_bins copies every regular file of $BUILD into $BIN, root 0755, each by
# rename (a running binary is never written in place). `node-init.sh install-bins`
# (docker exec) does it again after a rebuild.
install_bins() {
	mkdir -p "$BIN" && chown 0:0 "$BIN" && chmod 0755 "$BIN" || return 1
	for f in "$BUILD"/*; do
		[ -f "$f" ] || continue
		n=${f##*/}
		# An unchanged binary keeps its file, so that a running program's executable
		# link (/proc/<pid>/exe) still names it.
		if cmp -s "$f" "$BIN/$n" && [ "$(stat -c '%u:%g %a' "$BIN/$n")" = "0:0 755" ]; then
			continue
		fi
		cp "$f" "$BIN/.$n.tmp" && chown 0:0 "$BIN/.$n.tmp" && chmod 0755 "$BIN/.$n.tmp" &&
			mv -f "$BIN/.$n.tmp" "$BIN/$n" || return 1
	done
}
if [ "${1:-}" = install-bins ]; then
	install_bins
	exit
fi
if [ "${SP_RELEASE:-}" = 1 ] && [ $# -eq 0 ]; then
	(cd "$REL" && grep -E '^[0-9a-f]{64}  bin/supapaced$' SHA256SUMS | sha256sum -c >/dev/null 2>&1) ||
		{ log "$REL/bin/supapaced does not match $REL/SHA256SUMS"; exit 1; }
	"$REL/bin/supapaced" images verify "$REL" || { log "the release at $REL is refused"; exit 1; }
fi
install_bins || { log "installing the binaries from $BUILD failed"; exit 1; }

mode=${SP_NODE_MODE:-full}
if [ "$mode" = full ] && [ ! -x "$BIN/supapaced" ]; then
	[ $# -gt 0 ] || log "$BIN/supapaced absent, booting bare"
	mode=bare
fi
# A dashboard node (make node-up DASH=1): init is given the studio domain, and the
# archives of /images/dash are loaded too, when the daemon binary knows the flag.
studio=''
if [ "$mode" = full ] && [ -n "${SP_STUDIO_DOMAIN:-}" ]; then
	if "$BIN/supapaced" init -h 2>&1 | grep -q -- '-studio-domain'; then
		studio=$SP_STUDIO_DOMAIN
	else
		[ $# -gt 0 ] || log "supapaced has no --studio-domain: the node starts without a dashboard"
	fi
fi
# A pooler node (make node-up POOLER=1, which passes POOLER and SP_POOLER_LABEL):
# the archives of the pool directory are loaded, and init is given the label when
# the daemon binary knows the flag.
pooler='' label=''
if [ "${POOLER:-}" = 1 ]; then
	pooler=1
	if [ "$mode" = full ] && [ -n "${SP_POOLER_LABEL:-}" ]; then
		if "$BIN/supapaced" init -h 2>&1 | grep -q -- '-pooler-label'; then
			label=$SP_POOLER_LABEL
		else
			[ $# -gt 0 ] || log "supapaced has no --pooler-label: the node starts without a pooler label"
		fi
	fi
fi
if [ "${1:-}" = declare-offsite ]; then
	[ "$mode" != full ] || declare_offsite
	exit
fi
trap stop TERM INT

# 0. Nothing in /run survives a boot: not /run/supapace (boot record, test hooks),
# not the pid files and sockets of a dockerd that was killed.
mountpoint -q /run || mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /run
mkdir -p /run/lock /run/supapace "$STATE/boot"
chmod 0700 /run/supapace
rm -f "$STATE/boot/pre-dockerd.txt"
count=$(cat "$STATE/boot/count" 2>/dev/null || echo 0)
echo $((count + 1)) >"$STATE/boot/count.tmp"
mv "$STATE/boot/count.tmp" "$STATE/boot/count"
log "boot $((count + 1)), mode $mode"
# A node without the flow-limit table (make node-up LIMITS=0): init is told so.
nolimits=''
if [ "${SP_LIMITS:-}" = 0 ]; then
	nolimits=1
fi
# The host's list of the kernel modules a node needs, as the install script
# writes it; nothing here loads one (a test node has the host's kernel).
if [ ! -e /etc/modules-load.d/supapace.conf ]; then
	mkdir -p /etc/modules-load.d
	if [ -n "$nolimits" ]; then
		printf 'nf_conntrack_bridge\n' >/etc/modules-load.d/supapace.conf
	else
		printf 'nf_conntrack_bridge\nnft_connlimit\nnft_reject_inet\n' >/etc/modules-load.d/supapace.conf
	fi
fi

# 1. The container's /dev is a snapshot taken at start: create the node of every
# loop device the kernel has, and of the next free one, before mount picks one.
# Another user of the workstation's loop devices can win that race; retry.
mknod_loops() {
	for d in /sys/block/loop*; do
		[ -e "$d/dev" ] || continue
		n=/dev/${d##*/}
		[ -b "$n" ] || mknod "$n" b "$(cut -d: -f1 "$d/dev")" "$(cut -d: -f2 "$d/dev")"
	done
}
# mount_xfs IMAGE SIZE DIR OPTIONS: a sparse XFS image, made once, mounted at
# DIR. A mount -o loop device is autoclear: released with this mount namespace.
mount_xfs() {
	mkdir -p "$3"
	if [ ! -e "$1" ]; then
		truncate -s "$2" "$1.tmp"
		mkfs.xfs -q "$1.tmp"
		mv "$1.tmp" "$1"
	fi
	try=1
	until mountpoint -q "$3"; do
		mknod_loops
		losetup -f >/dev/null
		mknod_loops
		mount -o "loop,$4" "$1" "$3" && break
		[ "$try" -lt 3 ] || { log "cannot mount $1"; exit 1; }
		try=$((try + 1))
		sleep 1
	done
}
mkdir -p /var/lib/supapace
chmod 0700 /var/lib/supapace
mount_xfs "$STATE/projects.img" 6G "$PROJECTS" usrquota,prjquota
mount_xfs "$STATE/repo.img" 8G "$REPO" usrquota,nosuid,nodev,noexec

# 2, 3. Node configuration, then our tables before Docker's. init shows the
# key escrow (the key-encryption key) on its output: that goes to a file only
# root reads, never to the node's log.
if [ "$mode" = full ]; then
	if [ ! -e /etc/supapace/node.json ]; then
		(umask 077 && "$BIN/supapaced" init --dev --no-systemd --ack-escrow --domain sp.test \
			${studio:+--studio-domain "$studio"} ${label:+--pooler-label "$label"} ${nolimits:+--flow-limits off} >"$STATE/init.out" 2>&1) ||
			{ log "supapaced init failed; its output is in $STATE/init.out"; exit 1; }
		# The node file is init's indented JSON: the key goes in before its last line.
		settle=${SP_REKEY_SETTLE_S:-0}
		if [ "$settle" != 0 ]; then
			case $settle in *[!0-9]*) log "SP_REKEY_SETTLE_S=$settle is not a number of seconds"; exit 1 ;; esac
			[ "$(tail -n 1 /etc/supapace/node.json)" = "}" ] || { log "the node file does not end with }: rekey_settle_s not set"; exit 1; }
			(umask 077 && { sed '$d' /etc/supapace/node.json; printf '  ,"rekey_settle_s": %s\n}\n' "$settle"; } >/etc/supapace/node.json.tmp) &&
				mv /etc/supapace/node.json.tmp /etc/supapace/node.json
		fi
	fi
	declare_offsite || { log "declaring the object-store stand-in failed"; exit 1; }
	"$BIN/supapaced" nft load
	nft list tables >"$STATE/boot/pre-dockerd.txt"
fi

# 4. Docker, through the image's dind wrapper (cgroup v2 nesting), Unix socket only.
dind dockerd --host=unix:///var/run/docker.sock >/var/log/dockerd.log 2>&1 &
dockerd_pid=$!
i=0
until docker info >/dev/null 2>&1; do
	kill -0 "$dockerd_pid" 2>/dev/null || { log "dockerd exited"; tail -n 20 /var/log/dockerd.log >&2; exit 1; }
	i=$((i + 1))
	[ "$i" -le 120 ] || { log "dockerd did not come up"; exit 1; }
	sleep 1
done

# A pooler node needs the pooler's archive (the lab's own does not count), and the
# wire proxy's, which make images POOLER=1 saves beside the dashboard's (with a studio
# domain it is among those already; a loaded image is not loaded again).
if [ -n "$pooler" ]; then
	ls /images/pool/*.tar 2>/dev/null | grep -qv '^/images/pool/lab-' || { log "a node started with POOLER=1 has no pooler image archive: run make images POOLER=1"; exit 1; }
fi
# A node started with SVC=1 needs the four services' archives (make images SVC=1:
# Realtime, Storage, the function runtime and the Auth server),
# and keeps the marker $STATE/svc, by which make reach tells the suite so.
svc=''
if [ "${SVC:-}" = 1 ]; then
	svc=1
	[ "$(ls /images/svc/*.tar 2>/dev/null | wc -l)" -ge 4 ] || { log "a node started with SVC=1 lacks the services' image archives: run make images SVC=1"; exit 1; }
	: >"$STATE/svc"
else
	rm -f "$STATE/svc"
fi
# Each archive's index.json names its image (scripts/cache-images.sh); load what
# this daemon lacks, then require every name to resolve. docker load can exit 0
# after an unpack error, leaving a name that inspects but cannot run and that
# every later boot would skip: an error in its output fails the boot too, after
# removing that name.
if [ "${SP_RELEASE:-}" = 1 ]; then
	"$BIN/supapaced" images load "$REL" || { log "loading the release's images failed"; exit 1; }
	SP_DASH=${studio:+1} SP_POOLER=$pooler bash "$REL/scripts/cache-images.sh" --pull-only ||
		{ log "pulling the pinned images failed"; exit 1; }
fi
loaded=0 refs=
# A release node has no image cache: the loop finds nothing there.
for tar in /images/*.tar ${studio:+/images/dash/*.tar} ${pooler:+/images/pool/*.tar /images/dash/supapace-pgcap.tar} ${svc:+/images/svc/*.tar}; do
	[ -e "$tar" ] || continue
	# A Studio variant (supapace-studio-NAME.tar) is loaded only by the test that wants it.
	case $tar in /images/dash/supapace-studio-*.tar) continue ;; esac
	# The pooler lab's own archive (pool-lab.sh) is for its runs alone.
	case $tar in /images/pool/lab-*) continue ;; esac
	ref=$(tar -xOf "$tar" index.json | sed -n 's/.*"io.containerd.image.name":"\([^"]*\)".*/\1/p')
	[ -n "$ref" ] || { log "$tar names no image; run make images"; exit 1; }
	refs="$refs $ref"
	docker image inspect "$ref" >/dev/null 2>&1 && continue
	log "loading $tar"
	s=0
	out=$(docker load -q -i "$tar" 2>&1) || s=$?
	printf '%s\n' "$out" >&2
	case "$s $out" in
	0\ *[Ee]rror*) s=1 ;;
	esac
	if [ "$s" != 0 ]; then
		log "docker load of $tar failed; removing $ref"
		docker image rm -f "$ref" >/dev/null 2>&1 || :
		exit 1
	fi
	loaded=1
done
[ -n "$refs" ] || [ "${SP_RELEASE:-}" = 1 ] || log "warning: /images holds no image archive; run make images"
for ref in $refs; do
	docker image inspect "$ref" >/dev/null 2>&1 || {
		log "$ref is not addressable after docker load; image store: $(docker info -f '{{.Driver}} {{.DriverStatus}}')"
		log "the classic (non-containerd) store loads these archives untagged"
		exit 1
	}
done
# Unpacking charged its page cache to this container: reclaim this cgroup's file
# pages only (the write reports EAGAIN when it falls short; that is fine).
if [ "$loaded" = 1 ]; then
	echo "$(awk '/^file /{print $2}' /sys/fs/cgroup/memory.stat) swappiness=0" >/sys/fs/cgroup/memory.reclaim 2>/dev/null || :
fi

# 5. The supervisor a real node gets from Restart=always. The daemon's output
# also goes to $LOG (emptied at node start); before each daemon start the loop
# cuts the file to its last 4 MiB once it exceeds 8 MiB, so the file is bounded
# by 8 MiB plus what one daemon run writes. docker logs still shows it.
LOG=/var/log/supapaced.log
if [ "$mode" = full ]; then
	: >"$LOG"
	(while :; do
		if [ "$(wc -c <"$LOG")" -gt 8388608 ]; then
			tail -c 4194304 "$LOG" >"$LOG.tmp" && cat "$LOG.tmp" >"$LOG"
			rm -f "$LOG.tmp"
		fi
		# A harness test holds the daemon (a wiped-node drill); the daemon itself
		# never reads this file.
		if [ -e /run/sp-hold ]; then
			echo "node-init: /run/sp-hold exists; supapaced held" | tee -a "$LOG" >&2 || :
			while [ -e /run/sp-hold ]; do sleep 1; done
		fi
		# The shell reports a daemon killed by a signal on the waited command's
		# stderr: that is /dev/null here, and the loop says what ended instead.
		# The daemon runs under the shipped unit's UMask=0077, not the container's
		# default (0022): a mode left to the umask shows here as on a real node.
		{ sh -c 'umask 077 && exec "$0" serve 2>&1' "$BIN/supapaced" 2>/dev/null && s=0 || s=$?
			[ "$s" -gt 128 ] && s="signal $((s - 128))" || s="status $s"
			echo "node-init: supapaced serve ended ($s); starting it again in 1 s"; } | tee -a "$LOG" >&2 || :
		sleep 1
	done) &
	loop_pid=$!
fi
# Names for the outside client in every Auth server of this (development)
# node: the file auth-hosts beside the node file, which the daemon reads when it
# creates a server. A test's mail server and identity provider stand at the
# client's address under these names, which the node CA can certify. The lab is
# made once this script is ready (make node-up POOLER=1), so a first boot waits
# for the address, two minutes at most; a node without the lab gets no file.
auth_hosts() {
	[ -s "$STATE/outside" ] || return 1
	o=$(cat "$STATE/outside")
	case $o in '' | *[!0-9.]*) return 1 ;; esac
	printf 'mail.sp.test %s\nidp.sp.test %s\n' "$o" "$o" >/etc/supapace/auth-hosts.tmp &&
		mv /etc/supapace/auth-hosts.tmp /etc/supapace/auth-hosts
}
if [ "$mode" = full ]; then
	auth_hosts || (for _ in $(seq 120); do
		sleep 1
		! auth_hosts || break
	done) &
fi
# The harness (make node-up) waits for this, so no caller races the image load.
touch /run/sp-node-ready
log ready
wait "$dockerd_pid"
