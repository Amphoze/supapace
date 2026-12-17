#!/bin/sh
# Installs a supapace node on a systemd host with Docker (a CI VM or a real
# server), as root:
#
#   scripts/install-node.sh --domain D (--dev | --tls-cert F --tls-key F) [--ack-escrow]
#       [--studio-domain S [--studio-tls-cert F --studio-tls-key F]]
#       [--pooler-label L [--pooler-tls-cert F --pooler-tls-key F]] [--public-addr A]...
#       [--flow-limits on|off]
#
# The studio pair is required with --studio-domain, and the pooler pair (naming
# *.<L>.<D> alone) with --pooler-label, unless --dev is given or a pair is
# already stored. --public-addr, once for each, names every address under
# which the outside sees the node: what its names resolve to, and every source
# address the provider gives its outbound traffic.
#
# The arguments are passed to `supapaced init` (--no-systemd is refused: this
# script exists to wire systemd). Binaries come from BIN_DIR (default bin/, as
# built by `make build`); run from an unpacked release (make dist), it takes
# the release's binaries and images instead (docs/node-install.md). Before
# running it, mount the projects filesystem:
# XFS at /var/lib/supapace/projects with usrquota,prjquota; and the repository
# filesystem: XFS at /var/lib/supapace/repo with usrquota,nosuid,nodev,noexec
# (a file system of its own, so a full repository never fills the projects').
# Do not run it on a
# host before the daemon binary provides `serve`: Docker's drop-in pulls in
# the daemon unit, which would otherwise restart every second.
#
# Steps: check the tools and the two filesystems; block br_netfilter, list the
# kernel modules a node needs for the host's boot (loaded by nothing here: the
# command is printed for a host that is not rebooted), mask apport where
# installed, set kernel.core_pattern, fs.protected_hardlinks, fs.file-max and, on a host
# where it is 0, kernel.yama.ptrace_scope (every host setting `supapace node
# check` reads, but for the pooler's /proc mount option); install the binaries
# (supapaced, supapace-arch, supapace when built); supapaced init; enable the
# units; restart Docker (so its drop-in and daemon.json apply before the first
# network exists, with our tables loaded before it); verify the tables. Safe
# to rerun: every step leaves an installed node as it is.
#
# SP_SVC=1 (a release only): also pull the pinned images of the four services
# (Realtime, Storage, Edge Functions, Auth) that `supapace service enable` runs; a
# node without it pulls none of them.
#
# ROOT (default empty) prefixes the paths this script itself reads and writes;
# it exists for the script's tests. It does not redirect `supapaced init`,
# which always writes the real /etc: the tests use a stand-in supapaced, and
# stand-ins for systemctl, sysctl, dockerd and nft on PATH.
set -eu
umask 022

ROOT=${ROOT:-}
BIN_DIR=${BIN_DIR:-bin}
# Run from an unpacked release (make dist: SHA256SUMS at the top of the tree
# that holds this script), the binaries are the release's own, the tree is
# checked against SHA256SUMS before anything is changed, and after the host's
# checks the release's image archives are loaded and the pinned images pulled.
case $0 in
*/*) here=${0%/*} ;;
*) here=. ;;
esac
REL=$(cd "$here/.." && pwd)
release=''
if [ -f "$REL/SHA256SUMS" ]; then
	release=1
	BIN_DIR=$REL/bin
fi
PROJECTS=/var/lib/supapace/projects
REPO=/var/lib/supapace/repo

log() { echo "install-node: $*" >&2; }
die() {
	log "$*"
	exit 1
}

# write DEST MODE TEXT: replace DEST with one line of TEXT unless it is a
# regular file (not a link) holding exactly that. The new file is written,
# synced and renamed into place in DEST's directory, so an existing link at
# DEST is replaced, never written through.
write() {
	if [ -f "$1" ] && [ ! -L "$1" ] && [ "$(cat "$1")" = "$3" ]; then
		chmod "$2" "$1"
		return 0
	fi
	mkdir -p "${1%/*}"
	printf '%s\n' "$3" >"$1.tmp.$$"
	chmod "$2" "$1.tmp.$$"
	sync "$1.tmp.$$" 2>/dev/null || sync
	mv -f "$1.tmp.$$" "$1"
	log "wrote $1"
}

# install_bin NAME: copy BIN_DIR/NAME to /usr/local/bin atomically (a running
# process keeps its old file).
install_bin() {
	dest=$ROOT/usr/local/bin/$1
	mkdir -p "${dest%/*}"
	cp "$BIN_DIR/$1" "$dest.tmp.$$"
	chmod 0755 "$dest.tmp.$$"
	mv -f "$dest.tmp.$$" "$dest"
	log "installed $dest"
}

for a in "$@"; do
	case $a in
	-no-systemd | --no-systemd | -no-systemd=* | --no-systemd=*)
		die "$a is refused: this script installs and enables the systemd units"
		;;
	esac
done
# The flow limits: as --flow-limits says when it is among the arguments, else
# as the node file has them; a node not yet initialised has them on. A node
# without them needs one module, not three.
limits=on
if [ -f "$ROOT/etc/supapace/node.json" ] &&
	awk '/"no_flow_limits":[ \t]*true/ { f = 1 } END { exit !f }' "$ROOT/etc/supapace/node.json"; then
	limits=off
fi
prev=''
for a in "$@"; do
	case $a in
	-flow-limits=on | --flow-limits=on | -flow-limits=off | --flow-limits=off) limits=${a##*=} ;;
	on | off) case $prev in -flow-limits | --flow-limits) limits=$a ;; esac ;;
	esac
	prev=$a
done
modules='nf_conntrack_bridge nft_connlimit nft_reject_inet'
[ "$limits" = on ] || modules=nf_conntrack_bridge
[ -n "$ROOT" ] || [ "$(id -u)" = 0 ] || die "must run as root"
[ -x "$BIN_DIR/supapaced" ] || die "$BIN_DIR/supapaced not found; run make build"
[ -x "$BIN_DIR/supapace-arch" ] || die "$BIN_DIR/supapace-arch not found; run make build"
if [ -n "$release" ]; then
	# The release's own daemon checks the tree, once its own line matched.
	(cd "$REL" && grep -E '^[0-9a-f]{64}  bin/supapaced$' SHA256SUMS | sha256sum -c >/dev/null 2>&1) ||
		die "$REL/bin/supapaced does not match $REL/SHA256SUMS; unpack the release again into an empty directory"
	"$BIN_DIR/supapaced" images verify "$REL" >&2 ||
		die "the release at $REL is refused; unpack it again into an empty directory"
fi
command -v systemctl >/dev/null || die "systemd is required"
command -v dockerd >/dev/null || die "Docker is not installed"
# Docker's drop-in requires the tables unit, which runs nft: without it Docker
# would not start again.
command -v nft >/dev/null || die "nftables (nft) is required"
# The gateway publishes host ports 443 and 80: refuse before anything is changed
# when another process listens on either. A rerun on an installed node (its
# sp-gateway container exists, and holds them) is not refused. ss reads every
# listening address; without it a bash connect to 127.0.0.1 is the probe, which
# misses listeners bound to other addresses only; without both, nothing is checked.
listener() {
	if command -v ss >/dev/null; then
		ss -Hltnp "sport = :$1" | awk 'NR == 1 { n = "another process"; if (match($0, /users:\(\("[^"]*"/)) n = substr($0, RSTART + 9, RLENGTH - 10); print n; f = 1 } END { exit !f }'
	elif command -v bash >/dev/null && bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$0"' "$1" 2>/dev/null; then
		echo "another process"
	else
		return 1
	fi
}
if ! { command -v docker >/dev/null && docker container inspect sp-gateway >/dev/null 2>&1; }; then
	for port in 443 80; do
		if who=$(listener "$port"); then
			die "TCP port $port is already in use by $who; the gateway needs 443 and 80 on this host. Stop or disable it (ss -ltnp 'sport = :$port' shows it); a host that must keep another web server on them cannot run a node"
		fi
	done
fi
# node check requires kernel.yama.ptrace_scope of at least 1: set to 1 below
# where it is 0 (and kept on a rerun while it is 1), left alone where the host
# has it higher: a rerun never lowers a value raised since.
ptrace=$(cat "$ROOT/proc/sys/kernel/yama/ptrace_scope" 2>/dev/null) ||
	die "kernel.yama.ptrace_scope is not available (a kernel without the Yama LSM); supapace node check requires it at least 1"
ptrace_line=''
if [ "$ptrace" = 0 ] ||
	{ [ "$ptrace" = 1 ] && grep -qs '^kernel\.yama\.ptrace_scope = 1$' "$ROOT/etc/sysctl.d/90-supapace.conf"; }; then
	ptrace_line='
kernel.yama.ptrace_scope = 1'
fi

# xfs_opts PATH: the mount options of PATH when the mount on top (the last
# entry for the path, the one that is used) is XFS; empty otherwise.
xfs_opts() {
	awk -v m="$1" '$2 == m { t = $3; o = $4 } END { if (t == "xfs") print o }' "$ROOT/proc/mounts"
}

# The disk limit of a project is its XFS user quota, so enforcement must be on;
# project quota is used for accounting.
opts=$(xfs_opts "$PROJECTS")
[ -n "$opts" ] || die "$PROJECTS is not an XFS mount (or another mount covers it); mount it with usrquota,prjquota first"
case ",$opts," in
*,usrquota,* | *,uquota,*) ;;
*) die "user quota enforcement is off on $PROJECTS (mount options: $opts)" ;;
esac
case ",$opts," in
*,prjquota,* | *,pquota,* | *,pqnoenforce,*) ;;
*) die "project quota accounting is off on $PROJECTS (mount options: $opts)" ;;
esac
# The repositories: each project's limit is its user quota there too; nothing
# on it is ever run, set-uid or a device.
opts=$(xfs_opts "$REPO")
[ -n "$opts" ] || die "$REPO is not an XFS mount (or another mount covers it); mount it with usrquota,nosuid,nodev,noexec first"
case ",$opts," in
*,usrquota,* | *,uquota,*) ;;
*) die "user quota enforcement is off on $REPO (mount options: $opts)" ;;
esac
for o in nosuid nodev noexec; do
	case ",$opts," in
	*,$o,*) ;;
	*) die "$REPO is not mounted $o (mount options: $opts)" ;;
	esac
done
# A file system of its own: on the projects filesystem (a bind mount) one user
# quota per uid would be both limits.
mount_src() { awk -v m="$1" '$2 == m { s = $1 } END { print s }' "$ROOT/proc/mounts"; }
[ "$(mount_src "$REPO")" != "$(mount_src "$PROJECTS")" ] ||
	die "$REPO is on the projects filesystem; give the repositories a file system of their own"
# A release's images: its archives loaded and named as the daemon runs them;
# the pinned images of images.lock pulled by digest, the dashboard's and the
# pooler's only for a node that has them (by the arguments or the node file),
# the services' only with SP_SVC=1.
if [ -n "$release" ]; then
	dash='' pool=''
	for a in "$@"; do
		case $a in
		-studio-domain | --studio-domain | -studio-domain=* | --studio-domain=*) dash=1 ;;
		-pooler-label | --pooler-label | -pooler-label=* | --pooler-label=*) pool=1 ;;
		esac
	done
	if [ -f "$ROOT/etc/supapace/node.json" ]; then
		if awk '/"studio_domain":/ { f = 1 } END { exit !f }' "$ROOT/etc/supapace/node.json"; then dash=1; fi
		if awk '/"pooler_label":/ { f = 1 } END { exit !f }' "$ROOT/etc/supapace/node.json"; then pool=1; fi
	fi
	svc=''
	[ "${SP_SVC:-}" != 1 ] || svc=1
	"$BIN_DIR/supapaced" images load "$REL" >&2
	SP_DASH=$dash SP_POOLER=$pool SP_SVC=$svc bash "$REL/scripts/cache-images.sh" --pull-only >&2
fi

# root:root 0700: the script runs as root (only the tests' ROOT runs it as
# another user, which then owns the scratch tree).
chown "$(id -u):$(id -g)" "$ROOT/var/lib/supapace"
chmod 0700 "$ROOT/var/lib/supapace"

# br_netfilter would divert bridged frames into the routed chains; nothing on
# a node may load it. Core files stay inside the crashing container. Protected
# hard links: a process links only files it owns or can read and write. The
# open-file ceiling at its largest (what systemd itself sets): admission counts
# projects against half of it.
write "$ROOT/etc/modprobe.d/supapace.conf" 0644 "install br_netfilter /bin/false"
# The modules the containment tables need, loaded by the host's own boot before
# the tables' unit; this script loads none.
# shellcheck disable=SC2086 # the names, one a line
write "$ROOT/etc/modules-load.d/supapace.conf" 0644 "$(printf '%s\n' $modules)"
for m in $modules; do
	if [ ! -e "$ROOT/sys/module/$m" ]; then
		log "the kernel modules of /etc/modules-load.d/supapace.conf load at the next boot; to load them now, run: modprobe -a $modules"
		break
	fi
done
# Ubuntu's crash reporter, apport, pipes core dumps to itself by setting
# kernel.core_pattern at every boot, after the sysctl files: the node check's
# row core_pattern would then fail after each reboot. Stopped, disabled and
# masked where installed and not already masked and stopped. (systemd-coredump
# sets its pipe from a sysctl file, which the file below overrides at boot.)
for d in /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system /etc/init.d; do
	[ -e "$ROOT$d/apport.service" ] || [ -e "$ROOT$d/apport" ] || continue
	if [ "$(systemctl is-enabled apport.service 2>/dev/null)" != masked ] ||
		systemctl is-active --quiet apport.service; then
		systemctl disable --now apport.service
		systemctl mask apport.service
		log "apport (crash reporter) stopped, disabled and masked: the node needs core dumps kept in the crashing container, and apport resets kernel.core_pattern at boot (supapace node check, row core_pattern)"
	fi
	break
done
write "$ROOT/etc/sysctl.d/90-supapace.conf" 0644 "kernel.core_pattern = core
fs.protected_hardlinks = 1
fs.file-max = 9223372036854775807$ptrace_line"
sysctl -q -p "$ROOT/etc/sysctl.d/90-supapace.conf"
if [ -e "$ROOT/sys/module/br_netfilter" ]; then
	log "warning: br_netfilter is loaded; it is blocked from now on, reboot to unload it"
fi

install_bin supapaced
install_bin supapace-arch
if [ -x "$BIN_DIR/supapace" ]; then
	install_bin supapace
fi

"$ROOT/usr/local/bin/supapaced" init "$@"

systemctl daemon-reload
systemctl enable supapace-nft.service supapaced.service
systemctl restart docker.service
"$ROOT/usr/local/bin/supapaced" nft check
log "node installed"
