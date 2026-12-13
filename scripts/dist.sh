#!/usr/bin/env bash
# dist.sh (make dist) — packs a release for a host that builds nothing:
# $DIST/supapace-<version>-linux-<arch>[-dash|-pooler].tar from what `make build` and
# `make images` left (with SP_DASH=1 also `make studio`); it builds nothing itself.
# The gateway, worker and wire-proxy archives must be of this version: make images
# stamps the cache with it last (IMAGE_CACHE/supapace-images.version). The Studio
# archive (make studio) carries no stamp.
#
#   SHA256SUMS                       sha256sum's lines over every other file
#   LICENSE  docs/node-install.md  docs/operations.md
#   internal/gateway/fonts/OFL-inter.txt  OFL-manrope.txt  OFL-source-code-pro.txt
#                                    the licences of the fonts the gateway serves
#   bin/supapaced  bin/supapace  bin/supapace-arch
#   images/supapace-gateway.tar  images/supapace-worker.tar
#   images/supapace-pgcap.tar        with SP_DASH=1 or SP_POOLER=1
#   images/supapace-studio.tar       with SP_DASH=1
#   internal/nodecfg/images.lock  scripts/cache-images.sh  scripts/install-node.sh
#
# The image archives are the cache's (scripts/cache-images.sh --save): each names its
# image as the daemon runs it. The pinned upstream images are not carried: the host
# pulls them by digest (scripts/cache-images.sh --pull-only; the services' with
# SP_SVC=1). The version is
# `git describe --tags --always --dirty`; a dirty tree is refused unless
# ALLOW_DIRTY=1. Members are in name order, owned 0/0, with the last commit's time.
#
# Environment: IMAGE_CACHE (required), BIN (default bin), DIST (default dist), GO.
set -euo pipefail
umask 022
cache=${IMAGE_CACHE:?IMAGE_CACHE is required}
bin=${BIN:-bin}
dist=${DIST:-dist}

version=$(git describe --tags --always --dirty)
if [[ $version == *-dirty && ${ALLOW_DIRTY:-} != 1 ]]; then
	echo "dist: the tree has uncommitted changes ($version); commit them, or pass ALLOW_DIRTY=1" >&2
	exit 1
fi
arch=$(${GO:-go} env GOARCH)

# published name → source, in the order they are checked.
files=(bin/supapaced "$bin/supapaced" bin/supapace "$bin/supapace" bin/supapace-arch "$bin/supapace-arch"
	images/supapace-gateway.tar "$cache/supapace-gateway.tar" images/supapace-worker.tar "$cache/supapace-worker.tar")
hint='make build images'
if [[ ${SP_DASH:-} == 1 || ${SP_POOLER:-} == 1 ]]; then
	files+=(images/supapace-pgcap.tar "$cache/dash/supapace-pgcap.tar")
fi
if [[ ${SP_DASH:-} == 1 ]]; then
	files+=(images/supapace-studio.tar "$cache/dash/supapace-studio.tar")
	hint='make build images DASH=1, after make studio'
elif [[ ${SP_POOLER:-} == 1 ]]; then
	hint='make build images POOLER=1'
fi
files+=(LICENSE LICENSE docs/node-install.md docs/node-install.md docs/operations.md docs/operations.md
	internal/gateway/fonts/OFL-inter.txt internal/gateway/fonts/OFL-inter.txt
	internal/gateway/fonts/OFL-manrope.txt internal/gateway/fonts/OFL-manrope.txt
	internal/gateway/fonts/OFL-source-code-pro.txt internal/gateway/fonts/OFL-source-code-pro.txt
	internal/nodecfg/images.lock internal/nodecfg/images.lock
	scripts/cache-images.sh scripts/cache-images.sh scripts/install-node.sh scripts/install-node.sh)
missing=()
for ((i = 1; i < ${#files[@]}; i += 2)); do
	[[ -f ${files[i]} ]] || missing+=("${files[i]}")
done
if ((${#missing[@]})); then
	echo "dist: missing ${missing[*]} (run $hint)" >&2
	exit 1
fi

# The archives of make images are those of this version (its stamp, written last by make
# images): the cache is shared by every checkout of this machine.
# "<version>", or "<version> pgcap" when that run also built the wire proxy.
stamp=$(cat "$cache/supapace-images.version" 2>/dev/null || true)
if [[ $stamp != "$version pgcap" && ($stamp != "$version" || ${SP_DASH:-}${SP_POOLER:-} != '') ]]; then
	echo "dist: the image archives in $cache are not of $version (run $hint)" >&2
	exit 1
fi

variant=''
[[ ${SP_POOLER:-} == 1 ]] && variant=-pooler
[[ ${SP_DASH:-} == 1 ]] && variant=-dash
out=$dist/supapace-$version-linux-$arch$variant.tar
stage=$(mktemp -d)
trap 'rm -rf "$stage" "$out.tmp"' EXIT
for ((i = 0; i < ${#files[@]}; i += 2)); do
	mode=0644
	[[ ${files[i]} == bin/* || ${files[i]} == scripts/* ]] && mode=0755
	install -D -m "$mode" "${files[i + 1]}" "$stage/${files[i]}"
done
sums=$(cd "$stage" && find . -type f -printf '%P\n' | LC_ALL=C sort | xargs -d '\n' sha256sum)
printf '%s\n' "$sums" >"$stage/SHA256SUMS"

mkdir -p "$dist"
tar --sort=name --format=gnu --owner=0 --group=0 --numeric-owner --mtime="@$(git log -1 --format=%ct)" \
	-cf "$out.tmp" -C "$stage" LICENSE SHA256SUMS bin docs images internal scripts
mv "$out.tmp" "$out"
echo "dist: $out ($(du -h "$out" | cut -f1))"
