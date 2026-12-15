#!/usr/bin/env bash
# 65-devtools DIR — fails when the built output (DIR/output: the client and the server bundles)
# holds TanStack Query's devtools panel. That panel lists every query's data and every
# mutation's variables, a password being set among them; upstream mounts it from the root route
# and relies on the devtools build plugin to strip it from a production build.
# It searches every file of the output for the class names the panel gives its own root and its
# query list, `tsqd-main-panel` and `tsqd-queries-container`. They are string literals of
# @tanstack/query-devtools' panel module, the one module through which the panel renders
# (ReactQueryDevtools, ReactQueryDevtoolsPanel and the TanStack devtools shell all load it); a
# bundler renames identifiers, never the text of a string. The class of the button that opens
# the panel (`tsqd-open-btn`), which upstream's own toolbar names in a rule that hides it, is
# not searched for.
# Input, which may not be empty: DIR/output.
set -euo pipefail
d=$(cd "$1" && pwd)
[ -n "$(ls -A "$d/output" 2>/dev/null)" ] || { echo "65-devtools: output is empty or missing" >&2; exit 1; }
found=$(grep -rlE -e 'tsqd-main-panel' -e 'tsqd-queries-container' "$d/output" | sed "s|^$d/||" || true)
[ -z "$found" ] || {
  echo "65-devtools: the build ships TanStack Query's devtools panel, in:" >&2
  printf '  %s\n' $found >&2
  exit 1
}
