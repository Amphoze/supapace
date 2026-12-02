#!/usr/bin/env bash
# Seed of 60-env: a refused name the server bundle reads (its unset row made refused).
n=$(awk -F'\t' '$2 == "unset" { print $1; exit }' "$1/env.tsv")
[ -n "$n" ] || exit 1
sed -i "s/^$n\tunset\$/$n\trefused/" "$1/env.tsv"
grep -q "^$n	refused\$" "$1/env.tsv"
