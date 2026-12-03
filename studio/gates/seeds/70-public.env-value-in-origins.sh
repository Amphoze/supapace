#!/usr/bin/env bash
# Seed of 70-public: an origins.txt row that stands for a value of upstream's .env by its
# digest instead of naming it, the origin in a server bundle too (so only that check can fail;
# the value is read from the pinned tree here, never written in this file).
set -e
v=$(git -C "$1/repo" show "$(cat "$1/base-commit")^:apps/studio/.env" | sed -n 's/^NEXT_PUBLIC_SUPABASE_URL=//p' | tr -d '"' | tr 'A-Z' 'a-z')
[ -n "$v" ]
printf '%s\n' "$v" >"$1/output/server/seeded.mjs"
printf '%s\tserver\ttext\n' "$(printf '%s\n' "$v" | perl -MDigest::SHA=sha256_hex -nle 'print substr(sha256_hex($_), 0, 16)')" >>"$1/origins.txt"
