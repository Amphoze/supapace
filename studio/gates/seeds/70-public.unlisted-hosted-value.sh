#!/usr/bin/env bash
# Seed of 70-public: a hosted value the build finds in the bundles without its row (the build
# record names one in a server chunk; public.tsv has no @upstream row for it).
set -e
grep -q '^ "frozen": ' "$1/build-record.json"
! grep -q '^@upstream:apps/studio/.env:NEXT_PUBLIC_SUPABASE_URL	' "$1/public.tsv"
sed -i 's|^ "frozen": .*$| "frozen": {"NEXT_PUBLIC_SUPABASE_URL": ["server/seeded.mjs"]},|' "$1/build-record.json"
