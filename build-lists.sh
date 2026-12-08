#!/usr/bin/env bash
# Build Ips-lite.txt / Ips.txt / Ips-full.txt from one or more source lists.
#
#   ./build-lists.sh raw1.txt raw2.txt ...
#   ./build-lists.sh --check          # only verify the committed lists are consistent
#
# Sources: any text file with one IPv4 address/CIDR per line ('#' comments and
# blank lines allowed). Sources may also be URLs with https://.
#
# Every source line goes through the same filters Abuse.sh applies at runtime
# (valid IPv4, global ranges only), then the result is deduplicated and sorted.
#   Ips-full.txt : every valid global entry
#   Ips.txt      : the same list - the runtime filters non-global entries anyway
#   Ips-lite.txt : the first 256 entries of Ips.txt, for staged rollouts
set -Eeuo pipefail
export LC_ALL=C

cd "$(dirname "$0")"

# Reuse the exact validators from Abuse.sh instead of duplicating them.
export AS_ABUSE_LIB=1 AS_ABUSE_SKIP_ROOT_CHECK=1
# shellcheck source=Abuse.sh
source ./Abuse.sh

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

if [[ ${1:-} == "--check" ]]; then
    fail=0
    for f in Ips.txt Ips-lite.txt Ips-full.txt; do
        if tr -d '\r' < "$f" | grep -qvE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]{1,2})?$'; then
            echo "FAIL $f has malformed lines" >&2; fail=1
        fi
        if tr -d '\r' < "$f" | sort | uniq -d | grep -q .; then
            echo "FAIL $f has duplicates" >&2; fail=1
        fi
    done
    # Ips.txt must equal Ips-full.txt minus non-global entries
    if ! diff -q <(tr -d '\r' < Ips.txt | sort) <(tr -d '\r' < Ips-full.txt | sort) >/dev/null; then
        echo "FAIL Ips.txt and Ips-full.txt differ" >&2; fail=1
    fi
    (( fail == 0 )) && echo "OK"
    exit "$fail"
fi

[[ $# -ge 1 ]] || { echo "usage: $0 raw-list.txt [raw-list2.txt ...] | --check" >&2; exit 2; }

raw="$tmpdir/raw.txt"
: > "$raw"
for src in "$@"; do
    if [[ $src == https://* ]]; then
        curl -fsSL --retry 3 "$src" >> "$raw" || { echo "download failed: $src" >&2; exit 1; }
    else
        cat "$src" >> "$raw" || { echo "cannot read: $src" >&2; exit 1; }
    fi
done

clean="$tmpdir/clean.txt"
valid=0 skipped=0 total=0
while IFS= read -r entry || [[ -n "$entry" ]]; do
    entry="${entry%%#*}"
    entry="${entry//[[:space:]]/}"
    [[ -n "$entry" ]] || continue
    ((total += 1))
    if ! norm=$(normalize_entry "$entry") || is_non_global_entry "$norm"; then
        ((skipped += 1))
        continue
    fi
    printf '%s\n' "$norm" >> "$clean"
    ((valid += 1))
done < "$raw"

sort -u "$clean" -o "$clean"
unique=$(wc -l < "$clean")
(( unique > 0 )) || { echo "no valid entries" >&2; exit 1; }

cp "$clean" Ips-full.txt
cp "$clean" Ips.txt
head -n 256 "$clean" > Ips-lite.txt

echo "read $total, valid $valid, skipped $skipped, unique $unique"
echo "wrote Ips.txt, Ips-full.txt ($unique entries) and Ips-lite.txt ($(wc -l < Ips-lite.txt) entries)"
