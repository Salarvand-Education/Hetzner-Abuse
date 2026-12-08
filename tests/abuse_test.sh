#!/usr/bin/env bash
# Unit tests for Abuse.sh helpers. No root, no firewall access needed.
#
#   bash tests/abuse_test.sh
set -uo pipefail
cd "$(dirname "$0")/.."

export AS_ABUSE_LIB=1 AS_ABUSE_SKIP_ROOT_CHECK=1
# shellcheck source=Abuse.sh
source ./Abuse.sh

pass=0
fail=0

check() { # description, expected, actual
    if [[ "$2" == "$3" ]]; then
        ((pass += 1))
    else
        ((fail += 1))
        echo "FAIL: $1" >&2
        echo "  expected: $2" >&2
        echo "  actual:   $3" >&2
    fi
}

expect_ok()   { local d="$1"; shift; if "$@" >/dev/null 2>&1; then check "$d" ok ok; else check "$d" ok failed; fi; }
expect_fail() { local d="$1"; shift; if "$@" >/dev/null 2>&1; then check "$d" failed ok; else check "$d" failed failed; fi; }

# --- valid_ipv4 ---------------------------------------------------------------
expect_ok   "ipv4 plain"        valid_ipv4 1.2.3.4
expect_ok   "ipv4 max"          valid_ipv4 255.255.255.255
expect_fail "ipv4 octet > 255"  valid_ipv4 256.1.1.1
expect_fail "ipv4 short"        valid_ipv4 1.2.3
expect_fail "ipv4 empty"        valid_ipv4 ""
expect_fail "ipv4 injection"    valid_ipv4 "1.2.3.4; id"
expect_fail "ipv4 ipv6"         valid_ipv4 ::1

# --- valid_ipv6 ---------------------------------------------------------------
expect_ok   "ipv6 loopback"     valid_ipv6 ::1
expect_ok   "ipv6 full"         valid_ipv6 2001:db8:85a3:0:0:8a2e:370:7334
expect_ok   "ipv6 compressed"   valid_ipv6 2a00:1450::1
expect_ok   "ipv6 mapped"       valid_ipv6 ::ffff:192.0.2.1
expect_fail "ipv6 empty"        valid_ipv6 ""
expect_fail "ipv6 plain v4"     valid_ipv6 1.2.3.4
expect_fail "ipv6 triple colon" valid_ipv6 1::2::3
expect_fail "ipv6 bad group"    valid_ipv6 2a00:zzzz::1
expect_fail "ipv6 trailing colon" valid_ipv6 2a00::1:

# --- normalize_entry ----------------------------------------------------------
check "norm single"    "1.2.3.4/32"          "$(normalize_entry 1.2.3.4)"
check "norm cidr"      "1.2.3.0/24"          "$(normalize_entry 1.2.3.0/24)"
check "norm spaces"    "1.2.3.4/32"          "$(normalize_entry ' 1.2.3.4 ')"
check "norm leading0"  "8.8.8.8/8"           "$(normalize_entry 8.8.8.8/08)"
expect_fail "norm bad ip"      normalize_entry 999.1.1.1
expect_fail "norm bits 33"     normalize_entry 1.2.3.4/33
expect_fail "norm empty"       normalize_entry ""

# --- normalize_entry6 --------------------------------------------------------
check "norm6 single"   "::1/128"             "$(normalize_entry6 ::1)"
check "norm6 cidr"     "2001:db8::/32"       "$(normalize_entry6 2001:db8::/32)"
expect_fail "norm6 bits 129"   normalize_entry6 ::1/129
expect_fail "norm6 v4"         normalize_entry6 1.2.3.4

# --- is_non_global_entry -----------------------------------------------------
for e in 0.0.0.0/0 10.0.0.0/8 127.0.0.1/32 169.254.1.1/32 172.16.0.0/12 \
         192.168.1.0/24 100.64.0.0/10 224.0.0.0/4 192.0.2.0/24 198.18.0.0/15; do
    expect_ok "non-global $e" is_non_global_entry "$e"
done
for e in 1.2.3.4/32 8.8.8.8/32 104.16.0.0/12 2606:4700::/32; do
    expect_fail "global $e" is_non_global_entry "$e"
done

# --- is_non_global_entry6 ----------------------------------------------------
for e in ::1/128 fe80::/10 fc00::/7 ff00::/8 2001:db8::/32; do
    expect_ok "non-global6 $e" is_non_global_entry6 "$e"
done
expect_ok "non-global6 too broad 2001::/8" is_non_global_entry6 2001::/8
for e in 2606:4700::/32 2a00:1450::/32; do
    expect_fail "global6 $e" is_non_global_entry6 "$e"
done

# --- committed lists are valid and consistent --------------------------------
for f in Ips.txt Ips-lite.txt Ips-full.txt; do
    expect_fail "$f has no malformed lines" grep -qvE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+(/[0-9]{1,2})?$' < <(tr -d '\r' < "$f")
    expect_fail "$f has no duplicates" grep -q . < <(tr -d '\r' < "$f" | sort | uniq -d)
done
lite_lines=$(tr -d '\r' < Ips-lite.txt | wc -l)
check "lite is a prefix of safe" "1" \
    "$(diff -q <(tr -d '\r' < Ips-lite.txt) <(tr -d '\r' < Ips.txt | head -n "$lite_lines") >/dev/null && echo 1 || echo 0)"

# every committed entry survives the runtime filters
filtered=$(tr -d '\r' < Ips-full.txt | while IFS= read -r l; do
    [[ -n "$l" ]] || continue
    if ! e=$(normalize_entry "$l") || is_non_global_entry "$e"; then echo "$l"; fi
done | wc -l)
check "Ips-full.txt entries all pass runtime filters" "0" "$filtered"

echo
echo "passed: $pass  failed: $fail"
(( fail == 0 ))
