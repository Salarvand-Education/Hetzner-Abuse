#!/usr/bin/env bash
# Salarvand Hetzner Abuse IP blocker
# Safe, atomic, reversible ipset/iptables management for Debian/Ubuntu.
set -Eeuo pipefail
export LC_ALL=C

STATE_DIR="${AS_ABUSE_STATE_DIR:-/etc/Salarvand/Hetzner_Abuse}"
BLOCK_SET="${AS_ABUSE_BLOCK_SET:-AS_Blocker}"
ALLOW_SET="${AS_ABUSE_ALLOW_SET:-AS_Allow}"
IPSET_CONF="${AS_ABUSE_IPSET_CONF:-/etc/ipset.conf}"
IPTABLES_RULES="${AS_ABUSE_IPTABLES_RULES:-/etc/iptables/rules.v4}"
IP6TABLES_RULES="${AS_ABUSE_IP6TABLES_RULES:-${IPTABLES_RULES%.v4}.v6}"
LOG_FILE="${AS_ABUSE_LOG_FILE:-/var/log/salarvand-hetzner-abuse.log}"
LOCK_FILE="${AS_ABUSE_LOCK_FILE:-/run/lock/salarvand-hetzner-abuse.lock}"
CRON_FILE="${AS_ABUSE_CRON_FILE:-/etc/cron.d/salarvand-hetzner-abuse}"
SYSTEMD_UNIT="${AS_ABUSE_SYSTEMD_UNIT:-/etc/systemd/system/salarvand-hetzner-abuse.service}"
INSTALLED_SCRIPT="${AS_ABUSE_INSTALLED_SCRIPT:-$STATE_DIR/Abuse.sh}"
EXCLUDE_FILE="${AS_ABUSE_EXCLUDE_FILE:-$STATE_DIR/exclude.list}"
PROFILE_FILE="${AS_ABUSE_PROFILE_FILE:-$STATE_DIR/profile}"
DISABLED_FILE="${AS_ABUSE_DISABLED_FILE:-$STATE_DIR/disabled}"
IP_LIST_BASE_URL="${AS_ABUSE_IP_LIST_BASE_URL:-https://raw.githubusercontent.com/Salarvand-Education/Hetzner-Abuse/main}"
IP_LIST_URL="${AS_ABUSE_IP_LIST_URL:-$IP_LIST_BASE_URL/Ips.txt}"
IP_LIST_LITE_URL="${AS_ABUSE_IP_LIST_LITE_URL:-$IP_LIST_BASE_URL/Ips-lite.txt}"
IP_LIST_FULL_URL="${AS_ABUSE_IP_LIST_FULL_URL:-$IP_LIST_BASE_URL/Ips-full.txt}"
EXCLUDE6_FILE="${AS_ABUSE_EXCLUDE6_FILE:-$STATE_DIR/exclude6.list}"
ENABLE_IPV6="${AS_ABUSE_ENABLE_IPV6:-auto}"   # auto | 1 | 0
ENABLE_FORWARD="${AS_ABUSE_ENABLE_FORWARD:-auto}"  # auto | 1 | 0

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log() {
    local level="$1"
    shift
    local timestamp
    timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    case "$level" in
        ERROR)   echo -e "${RED}[$timestamp] [ERROR]${NC} $*" >&2 ;;
        SUCCESS) echo -e "${GREEN}[$timestamp] [OK]${NC} $*" ;;
        WARNING) echo -e "${YELLOW}[$timestamp] [WARNING]${NC} $*" ;;
        INFO)    echo -e "${BLUE}[$timestamp] [INFO]${NC} $*" ;;
        *)       echo -e "[$timestamp] $*" ;;
    esac
}

valid_ipv4() {
    local ip="${1:-}" octet
    local -a octets
    [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
    IFS='.' read -r -a octets <<<"$ip"
    [[ ${#octets[@]} -eq 4 ]] || return 1
    for octet in "${octets[@]}"; do
        [[ "$octet" =~ ^[0-9]{1,3}$ ]] || return 1
        (( 10#$octet <= 255 )) || return 1
    done
}

normalize_entry() {
    local entry="${1//[[:space:]]/}"
    local ip bits
    [[ -n "$entry" ]] || return 1
    if [[ "$entry" != */* ]]; then
        entry="$entry/32"
    fi
    ip="${entry%/*}"
    bits="${entry##*/}"
    valid_ipv4 "$ip" || return 1
    [[ "$bits" =~ ^[0-9]{1,2}$ ]] || return 1
    (( 10#$bits <= 32 )) || return 1
    printf '%s/%s\n' "$ip" "$((10#$bits))"
}

is_non_global_entry() {
    local entry="$1" ip="${1%/*}" bits="${1##*/}" second
    [[ "$bits" =~ ^[0-9]+$ ]] || return 0
    # Reject default routes and extremely broad prefixes that could blackhole
    # most of the Internet if an upstream list is ever corrupted.
    (( 10#$bits < 8 )) && return 0
    second=$(cut -d. -f2 <<<"$ip")
    case "$ip" in
        0.*|10.*|127.*|169.254.*|192.168.*|224.*|240.*|255.255.255.255) return 0 ;;
        172.*)
            (( 10#$second >= 16 && 10#$second <= 31 )) && return 0
            ;;
        100.*)
            (( 10#$second >= 64 && 10#$second <= 127 )) && return 0
            ;;
        192.0.0.*|192.0.2.*|198.18.*|198.19.*|198.51.100.*|203.0.113.*) return 0 ;;
        2001:db8:*) return 0 ;;
    esac
    return 1
}

valid_ipv6() {
    local ip="${1:-}"
    [[ -n "$ip" && "$ip" == *:* && "$ip" != *[!0-9a-fA-F:.]* ]] || return 1
    [[ "$ip" == "::" ]] && return 0
    [[ "$ip" != *:::* ]] || return 1
    [[ "$ip" != :* || "$ip" == ::* ]] || return 1
    [[ "$ip" != *: || "$ip" == *:: ]] || return 1
    local -a groups
    local count=0 compressed=0 g i empties=0
    IFS=':' read -r -a groups <<<"$ip"
    for ((i = 0; i < ${#groups[@]}; i++)); do
        g="${groups[$i]}"
        if [[ -z "$g" ]]; then
            # empty groups come from "::"; only the first/last group may be a
            # single empty one, and "::" itself may appear only once
            if (( i == 0 || i == ${#groups[@]} - 1 )); then
                empties=$((empties + 1))
                (( empties <= 1 )) || return 1
                [[ $ip == ::* || $ip == *:: ]] || return 1
            else
                (( compressed == 0 )) || return 1
                compressed=1
            fi
            continue
        fi
        if [[ "$g" == *.* ]]; then
            valid_ipv4 "$g" || return 1
            count=$((count + 2))
        else
            [[ "$g" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
            count=$((count + 1))
        fi
    done
    (( compressed || empties )) && compressed=1
    if (( compressed )); then
        (( count <= 7 ))
    else
        (( count == 8 ))
    fi
}

normalize_entry6() {
    local entry="${1//[[:space:]]/}"
    local ip bits
    [[ -n "$entry" ]] || return 1
    if [[ "$entry" != */* ]]; then
        entry="$entry/128"
    fi
    ip="${entry%/*}"
    bits="${entry##*/}"
    valid_ipv6 "$ip" || return 1
    [[ "$bits" =~ ^[0-9]{1,3}$ ]] || return 1
    (( 10#$bits <= 128 )) || return 1
    printf '%s/%s\n' "$ip" "$((10#$bits))"
}

is_non_global_entry6() {
    local entry="$1" ip="${1%/*}" bits="${1##*/}" ip_lc
    [[ "$bits" =~ ^[0-9]+$ ]] || return 0
    (( 10#$bits < 16 )) && return 0
    ip_lc="${ip,,}"
    case "$ip_lc" in
        ::1|::|fe80*|fc*|fd*|ff*|2001:db8*) return 0 ;;
    esac
    return 1
}

require_root() {
    if [[ "${AS_ABUSE_SKIP_ROOT_CHECK:-0}" != "1" ]] && [[ ${EUID:-$(id -u)} -ne 0 ]]; then
        log ERROR "This script must be run as root. Use: sudo bash Abuse.sh"
        exit 1
    fi
}

ensure_state_dir() {
    mkdir -p "$STATE_DIR"
    touch "$EXCLUDE_FILE"
}

acquire_lock() {
    mkdir -p "$(dirname "$LOCK_FILE")"
    exec 9>"$LOCK_FILE"
    if ! flock -n 9; then
        log ERROR "Another Hetzner Abuse operation is already running."
        exit 1
    fi
}

apt_update_visible() {
    local tmp log_target="${AS_ABUSE_APT_LOG:-/var/log/salarvand-apt-update.log}"
    tmp=$(mktemp)
    log INFO "Running apt-get update (full output is shown; no errors are hidden)..."
    if apt-get update 2>&1 | tee "$tmp"; then
        cp -f "$tmp" "$log_target" 2>/dev/null || true
        rm -f "$tmp"
        return 0
    fi

    log WARNING "apt-get update failed. Retrying once with IPv4 forced..."
    if apt-get -o Acquire::ForceIPv4=true update 2>&1 | tee -a "$tmp"; then
        cp -f "$tmp" "$log_target" 2>/dev/null || true
        rm -f "$tmp"
        log SUCCESS "apt-get update succeeded with IPv4 forced."
        return 0
    fi

    cp -f "$tmp" "$log_target" 2>/dev/null || true
    log ERROR "apt-get update failed. The real APT error is shown above."
    log ERROR "Full log: $log_target"
    echo "----- Last APT output -----" >&2
    tail -n 40 "$tmp" >&2 || true
    echo "---------------------------" >&2
    if ! getent hosts deb.debian.org >/dev/null 2>&1 && ! getent hosts archive.ubuntu.com >/dev/null 2>&1; then
        log ERROR "DNS resolution also failed. Check /etc/resolv.conf and the server network."
    fi
    log ERROR "Check APT sources under /etc/apt/sources.list and /etc/apt/sources.list.d/."
    rm -f "$tmp"
    return 1
}

install_dependencies() {
    local missing=()
    command -v ipset >/dev/null 2>&1 || missing+=(ipset)
    command -v iptables >/dev/null 2>&1 || missing+=(iptables)
    command -v curl >/dev/null 2>&1 || missing+=(curl)
    command -v flock >/dev/null 2>&1 || missing+=(util-linux)
    command -v ip >/dev/null 2>&1 || missing+=(iproute2)
    command -v crontab >/dev/null 2>&1 || missing+=(cron)

    if [[ ${#missing[@]} -eq 0 ]]; then
        log INFO "Required dependencies are already installed."
        return 0
    fi

    if ! compgen -G "/etc/apt/sources.list" >/dev/null && ! compgen -G "/etc/apt/sources.list.d/*" >/dev/null; then
        log ERROR "No APT sources found under /etc/apt/sources.list(.d/)."
        log ERROR "Install the missing packages by hand: ${missing[*]}"
        return 1
    fi
    log INFO "Missing packages: ${missing[*]}"
    apt_update_visible
    DEBIAN_FRONTEND=noninteractive apt-get install -y "${missing[@]}"
    log SUCCESS "Required dependencies installed."
}

ensure_runtime() {
    local cmd
    for cmd in ipset iptables curl flock; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            log ERROR "Required command '$cmd' is missing. Run the installer once interactively."
            return 1
        fi
    done
}

# Download a list, reusing the last copy when the server says nothing changed
# (ETag / Last-Modified). Returns 0 with the file filled, 3 when unchanged.
fetch_ip_list() {
    local url="$1" destination="$2"
    local cache_dir="${STATE_DIR}/cache" etag_file last_mod_file body
    local key
    key=$(printf '%s' "$url" | md5sum | cut -d' ' -f1)
    mkdir -p "$cache_dir"
    etag_file="$cache_dir/$key.etag"
    last_mod_file="$cache_dir/$key.lastmod"
    body="$cache_dir/$key.body"

    local -a cond=()
    [[ -s $etag_file ]] && cond+=(-H "If-None-Match: $(cat "$etag_file")")
    [[ -s $last_mod_file ]] && cond+=(-H "If-Modified-Since: $(cat "$last_mod_file")")

    local headers status
    headers=$(mktemp)
    status=$(curl -sS -L --retry 3 --retry-delay 2 \
        -D "$headers" -o "$body.tmp" -w '%{http_code}' \
        ${cond[@]+"${cond[@]}"} "$url" 2>/dev/null) || status="000"

    if [[ "$status" == "304" && -s $body ]]; then
        cp -f "$body" "$destination"
        rm -f "$body.tmp" "$headers"
        log INFO "IP list not modified upstream; using the cached copy."
        return 3
    fi
    if [[ "$status" != "200" || ! -s "$body.tmp" ]]; then
        rm -f "$body.tmp" "$headers"
        log ERROR "Failed to download the IP list: $url (HTTP $status)"
        return 1
    fi
    mv -f "$body.tmp" "$body"
    cp -f "$body" "$destination"
    grep -i '^etag:' "$headers" | sed 's/^[^:]*: //;s/\r$//' > "$etag_file" || true
    grep -i '^last-modified:' "$headers" | sed 's/^[^:]*: //;s/\r$//' > "$last_mod_file" || true
    rm -f "$headers"
    if [[ ! -s "$destination" ]]; then
        log ERROR "The downloaded IP list is empty."
        return 1
    fi
}

ipv6_wanted() {
    case "$ENABLE_IPV6" in
        1) return 0 ;;
        0) return 1 ;;
        *) ipset list "$BLOCK_SET" -terse 2>/dev/null | grep -q 'family inet6' && return 0
           [[ -f "$STATE_DIR/ipv6" ]] && return 0
           return 1 ;;
    esac
}

ipv6_available() {
    command -v ip6tables >/dev/null 2>&1 && ipset help hash:net 2>/dev/null | grep -q inet6
}

ensure_ipsets() {
    ipset create "$BLOCK_SET" hash:net family inet -exist
    ipset create "$ALLOW_SET" hash:net family inet -exist
    if ipv6_wanted && ipv6_available; then
        ipset create "${BLOCK_SET}6" hash:net family inet6 -exist
        ipset create "${ALLOW_SET}6" hash:net family inet6 -exist
    fi
}

add_allow_entry() {
    local entry
    entry=$(normalize_entry "${1:-}") || return 1
    ipset add "$ALLOW_SET" "$entry" -exist
}

add_allow_entry6() {
    local entry
    entry=$(normalize_entry6 "${1:-}") || return 1
    ipset add "${ALLOW_SET}6" "$entry" -exist
}

sync_allowlist6() {
    ipv6_wanted && ipv6_available || return 0
    ipset create "${ALLOW_SET}6" hash:net family inet6 -exist
    local entry cidr nameserver
    for entry in ::1/128 fe80::/10 fc00::/7 ff00::/8 2001:db8::/32; do
        ipset add "${ALLOW_SET}6" "$entry" -exist || true
    done
    if command -v ip >/dev/null 2>&1; then
        while read -r cidr; do
            [[ -n "$cidr" ]] && ipset add "${ALLOW_SET}6" "$cidr" -exist || true
        done < <(ip -6 -o addr show scope global 2>/dev/null | awk '{print $4}' || true)
        while read -r cidr; do
            [[ -n "$cidr" ]] && ipset add "${ALLOW_SET}6" "$cidr" -exist || true
        done < <(ip -6 route show default 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i == "via") print $(i+1) "/128"}' || true)
    fi
    if [[ -r /etc/resolv.conf ]]; then
        while read -r nameserver; do
            valid_ipv6 "$nameserver" && ipset add "${ALLOW_SET}6" "$nameserver/128" -exist || true
        done < <(awk '/^[[:space:]]*nameserver[[:space:]]+/ {print $2}' /etc/resolv.conf 2>/dev/null || true)
    fi
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        # SSH_CONNECTION has IPv6 fields in the middle when either side is v6
        for cidr in $(awk '{print $1, $3}' <<<"$SSH_CONNECTION"); do
            valid_ipv6 "$cidr" && ipset add "${ALLOW_SET}6" "$cidr/128" -exist || true
        done
    fi
    if [[ -f "$EXCLUDE6_FILE" ]]; then
        while read -r entry; do
            entry="${entry%%#*}"
            [[ -n "${entry//[[:space:]]/}" ]] || continue
            add_allow_entry6 "$entry" || log WARNING "Ignored invalid IPv6 exception: $entry"
        done < "$EXCLUDE6_FILE"
    fi
}

sync_allowlist() {
    ensure_ipsets
    local entry cidr nameserver client_ip

    # RFC1918, CGNAT, loopback, link-local, multicast and documentation ranges
    # must never become unreachable because of an upstream list update.
    for entry in \
        0.0.0.0/32 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 \
        169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 \
        192.0.0.0/24 192.0.2.0/24 198.18.0.0/15 \
        198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4
    do
        add_allow_entry "$entry" || true
    done

    # Preserve access to local addresses, connected networks and gateways.
    if command -v ip >/dev/null 2>&1; then
        while read -r cidr; do
            if [[ -n "$cidr" ]]; then add_allow_entry "$cidr" || true; fi
        done < <(ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' || true)

        while read -r cidr; do
            if [[ -n "$cidr" ]]; then add_allow_entry "$cidr" || true; fi
        done < <(ip -4 route show scope link 2>/dev/null | awk '{print $1}' || true)

        while read -r cidr; do
            if [[ -n "$cidr" ]]; then add_allow_entry "$cidr/32" || true; fi
        done < <(ip -4 route show default 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i == "via") print $(i+1)}' || true)
    fi

    # Keep DNS and the current SSH administrator reachable.
    if [[ -r /etc/resolv.conf ]]; then
        while read -r nameserver; do
            if valid_ipv4 "$nameserver"; then add_allow_entry "$nameserver/32" || true; fi
        done < <(awk '/^[[:space:]]*nameserver[[:space:]]+/ {print $2}' /etc/resolv.conf 2>/dev/null || true)
    fi
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        client_ip=$(awk '{print $1}' <<<"$SSH_CONNECTION")
        if valid_ipv4 "$client_ip"; then add_allow_entry "$client_ip/32" || true; fi
    fi

    # User-managed exceptions are persistent and survive list updates.
    if [[ -f "$EXCLUDE_FILE" ]]; then
        while read -r entry; do
            entry="${entry%%#*}"
            [[ -n "${entry//[[:space:]]/}" ]] || continue
            add_allow_entry "$entry" || log WARNING "Ignored invalid exception: $entry"
        done < "$EXCLUDE_FILE"
    fi
    sync_allowlist6
}

# Chains that receive our rules: OUTPUT always, FORWARD when wanted.
fw_chains() {
    echo OUTPUT
    case "$ENABLE_FORWARD" in
        1) echo FORWARD ;;
        0) ;;
        *) [[ $(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0) == "1" ]] && echo FORWARD ;;
    esac
}

remove_firewall_rules() {
    local -a allow_rule drop_rule
    local chain
    allow_rule=(-m set --match-set "$ALLOW_SET" dst -j ACCEPT -m comment --comment 'Salarvand Hetzner Abuse allow')
    drop_rule=(-m set --match-set "$BLOCK_SET" dst -m conntrack --ctstate NEW -j DROP -m comment --comment 'Salarvand Hetzner Abuse block')
    while read -r chain; do
        [[ -n "$chain" ]] || continue
        while iptables -C "$chain" "${allow_rule[@]}" 2>/dev/null; do iptables -D "$chain" "${allow_rule[@]}"; done
        while iptables -C "$chain" "${drop_rule[@]}" 2>/dev/null; do iptables -D "$chain" "${drop_rule[@]}"; done
        # Remove the legacy rule, which also dropped established response traffic.
        while iptables -C "$chain" -m set --match-set "$BLOCK_SET" dst -j DROP 2>/dev/null; do
            iptables -D "$chain" -m set --match-set "$BLOCK_SET" dst -j DROP
        done
    done < <(fw_chains)
    remove_firewall_rules6
}

ensure_firewall_rules() {
    local -a allow_rule drop_rule
    local chain
    allow_rule=(-m set --match-set "$ALLOW_SET" dst -j ACCEPT -m comment --comment 'Salarvand Hetzner Abuse allow')
    drop_rule=(-m set --match-set "$BLOCK_SET" dst -m conntrack --ctstate NEW -j DROP -m comment --comment 'Salarvand Hetzner Abuse block')

    # Reinsert in a fixed order so exceptions always precede the drop rule.
    while read -r chain; do
        [[ -n "$chain" ]] || continue
        while iptables -C "$chain" "${allow_rule[@]}" 2>/dev/null; do iptables -D "$chain" "${allow_rule[@]}"; done
        while iptables -C "$chain" "${drop_rule[@]}" 2>/dev/null; do iptables -D "$chain" "${drop_rule[@]}"; done
        while iptables -C "$chain" -m set --match-set "$BLOCK_SET" dst -j DROP 2>/dev/null; do
            iptables -D "$chain" -m set --match-set "$BLOCK_SET" dst -j DROP
        done
        iptables -I "$chain" 1 "${allow_rule[@]}"
        iptables -I "$chain" 2 "${drop_rule[@]}"
    done < <(fw_chains)
    ensure_firewall_rules6
}

ensure_firewall_rules6() {
    ipv6_wanted && ipv6_available || return 0
    local -a allow_rule drop_rule
    local chain
    allow_rule=(-m set --match-set "${ALLOW_SET}6" dst -j ACCEPT -m comment --comment 'Salarvand Hetzner Abuse allow')
    drop_rule=(-m set --match-set "${BLOCK_SET}6" dst -m conntrack --ctstate NEW -j DROP -m comment --comment 'Salarvand Hetzner Abuse block')
    while read -r chain; do
        [[ -n "$chain" ]] || continue
        while ip6tables -C "$chain" "${allow_rule[@]}" 2>/dev/null; do ip6tables -D "$chain" "${allow_rule[@]}"; done
        while ip6tables -C "$chain" "${drop_rule[@]}" 2>/dev/null; do ip6tables -D "$chain" "${drop_rule[@]}"; done
        ip6tables -I "$chain" 1 "${allow_rule[@]}" || true
        ip6tables -I "$chain" 2 "${drop_rule[@]}" || true
    done < <(fw_chains)
}

remove_firewall_rules6() {
    ipv6_available || return 0
    local -a allow_rule drop_rule
    local chain
    allow_rule=(-m set --match-set "${ALLOW_SET}6" dst -j ACCEPT -m comment --comment 'Salarvand Hetzner Abuse allow')
    drop_rule=(-m set --match-set "${BLOCK_SET}6" dst -m conntrack --ctstate NEW -j DROP -m comment --comment 'Salarvand Hetzner Abuse block')
    while read -r chain; do
        [[ -n "$chain" ]] || continue
        while ip6tables -C "$chain" "${allow_rule[@]}" 2>/dev/null; do ip6tables -D "$chain" "${allow_rule[@]}"; done
        while ip6tables -C "$chain" "${drop_rule[@]}" 2>/dev/null; do ip6tables -D "$chain" "${drop_rule[@]}"; done
    done < <(fw_chains)
}

persist_state() {
    mkdir -p "$(dirname "$IPSET_CONF")" "$(dirname "$IPTABLES_RULES")"
    ipset save > "$IPSET_CONF"
    iptables-save > "$IPTABLES_RULES"
    if command -v ip6tables-save >/dev/null 2>&1; then
        ip6tables-save > "$IP6TABLES_RULES" 2>/dev/null || true
    fi
}

# Filter one downloaded list into "ipset restore" lines for one family.
# Args: list-file family(4|6) out-file
# Echoes "valid skipped total" on stdout.
filter_list() {
    local list="$1" family="$2" out="$3" entry norm
    local valid=0 skipped=0 total=0
    : > "$out"
    while IFS= read -r entry || [[ -n "$entry" ]]; do
        entry="${entry%%#*}"
        entry="${entry//[[:space:]]/}"
        [[ -n "$entry" ]] || continue
        ((total += 1))
        if [[ "$family" == "6" ]]; then
            if ! norm=$(normalize_entry6 "$entry") || is_non_global_entry6 "$norm"; then
                ((skipped += 1))
                continue
            fi
        else
            if ! norm=$(normalize_entry "$entry") || is_non_global_entry "$norm"; then
                ((skipped += 1))
                continue
            fi
        fi
        printf 'add %s %s\n' "$1" "$norm" >> "$out"
        ((valid += 1))
    done < "$list"
    echo "$valid $skipped $total"
}

apply_blocklist() {
    local profile="${1:-safe}" interactive="${2:-1}" url tmp_list entry
    local valid=0 skipped=0 total=0
    local valid6=0 skipped6=0 total6=0 use_v6=0

    case "$profile" in
        safe)   url="$IP_LIST_URL" ;;
        lite)   url="$IP_LIST_LITE_URL" ;;
        full|custom) url="$IP_LIST_FULL_URL" ;;
        *) log ERROR "Unknown profile: $profile"; return 2 ;;
    esac

    ensure_runtime
    ensure_state_dir
    sync_allowlist

    tmp_list=$(mktemp)
    log INFO "Downloading the '$profile' IP list..."
    local fetch_rc=0
    fetch_ip_list "$url" "$tmp_list" || fetch_rc=$?
    if (( fetch_rc == 1 )); then
        rm -f "$tmp_list"
        return 1
    fi
    if (( fetch_rc == 3 )) && { [[ -f "$PROFILE_FILE" ]] && [[ "$(cat "$PROFILE_FILE")" == "$profile" ]]; } \
         && ipset list "$BLOCK_SET" -terse >/dev/null 2>&1; then
        rm -f "$tmp_list"
        log INFO "List unchanged and already applied; nothing to do."
        return 0
    fi

    if ipv6_wanted && ipv6_available; then
        use_v6=1
        ipset create "${BLOCK_SET}6" hash:net family inet6 -exist
        ipset create "${ALLOW_SET}6" hash:net family inet6 -exist
    fi

    # Build both sets in temp storage, then swap them in atomically.
    local tmp_set="${BLOCK_SET}_tmp$$" tmp_set6="${BLOCK_SET}6_tmp$$"
    local restore_file tmp_restore
    tmp_restore=$(mktemp)
    ipset destroy "$tmp_set" 2>/dev/null || true
    ipset create "$tmp_set" hash:net family inet

    restore_file=$(mktemp)
    read -r valid skipped total <<<"$(filter_list "$tmp_list" 4 "$restore_file")"
    {
        echo "create $tmp_set hash:net family inet -exist"
        sed "s/^add [^ ]* /add $tmp_set /" "$restore_file"
    } > "$tmp_restore"
    ipset restore -exist < "$tmp_restore" 2>/dev/null || true
    rm -f "$restore_file" "$tmp_restore"

    if (( use_v6 )); then
        ipset destroy "$tmp_set6" 2>/dev/null || true
        ipset create "$tmp_set6" hash:net family inet6
        restore_file=$(mktemp)
        read -r valid6 skipped6 total6 <<<"$(filter_list "$tmp_list" 6 "$restore_file")"
        tmp_restore=$(mktemp)
        {
            echo "create $tmp_set6 hash:net family inet6 -exist"
            sed "s/^add [^ ]* /add $tmp_set6 /" "$restore_file"
        } > "$tmp_restore"
        ipset restore -exist < "$tmp_restore" 2>/dev/null || true
        rm -f "$restore_file" "$tmp_restore"
    fi
    rm -f "$tmp_list"

    if (( valid == 0 )); then
        log ERROR "No valid global IPv4 ranges were found; the active blocklist was not changed."
        ipset destroy "$tmp_set" 2>/dev/null || true
        (( use_v6 )) && ipset destroy "$tmp_set6" 2>/dev/null
        return 1
    fi

    # Re-count after restore: duplicates and overlapping nets collapse.
    valid=$(ipset list "$tmp_set" -terse | awk -F: '/^Number of entries/ {gsub(/ /, "", $2); print $2}')

    # Atomic replacement: there is no flush window, and entries removed from
    # the upstream list disappear from the active set as well.
    ipset swap "$tmp_set" "$BLOCK_SET"
    ipset destroy "$tmp_set"
    if (( use_v6 )); then
        valid6=$(ipset list "$tmp_set6" -terse | awk -F: '/^Number of entries/ {gsub(/ /, "", $2); print $2}')
        ipset swap "$tmp_set6" "${BLOCK_SET}6"
        ipset destroy "$tmp_set6"
        touch "$STATE_DIR/ipv6"
    fi
    rm -f "$DISABLED_FILE"
    ensure_firewall_rules
    persist_state
    printf '%s\n' "$profile" > "$PROFILE_FILE"

    log SUCCESS "Applied $valid IPv4 ranges atomically ($skipped skipped, $total read)."
    if (( use_v6 )); then
        log SUCCESS "Applied $valid6 IPv6 ranges ($skipped6 skipped, $total6 read)."
    fi
    log SUCCESS "Private/local/gateway/DNS/SSH-client exceptions and established return traffic are protected."
    if [[ "$interactive" == "1" && -t 0 ]]; then
        read -r -p "Press Enter to return to the menu..."
    fi
}

remove_legacy_cron() {
    local current
    current=$(crontab -l 2>/dev/null || true)
    if grep -Fq '/etc/Salarvand/Hetzner_Abuse/AS-Def.sh' <<<"$current"; then
        grep -Fv '/etc/Salarvand/Hetzner_Abuse/AS-Def.sh' <<<"$current" | crontab - || true
        log INFO "Removed the legacy AS-Def.sh cron entry."
    fi
}

write_systemd_service() {
    mkdir -p "$(dirname "$SYSTEMD_UNIT")"
    cat > "$SYSTEMD_UNIT" <<EOF
[Unit]
Description=Salarvand Hetzner Abuse firewall restore
Wants=network-pre.target
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
ExecStart=/bin/bash $INSTALLED_SCRIPT --restore
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF
    if [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl enable salarvand-hetzner-abuse.service >/dev/null 2>&1 || true
    fi
}

setup_auto_updates() {
    local source_path="${AS_ABUSE_SOURCE_PATH:-}" flock_bin
    ensure_state_dir
    if [[ -z "$source_path" ]]; then
        source_path=$(mktemp)
        log INFO "Downloading the updater..."
        curl -fsSL --retry 3 --retry-delay 2 "${IP_LIST_BASE_URL}/Abuse.sh" -o "$source_path"
    fi
    [[ -s "$source_path" ]]
    bash -n "$source_path"
    cp -f "$source_path" "$INSTALLED_SCRIPT"
    chmod 700 "$INSTALLED_SCRIPT"
    [[ -n "${AS_ABUSE_SOURCE_PATH:-}" ]] || rm -f "$source_path"

    flock_bin=$(command -v flock)
    mkdir -p "$(dirname "$CRON_FILE")"
    cat > "$CRON_FILE" <<EOF
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
17 */6 * * * root $flock_bin -n $LOCK_FILE /bin/bash $INSTALLED_SCRIPT --update >> $LOG_FILE 2>&1
EOF
    chmod 644 "$CRON_FILE"
    remove_legacy_cron
    write_systemd_service
    log SUCCESS "Automatic updates are enabled every 6 hours (offset minute 17) with atomic list replacement."
    log INFO "Updater log: $LOG_FILE"
    if [[ -t 0 ]]; then
        read -r -p "Press Enter to return to the menu..."
    fi
}

restore_state() {
    require_root
    ensure_state_dir
    ensure_runtime
    if [[ -f "$DISABLED_FILE" ]]; then
        remove_firewall_rules
        ensure_ipsets
        ipset flush "$BLOCK_SET"
        ipset flush "${BLOCK_SET}6" 2>/dev/null || true
        log INFO "Hetzner Abuse blocking is disabled; access remains restored."
        return 0
    fi
    if [[ -s "$IPSET_CONF" ]]; then
        ipset restore -exist < "$IPSET_CONF"
    fi
    if [[ -s "$IP6TABLES_RULES" ]] && command -v ip6tables-restore >/dev/null 2>&1; then
        ip6tables-restore < "$IP6TABLES_RULES" 2>/dev/null || true
    fi
    ensure_ipsets
    sync_allowlist
    ensure_firewall_rules
    log SUCCESS "Saved ipsets and firewall rules restored."
}

show_status() {
    local block_count="0" allow_count="0" profile="not configured" auto="disabled" state="enabled"
    if ipset list "$BLOCK_SET" -terse >/dev/null 2>&1; then
        block_count=$(ipset list "$BLOCK_SET" -terse | awk -F: '/^Number of entries/ {gsub(/ /, "", $2); print $2}')
    fi
    if ipset list "$ALLOW_SET" -terse >/dev/null 2>&1; then
        allow_count=$(ipset list "$ALLOW_SET" -terse | awk -F: '/^Number of entries/ {gsub(/ /, "", $2); print $2}')
    fi
    [[ -f "$PROFILE_FILE" ]] && profile=$(cat "$PROFILE_FILE")
    [[ -f "$CRON_FILE" ]] && auto="enabled (every 6 hours)"
    [[ -f "$DISABLED_FILE" ]] && state="disabled"

    echo -e "${BLUE}=== Hetzner Abuse Status ===${NC}"
    echo "State:                 $state"
    echo "Profile:               $profile"
    echo "Blocked ranges:        $block_count"
    if ipset list "${BLOCK_SET}6" -terse >/dev/null 2>&1; then
        echo "Blocked ranges (IPv6): $(ipset list "${BLOCK_SET}6" -terse | awk -F: '/^Number of entries/ {gsub(/ /, "", $2); print $2}')"
    fi
    echo "Allowed exceptions:    $allow_count"
    echo "Automatic updates:     $auto"
    echo "Exceptions file:       $EXCLUDE_FILE"
    echo "Log file:              $LOG_FILE"
    echo
    echo "User exceptions:"
    if [[ -s "$EXCLUDE_FILE" ]]; then
        sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d' "$EXCLUDE_FILE"
    else
        echo "  (none)"
    fi
}

add_exception() {
    local entry="${1:-}"
    ensure_runtime
    ensure_state_dir
    if [[ -z "$entry" ]]; then
        read -r -p "IP or CIDR to remove from blocking (example 1.2.3.4 or 1.2.3.0/24): " entry
    fi
    if ! entry=$(normalize_entry "$entry"); then
        log ERROR "Invalid IPv4 address or CIDR."
        return 1
    fi
    ensure_ipsets
    sync_allowlist
    add_allow_entry "$entry"
    if ! grep -Fxq "$entry" "$EXCLUDE_FILE" 2>/dev/null; then
        printf '%s\n' "$entry" >> "$EXCLUDE_FILE"
    fi
    ensure_firewall_rules
    persist_state
    log SUCCESS "$entry is now allowed and will survive automatic updates."
}

remove_exception() {
    local entry="${1:-}" tmp
    ensure_runtime
    ensure_state_dir
    if [[ -z "$entry" ]]; then
        echo "Current user exceptions:"
        sed '/^[[:space:]]*#/d; /^[[:space:]]*$/d' "$EXCLUDE_FILE" 2>/dev/null || true
        read -r -p "IP or CIDR to remove from exceptions: " entry
    fi
    if ! entry=$(normalize_entry "$entry"); then
        log ERROR "Invalid IPv4 address or CIDR."
        return 1
    fi
    tmp=$(mktemp)
    grep -Fvx "$entry" "$EXCLUDE_FILE" > "$tmp" 2>/dev/null || true
    cat "$tmp" > "$EXCLUDE_FILE"
    rm -f "$tmp"
    ipset del "$ALLOW_SET" "$entry" 2>/dev/null || true
    sync_allowlist
    ensure_firewall_rules
    persist_state
    log SUCCESS "$entry was removed from user exceptions."
}

disable_blocking() {
    local confirm="${1:-}"
    if [[ "$confirm" != "--yes" && -t 0 ]]; then
        read -r -p "Disable blocking and restore access now? [y/N]: " confirm
        [[ "$confirm" == [yY] ]] || { log INFO "Cancelled."; return 0; }
    fi
    ensure_runtime
    ensure_state_dir
    touch "$DISABLED_FILE"
    remove_firewall_rules
    ensure_ipsets
    ipset flush "$BLOCK_SET"
    ipset flush "${BLOCK_SET}6" 2>/dev/null || true
    persist_state
    log SUCCESS "Blocking is disabled, AS_Blocker was flushed, and access was restored."
    log INFO "Automatic updates will skip until you choose 'Enable blocking'."
}

enable_blocking() {
    rm -f "$DISABLED_FILE"
    local profile="safe"
    [[ -f "$PROFILE_FILE" ]] && profile=$(cat "$PROFILE_FILE")
    apply_blocklist "$profile" 0
}

uninstall_all() {
    local confirm="${1:-}"
    if [[ "$confirm" != "--yes" && -t 0 ]]; then
        read -r -p "Uninstall Hetzner Abuse, remove its rules, ipsets and cron job? [y/N]: " confirm
        [[ "$confirm" == [yY] ]] || { log INFO "Cancelled."; return 0; }
    fi
    ensure_runtime
    remove_firewall_rules
    remove_firewall_rules6
    ipset destroy "$BLOCK_SET" 2>/dev/null || true
    ipset destroy "$ALLOW_SET" 2>/dev/null || true
    ipset destroy "${BLOCK_SET}6" 2>/dev/null || true
    ipset destroy "${ALLOW_SET}6" 2>/dev/null || true
    rm -f "$CRON_FILE" "$SYSTEMD_UNIT"
    remove_legacy_cron
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable salarvand-hetzner-abuse.service >/dev/null 2>&1 || true
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    rm -rf "$STATE_DIR"
    # Save other administrators' ipsets/rules, if any; our sets are already gone.
    mkdir -p "$(dirname "$IPSET_CONF")" "$(dirname "$IPTABLES_RULES")"
    ipset save > "$IPSET_CONF" 2>/dev/null || true
    iptables-save > "$IPTABLES_RULES" 2>/dev/null || true
    ip6tables-save > "$IP6TABLES_RULES" 2>/dev/null || true
    log SUCCESS "Hetzner Abuse was removed and the previous firewall access was restored."
}

show_menu() {
    local choice profile entry
    while true; do
        [[ -t 1 ]] && clear
        echo -e "${BLUE}=== Salarvand Hetzner Abuse Manager ===${NC}"
        echo -e "${GREEN}1)${NC} Apply blocklist now"
        echo -e "${GREEN}2)${NC} Setup automatic updates"
        echo -e "${BLUE}3)${NC} Show status and exceptions"
        echo -e "${YELLOW}4)${NC} Remove an IP/range from blocking (add exception)"
        echo -e "${YELLOW}5)${NC} Remove a user exception"
        echo -e "${RED}6)${NC} Disable blocking / restore access"
        echo -e "${GREEN}7)${NC} Enable blocking"
        echo -e "${RED}8)${NC} Uninstall Hetzner Abuse"
        echo -e "${BLUE}0)${NC} Exit"
        echo
        read -r -p "Select an option (0-8): " choice
        case "$choice" in
            1)
                echo "Profiles: lite (small starter list), safe (recommended), full (all upstream entries)"
                read -r -p "Profile [safe]: " profile
                apply_blocklist "${profile:-safe}" 1
                ;;
            2) setup_auto_updates ;;
            3) show_status; read -r -p "Press Enter to return to the menu..." ;;
            4) add_exception; read -r -p "Press Enter to return to the menu..." ;;
            5) remove_exception; read -r -p "Press Enter to return to the menu..." ;;
            6) disable_blocking; read -r -p "Press Enter to return to the menu..." ;;
            7) enable_blocking; read -r -p "Press Enter to return to the menu..." ;;
            8) uninstall_all; read -r -p "Press Enter to return to the menu..."; return 0 ;;
            0) log INFO "Exiting..."; return 0 ;;
            *) log WARNING "Invalid option."; sleep 1 ;;
        esac
    done
}

usage() {
    cat <<'EOF'
Usage:
  Abuse.sh                                  Open the interactive manager
  Abuse.sh --apply [--profile lite|safe|full] [--non-interactive]
  Abuse.sh --update                         Refresh the installed profile (cron)
  Abuse.sh --restore                        Restore saved ipsets/rules at boot
  Abuse.sh --status                         Show current status
  Abuse.sh --disable [--yes]                Flush blocking and restore access
  Abuse.sh --uninstall [--yes]              Remove rules, ipsets, cron and state
  Abuse.sh --add-exception IP[/CIDR]        Persistently allow an IP/range
  Abuse.sh --remove-exception IP[/CIDR]     Remove a user exception
  Abuse.sh --help                           Show this help

The blocker only drops NEW outbound connections. Established return traffic,
private/local networks, gateways, DNS and the current SSH client are protected.
EOF
}

main() {
    local action="menu" profile="safe" non_interactive=0 assume_yes=""
    local exception_entry=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --apply)
                action="apply"
                if [[ $# -ge 2 && "$2" != --* ]]; then profile="$2"; shift; fi
                shift
                ;;
            --profile)
                [[ $# -ge 2 ]] || { log ERROR "--profile requires lite, safe or full"; exit 2; }
                profile="$2"
                shift 2
                ;;
            --update) action="update"; shift ;;
            --restore) action="restore"; shift ;;
            --status) action="status"; shift ;;
            --disable) action="disable"; shift ;;
            --uninstall) action="uninstall"; shift ;;
            --add-exception)
                action="add-exception"
                [[ $# -ge 2 ]] || { log ERROR "--add-exception requires an IP/CIDR"; exit 2; }
                exception_entry="$2"
                shift 2
                ;;
            --remove-exception)
                action="remove-exception"
                [[ $# -ge 2 ]] || { log ERROR "--remove-exception requires an IP/CIDR"; exit 2; }
                exception_entry="$2"
                shift 2
                ;;
            --non-interactive) non_interactive=1; shift ;;
            --yes|-y) assume_yes="--yes"; shift ;;
            --help|-h) usage; return 0 ;;
            *)
                log ERROR "Unknown option: $1"
                usage
                exit 2
                ;;
        esac
    done

    case "$action" in
        menu)
            require_root
            install_dependencies
            acquire_lock
            show_menu
            ;;
        apply)
            require_root
            install_dependencies
            acquire_lock
            apply_blocklist "$profile" "$((1 - non_interactive))"
            ;;
        update)
            require_root
            ensure_runtime
            acquire_lock
            if [[ -f "$DISABLED_FILE" ]]; then
                log INFO "Blocking is disabled; scheduled update skipped."
                return 0
            fi
            [[ -f "$PROFILE_FILE" ]] && profile=$(cat "$PROFILE_FILE")
            apply_blocklist "$profile" 0
            ;;
        restore)
            acquire_lock
            restore_state
            ;;
        status)
            show_status
            ;;
        disable)
            require_root
            acquire_lock
            disable_blocking "$assume_yes"
            ;;
        uninstall)
            require_root
            acquire_lock
            uninstall_all "$assume_yes"
            ;;
        add-exception)
            require_root
            acquire_lock
            add_exception "$exception_entry"
            ;;
        remove-exception)
            require_root
            acquire_lock
            remove_exception "$exception_entry"
            ;;
    esac
}

if [[ "${AS_ABUSE_LIB:-0}" != "1" ]]; then
    main "$@"
fi