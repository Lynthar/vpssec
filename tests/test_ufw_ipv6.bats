#!/usr/bin/env bats
# The IPv6-consistency check: /etc/default/ufw not turning IPv6 on, on a host with
# a global v6 address, means v6 traffic bypasses UFW entirely.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/ufw.sh"
    state_init
    DISTRO_UFW_DEFAULTS="$BATS_TEST_TMPDIR/default-ufw"
    _host_has_global_ipv6() { return 0; }
}

# The ipv6 check the audit emits for defaults file text $1: "<id> <status>".
_ipv6_check_for() {
    printf '%s\n' "$1" > "$DISTRO_UFW_DEFAULTS"
    _ufw_audit_ipv6_consistency >/dev/null
    jq -r '.[] | select(.id | startswith("ufw.ipv6_")) | "\(.id) \(.status)"' "$VPSSEC_STATE/checks.json"
}

# ---------- reading IPV6 as ufw does ----------

@test "ipv6 check: IPV6=yes is managed" {
    [ "$(_ipv6_check_for 'IPV6=yes')" = "ufw.ipv6_managed passed" ]
}

@test "ipv6 check: IPV6=no on a host with global v6 is a bypass" {
    [ "$(_ipv6_check_for 'IPV6=no')" = "ufw.ipv6_bypass failed" ]
}

@test "ipv6 check: no IPV6 line is off, as ufw reads it" {
    [ "$(_ipv6_check_for $'DEFAULT_INPUT_POLICY=DROP\nENABLED=yes')" = "ufw.ipv6_bypass failed" ]
}

@test "ipv6 check: the value is read in any case and with quotes" {
    [ "$(_ipv6_check_for 'IPV6=YES')" = "ufw.ipv6_managed passed" ]
    state_init
    [ "$(_ipv6_check_for 'IPV6="no"')" = "ufw.ipv6_bypass failed" ]
}

@test "ipv6 check: the last IPV6 line wins, as ufw reads it" {
    [ "$(_ipv6_check_for $'IPV6=yes\nIPV6=no')" = "ufw.ipv6_bypass failed" ]
}

@test "ipv6 check: IPv6 off on a host without global v6 is no traffic to bypass" {
    _host_has_global_ipv6() { return 1; }
    [ "$(_ipv6_check_for 'IPV6=no')" = "ufw.ipv6_no_traffic passed" ]
}

# ---------- _host_has_global_ipv6_from_text ----------

@test "global v6: detects scope global inet6" {
    local ip_out="2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP qlen 1000
    inet6 2001:db8::1/64 scope global
       valid_lft forever preferred_lft forever"
    run _host_has_global_ipv6_from_text "$ip_out"
    [ "$status" -eq 0 ]
}

@test "global v6: link-local only → not global" {
    # When `ip -6 addr show scope global` is invoked it filters out
    # link-local automatically, so this asserts our regex doesn't
    # falsely match link-local even if a caller doesn't filter.
    local ip_out="2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500
    inet6 fe80::1/64 scope link
       valid_lft forever preferred_lft forever"
    run _host_has_global_ipv6_from_text "$ip_out"
    [ "$status" -ne 0 ]
}

@test "global v6: empty output (no v6 at all) → not global" {
    run _host_has_global_ipv6_from_text ""
    [ "$status" -ne 0 ]
}

@test "global v6: multiple addresses, at least one global → detected" {
    local ip_out="2: eth0:
    inet6 fe80::1/64 scope link
    inet6 2001:db8::1/64 scope global"
    run _host_has_global_ipv6_from_text "$ip_out"
    [ "$status" -eq 0 ]
}
