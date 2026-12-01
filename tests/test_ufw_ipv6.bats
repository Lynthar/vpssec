#!/usr/bin/env bats
# The IPv6-consistency check. With /etc/default/ufw not turning IPv6 on, ufw drops all
# IPv6 wherever ip6tables works when it starts, and filters none where it does not: on a
# host with a global v6 address the first cuts it off, the second lets it bypass ufw.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh core/security_levels.sh
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/ufw.sh"
    state_init
    DISTRO_UFW_DEFAULTS="$BATS_TEST_TMPDIR/default-ufw"
    _host_has_global_ipv6() { return 0; }
    _ip6tables_ufw_dropped
}

# ip6tables as ufw 0.36.2 leaves it with IPV6 off: every policy DROP, loopback alone admitted.
_ip6tables_ufw_dropped() {
    _vpssec_stub_script ip6tables <<SH
case "\$*" in
    "-S"|"-S INPUT") cat "$(_vpssec_repo_root)/tests/fixtures/ip6tables-S-ufw-ipv6-off-debian12.txt" ;;
    "-L INPUT -n") cat "$(_vpssec_repo_root)/tests/fixtures/ip6tables-L-INPUT-ufw-ipv6-off-debian12.txt" ;;
esac
exit 0
SH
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

@test "ipv6 check: IPV6=no on a host with global v6 is all IPv6 dropped, said and not scored" {
    [ "$(_ipv6_check_for 'IPV6=no')" = "ufw.ipv6_dropped failed" ]
    [ "$(jq -r '.[0].severity' "$VPSSEC_STATE/checks.json")" = "low" ]
    [ "${CHECK_SCORE_CATEGORY[ufw.ipv6_dropped]}" = "info" ]
}

@test "ipv6 check: no IPV6 line is off, as ufw reads it" {
    [ "$(_ipv6_check_for $'DEFAULT_INPUT_POLICY=DROP\nENABLED=yes')" = "ufw.ipv6_dropped failed" ]
}

@test "ipv6 check: the value is read in any case and with quotes" {
    [ "$(_ipv6_check_for 'IPV6=YES')" = "ufw.ipv6_managed passed" ]
    state_init
    [ "$(_ipv6_check_for 'IPV6="no"')" = "ufw.ipv6_dropped failed" ]
}

@test "ipv6 check: the last IPV6 line wins, as ufw reads it" {
    [ "$(_ipv6_check_for $'IPV6=yes\nIPV6=no')" = "ufw.ipv6_dropped failed" ]
}

@test "ipv6 check: where ip6tables cannot list INPUT, ufw filters no IPv6: a bypass" {
    # ufw's start runs the same `ip6tables -L INPUT -n` and skips IPv6 when it fails, or
    # when there is no ip6tables to run.
    _vpssec_stub ip6tables 3
    [ "$(_ipv6_check_for 'IPV6=no')" = "ufw.ipv6_bypass failed" ]
    [ "$(jq -r '.[0].severity' "$VPSSEC_STATE/checks.json")" = "medium" ]
}

@test "ipv6 check: an IPv6 INPUT that accepts by default is a bypass, whatever else it holds" {
    _vpssec_stub_script ip6tables <<'SH'
[[ "$*" == "-L INPUT -n" ]] && printf '%s\n' "Chain INPUT (policy ACCEPT)" \
    "target     prot opt source               destination         " \
    "ACCEPT     0    --  ::/0                 ::/0                "
exit 0
SH
    [ "$(_ipv6_check_for 'IPV6=no')" = "ufw.ipv6_bypass failed" ]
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
