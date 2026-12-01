#!/usr/bin/env bats
# The predicates on ufw's own rule tuples, per address family: what the audit and
# the three ufw fixes ask "is this port let in?". Reading an outbound rule as inbound
# coverage locks the operator out; missing a LIMIT or logged rule rewrites it.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/ufw.sh"
    UFW_USER_RULES="$BATS_TEST_TMPDIR/user.rules"
    UFW_USER6_RULES="$BATS_TEST_TMPDIR/user6.rules"
    : > "$UFW_USER_RULES"
    : > "$UFW_USER6_RULES"
    # ufw manages both families, as shipped; the host's own defaults file is not read.
    DISTRO_UFW_DEFAULTS="$BATS_TEST_TMPDIR/default-ufw"
    printf 'IPV6=yes\n' > "$DISTRO_UFW_DEFAULTS"
    # Rule sources are matched against an address through ssh.sh.
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/ssh.sh"
    declare -gA VPSSEC_MODULE_LOADED=([ssh]=1)
}

# One tuple, in the format ufw writes to user.rules ($1) or user6.rules ($1=6).
_tuple() {
    local file="$UFW_USER_RULES"
    [[ "$1" == 6 ]] && { file="$UFW_USER6_RULES"; shift; }
    printf '### tuple ### %s\n' "$*" >> "$file"
}

@test "ALLOW and LIMIT on the port both count" {
    _tuple allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
    _ufw_admits_port 22
    : > "$UFW_USER_RULES"
    _tuple limit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
    _ufw_admits_port 22 open
}

@test "a rule only in user6.rules still counts" {
    _tuple 6 limit tcp 22 ::/0 any ::/0 in
    _ufw_admits_port 22
}

@test "DENY, outbound and routed rules never count" {
    _tuple deny tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
    _tuple allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 out
    _tuple route:allow any any 0.0.0.0/0 any 0.0.0.0/0 in_eth0!out_eth1
    _vpssec_refute _ufw_admits_port 22
}

@test "port lists, ranges and any-protocol rules are understood" {
    _tuple allow tcp 80,22,443 0.0.0.0/0 any 0.0.0.0/0 in
    _ufw_admits_port 22
    : > "$UFW_USER_RULES"
    _tuple allow tcp 2000:3000 0.0.0.0/0 any 0.0.0.0/0 in
    _ufw_admits_port 2222
    _vpssec_refute _ufw_admits_port 22
    : > "$UFW_USER_RULES"
    _tuple allow any 22 0.0.0.0/0 any 0.0.0.0/0 in
    _ufw_admits_port 22
}

@test "a UDP-only rule does not admit TCP" {
    _tuple allow udp 22 0.0.0.0/0 any 0.0.0.0/0 in
    _vpssec_refute _ufw_admits_port 22
}

@test "another port, or no rules at all, does not count" {
    _tuple allow tcp 2200 0.0.0.0/0 any 0.0.0.0/0 in
    _vpssec_refute _ufw_admits_port 22
    rm -f "$UFW_USER_RULES" "$UFW_USER6_RULES"
    _vpssec_refute _ufw_admits_port 22
}

@test "interface, source and destination limits count for 'any' but not for 'open'" {
    _tuple allow any any 0.0.0.0/0 any 0.0.0.0/0 in_tailscale0
    _ufw_admits_port 22
    _vpssec_refute _ufw_admits_port 22 open
    : > "$UFW_USER_RULES"
    _tuple allow any any 0.0.0.0/0 any 203.0.113.5 in
    _ufw_admits_port 22
    _vpssec_refute _ufw_admits_port 22 open
    : > "$UFW_USER_RULES"
    _tuple allow tcp 22 10.1.1.1 any 0.0.0.0/0 in
    _ufw_admits_port 22
    _vpssec_refute _ufw_admits_port 22 open
}

@test "an app profile rule carries its resolved port, and a comment field is skipped" {
    _tuple allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in comment=6f7073
    _ufw_admits_port 22
    _ufw_admits_port 22 open
}

@test "the SSH check needs every port sshd listens on, not just one" {
    get_ssh_ports() { printf '22\n2222\n'; }
    _tuple allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
    _vpssec_refute _ufw_ssh_allowed
    _tuple limit tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in
    _ufw_ssh_allowed
}

@test "IPV6=no: the IPv6 store counts for nothing" {
    # ufw then loads no IPv6 rules, so a tuple left there opens nothing.
    _tuple 6 allow tcp 22 ::/0 any ::/0 in
    _ufw_admits_port 22
    printf 'IPV6=no\n' > "$DISTRO_UFW_DEFAULTS"
    _vpssec_refute _ufw_admits_port 22
    get_ssh_ports() { echo 22; }
    _vpssec_refute _ufw_ssh_allowed
}

@test "a rule that also logs lets its port in" {
    local act
    for act in allow_log limit_log allow_log-all; do
        : > "$UFW_USER_RULES"
        _tuple "$act" tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
        _ufw_admits_port 22 open
    done
    : > "$UFW_USER_RULES"
    _tuple deny_log tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
    _vpssec_refute _ufw_admits_port 22
}

@test "each family is asked on its own: an SSH port open in one is unopened in the other" {
    get_ssh_ports() { printf '22\n2222\n'; }
    _tuple 6 allow tcp 22 ::/0 any ::/0 in
    _tuple allow tcp 2222 0.0.0.0/0 any 0.0.0.0/0 in
    _tuple 6 limit tcp 2222 ::/0 any ::/0 in
    run _ufw_ssh_ports_unopened
    [ "$output" = "22 v4" ]
    : > "$UFW_USER6_RULES"
    run _ufw_ssh_ports_unopened
    [ "$output" = $'22\n2222 v6' ]
    _vpssec_refute _ufw_admits_port 22 open tcp v6
    _ufw_admits_port 2222 open tcp v4
}

@test "a source port restriction keeps a rule from counting as open" {
    _tuple allow tcp 22 0.0.0.0/0 1024:65535 0.0.0.0/0 in
    _ufw_admits_port 22
    _vpssec_refute _ufw_admits_port 22 open
}

@test "a session is let in by the first rule matching its address, as ufw decides" {
    _tuple allow tcp 22 0.0.0.0/0 any 203.0.113.0/24 in
    _ufw_admits_source 22 203.0.113.9
    _vpssec_refute _ufw_admits_source 22 198.51.100.9
    _vpssec_refute _ufw_admits_source 2222 203.0.113.9
    : > "$UFW_USER_RULES"
    _tuple deny tcp 22 0.0.0.0/0 any 203.0.113.9 in
    _tuple allow tcp 22 0.0.0.0/0 any 203.0.113.0/24 in
    _vpssec_refute _ufw_admits_source 22 203.0.113.9
    _ufw_admits_source 22 203.0.113.10
}

@test "a rule the source address alone cannot settle never lets a session in" {
    # The arrival interface, destination address and source port are unknown: an
    # allow there is passed over, a deny there stops the search.
    _tuple allow any any 0.0.0.0/0 any 0.0.0.0/0 in_tailscale0
    _tuple allow tcp 22 198.51.100.10 any 203.0.113.9 in
    _tuple allow tcp 22 0.0.0.0/0 2000 203.0.113.9 in
    _vpssec_refute _ufw_admits_source 22 203.0.113.9
    _tuple deny any any 0.0.0.0/0 any 0.0.0.0/0 in_eth0
    _tuple allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
    _vpssec_refute _ufw_admits_source 22 203.0.113.9
}

@test "an IPv6 session is judged by the IPv6 store, and only while ufw manages IPv6" {
    _tuple allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in
    _tuple 6 allow any 22 ::/0 any 2001:db8::/32 in
    _ufw_admits_source 22 2001:db8:5::9
    _vpssec_refute _ufw_admits_source 22 2001:db9::9
    printf 'IPV6=no\n' > "$DISTRO_UFW_DEFAULTS"
    _vpssec_refute _ufw_admits_source 22 2001:db8:5::9
}
