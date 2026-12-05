#!/usr/bin/env bats
# Which public listeners are SSH. A process name is no evidence: any local user
# can set one (`sshd` included), and ss does not escape the quotes around it.
# The ports sshd listens on are what ssh.sh approved, so those are the exemption.

load helpers.bash

setup() {
    _vpssec_load core/state.sh core/security_levels.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/networking.sh"
    SSH_CONFIG="$BATS_TEST_TMPDIR/sshd_config"
    SSH_DROPIN_DIR="$BATS_TEST_TMPDIR/sshd_config.d"
    printf 'Port 2222\n' > "$SSH_CONFIG"
    _vpssec_stub_sshd_merging
    # get_ssh_ports asks systemd before sshd: with no stub the host's own
    # ssh.socket answers, and the CI runner's is active on 22.
    _vpssec_stub systemctl 3
}

# `ss -tulnpH` lines, as ss prints them, one argument each.
_ss_says() {
    printf '%s\n' "$@" > "$BATS_TEST_TMPDIR/ss.out"
    _vpssec_stub_script ss <<SH
cat "$BATS_TEST_TMPDIR/ss.out"
SH
}

_net_findings() {
    jq -r '[.[] | "\(.id): \(.desc // "")"] | join("\n")' "$VPSSEC_STATE/checks.json"
}

@test "listeners: a process named sshd on another port is not exempt" {
    _ss_says 'tcp   LISTEN 0      128          0.0.0.0:31337      0.0.0.0:*    users:(("sshd",pid=4243,fd=3))'
    _net_audit_listeners
    [[ "$(_net_findings)" == *"networking.public_listeners_present:"*"tcp/31337 (sshd)"* ]]
}

@test "listeners: a quote inside a process name does not cut the name short" {
    _ss_says 'tcp   LISTEN 0      511          0.0.0.0:6379       0.0.0.0:*    users:(("sshd"x",pid=4242,fd=6))'
    _net_audit_listeners
    [[ "$(_net_findings)" == *"networking.exposed_dangerous_ports:"*'tcp/6379 (sshd"x)'* ]]
}

@test "listeners: the port sshd listens on is SSH, whoever holds the socket" {
    # Ubuntu's socket activation: systemd, not sshd, owns the listener.
    _ss_says \
        'tcp   LISTEN 0      4096         0.0.0.0:2222       0.0.0.0:*    users:(("systemd",pid=1,fd=50))' \
        'tcp   LISTEN 0      4096            [::]:2222          [::]:*    users:(("systemd",pid=1,fd=51))'
    _net_audit_listeners
    [ "$(_net_findings)" = "networking.listeners_ok: " ]
}

@test "listeners: the SSH port on the host's public address is SSH too" {
    _ss_says 'tcp   LISTEN 0      4096    203.0.113.10:2222       0.0.0.0:*    users:(("systemd",pid=1,fd=50))'
    _net_audit_listeners
    [ "$(_net_findings)" = "networking.listeners_ok: " ]
}

@test "listeners: a UDP listener on the SSH port is not SSH" {
    _ss_says 'udp   UNCONN 0      0            0.0.0.0:2222       0.0.0.0:*    users:(("python3",pid=900,fd=3))'
    _net_audit_listeners
    [[ "$(_net_findings)" == *"udp/2222 (python3)"* ]]
}

# ---- unconnected UDP on the ephemeral range (zoro: sing-box's outbound sockets) ------

_ephemeral_range_is() { _vpssec_stub sysctl 0 "$(printf '%s\t%s' "$1" "$2")"; }

_zoro_udp() {
    _ss_says \
        'udp   UNCONN 0      0            0.0.0.0:11923      0.0.0.0:*    users:(("sing-box",pid=700,fd=9))' \
        'udp   UNCONN 0      0            0.0.0.0:52391      0.0.0.0:*    users:(("sing-box",pid=700,fd=12))' \
        'udp   UNCONN 0      0            0.0.0.0:34181      0.0.0.0:*'
}

_desc_of() { jq -r --arg id "$1" '.[] | select(.id == $id) | .desc' "$VPSSEC_STATE/checks.json"; }

@test "listeners: UDP on an ephemeral port is listed apart and unscored, the inbound stays medium" {
    _ephemeral_range_is 32768 60999
    _zoro_udp
    _net_audit_listeners
    [ "$(_desc_of networking.public_listeners_present)" = "Listening on a wildcard or public address (whether the host firewall lets it through is not checked here): udp/11923 (sing-box)" ]
    local note; note=$(_desc_of networking.udp_ephemeral_sockets)
    [[ "$note" == *"(32768-60999): udp/52391 (sing-box) udp/34181."* ]]
    [ "${CHECK_SCORE_CATEGORY[networking.udp_ephemeral_sockets]}" = "info" ]
}

@test "listeners: only TCP, or a port outside the range, is a listener whatever its number" {
    _ephemeral_range_is 32768 60999
    _ss_says \
        'tcp   LISTEN 0      4096         0.0.0.0:40000      0.0.0.0:*    users:(("xray",pid=812,fd=7))' \
        'udp   UNCONN 0      0            0.0.0.0:61000      0.0.0.0:*    users:(("wg",pid=0,fd=0))'
    _net_audit_listeners
    [[ "$(_desc_of networking.public_listeners_present)" == *"tcp/40000 (xray) udp/61000 (wg)" ]]
    [ -z "$(_desc_of networking.udp_ephemeral_sockets)" ]
}

@test "listeners: an unreadable ephemeral range keeps every UDP socket a listener" {
    _vpssec_stub sysctl 1
    _zoro_udp
    _net_audit_listeners
    [[ "$(_desc_of networking.public_listeners_present)" == *"udp/11923 (sing-box) udp/52391 (sing-box) udp/34181" ]]
    [ -z "$(_desc_of networking.udp_ephemeral_sockets)" ]
}

@test "listeners: ephemeral UDP alone still passes the listener check" {
    _ephemeral_range_is 32768 60999
    _ss_says 'udp   UNCONN 0      0            0.0.0.0:52391      0.0.0.0:*    users:(("sing-box",pid=700,fd=12))'
    _net_audit_listeners
    [ "$(jq -r '[.[] | "\(.id) \(.status)"] | join(",")' "$VPSSEC_STATE/checks.json")" = "networking.udp_ephemeral_sockets failed,networking.listeners_ok passed" ]
}

# ---- DHCP clients: the replies to a lease the host asked for ---------------------------

@test "listeners: the DHCPv6 and DHCP clients are no public listener, on any address" {
    # Debian 13's dhcpcd: udp/546 on each IPv6 address, link-local too, and udp/68.
    _ss_says \
        'udp   UNCONN 0      0      [2001:db8::1]:546         [::]:*    users:(("dhcpcd",pid=612,fd=11))' \
        'udp   UNCONN 0      0   [fe80::1%enp1s0]:546         [::]:*    users:(("dhcpcd",pid=612,fd=12))' \
        'udp   UNCONN 0      0       203.0.113.10:68       0.0.0.0:*    users:(("dhcpcd",pid=612,fd=10))'
    _net_audit_listeners
    [ "$(_net_findings)" = "networking.listeners_ok: " ]
}

@test "listeners: netstat's udp6 is UDP to the DHCPv6 exemption" {
    _net_have_ss() { return 1; }
    _vpssec_stub netstat 0 "$(printf '%s\n' \
        'udp6       0      0 2001:db8::1:546         :::*                                612/dhcpcd')"
    _net_audit_listeners
    [ "$(_net_findings)" = "networking.listeners_ok: " ]
}

@test "listeners: TCP on a DHCP client's port is a listener like any other" {
    _ss_says \
        'tcp   LISTEN 0      4096         0.0.0.0:68         0.0.0.0:*    users:(("nc",pid=700,fd=3))' \
        'tcp   LISTEN 0      4096            [::]:546           [::]:*    users:(("nc",pid=701,fd=3))'
    _net_audit_listeners
    [[ "$(_desc_of networking.public_listeners_present)" == *"tcp/68 (nc) tcp/546 (nc)" ]]
}

# ---- 1:1 NAT clouds: the default route's private address is the public one -------------

# `ip -4 -o route get` as iproute2 answers it on a VPC instance whose default route leaves from $1.
_default_route_from() {
    _vpssec_stub_script ip <<SH
[[ "\$*" == "-4 -o route get "* ]] || exit 1
echo "\${@: -1} via 172.31.0.1 dev eth0 src $1 uid 0 \\    cache "
SH
}

@test "listeners: on a tier1 cloud a service on the default route's private address is public" {
    VPSSEC_CLOUD_TIER=tier1
    _default_route_from 172.31.5.10
    _ss_says \
        'tcp   LISTEN 0      511      172.31.5.10:6379       0.0.0.0:*    users:(("redis-server",pid=811,fd=6))' \
        'tcp   LISTEN 0      4096     172.31.5.10:8080       0.0.0.0:*    users:(("java",pid=900,fd=9))'
    _net_audit_listeners
    local desc; desc=$(_desc_of networking.exposed_dangerous_ports)
    [[ "$desc" == *"tcp/6379@172.31.5.10 (redis-server)"*"172.31.5.10"*"NAT"* ]]
    [[ "$(_desc_of networking.public_listeners_present)" == *"tcp/8080@172.31.5.10 (java)"*"NAT"* ]]
    # Public there, so not listed a second time as private.
    [[ "$(_desc_of networking.public_listeners_present)" != *"$_PRIVATE"* ]]
}

@test "listeners: on a tier1 cloud with no route to ask, a private address is listed, not public" {
    VPSSEC_CLOUD_TIER=tier1
    _vpssec_stub ip 2
    _ss_says 'tcp   LISTEN 0      511      172.31.5.10:6379       0.0.0.0:*    users:(("redis-server",pid=811,fd=6))'
    _net_audit_listeners
    [ "$(_net_findings)" = "networking.public_listeners_present: $_PRIVATE tcp/6379@172.31.5.10 (redis-server)" ]
}

@test "listeners: the NAT note is left out when no listed service is bound there" {
    VPSSEC_CLOUD_TIER=tier1
    _default_route_from 172.31.5.10
    _ss_says 'tcp   LISTEN 0      511          0.0.0.0:6379       0.0.0.0:*    users:(("redis-server",pid=811,fd=6))'
    _net_audit_listeners
    [[ "$(_desc_of networking.exposed_dangerous_ports)" != *"NAT"* ]]
}

@test "listeners: other private addresses, or a cloud that does not NAT, are listed, not public" {
    VPSSEC_CLOUD_TIER=tier1
    _default_route_from 172.31.5.10
    _ss_says 'tcp   LISTEN 0      511       172.17.0.1:6379       0.0.0.0:*    users:(("redis-server",pid=811,fd=6))'
    _net_audit_listeners
    [ "$(_net_findings)" = "networking.public_listeners_present: $_PRIVATE tcp/6379@172.17.0.1 (redis-server)" ]

    state_init
    : > "$VPSSEC_STUB_LOG"
    VPSSEC_CLOUD_TIER=tier2
    _ss_says 'tcp   LISTEN 0      511      172.31.5.10:6379       0.0.0.0:*    users:(("redis-server",pid=811,fd=6))'
    _net_audit_listeners
    [ "$(_net_findings)" = "networking.public_listeners_present: $_PRIVATE tcp/6379@172.31.5.10 (redis-server)" ]
    _vpssec_refute _vpssec_stub_called ip
}

# ---- the unscored inventory: DNS, and every private network ---------------------------

_PUBLIC="Listening on a wildcard or public address (whether the host firewall lets it through is not checked here):"
_PRIVATE="Listening on a private address, reachable from that network, and from the internet too where a cloud maps a public address to it:"

@test "listeners: a resolver on 53 is listed like any other service, and the pass names no DNS" {
    # AdGuard Home on every address: an open resolver is DNS amplification's raw material.
    _ss_says \
        'udp   UNCONN 0      0                  *:53               *:*    users:(("AdGuardHome",pid=640,fd=9))' \
        'tcp   LISTEN 0      4096               *:53               *:*    users:(("AdGuardHome",pid=640,fd=10))'
    _net_audit_listeners
    [ "$(_net_findings)" = "networking.public_listeners_present: $_PUBLIC udp/53 (AdGuardHome) tcp/53 (AdGuardHome)" ]

    state_init
    _ss_says 'tcp   LISTEN 0      511          0.0.0.0:443        0.0.0.0:*    users:(("nginx",pid=641,fd=6))'
    _net_audit_listeners
    [ "$(jq -r '.[0].title' "$VPSSEC_STATE/checks.json")" = "Public listeners match expected services (SSH/HTTP/HTTPS)" ]
}

@test "listeners: private networks are listed after the public ones, dangerous ports unscored there" {
    _ss_says \
        'tcp   LISTEN 0      4096         0.0.0.0:8443       0.0.0.0:*    users:(("sing-box",pid=700,fd=7))' \
        'tcp   LISTEN 0      511         10.8.0.1:5432       0.0.0.0:*    users:(("postgres",pid=900,fd=5))' \
        'tcp   LISTEN 0      511    100.101.102.7:3000       0.0.0.0:*    users:(("grafana",pid=901,fd=8))' \
        'tcp   LISTEN 0      511  [fd7a:115c::5]:9100          [::]:*    users:(("node_exporter",pid=902,fd=3))' \
        'tcp   LISTEN 0      511    192.168.1.5:443        0.0.0.0:*    users:(("nginx",pid=641,fd=6))'
    _net_audit_listeners
    [ "$(_net_findings)" = "networking.public_listeners_present: $_PUBLIC tcp/8443 (sing-box) $_PRIVATE tcp/5432@10.8.0.1 (postgres) tcp/3000@100.101.102.7 (grafana) tcp/9100@fd7a:115c::5 (node_exporter)" ]
    [ "$(jq -r '.[0].title' "$VPSSEC_STATE/checks.json")" = "4 service(s) listening beyond loopback besides SSH/HTTP/HTTPS" ]
    [ "${CHECK_SCORE_CATEGORY[networking.public_listeners_present]}" = info ]
}

@test "listeners: link-local, loopback and an fc:: that is no ULA are no private network" {
    _ss_says \
        'tcp   LISTEN 0      511      169.254.1.1:8080       0.0.0.0:*    users:(("app",pid=900,fd=5))' \
        'tcp   LISTEN 0      511   [fe80::1%eth0]:8080          [::]:*    users:(("app",pid=900,fd=6))' \
        'tcp   LISTEN 0      511        127.0.0.53:53        0.0.0.0:*    users:(("systemd-resolve",pid=500,fd=14))' \
        'tcp   LISTEN 0      511       [fc::1]:8081          [::]:*    users:(("app",pid=900,fd=7))'
    _net_audit_listeners
    [ "$(_net_findings)" = "networking.listeners_ok: " ]
}
