#!/usr/bin/env bats
# Promiscuous interfaces, by the kernel's count. A packet socket (libpcap, so tcpdump and most
# sniffers) raises `promiscuity` without the PROMISC flag, which only `ip link set promisc on`
# sets; a bridge raises it on every port. The fixture is a real capture with one of each.

load helpers.bash

setup() {
    _vpssec_load core/state.sh core/security_levels.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/networking.sh"
}

# `ip -d -o link show` printing the given file; any other ip call prints nothing.
_ip_links_from() {
    _vpssec_stub_script ip <<SH
[[ "\$*" == "-d -o link show" ]] && cat "$1"
exit 0
SH
}

_promisc_finding() {
    jq -r '[.[] | "\(.id): \(.desc // "")"] | join("\n")' "$VPSSEC_STATE/checks.json"
}

@test "promisc: a sniffer's packet socket counts, a bridge port does not" {
    # dummy0 is br0's port, dummy1 holds a PACKET_MR_PROMISC socket, dummy2 has promisc on.
    _ip_links_from "$(_vpssec_repo_root)/tests/fixtures/ip-d-o-link-promisc-debian12.txt"
    _net_audit_promisc
    [ "$(_promisc_finding)" = "networking.promiscuous_interface: Interfaces: dummy1 dummy2" ]
}

@test "promisc: none counted is the pass" {
    grep -v -e '^14:' -e '^15:' "$(_vpssec_repo_root)/tests/fixtures/ip-d-o-link-promisc-debian12.txt" \
        > "$BATS_TEST_TMPDIR/links"
    _ip_links_from "$BATS_TEST_TMPDIR/links"
    _net_audit_promisc
    [ "$(_promisc_finding)" = "networking.no_promisc: " ]
}

@test "promisc: Proxmox, LXD and plain bridges are promiscuous by design" {
    local name
    for name in br0 br1 vmbr0 vmbr1 lxdbr0; do
        printf '7: %s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group default qlen 1000\\    link/ether 02:00:00:00:00:07 brd ff:ff:ff:ff:ff:ff promiscuity 1  allmulti 0 minmtu 68 maxmtu 65535 \\    bridge forward_delay 1500 \n' \
            "$name" > "$BATS_TEST_TMPDIR/links"
        _ip_links_from "$BATS_TEST_TMPDIR/links"
        run _net_promiscuous_interfaces
        [ "$status" -eq 0 ] && [ -z "$output" ] || { echo "$name -> $output"; false; }
    done
}

@test "promisc: an interface any bridge holds is excluded whatever its name" {
    # Proxmox's VM taps and libvirt's vnet ports, enslaved like the physical NIC behind vmbr0.
    printf '9: %s: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq master vmbr0 state UP mode DEFAULT group default qlen 1000\\    link/ether 02:00:00:00:00:09 brd ff:ff:ff:ff:ff:ff promiscuity 1  allmulti 1 minmtu 68 maxmtu 9000 \\    tun type tap pi off vnet_hdr on persist off \\    bridge_slave state forwarding priority 32 cost 2 \n' \
        tap100i0 enp1s0 > "$BATS_TEST_TMPDIR/links"
    _ip_links_from "$BATS_TEST_TMPDIR/links"
    run _net_promiscuous_interfaces
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "promisc: the command it reads is the one the unknown finding names" {
    _vpssec_stub ip 1
    _net_audit_promisc
    [[ "$(_promisc_finding)" == "networking.promisc_unknown: "*"ip -d -o link show"* ]]
}
