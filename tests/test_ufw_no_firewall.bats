#!/usr/bin/env bats
# "No firewall" is one fact and gets one finding, carried by the id whose fix
# resolves it: ufw.disabled when UFW is installed, ufw.not_installed on
# Debian/Ubuntu, ufw.no_firewall elsewhere (no UFW fix offered there).

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh core/security_levels.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/ufw.sh"
    fw_backend() { echo none; }
}

_findings() { jq -r '[.[] | "\(.id) \(.severity) \(if (.fix_id // "") == "" then "-" else .fix_id end)"] | join(",")' "$VPSSEC_STATE/checks.json"; }

@test "no firewall, Debian, no UFW: one finding, the install" {
    VPSSEC_DISTRO_FAMILY=debian
    _vpssec_absent_command ufw
    ufw_audit
    [ "$(_findings)" = "ufw.not_installed medium ufw.install" ]
}

@test "no firewall, RHEL, no UFW: one finding and no UFW fix" {
    VPSSEC_DISTRO_FAMILY=rhel
    _vpssec_absent_command ufw
    ufw_audit
    [ "$(_findings)" = "ufw.no_firewall medium -" ]
}

@test "no firewall, Arch, UFW installed but off: only that it is disabled" {
    VPSSEC_DISTRO_FAMILY=arch
    _vpssec_stub ufw 0 "Status: inactive"
    ufw_audit
    [ "$(_findings)" = "ufw.disabled medium ufw.enable" ]
}

# ---------- what filters before the host: the cloud's own firewall ----------

_desc() { jq -r '.[-1].desc' "$VPSSEC_STATE/checks.json"; }

_CLOUD_UNKNOWN="Where a cloud firewall or security group already denies inbound traffic by default, a host firewall is defence in depth."

@test "behind a cloud firewall that denies by default, no host firewall is low and names it" {
    VPSSEC_DISTRO_FAMILY=debian
    VPSSEC_CLOUD_PROVIDER=gcp
    _vpssec_absent_command ufw
    ufw_audit
    [ "$(_findings)" = "ufw.not_installed low ufw.install" ]
    [ "$(_desc)" = "No firewall runs on this host, and UFW (the Debian/Ubuntu front-end) is not installed. On this cloud inbound traffic reaches the host only where a Google Cloud VPC firewall rule allows it, and a new instance's rules open only a few ports such as SSH; while yours still do, a host firewall is defence in depth." ]
}

@test "each listed cloud lowers each of the three findings" {
    VPSSEC_CLOUD_PROVIDER=oracle
    _vpssec_stub ufw 0 "Status: inactive"
    ufw_audit
    [ "$(_findings)" = "ufw.disabled low ufw.enable" ]
    [ "$(_desc)" = "UFW is installed but not enabled, and no other firewall runs on this host. On this cloud inbound traffic reaches the host only where the OCI security list or network security group allows it, and a new instance's rules open only a few ports such as SSH; while yours still do, a host firewall is defence in depth." ]

    local p
    _vpssec_absent_command ufw
    VPSSEC_DISTRO_FAMILY=rhel
    for p in aws azure gcp alibaba oracle; do
        VPSSEC_CLOUD_PROVIDER=$p
        state_init
        ufw_audit
        [ "$(_findings)" = "ufw.no_firewall low -" ] || { echo "$p: $(_findings)"; false; }
        [[ "$(_desc)" == "No firewall runs on this host. On this cloud inbound traffic reaches the host only where the "*" allows it, "* ]] ||
            [[ "$p" == gcp && "$(_desc)" == *" only where a Google Cloud VPC firewall rule allows it, "* ]]
    done
}

@test "a cloud whose default group can admit everything, or one not told apart, stays medium" {
    # Tencent's API-made CVM and Huawei's Sys-FullAccess: an allow-all group by default.
    local p
    VPSSEC_DISTRO_FAMILY=debian
    _vpssec_absent_command ufw
    for p in tencent huawei aws-or-compatible hetzner unknown; do
        VPSSEC_CLOUD_PROVIDER=$p
        state_init
        ufw_audit
        [ "$(_findings)" = "ufw.not_installed medium ufw.install" ] || { echo "$p: $(_findings)"; false; }
        [ "$(_desc)" = "No firewall runs on this host, and UFW (the Debian/Ubuntu front-end) is not installed. $_CLOUD_UNKNOWN" ]
    done
}

# ---------- what counts as a firewall: dropping what no rule admits ----------

# The real fw_backend over stubbed tools: ufw installed but off, no firewalld, no nft, and iptables
# listing the rules given one per argument, `-S INPUT` only that chain's lines, as the real tool does.
_iptables_rules() {
    source "$(_vpssec_repo_root)/core/distro.sh"
    _vpssec_stub ufw 0 "Status: inactive"
    _vpssec_stub systemctl 3
    _vpssec_absent_command nft
    printf '%s\n' "$@" > "$BATS_TEST_TMPDIR/iptables.out"
    _vpssec_stub_script iptables <<SH
case "\$*" in
    "-S") cat "$BATS_TEST_TMPDIR/iptables.out" ;;
    "-S INPUT") grep -E '^-[PA] INPUT ' "$BATS_TEST_TMPDIR/iptables.out" ;;
esac
exit 0
SH
}

# The same with nft listing the ruleset given one line per argument, and no iptables.
_nft_ruleset() {
    source "$(_vpssec_repo_root)/core/distro.sh"
    _vpssec_stub ufw 0 "Status: inactive"
    _vpssec_stub systemctl 3
    _vpssec_absent_command iptables
    printf '%s\n' "$@" > "$BATS_TEST_TMPDIR/nft.out"
    _vpssec_stub_script nft <<SH
[[ "\$*" == "list ruleset" ]] && cat "$BATS_TEST_TMPDIR/nft.out"
exit 0
SH
}

_backend_is() {
    run fw_backend
    [ "$status" -eq 0 ] && [ "$output" = "$1" ] || { echo "expected $1, got rc=$status '$output'"; false; }
}

@test "blocklists, rate limits and other tools' chains under an accept policy are no firewall" {
    local -a rules=(
        '-A INPUT -s 203.0.113.50/32 -j DROP'
        '-A INPUT -m set --match-set crowdsec-blacklists src -j DROP'
        '-A INPUT -j LIBVIRT_INP'
        '-A INPUT -p tcp -m tcp --dport 22 -m recent --update --seconds 60 --hitcount 5 -j DROP'
    )
    local r
    for r in "${rules[@]}"; do
        _iptables_rules '-P INPUT ACCEPT' "$r"
        _backend_is partial || { echo "$r"; false; }
    done
    _iptables_rules '-P INPUT ACCEPT' \
        '-A INPUT -m comment --comment "kubernetes health check service ports" -j KUBE-NODEPORTS' \
        '-A INPUT -j KUBE-FIREWALL'
    _backend_is partial
}

@test "crowdsec's and sshguard's nft blocklists are no firewall" {
    _nft_ruleset 'table ip crowdsec {' \
        '	set crowdsec-blacklists {' '		type ipv4_addr' '		flags timeout' '	}' \
        '	chain crowdsec-chain {' \
        '		type filter hook input priority filter - 10; policy accept;' \
        '		ip saddr @crowdsec-blacklists drop' '	}' '}'
    _backend_is partial
    _nft_ruleset 'table ip sshguard {' \
        '	set attackers {' '		type ipv4_addr' '		flags interval' '	}' \
        '	chain blacklist {' \
        '		type filter hook input priority filter - 10; policy accept;' \
        '		ip saddr @attackers drop' '	}' '}'
    _backend_is partial
}

@test "a blocklist alone is said, and the findings of a host without a firewall still follow" {
    _iptables_rules '-P INPUT ACCEPT' '-A INPUT -m set --match-set crowdsec-blacklists src -j DROP'
    VPSSEC_DISTRO_FAMILY=debian
    _vpssec_absent_command ufw
    ufw_audit
    [ "$(_findings)" = "ufw.firewall_unknown low -,ufw.not_installed medium ufw.install" ]
    [ "${CHECK_SCORE_CATEGORY[ufw.firewall_unknown]}" = "info" ]
    [[ "$(jq -r '.[0].title' "$VPSSEC_STATE/checks.json")" == *"only some"* ]]
}

@test "a blocklist beside an installed ufw that is off: ufw.enable is still offered" {
    _iptables_rules '-P INPUT ACCEPT' '-A INPUT -s 203.0.113.50/32 -j DROP'
    VPSSEC_DISTRO_FAMILY=debian
    ufw_audit
    [ "$(_findings)" = "ufw.firewall_unknown low -,ufw.disabled medium ufw.enable" ]
}

@test "a drop policy, or an unconditional DROP or REJECT the chain reaches, is a firewall" {
    _iptables_rules '-P INPUT DROP' '-A INPUT -i lo -j ACCEPT' \
        '-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT' '-A INPUT -p tcp --dport 22 -j ACCEPT'
    _backend_is iptables
    # RHEL's iptables-services ruleset: accept policy, the last rule rejects.
    _iptables_rules '-P INPUT ACCEPT' '-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT' \
        '-A INPUT -p icmp -j ACCEPT' '-A INPUT -i lo -j ACCEPT' \
        '-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT' \
        '-A INPUT -j REJECT --reject-with icmp-host-prohibited'
    _backend_is iptables
}

@test "an unconditional jump into a chain that ends in a drop is a firewall, a conditional one is not" {
    _iptables_rules '-P INPUT ACCEPT' '-N fw-in' '-A INPUT -j fw-in' \
        '-A fw-in -p tcp -m tcp --dport 22 -j ACCEPT' '-A fw-in -m comment --comment "default deny" -j DROP'
    _backend_is iptables
    _iptables_rules '-P INPUT ACCEPT' '-N fw-in' '-A INPUT -i eth1 -j fw-in' \
        '-A fw-in -p tcp -m tcp --dport 22 -j ACCEPT' '-A fw-in -j DROP'
    _backend_is partial
}

@test "a chain that returns, only accepts or is empty hands the packet back to the next rule" {
    _iptables_rules '-P INPUT ACCEPT' '-N pre' '-A INPUT -j pre' '-A INPUT -j DROP' \
        '-A pre -s 10.0.0.0/8 -j ACCEPT' '-A pre -j RETURN' '-A pre -j ACCEPT'
    _backend_is iptables
    _iptables_rules '-P INPUT ACCEPT' '-N LIBVIRT_INP' '-A INPUT -j LIBVIRT_INP' \
        '-A LIBVIRT_INP -i virbr0 -p udp -m udp --dport 53 -j ACCEPT'
    _backend_is none
    _iptables_rules '-P INPUT ACCEPT' '-N empty' '-A INPUT -j empty'
    _backend_is none
}

@test "a rule that only logs drops nothing" {
    _iptables_rules '-P INPUT ACCEPT' '-A INPUT -p tcp --dport 23 -j LOG --log-prefix "telnet "'
    _backend_is none
}

@test "what an earlier rule accepts outright never reaches the drop after it" {
    _iptables_rules '-P INPUT ACCEPT' '-A INPUT -j ACCEPT' '-A INPUT -j DROP'
    _backend_is none
    # A goto never comes back: falling off its chain ends INPUT under its accept policy.
    _iptables_rules '-P INPUT ACCEPT' '-N admin' '-A INPUT -g admin' '-A INPUT -j DROP' \
        '-A admin -s 198.51.100.0/24 -j ACCEPT'
    _backend_is none
}

@test "a queue hands the verdict to a program: dropping only some, not by default" {
    _iptables_rules '-P INPUT ACCEPT' '-A INPUT -j NFQUEUE --queue-num 0' '-A INPUT -j DROP'
    _backend_is partial
}

@test "a chain that jumps into itself is not followed forever" {
    _iptables_rules '-P INPUT ACCEPT' '-N loop' '-A INPUT -j loop' '-A loop -j loop'
    _backend_is partial
}

@test "nft: a drop policy, an unconditional drop or reject, or a jump into a chain ending in one, is a firewall" {
    _nft_ruleset 'table inet filter {' '	chain input {' \
        '		type filter hook input priority filter; policy drop;' '		tcp dport 22 accept' '	}' '}'
    _backend_is nftables
    _nft_ruleset 'table inet filter {' '	chain input {' \
        '		type filter hook input priority filter; policy accept;' \
        '		ct state established,related accept' '		tcp dport 22 accept' \
        '		counter packets 12 bytes 720 drop' '	}' '}'
    _backend_is nftables
    _nft_ruleset 'table inet filter {' '	chain input {' \
        '		type filter hook input priority filter; policy accept;' \
        '		tcp dport 22 accept' '		log prefix "[nftables] Inbound Denied: " counter packets 0 bytes 0 drop' '	}' '}'
    _backend_is nftables
    # iptables-nft listing a REJECT it has no native form for.
    _nft_ruleset 'table ip filter {' '	chain INPUT {' \
        '		type filter hook input priority filter; policy accept;' \
        '		counter packets 0 bytes 0 xt target "REJECT"' '	}' '}'
    _backend_is nftables
    _nft_ruleset 'table inet filter {' '	chain input {' \
        '		type filter hook input priority filter; policy accept;' \
        '		iif "lo" accept' '		reject with icmpx type admin-prohibited comment "default"' '	}' '}'
    _backend_is nftables
    _nft_ruleset 'table inet filter {' '	chain inbound {' '		tcp dport 22 accept' '		drop' '	}' \
        '	chain input {' '		type filter hook input priority filter; policy accept;' \
        '		iif "lo" accept' '		jump inbound' '	}' '}'
    _backend_is nftables
}

@test "nft: a conditional jump, or a rule that drops some, is not" {
    _nft_ruleset 'table inet filter {' '	chain inbound {' '		tcp dport 22 accept' '		drop' '	}' \
        '	chain input {' '		type filter hook input priority filter; policy accept;' \
        '		iifname "eth1" jump inbound' '	}' '}'
    _backend_is partial
    _nft_ruleset 'table inet filter {' '	chain input {' \
        '		type filter hook input priority filter; policy accept;' \
        '		ct state vmap { invalid : drop, established : accept, related : accept }' '	}' '}'
    _backend_is partial
    _nft_ruleset 'table inet filter {' '	chain input {' \
        '		type filter hook input priority filter; policy accept;' \
        '		accept' '		drop' '	}' '}'
    _backend_is none
    _nft_ruleset 'table inet filter {' '	chain input {' \
        '		type filter hook input priority filter; policy accept;' \
        '		queue num 0' '		drop' '	}' '}'
    _backend_is partial
}

@test "nft: a goto never comes back, an empty chain hands the packet on" {
    _nft_ruleset 'table inet filter {' '	chain admin {' '		ip saddr 198.51.100.0/24 accept' '	}' \
        '	chain input {' '		type filter hook input priority filter; policy accept;' \
        '		goto admin' '		drop' '	}' '}'
    _backend_is none
    _nft_ruleset 'table inet filter {' '	chain empty {' '	}' \
        '	chain input {' '		type filter hook input priority filter; policy accept;' \
        '		jump empty' '	}' '}'
    _backend_is none
}

@test "nft: a verdict map declared after the input chain is no rule of it" {
    _nft_ruleset 'table inet filter {' '	chain input {' \
        '		type filter hook input priority filter; policy accept;' '		tcp dport 22 accept' '	}' \
        '' '	map portmap {' '		type inet_service : verdict' \
        '		elements = { 22 : accept, 23 : drop }' '	}' '}'
    _backend_is none
}

@test "nft: only an ip or inet table filters IPv4" {
    _nft_ruleset 'table ip6 filter {' '	chain INPUT {' \
        '		type filter hook input priority filter; policy drop;' \
        '		iifname "lo" counter packets 0 bytes 0 accept' '	}' '}'
    _backend_is none
}
