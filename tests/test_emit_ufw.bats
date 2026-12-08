#!/usr/bin/env bats
# The ufw checks a host emits, pinned as whole sets: id, status and severity of
# every ufw.* check one audit records. Active-ufw hosts answer from real ufw
# 0.36.2 captures (Debian 12, LC_ALL=C): `status`, `status verbose`, the rule store.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh core/security_levels.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/ufw.sh"
    VPSSEC_DISTRO_FAMILY=debian
    FX="$(_vpssec_repo_root)/tests/fixtures"
    unset SSH_CONNECTION SSH_CLIENT
    # ufw manages both families, as Debian ships it; the host's own file is not read.
    DISTRO_UFW_DEFAULTS="$BATS_TEST_TMPDIR/default-ufw"
    printf 'IPV6=yes\n' > "$DISTRO_UFW_DEFAULTS"
    # sshd listens on 22. get_ssh_ports asks systemd first, which no unit answers.
    SSH_CONFIG="$BATS_TEST_TMPDIR/sshd_config"
    SSH_DROPIN_DIR="$BATS_TEST_TMPDIR/sshd_config.d"
    printf 'Port 22\n' > "$SSH_CONFIG"
    _vpssec_stub_sshd_merging
    _vpssec_stub systemctl 3
}

# An active ufw holding the rules ufw itself wrote for capture $1.
_ufw_active_as() {
    export UFW_STATUS="$FX/ufw-status-$1-debian12.txt"
    export UFW_STATUS_VERBOSE="$FX/ufw-status-verbose-$1-debian12.txt"
    UFW_USER_RULES="$FX/ufw-user-rules-$1-debian12.txt"
    UFW_USER6_RULES="$FX/ufw-user6-rules-$1-debian12.txt"
    _vpssec_stub_script ufw <<'SH'
case "$*" in
    status) cat "$UFW_STATUS" ;;
    "status verbose") cat "$UFW_STATUS_VERBOSE" ;;
esac
exit 0
SH
}

# As the engine runs an audit: in a condition, which turns errexit off inside it.
_audit() { if "$@"; then :; fi; }

@test "only web ports open while the session comes in on 22: no SSH rule, the rest pass" {
    _ufw_active_as web
    export SSH_CONNECTION="203.0.113.7 51234 198.51.100.10 22"
    _audit ufw_audit
    [ "$(_vpssec_emitted ufw.)" = "$(printf '%s\n' \
        'ufw.default_deny passed low' \
        'ufw.firewall_active passed low' \
        'ufw.ipv6_managed passed low' \
        'ufw.no_ssh_rule failed low' \
        'ufw.rules_ok passed low')" ]
}

@test "SSH and MySQL open to anywhere: SSH is allowed, the database port is high" {
    _ufw_active_as ssh-mysql
    _audit ufw_audit
    [ "$(_vpssec_emitted ufw.)" = "$(printf '%s\n' \
        'ufw.default_deny passed low' \
        'ufw.firewall_active passed low' \
        'ufw.ipv6_managed passed low' \
        'ufw.permissive_rules failed high' \
        'ufw.ssh_allowed passed low')" ]
}

@test "only ports to review open to anywhere: listed, unscored, no permissive finding" {
    # SSH, 443, WireGuard on 51820/udp and Minecraft on 25565: what a host like this exists for.
    _ufw_active_as review
    _audit ufw_audit
    [ "$(_vpssec_emitted ufw.)" = "$(printf '%s\n' \
        'ufw.default_deny passed low' \
        'ufw.firewall_active passed low' \
        'ufw.ipv6_managed passed low' \
        'ufw.rules_to_review failed low' \
        'ufw.ssh_allowed passed low')" ]
    [ "$(jq -r '.[] | select(.id == "ufw.rules_to_review") | .desc' "$STATE_CHECKS_FILE")" = \
        "51820/udp open to Anywhere (review if needed); 25565/tcp open to Anywhere (review if needed)" ]
}

@test "ufw installed but inactive, nothing else filtering: only that it is disabled" {
    _vpssec_stub ufw 0 "Status: inactive"
    _vpssec_stub nft 0
    _vpssec_stub iptables 0 $'-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT'
    _audit ufw_audit
    [ "$(_vpssec_emitted ufw.)" = "ufw.disabled failed medium" ]
}
