#!/usr/bin/env bats
# sshd's dead-session probes as ssh_audit reports them: ClientAliveInterval and
# ClientAliveCountMax are judged, TCPKeepAlive is stated in every record. sshd -T
# answers from a table; every other sub-audit is stubbed to nothing.

load helpers.bash

setup() {
    _vpssec_load core/security_levels.sh core/state.sh
    i18n_load en_US
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/ssh.sh"
    declare -gA SSH_STUB=()
    _ssh_get_config() { printf '%s\n' "${SSH_STUB[$1]-$2}"; }
    _vpssec_stub sshd   # ssh_audit skips everything on a host without one
    local fn
    for fn in _ssh_audit_password_auth _ssh_audit_root_login _ssh_audit_pubkey \
              _ssh_audit_admin_user _ssh_audit_empty_password _ssh_audit_max_auth_tries \
              _ssh_audit_login_grace_time _ssh_audit_match_overrides _ssh_audit_algorithms \
              _ssh_audit_access_control _ssh_audit_port; do
        eval "$fn() { :; }"
    done
}

# "<id> <status> <severity> | <desc> | <suggestion>" of each probe record ssh_audit leaves.
_probes() {
    run ssh_audit
    [ "$status" -eq 0 ]
    jq -r '.[] | select(.id | test("^ssh[.](client_alive|tcp_keepalive)"))
        | "\(.id) \(.status) \(.severity) | \(.desc) | \(.suggestion)"' "$STATE_CHECKS_FILE"
}

@test "client alive: sshd's defaults leave TCPKeepAlive as the only probe, and say so" {
    [ "$(_probes)" = "ssh.client_alive_disabled failed low | ClientAliveInterval=0: sshd never probes an unresponsive client through the encrypted channel, so ClientAliveCountMax has no effect. TCPKeepAlive=yes is the only probe left: the kernel's, unencrypted and spoofable, which by default notices a dead client after over two hours | $(i18n ssh.client_alive_disabled_suggestion)" ]
}

@test "client alive: with TCPKeepAlive off as well, nothing notices a dead client" {
    SSH_STUB[TCPKeepAlive]=no
    SSH_STUB[ClientAliveCountMax]=2
    [ "$(_probes)" = "ssh.client_alive_disabled failed low | ClientAliveInterval=0: sshd never probes an unresponsive client through the encrypted channel, so ClientAliveCountMax has no effect. TCPKeepAlive=no as well: nothing notices a dead client, and its session stays open | $(i18n ssh.client_alive_disabled_suggestion)" ]
}

@test "client alive: the probe on and CountMax 2 passes, with TCPKeepAlive stated" {
    SSH_STUB[ClientAliveInterval]=300
    SSH_STUB[ClientAliveCountMax]=2
    SSH_STUB[TCPKeepAlive]=no
    [ "$(_probes)" = "ssh.client_alive_ok passed low | ClientAliveCountMax=2, TCPKeepAlive=no | " ]
}

@test "client alive: CountMax 3 fails, with TCPKeepAlive stated" {
    SSH_STUB[ClientAliveInterval]=300
    SSH_STUB[ClientAliveCountMax]=3
    [ "$(_probes)" = "ssh.client_alive_high failed low | ClientAliveCountMax=3 (recommended: 2 or less), TCPKeepAlive=yes | Set ClientAliveCountMax to 2 in /etc/ssh/sshd_config.d/" ]
}

@test "client alive: a non-numeric CountMax fails, never aborts" {
    SSH_STUB[ClientAliveInterval]=300
    SSH_STUB[ClientAliveCountMax]=abc
    [ "$(_probes)" = "ssh.client_alive_high failed low | ClientAliveCountMax=abc (recommended: 2 or less), TCPKeepAlive=yes | Set ClientAliveCountMax to 2 in /etc/ssh/sshd_config.d/" ]
}

@test "client alive: a non-numeric ClientAliveInterval counts as the probe being off" {
    SSH_STUB[ClientAliveInterval]=abc
    run _ssh_client_alive_on
    [ "$status" -ne 0 ]
    # 09 is not octal: read as a number with a leading 0, bash would refuse it.
    SSH_STUB[ClientAliveInterval]=09
    _ssh_client_alive_on
}
