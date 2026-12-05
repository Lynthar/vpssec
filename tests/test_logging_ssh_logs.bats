#!/usr/bin/env bats
# Failed SSH logins, counted from sshd's own journal lines. Two fixtures are
# OpenSSH 10.0 on Debian 13 driven over loopback (key-only, password); the
# third is real brute-force traffic, addresses moved into 203.0.113.0/24.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh core/security_levels.sh
    i18n_load en_US
    state_init
    source "$(_vpssec_repo_root)/modules/logging.sh"
}

# journalctl answers with the named fixtures, in order.
_journal_is() {
    local f files=()
    for f in "$@"; do
        files+=("$(_vpssec_repo_root)/tests/fixtures/journal-sshd-$f-debian13.txt")
    done
    _vpssec_stub_script journalctl <<<"cat $(printf '%q ' "${files[@]}")"
}

@test "logging: a key-only host's turned-away connections are attempts" {
    # Unknown user, user outside AllowUsers, wrong key, MaxAuthTries of wrong
    # keys, IPv6, a user name carrying a fake address; the accepted key is not.
    _journal_is keyonly
    [ "$(_logging_get_failed_logins)" = "6 6" ]
}

@test "logging: a rejected password counts once, not again for its pam_unix lines" {
    # 1 + 3 + 6 + 1 (a key got in after it) + 2 from the first source again;
    # the port scan never reached authentication.
    _journal_is password
    [ "$(_logging_get_failed_logins)" = "13 4" ]
}

@test "logging: bots that close, reset or disconnect mid-auth are attempts" {
    _journal_is bots
    [ "$(_logging_get_failed_logins)" = "18 9" ]
}

# sshd -T answering from the sshd_config lines given, with ssh.sh loaded as the
# engine's earlier ssh pass leaves it.
_sshd_says() {
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/ssh.sh"
    declare -gA VPSSEC_MODULE_LOADED=([ssh]=1)
    SSH_CONFIG="$BATS_TEST_TMPDIR/sshd_config"
    SSH_DROPIN_DIR="$BATS_TEST_TMPDIR/sshd_config.d"
    printf '%s\n' "$@" > "$SSH_CONFIG"
    _vpssec_stub_sshd_merging
}

# "<id> <status> | <title> | <desc>" of each check recorded.
_records() {
    jq -r '.[] | "\(.id) \(.status) | \(.title) | \(.desc)"' "$VPSSEC_STATE/checks.json"
}

@test "logging: past the threshold where sshd takes passwords, the finding is the count and that fact" {
    _sshd_says 'PasswordAuthentication yes'
    _journal_is keyonly password bots
    _logging_audit_ssh_logs
    [ "$(_records)" = "logging.ssh_some_failures failed | 37 SSH login failures from 19 source(s) in last 24h | sshd accepts passwords here, so each of these could be a password guess" ]
}

@test "logging: where sshd takes no password, the same count passes as context" {
    _sshd_says 'PasswordAuthentication no' 'KbdInteractiveAuthentication no'
    _journal_is keyonly password bots
    _logging_audit_ssh_logs
    [ "$(_records)" = "logging.ssh_logs_ok passed | 37 SSH login failures from 19 source(s) in last 24h | sshd accepts no password here, so these attempts have no password to guess" ]
}

@test "logging: under the threshold the count passes with no verdict on it" {
    _journal_is keyonly
    _logging_audit_ssh_logs
    [ "$(_records)" = "logging.ssh_logs_ok passed | 6 SSH login failures from 6 source(s) in last 24h | " ]
}
