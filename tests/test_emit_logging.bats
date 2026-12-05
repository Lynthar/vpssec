#!/usr/bin/env bats
# The checks the logging audit emits for journald storage, logrotate and failed
# SSH logins, pinned as the whole "<id> <status> <severity>" set each audit records.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/logging.sh"
    # The logs logrotate must cover are the family's.
    VPSSEC_DISTRO_FAMILY=debian

    etc=$(_vpssec_fake_etc)
    JOURNAL_DIR="$BATS_TEST_TMPDIR/var/log/journal"
    JOURNALD_CONF="$etc/systemd/journald.conf"
    JOURNALD_CONF_D="$etc/systemd/journald.conf.d"
    LOGROTATE_CONF="$etc/logrotate.conf"
    LOGROTATE_D="$etc/logrotate.d"
    mkdir -p "$etc/systemd" "$LOGROTATE_D"
    # No syslog daemon runs.
    _vpssec_stub systemctl 3
    # systemd-analyze merges journald.conf with its drop-ins, as on the host.
    _vpssec_stub_script systemd-analyze <<SH
[[ "\$*" == *"cat-config systemd/journald.conf" ]] || exit 1
for f in "$JOURNALD_CONF" "$JOURNALD_CONF_D"/*.conf; do
    [[ -f "\$f" ]] && { echo "# \$f"; cat "\$f"; echo; }
done
exit 0
SH
}

# Production runs every audit inside a condition, where a failing command does not abort.
_audit() {
    if "$@"; then :; fi
}

# journalctl answers every query with the named captures, in order.
_journal_is() {
    local f files=()
    for f in "$@"; do
        files+=("$(_vpssec_repo_root)/tests/fixtures/journal-sshd-$f-debian13.txt")
    done
    _vpssec_stub_script journalctl <<<"cat $(printf '%q ' "${files[@]}")"
}

@test "logging emit: a journal directory and Storage=persistent is journald_persistent" {
    mkdir -p "$JOURNAL_DIR"
    printf '[Journal]\nStorage=persistent\n' > "$JOURNALD_CONF"

    _audit _logging_audit_journald

    [ "$(_vpssec_emitted logging.)" = "logging.journald_persistent passed low" ]
}

@test "logging emit: no journal directory and no Storage= is journald_volatile" {
    printf '[Journal]\n#Storage=auto\n' > "$JOURNALD_CONF"

    _audit _logging_audit_journald

    [ "$(_vpssec_emitted logging.)" = "logging.journald_volatile failed low" ]
}

@test "logging emit: logrotate rotating syslog, auth.log and dpkg.log is logrotate_ok" {
    _vpssec_stub logrotate 0
    printf 'weekly\nrotate 4\ninclude %s\n' "$LOGROTATE_D" > "$LOGROTATE_CONF"
    printf '/var/log/syslog\n/var/log/auth.log\n{\n\trotate 4\n}\n' > "$LOGROTATE_D/rsyslog"
    printf '/var/log/dpkg.log {\n\tmonthly\n}\n' > "$LOGROTATE_D/dpkg"

    _audit _logging_audit_logrotate

    [ "$(_vpssec_emitted logging.)" = "logging.logrotate_ok passed low" ]
}

@test "logging emit: no logrotate installed is logrotate_not_configured" {
    _vpssec_absent_command logrotate
    _vpssec_stub logrotate 0
    printf 'weekly\nrotate 4\n' > "$LOGROTATE_CONF"

    _audit _logging_audit_logrotate

    [ "$(_vpssec_emitted logging.)" = "logging.logrotate_not_configured failed low" ]
}

@test "logging emit: logrotate installed without logrotate.conf is logrotate_not_configured" {
    _vpssec_stub logrotate 0

    _audit _logging_audit_logrotate

    [ "$(_vpssec_emitted logging.)" = "logging.logrotate_not_configured failed low" ]
}

# sshd -T answering from the sshd_config lines given, with ssh.sh loaded as the
# engine's earlier ssh pass leaves it: whether sshd takes a password is its answer.
_sshd_says() {
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/ssh.sh"
    declare -gA VPSSEC_MODULE_LOADED=([ssh]=1)
    SSH_CONFIG="$etc/ssh/sshd_config"
    SSH_DROPIN_DIR="$etc/ssh/sshd_config.d"
    mkdir -p "$SSH_DROPIN_DIR"
    printf '%s\n' "$@" > "$SSH_CONFIG"
    _vpssec_stub_sshd_merging
}

@test "logging emit: 150 rejected logins in a day on a password-login host is ssh_many_failures" {
    _sshd_says 'PasswordAuthentication yes'
    _journal_is bruteforce

    _audit _logging_audit_ssh_logs

    [ "$(_vpssec_emitted logging.)" = "logging.ssh_many_failures failed low" ]
}

@test "logging emit: 150 rejected logins where sshd takes no password is ssh_logs_ok" {
    _sshd_says 'PasswordAuthentication no' 'KbdInteractiveAuthentication no'
    _journal_is bruteforce

    _audit _logging_audit_ssh_logs

    [ "$(_vpssec_emitted logging.)" = "logging.ssh_logs_ok passed low" ]
}

@test "logging emit: an sshd that cannot report its config counts as taking passwords" {
    _sshd_says 'PasswordAuthentication no' 'KbdInteractiveAuthentication no'
    _vpssec_stub sshd 255
    _journal_is bruteforce

    _audit _logging_audit_ssh_logs

    [ "$(_vpssec_emitted logging.)" = "logging.ssh_many_failures failed low" ]
}

@test "logging emit: six turned-away connections in a day is ssh_logs_ok" {
    _journal_is keyonly

    _audit _logging_audit_ssh_logs

    [ "$(_vpssec_emitted logging.)" = "logging.ssh_logs_ok passed low" ]
}
