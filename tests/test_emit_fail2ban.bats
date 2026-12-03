#!/usr/bin/env bats
# The fail2ban checks a host emits, pinned as a whole set: id, status and severity
# of every fail2ban.* check one audit records. fail2ban-client answers as 1.0.2 on
# Debian 12 does (captured), sshd -T from sshd_config through the merging stub.

load helpers.bash

setup() {
    _vpssec_load core/state.sh core/security_levels.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/fail2ban.sh"
    # The key-only test asks ssh.sh, which the engine has loaded by then.
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/ssh.sh"
    declare -gA VPSSEC_MODULE_LOADED=([ssh]=1)
    local etc
    etc=$(_vpssec_fake_etc)
    SSH_CONFIG="$etc/ssh/sshd_config"
    SSH_DROPIN_DIR="$etc/ssh/sshd_config.d"
    mkdir -p "$SSH_DROPIN_DIR"
    F2B_JAIL_LOCAL="$etc/fail2ban/jail.local"
    F2B_JAIL_D="$etc/fail2ban/jail.d"
    mkdir -p "$F2B_JAIL_D"
    printf '[sshd]\nenabled = true\n' > "$F2B_JAIL_D/defaults-debian.conf"
    export VPSSEC_TEST_F2B_STATUS="$(_vpssec_repo_root)/tests/fixtures/fail2ban-client-status-recidive-debian12.txt"
}

# fail2ban running and enabled under systemd; the server knows only the jails in
# the captured `status`, and answers any other jail as 1.0.2 does: 255.
_f2b_running() {
    _vpssec_stub_script systemctl <<'SH'
case "$*" in
    "is-active --quiet fail2ban"|"is-enabled --quiet fail2ban") exit 0 ;;
esac
exit 3
SH
    _vpssec_stub_script fail2ban-client <<'SH'
case "$*" in
    status) cat "$VPSSEC_TEST_F2B_STATUS"; exit 0 ;;
    "status recidive") exit 0 ;;
esac
echo "Sorry but the jail '${2:-}' does not exist"
exit 255
SH
}

# As the engine runs an audit: in a condition, which turns errexit off inside it.
_audit() { if "$@"; then :; fi; }

@test "password SSH, fail2ban running with the sshd jail turned off: the SSH jail is disabled" {
    printf 'PasswordAuthentication yes\n' > "$SSH_CONFIG"
    _vpssec_stub_sshd_merging
    printf '[sshd]\nenabled = false\n\n[recidive]\nenabled = true\n' > "$F2B_JAIL_LOCAL"
    _f2b_running
    _audit fail2ban_audit
    [ "$(_vpssec_emitted fail2ban.)" = "$(printf '%s\n' \
        'fail2ban.custom_config passed low' \
        'fail2ban.jails_active passed low' \
        'fail2ban.service_active passed low' \
        'fail2ban.ssh_jail_disabled failed low')" ]
}
