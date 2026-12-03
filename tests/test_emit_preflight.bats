#!/usr/bin/env bats
# The preflight checks a host emits, pinned as a whole set: id, status and severity
# of every preflight.* check one audit records. The listeners are real `ss -tlnp`
# output (Debian 12, sshd on 22); the network answers and every optional tool is there.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh core/security_levels.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/preflight.sh"
    VPSSEC_DISTRO_FAMILY=debian VPSSEC_PKG_MGR=apt
    _vpssec_stub curl 0
    _vpssec_stub whiptail 0
    _vpssec_stub lsof 0
    _vpssec_stub systemd-detect-virt 0 kvm
    export VPSSEC_TEST_SS="$(_vpssec_repo_root)/tests/fixtures/ss-tlnp-sshd-debian12.txt"
    _vpssec_stub_script ss <<'SH'
[[ "$*" == -tlnp ]] && cat "$VPSSEC_TEST_SS"
exit 0
SH
}

# The release /etc/os-release names: ID, VERSION_ID, VERSION_CODENAME. Its path is
# a literal in core/common.sh, so the three readers answer instead of the file.
_os_release() {
    export TEST_OS_ID="$1" TEST_OS_VERSION="$2" TEST_OS_CODENAME="$3"
    detect_os() { echo "$TEST_OS_ID"; }
    detect_os_version() { echo "$TEST_OS_VERSION"; }
    detect_os_codename() { echo "$TEST_OS_CODENAME"; }
}

# As the engine runs an audit: in a condition, which turns errexit off inside it.
_audit() { if "$@"; then :; fi; }

@test "Debian 10, long past its support: the OS is unsupported, the rest pass" {
    _os_release debian 10 buster
    _audit preflight_audit
    [ "$(_vpssec_emitted preflight.)" = "$(printf '%s\n' \
        'preflight.deps_ok passed low' \
        'preflight.network_ok passed low' \
        'preflight.os_unsupported failed low' \
        'preflight.ports_ok passed low')" ]
}

@test "Debian 13: the OS is supported and the listening ports are counted as a pass" {
    _os_release debian 13 trixie
    _audit preflight_audit
    [ "$(_vpssec_emitted preflight.)" = "$(printf '%s\n' \
        'preflight.deps_ok passed low' \
        'preflight.network_ok passed low' \
        'preflight.os_supported passed low' \
        'preflight.ports_ok passed low')" ]
}
