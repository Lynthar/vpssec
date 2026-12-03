#!/usr/bin/env bats
# The cloud checks a GCP host emits, pinned as a whole set: id, status and severity
# of every cloud.* check one audit records. No vendor agent runs, the metadata
# service has no user-data (404), and the host firewall is read from its tools.

load helpers.bash

setup() {
    _vpssec_load core/state.sh core/security_levels.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/cloud.sh"
    VPSSEC_CLOUD_PROVIDER=gcp
    # Not a container: the real check reads /.dockerenv, which every CI container has.
    _cloud_imds_in_container() { return 1; }
    _vpssec_stub pgrep 1
    _vpssec_stub systemctl 3
    _vpssec_stub ps 0 $'systemd\nsshd\ncron\nbash'
    _vpssec_stub_script curl <<'SH'
printf 'Not Found\n404'
SH
    _vpssec_stub ip6tables-save 0
    _vpssec_stub nft 0
}

# As the engine runs an audit: in a condition, which turns errexit off inside it.
_audit() { if "$@"; then :; fi; }

@test "a rule keeping non-root users off the metadata address: IMDS is restricted" {
    export VPSSEC_TEST_IPT="$(_vpssec_repo_root)/tests/fixtures/iptables-save-imds-owner-debian12.txt"
    _vpssec_stub_script iptables-save <<'SH'
cat "$VPSSEC_TEST_IPT"
SH
    _audit cloud_audit
    [ "$(_vpssec_emitted cloud.)" = "$(printf '%s\n' \
        'cloud.imds_restricted passed info' \
        'cloud.no_known_agents passed info' \
        'cloud.provider_detected passed info')" ]
}

@test "no firewall rule at all: IMDS is unrestricted" {
    _vpssec_stub iptables-save 0
    _audit cloud_audit
    [ "$(_vpssec_emitted cloud.)" = "$(printf '%s\n' \
        'cloud.imds_unrestricted failed low' \
        'cloud.no_known_agents passed info' \
        'cloud.provider_detected passed info')" ]
}
