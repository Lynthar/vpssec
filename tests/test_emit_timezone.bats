#!/usr/bin/env bats
# The checks the timezone audit emits for the system timezone, pinned as the
# whole "<id> <status> <severity>" set it records.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/timezone.sh"

    etc=$(_vpssec_fake_etc)
    TZ_CONF="$etc/timezone"
    TZ_LOCALTIME="$etc/localtime"
    unset TZ
}

# Production runs every audit inside a condition, where a failing command does not abort.
_audit() {
    if "$@"; then :; fi
}

@test "timezone emit: timedatectl naming a zone other than UTC is configured" {
    _vpssec_stub timedatectl 0 'Asia/Singapore'

    _audit _timezone_check_current

    [ "$(_vpssec_emitted timezone.)" = "timezone.configured passed low" ]
    [ -z "$(jq -r '.[0].desc' "$STATE_CHECKS_FILE")" ]
}

@test "timezone emit: UTC is the same configured check, its desc saying UTC" {
    _vpssec_stub timedatectl 0 'Etc/UTC'

    _audit _timezone_check_current

    [ "$(_vpssec_emitted timezone.)" = "timezone.configured passed low" ]
    [ "$(jq -r '.[0].desc' "$STATE_CHECKS_FILE")" = "$(i18n timezone.utc_note)" ]
}

@test "timezone emit: no timedatectl, timezone file, localtime link or TZ records nothing" {
    _vpssec_absent_command timedatectl
    _vpssec_stub timedatectl 0 'Asia/Singapore'

    _audit _timezone_check_current

    [ -z "$(_vpssec_emitted timezone.)" ]
}
