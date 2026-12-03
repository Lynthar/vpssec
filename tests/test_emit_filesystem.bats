#!/usr/bin/env bats
# The checks the filesystem audit emits for file capabilities on a host that
# cannot list them, pinned as the whole "<id> <status> <severity>" set it records.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/filesystem.sh"
}

# Production runs every audit inside a condition, where a failing command does not abort.
_audit() {
    if "$@"; then :; fi
}

# Run "$@" on a PATH with no getcap. The check probes it with command -v, which
# _vpssec_absent_command does not mask, so each PATH directory holding getcap
# is swapped for a directory of links to everything else in it.
_without_getcap() {
    local dir farm path="" n=0
    local -a dirs=()
    IFS=: read -ra dirs <<<"$PATH"
    for dir in "${dirs[@]}"; do
        if [[ -e "$dir/getcap" ]]; then
            farm="$BATS_TEST_TMPDIR/no-getcap-$((n++))"
            mkdir -p "$farm"
            cp -s "$dir"/* "$farm"/ 2>/dev/null || true
            rm -f "$farm/getcap"
            dir="$farm"
        fi
        path+="${path:+:}$dir"
    done
    PATH="$path" "$@"
}

@test "filesystem emit: no getcap on the host is caps_unavailable" {
    _without_getcap _audit _fs_audit_caps

    [ "$(_vpssec_emitted filesystem.)" = "filesystem.caps_unavailable failed low" ]
}
