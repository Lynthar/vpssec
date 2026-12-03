#!/usr/bin/env bats
# The checks the update audit emits for the package manager's lock, pinned as
# the whole "<id> <status> <severity>" set it records. The locks are real flocks
# that the kernel lists in /proc/locks, on stand-ins for apt's three lock files.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/update.sh"
    VPSSEC_PKG_MGR=apt

    etc=$(_vpssec_fake_etc)
    DISTRO_APT_LOCK_FILES=("$etc/lock-frontend" "$etc/lists-lock" "$etc/archives-lock")
    : > "$etc/lock-frontend"
    : > "$etc/lists-lock"
    : > "$etc/archives-lock"
}

teardown() {
    [[ -n "${holder:-}" ]] || return 0
    rm -f "$hold_sentinel"
    wait "$holder" 2>/dev/null || true
}

# Production runs every audit inside a condition, where a failing command does not abort.
_audit() {
    if "$@"; then :; fi
}

# Hold an flock on $1 from a live process, as apt does, until teardown removes
# the sentinel; returns once it is taken. A lock whose taker has exited is not
# listed in /proc/locks, so `exec 9>f; flock 9` would not stand in for apt.
_apt_holds() {
    local ready="$BATS_TEST_TMPDIR/lock-taken" i=0
    hold_sentinel="$BATS_TEST_TMPDIR/lock-hold"
    : > "$hold_sentinel"
    flock "$1" -c "touch '$ready'; while [ -e '$hold_sentinel' ]; do sleep 0.05; done" 3>&- &
    holder=$!
    until [[ -e "$ready" ]]; do
        (( ++i <= 200 )) || { printf 'the lock was never taken\n' >&2; return 1; }
        sleep 0.05
    done
}

@test "update emit: apt's frontend lock held by a running process is apt_locked" {
    _apt_holds "$etc/lock-frontend"

    _audit _update_audit_apt_lock

    [ "$(_vpssec_emitted update.)" = "update.apt_locked failed low" ]
}

@test "update emit: apt's lock files with no process holding them is apt_available" {
    _audit _update_audit_apt_lock

    [ "$(_vpssec_emitted update.)" = "update.apt_available passed low" ]
}
