#!/usr/bin/env bats
# The checks the update audit emits for the package manager's lock and for pending
# updates, pinned as the whole "<id> <status> <severity>" set it records. The locks
# are real flocks that the kernel lists in /proc/locks, on stand-ins for apt's three.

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

# What the package manager answers: $1 updates pending, $2 of them security updates,
# an index refreshed $3 days ago (empty: never), and the security-suite answer $4.
# Globals, not locals: the audit's own `age` would shadow a local of that name.
_pending() {
    _t_pending=$1 _t_security=$2 _t_age=$3 _t_suite=${4:-0}
    pkg_update_count() { echo "$_t_pending"; }
    pkg_security_update_count() { echo "$_t_security"; }
    pkg_index_age_days() { [[ -z "$_t_age" ]] || echo "$_t_age"; }
    pkg_security_source() { return "$_t_suite"; }
}

_field() {
    jq -r --arg id "$1" --arg f "$2" '.[] | select(.id == $id) | .[$f] // ""' "$STATE_CHECKS_FILE"
}

@test "update emit: pending updates that a current count says are no security fix are routine" {
    _pending 5 0 1

    _audit _update_audit_available

    [ "$(_vpssec_emitted update.)" = "update.routine_updates_available failed low" ]
    [ "$(_field update.routine_updates_available title)" = "5 routine updates available" ]
    [[ "$(_field update.routine_updates_available desc)" == *"1 day(s) ago"* ]]
    [ -z "$(_field update.routine_updates_available fix_id)" ]
}

@test "update emit: dnf's zero vouches on its own: it answers -1 without updateinfo" {
    VPSSEC_PKG_MGR=dnf
    _pending 5 0 1 1

    _audit _update_audit_available

    [ "$(_vpssec_emitted update.)" = "update.routine_updates_available failed low" ]
}

@test "update emit: an index at the stale limit still vouches, one day past it does not" {
    _pending 5 0 "$UPDATE_INDEX_STALE_DAYS"
    _audit _update_audit_available
    [ "$(_vpssec_emitted update.)" = "update.routine_updates_available failed low" ]

    state_init
    _pending 5 0 $(( UPDATE_INDEX_STALE_DAYS + 1 ))
    _audit _update_audit_available
    [ "$(_vpssec_emitted update.)" = "update.updates_available failed low" ]
}

@test "update emit: zero from an index never refreshed cannot call them routine" {
    _pending 5 0 ""

    _audit _update_audit_available

    [ "$(_vpssec_emitted update.)" = "update.updates_available failed low" ]
}

@test "update emit: zero from sources without a security suite cannot call them routine" {
    _distro_osrelease_field() { echo trixie; }
    _pending 5 0 1 1

    _audit _update_audit_available

    [ "$(_vpssec_emitted update.)" = "$(printf '%s\n' \
        'update.no_security_source failed low' 'update.updates_available failed low')" ]
}

@test "update emit: zero from a security-suite question left unanswered cannot either" {
    _pending 5 0 1 2

    _audit _update_audit_available

    [ "$(_vpssec_emitted update.)" = "update.updates_available failed low" ]
}

@test "update emit: no security channel at all, as on Arch, cannot either" {
    VPSSEC_PKG_MGR=pacman
    _pending 5 -1 1

    _audit _update_audit_available

    [ "$(_vpssec_emitted update.)" = "update.updates_available failed low" ]
}

@test "update emit: a pending security update is medium, high on a stale index" {
    _pending 5 2 1
    _audit _update_audit_available
    [ "$(_vpssec_emitted update.)" = "update.updates_available failed medium" ]
    [ "$(_field update.updates_available fix_id)" = "update.apply_security" ]

    state_init
    _pending 5 2 $(( UPDATE_INDEX_STALE_DAYS + 1 ))
    _audit _update_audit_available
    [ "$(_vpssec_emitted update.)" = "update.updates_available failed high" ]
}
