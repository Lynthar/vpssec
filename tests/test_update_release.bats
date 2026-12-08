#!/usr/bin/env bats
# Where the release stands in its security support, read from distro-info-data's
# tables as Debian 12 and Ubuntu 24.04 ship them (recorded 2026-12-08). A date in
# them is the last day of its phase, as python3-distro-info reads it.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh core/security_levels.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/update.sh"
    UPDATE_DISTRO_INFO_DIR="$BATS_TEST_TMPDIR/distro-info"
    mkdir -p "$UPDATE_DISTRO_INFO_DIR"
    cp "$(_vpssec_repo_root)/tests/fixtures/distro-info-debian-debian12.csv" "$UPDATE_DISTRO_INFO_DIR/debian.csv"
    cp "$(_vpssec_repo_root)/tests/fixtures/distro-info-ubuntu-ubuntu2404.csv" "$UPDATE_DISTRO_INFO_DIR/ubuntu.csv"
}

# Production runs every audit inside a condition, where a failing command does not abort.
_audit() {
    if "$@"; then :; fi
}

# A host of distribution $1 whose os-release names series $2, audited on date $3.
# Globals, not locals: the overrides run after this function has returned.
_host() {
    VPSSEC_DISTRO_ID=$1 _t_series=$2 _t_today=$3
    _distro_osrelease_field() { [[ "$1" == VERSION_CODENAME ]] && echo "$_t_series"; }
    _update_today() { echo "$_t_today"; }
    state_init
    _audit _update_audit_release
}

_field() {
    jq -r --arg id "$1" --arg f "$2" '.[] | select(.id == $id) | .[$f] // ""' "$STATE_CHECKS_FILE"
}

# ---- Debian: eol 2026-07-11, eol-lts 2028-06-30 for bookworm ----------------

@test "debian: on its eol day the release is still in regular security support" {
    _host debian bookworm 2026-07-11

    [ "$(_vpssec_emitted update.)" = "update.release_supported passed low" ]
    [ "$(_field update.release_supported title)" = "Debian 12 (bookworm) is within its security support period" ]
    [[ "$(_field update.release_supported desc)" == *2026-07-11* ]]
}

@test "debian: the day after eol it is under Debian LTS: low, naming both dates" {
    _host debian bookworm 2026-07-12

    [ "$(_vpssec_emitted update.)" = "update.release_eol failed low" ]
    local desc
    desc=$(_field update.release_eol desc)
    [[ "$desc" == *"ended on 2026-07-11"* ]]
    [[ "$desc" == *"until 2028-06-30"* ]]
    [[ "$desc" == *"some architectures and packages"* ]]
    [ -z "$(_field update.release_eol fix_id)" ]
}

@test "debian: on its eol-lts day it is still under LTS, the day after it has none" {
    _host debian bookworm 2028-06-30
    [ "$(_vpssec_emitted update.)" = "update.release_eol failed low" ]

    _host debian bookworm 2028-07-01
    [ "$(_vpssec_emitted update.)" = "update.release_eol failed high" ]
    [[ "$(_field update.release_eol desc)" == *"ended on 2028-06-30"*"ELTS"* ]]
    [ -z "$(_field update.release_eol fix_id)" ]
}

@test "debian: a release that never had LTS is high the day after eol" {
    # lenny: eol 2012-02-06, no eol-lts.
    _host debian lenny 2012-02-07

    [ "$(_vpssec_emitted update.)" = "update.release_eol failed high" ]
    [[ "$(_field update.release_eol desc)" == *"ended on 2012-02-06"* ]]
}

# ---- Ubuntu: noble eol 2029-05-31, eol-esm 2034-04-25 ------------------------

@test "ubuntu: on its eol day the release is in standard support" {
    _host ubuntu noble 2029-05-31

    [ "$(_vpssec_emitted update.)" = "update.release_supported passed low" ]
    [ "$(_field update.release_supported title)" = "Ubuntu 24.04 LTS (noble) is within its security support period" ]
    [[ "$(_field update.release_supported desc)" == *2029-05-31* ]]
}

@test "ubuntu: past standard support only ESM has updates: medium, through its last day" {
    _host ubuntu noble 2029-06-01
    [ "$(_vpssec_emitted update.)" = "update.release_eol failed medium" ]
    local desc
    desc=$(_field update.release_eol desc)
    [[ "$desc" == *"ended on 2029-05-31"*"Ubuntu Pro"*"until 2034-04-25"* ]]

    _host ubuntu noble 2034-04-25
    [ "$(_vpssec_emitted update.)" = "update.release_eol failed medium" ]
}

@test "ubuntu: the day after eol-esm it is high" {
    _host ubuntu noble 2034-04-26

    [ "$(_vpssec_emitted update.)" = "update.release_eol failed high" ]
    [ "$(_field update.release_eol desc)" = "$(i18n update.release_eol_desc_ubuntu date=2034-04-25)" ]
}

@test "ubuntu: an interim release has no ESM and is high the day after eol" {
    # questing: eol 2026-07-09, no eol-esm.
    _host ubuntu questing 2026-07-10

    [ "$(_vpssec_emitted update.)" = "update.release_eol failed high" ]
    [[ "$(_field update.release_eol desc)" == *"ended on 2026-07-09"* ]]
}

@test "ubuntu: a server is supported until eol-server where that is later than eol" {
    # lucid: eol 2013-05-09, eol-server 2015-04-30, no eol-esm.
    _host ubuntu lucid 2014-01-01
    [ "$(_vpssec_emitted update.)" = "update.release_supported passed low" ]
    [[ "$(_field update.release_supported desc)" == *2015-04-30* ]]

    _host ubuntu lucid 2015-05-01
    [ "$(_vpssec_emitted update.)" = "update.release_eol failed high" ]
}

# ---- what claims nothing -----------------------------------------------------

@test "no distro-info-data installed: nothing is claimed" {
    rm -rf "$UPDATE_DISTRO_INFO_DIR"
    _host debian bookworm 2030-01-01

    [ -z "$(_vpssec_emitted update.)" ]
}

@test "a series the table does not list: nothing is claimed" {
    _host debian kali-rolling 2030-01-01
    [ -z "$(_vpssec_emitted update.)" ]

    _host ubuntu "" 2030-01-01
    [ -z "$(_vpssec_emitted update.)" ]
}

@test "a release with no end date yet, testing or sid: nothing is claimed" {
    _host debian forky 2030-01-01
    [ -z "$(_vpssec_emitted update.)" ]

    _host debian sid 2030-01-01
    [ -z "$(_vpssec_emitted update.)" ]
}

@test "neither Debian nor Ubuntu: nothing is claimed, whatever the tables hold" {
    # Ubuntu's distro-info-data also ships devuan.csv.
    cp "$UPDATE_DISTRO_INFO_DIR/debian.csv" "$UPDATE_DISTRO_INFO_DIR/devuan.csv"
    cp "$UPDATE_DISTRO_INFO_DIR/debian.csv" "$UPDATE_DISTRO_INFO_DIR/rocky.csv"
    _host devuan bookworm 2030-01-01
    [ -z "$(_vpssec_emitted update.)" ]

    _host rocky bookworm 2030-01-01
    [ -z "$(_vpssec_emitted update.)" ]
}

@test "the tables are read by their header: an added column changes nothing" {
    # Ubuntu's table already carries eol-legacy beyond the three read here.
    awk -F, -v OFS=, '{ $6 = (NR == 1 ? "eol-extra" : "1999-01-01") OFS $6; print }' \
        "$(_vpssec_repo_root)/tests/fixtures/distro-info-debian-debian12.csv" \
        > "$UPDATE_DISTRO_INFO_DIR/debian.csv"
    _host debian bookworm 2026-07-12

    [ "$(_vpssec_emitted update.)" = "update.release_eol failed low" ]
    [[ "$(_field update.release_eol desc)" == *"until 2028-06-30"* ]]
}

@test "the tables are read by their header: quoted fields read as their text" {
    sed -e 's/[^,]*/"&"/g' "$(_vpssec_repo_root)/tests/fixtures/distro-info-ubuntu-ubuntu2404.csv" \
        > "$UPDATE_DISTRO_INFO_DIR/ubuntu.csv"
    _host ubuntu noble 2029-06-01

    [ "$(_vpssec_emitted update.)" = "update.release_eol failed medium" ]
    [ "$(_field update.release_eol title)" = "Ubuntu 24.04 LTS (noble) is past standard support; security updates come only through ESM" ]
}

@test "a date that is not one is no date" {
    local row=12,Bookworm,bookworm,2021-08-14,2023-06-10
    sed -i "s/^$row,2026-07-11,2028-06-30,/$row,2026-07-11,TBA,/" "$UPDATE_DISTRO_INFO_DIR/debian.csv"
    _host debian bookworm 2026-07-12
    [ "$(_vpssec_emitted update.)" = "update.release_eol failed high" ]

    sed -i "s/^$row,2026-07-11,/$row,TBA,/" "$UPDATE_DISTRO_INFO_DIR/debian.csv"
    _host debian bookworm 2030-01-01
    [ -z "$(_vpssec_emitted update.)" ]
}

@test "today is the host's date: a table entry far behind or ahead of it decides" {
    VPSSEC_DISTRO_ID=debian
    _distro_osrelease_field() { echo far; }
    printf '%s\n' 'version,codename,series,created,release,eol,eol-lts,eol-elts' \
        '99,Far,far,1990-01-01,1991-01-01,2999-12-31' > "$UPDATE_DISTRO_INFO_DIR/debian.csv"
    _audit _update_audit_release
    [ "$(_vpssec_emitted update.)" = "update.release_supported passed low" ]

    state_init
    printf '%s\n' 'version,codename,series,created,release,eol,eol-lts,eol-elts' \
        '99,Far,far,1990-01-01,1991-01-01,2000-01-01' > "$UPDATE_DISTRO_INFO_DIR/debian.csv"
    _audit _update_audit_release
    [ "$(_vpssec_emitted update.)" = "update.release_eol failed high" ]
}

@test "both release checks score nothing" {
    [ "${CHECK_SCORE_CATEGORY[update.release_supported]}" = "info" ]
    [ "${CHECK_SCORE_CATEGORY[update.release_eol]}" = "info" ]
}

@test "the update audit asks where the release stands" {
    _update_audit_apt_lock() { :; }
    _update_audit_available() { :; }
    _update_audit_unattended() { :; }
    _update_audit_reboot() { :; }
    VPSSEC_DISTRO_ID=debian
    _distro_osrelease_field() { echo bookworm; }
    _update_today() { echo 2026-07-12; }

    _audit update_audit

    [ "$(_vpssec_emitted update.)" = "update.release_eol failed low" ]
}
