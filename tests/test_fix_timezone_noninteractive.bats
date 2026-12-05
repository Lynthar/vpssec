#!/usr/bin/env bats
# Regression tests for _timezone_current, the timezone the audit reports, and
# for enable_ntp's chrony fallback, run as guide runs it with no terminal.

load helpers.bash

setup() {
    _vpssec_load
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/timezone.sh"

    etc=$(_vpssec_fake_etc)
    TZ_CONF="$etc/timezone"
    TZ_LOCALTIME="$etc/localtime"
    TZ_ZONEINFO="$etc/zoneinfo"
    mkdir -p "$TZ_ZONEINFO/Asia"
    : > "$TZ_ZONEINFO/Asia/Shanghai"

    unset TZ
}

# ---- the shared getter ----------------------------------------------

@test "timezone getter: timedatectl wins when it answers" {
    _vpssec_stub timedatectl 0 'Asia/Shanghai'
    printf 'Europe/Berlin\n' > "$TZ_CONF"

    run _timezone_current
    [ "$output" = "Asia/Shanghai|timedatectl" ]
}

@test "timezone getter: falls back to the timezone file" {
    _vpssec_stub timedatectl 0 ''
    printf 'Europe/Berlin\n' > "$TZ_CONF"

    run _timezone_current
    [ "$output" = "Europe/Berlin|$TZ_CONF" ]
}

@test "timezone getter: falls back to the localtime symlink" {
    _vpssec_stub timedatectl 0 ''
    ln -sf "$TZ_ZONEINFO/Asia/Shanghai" "$TZ_LOCALTIME"

    run _timezone_current
    [ "$output" = "Asia/Shanghai|$TZ_LOCALTIME" ]
}

@test "timezone getter: reports empty when nothing is configured" {
    _vpssec_stub timedatectl 0 ''

    run _timezone_current
    [ "${output%%|*}" = "" ]
}

# ---- enable_ntp's chrony fallback -------------------------------------

@test "enable_ntp: chrony comes from a refreshed index, and a failed refresh does not stop it" {
    _vpssec_stub timedatectl 1
    _vpssec_stub systemctl 0
    _vpssec_stub_script apt-get <<'SH'
case "$*" in
    *update*) exit 100 ;;
esac
exit 0
SH

    run _timezone_fix_enable_ntp
    [ "$status" -eq 0 ]
    _vpssec_stub_called apt-get 'update'
    _vpssec_stub_called apt-get 'install .*chrony'
}
