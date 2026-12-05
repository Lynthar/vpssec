#!/usr/bin/env bash
# vpssec - VPS Security Check & Hardening Tool
# Timezone module - timezone and time synchronization checks
# Copyright (c) 2024

# Named rather than inlined: this is the seam that lets a test point the
# module at a scratch tree instead of the host's real /etc.
TZ_CONF="/etc/timezone"
TZ_LOCALTIME="/etc/localtime"
# systemd-timesyncd touches this on every successful synchronisation.
TZ_TIMESYNC_SYNCED="/run/systemd/timesync/synchronized"

# --- Timezone Audit ---

timezone_audit() {
    local module="timezone"

    # Check current timezone
    print_item "$(i18n 'timezone.checking_timezone')"
    _timezone_check_current

    # Check NTP synchronization
    print_item "$(i18n 'timezone.checking_ntp')"
    _timezone_check_ntp
}

# Effective system timezone as "<tz>|<source>"; <tz> empty when unconfigured.
_timezone_current() {
    local tz=""
    local src=""

    # Try to get timezone from timedatectl
    if check_command timedatectl; then
        tz=$(timedatectl show --property=Timezone --value 2>/dev/null)
        src="timedatectl"
    fi

    # Fallback to /etc/timezone
    if [[ -z "$tz" ]] && [[ -f "$TZ_CONF" ]]; then
        tz=$(tr -d '[:space:]' < "$TZ_CONF" 2>/dev/null)
        src="$TZ_CONF"
    fi

    # Fallback to TZ environment or localtime symlink
    if [[ -z "$tz" ]]; then
        if [[ -L "$TZ_LOCALTIME" ]]; then
            tz=$(readlink "$TZ_LOCALTIME" | sed 's|.*/zoneinfo/||')
            src="$TZ_LOCALTIME"
        elif [[ -n "${TZ:-}" ]]; then
            tz="${TZ:-}"
            src="TZ env"
        fi
    fi

    printf '%s|%s\n' "$tz" "$src"
}

# The timezone, as context: one passed check whatever the zone, its desc saying
# when it is UTC. A host where no zone is named records nothing, since
# /etc/localtime may still be a copied zone file and "UTC" would then be wrong.
_timezone_check_current() {
    local current_tz="" tz_source="" desc=""
    IFS='|' read -r current_tz tz_source <<< "$(_timezone_current)"

    if [[ -z "$current_tz" ]]; then
        log_info "Timezone: none named"
        return 0
    fi

    # Changing a set timezone is the operator's call, so the command is given.
    if [[ "$current_tz" == "UTC" || "$current_tz" == "Etc/UTC" ]]; then
        desc=$(i18n 'timezone.utc_note')
    fi
    check_emit "timezone.configured" low passed \
        title="$(i18n 'timezone.current_timezone' "tz=$current_tz")" \
        desc="$desc" \
        suggestion="$(i18n 'timezone.change_timezone_cmd')"
    print_ok "$(i18n 'timezone.current_timezone' "tz=$current_tz")"

    log_info "Timezone: $current_tz (source: $tz_source)"
}

# Is unit $1 running: 0 yes, 1 no (is-active exits 3, or 4 for no such unit),
# 2 systemctl could not answer (no systemd, or no systemctl at all).
_timezone_unit_active() {
    local rc=0
    systemctl is-active --quiet "$1" 2>/dev/null || rc=$?
    case "$rc" in
        0) return 0 ;;
        3|4) return 1 ;;
        *) return 2 ;;
    esac
}

# Echoes "<status> <service>". status: synced, active_not_synced, active
# (running, sync not asked: openntpd), sync_unknown (running, its sync state
# unreadable), none when no NTP daemon runs, or unqueryable when systemctl could not say.
_timezone_ntp_state() {
    # The daemon is whichever unit runs. timedated's NTP=yes means "some unit
    # in ntp-units.d runs", chrony's included, so it never names the daemon.
    local unit rc service="" failed=0
    for unit in systemd-timesyncd chrony chronyd ntpsec ntp ntpd openntpd; do
        rc=0
        _timezone_unit_active "$unit" || rc=$?
        if (( rc == 0 )); then
            service="$unit"
            break
        fi
        (( rc == 2 )) && failed=1
    done
    if [[ -z "$service" ]]; then
        if (( failed )); then echo "unqueryable"; else echo "none"; fi
        return 0
    fi

    local synced tracking peers
    case "$service" in
        systemd-timesyncd)
            # timedated needs D-Bus; without it, the file timesyncd touches decides.
            synced=$(timedatectl show --property=NTPSynchronized --value 2>/dev/null) || synced=""
            case "$synced" in
                yes) echo "synced $service" ;;
                no)  echo "active_not_synced $service" ;;
                *)   if [[ -e "$TZ_TIMESYNC_SYNCED" ]]; then echo "synced $service"
                     else echo "sync_unknown $service"; fi ;;
            esac ;;
        chrony|chronyd)
            # Unit active but chronyc unqueryable: the daemon IS running, and
            # whether it is synchronised went unasked.
            if ! tracking=$(chronyc tracking 2>/dev/null) || ! grep -qi 'Leap status' <<<"$tracking"; then
                echo "sync_unknown chrony"
            elif grep -qiE 'Leap status[[:space:]]*:[[:space:]]*(Normal|Insert|Delete)' <<<"$tracking"; then
                echo "synced chrony"
            else
                echo "active_not_synced chrony"
            fi ;;
        ntpsec|ntp|ntpd)
            # ntpq exits 0 whatever the peers' state. Its peer table answered when
            # the header names refid; a * (or o, PPS) tally marks the system peer.
            peers=$(ntpq -pn 2>/dev/null) || peers=""
            if ! grep -q 'refid' <<<"$peers"; then
                echo "sync_unknown ntpd"
            elif grep -q '^[*o]' <<<"$peers"; then
                echo "synced ntpd"
            else
                echo "active_not_synced ntpd"
            fi ;;
        openntpd)
            echo "active openntpd" ;;
    esac
}

# Pass condition of timezone.enable_ntp: some NTP daemon is on. Synced is
# NOT required — sync takes minutes, so a re-check right after would fail.
_timezone_ntp_enabled() {
    local ntp_status
    read -r ntp_status _ <<<"$(_timezone_ntp_state)"
    [[ "$ntp_status" != "none" && "$ntp_status" != "unqueryable" ]]
}

# Check NTP synchronization
_timezone_check_ntp() {
    local ntp_status ntp_service
    read -r ntp_status ntp_service <<<"$(_timezone_ntp_state)"

    if [[ "$ntp_status" == "synced" || "$ntp_status" == "active" ]]; then
        check_emit "timezone.ntp_synced" low passed \
            title="$(i18n 'timezone.ntp_synced' "service=$ntp_service")"
        print_ok "$(i18n 'timezone.ntp_synced' "service=$ntp_service")"
    elif [[ "$ntp_status" == "active_not_synced" ]]; then
        check_emit "timezone.ntp_not_synced" low failed \
            desc="$(i18n 'timezone.ntp_not_synced_desc' "service=$ntp_service")" \
            suggestion="$(i18n 'timezone.fix_check_ntp')"
        print_warn "$(i18n 'timezone.ntp_not_synced')"
    elif [[ "$ntp_status" == "unqueryable" || "$ntp_status" == "sync_unknown" ]]; then
        # Not a "no": nothing could be asked, so no score and no fix.
        local why='timezone.ntp_state_unknown_desc'
        [[ "$ntp_status" == "sync_unknown" ]] && why='timezone.ntp_sync_unknown_desc'
        check_emit "timezone.ntp_state_unknown" low failed \
            desc="$(i18n "$why" "service=$ntp_service")"
        print_warn "$(i18n 'timezone.ntp_state_unknown')"
    else
        check_emit "timezone.ntp_disabled" low failed \
            desc="$(i18n 'timezone.ntp_disabled_desc')" \
            suggestion="$(i18n 'timezone.fix_enable_ntp')" \
            fix="timezone.enable_ntp"
        print_warn "$(i18n 'timezone.ntp_disabled')"
    fi

    log_info "NTP status: $ntp_status (service: $ntp_service)"
}

# --- Timezone Fix ---

timezone_fix() {
    local fix_id="$1"

    case "$fix_id" in
        timezone.enable_ntp)
            _timezone_fix_enable_ntp
            ;;
        *)
            log_error "Unknown fix: $fix_id"
            return 1
            ;;
    esac
}

# Fix: Enable NTP synchronization
_timezone_fix_enable_ntp() {
    print_info "$(i18n 'timezone.enabling_ntp')"

    # Check if systemd-timesyncd is available
    if check_command timedatectl; then
        local was_on
        was_on=$(timedatectl show --property=NTP --value 2>/dev/null)
        if timedatectl set-ntp true; then
            print_ok "$(i18n 'timezone.ntp_enabled')"
            [[ "$was_on" == "yes" ]] || record_undo timezone.enable_ntp "timedatectl set-ntp false"
            return 0
        fi
    fi

    # set-ntp needs D-Bus to reach timedated; an installed timesyncd starts without
    # it, and chrony is no stand-in: Debian's chrony package removes systemd-timesyncd.
    if [[ -n "$(systemctl list-unit-files --no-legend systemd-timesyncd.service 2>/dev/null)" ]]; then
        local was_enabled
        was_enabled=$(systemctl is-enabled systemd-timesyncd 2>/dev/null) || true
        if systemctl enable --now systemd-timesyncd &>/dev/null; then
            print_ok "$(i18n 'timezone.ntp_enabled')"
            if [[ "$was_enabled" == enabled ]]; then
                record_undo timezone.enable_ntp "systemctl stop systemd-timesyncd"
            else
                record_undo timezone.enable_ntp "systemctl disable --now systemd-timesyncd"
            fi
            return 0
        fi
        print_error "$(i18n 'timezone.ntp_enable_failed')"
        return 1
    fi

    # No timesyncd: chrony, installed first if it is missing
    local -a missing=()
    mapfile -t missing < <(pkg_missing chrony)
    apt_refresh_index
    if apt_install chrony; then
        systemctl enable chrony &>/dev/null
        systemctl start chrony &>/dev/null
        print_ok "$(i18n 'timezone.chrony_installed')"
        (( ${#missing[@]} )) && record_undo timezone.enable_ntp "$(pkg_remove_hint "${missing[@]}")"
        return 0
    fi

    print_error "$(i18n 'timezone.ntp_enable_failed')"
    return 1
}

# No sync_time fix: a fix_id no check emits is unreachable through the engine
# while still being advertised by `vpssec help`. The actionable case is
# handled by timezone.enable_ntp, whose check does emit its fix_id.
