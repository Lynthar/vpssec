#!/usr/bin/env bash
# Scheduling module: the at-job inventory. Cron entries are scanned for
# suspicious patterns by filesystem.sh (filesystem.suspicious_cron).

# --- Helpers ---

# Return at-job IDs (one per line). `atq` columns: id  date  queue  user
_sched_list_at_jobs() {
    command -v atq >/dev/null 2>&1 || return 0
    atq 2>/dev/null | awk '{print $1}'
}

# --- Audit ---

scheduling_audit() {
    local module="scheduling"

    print_item "$(i18n 'scheduling.check_at_jobs')"
    _sched_audit_at_jobs
}

_sched_audit_at_jobs() {
    if ! command -v atq >/dev/null 2>&1; then
        # at not installed → silent pass (the typical state)
        return
    fi

    local jobs
    jobs=$(_sched_list_at_jobs)

    if [[ -n "$jobs" ]]; then
        local count
        count=$(echo "$jobs" | wc -l)
        check_emit "scheduling.at_jobs_present" low failed \
            title="$(i18n 'scheduling.at_jobs_present' "count=$count")" \
            desc="$(i18n 'scheduling.at_jobs_present_desc' "list=$(echo "$jobs" | tr '\n' ' ')")" \
            suggestion="$(i18n 'scheduling.at_jobs_present_suggestion')"
        print_severity "low" "$(i18n 'scheduling.at_jobs_present' "count=$count")"
    else
        check_emit "scheduling.no_at_jobs" low passed
        print_ok "$(i18n 'scheduling.no_at_jobs')"
    fi
}

# --- Fix Functions — alert-only. ---

scheduling_fix() {
    local fix_id="$1"
    log_error "scheduling module has no automated fixes (fix_id=$fix_id)"
    return 1
}
