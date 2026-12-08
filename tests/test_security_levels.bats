#!/usr/bin/env bats
# Tests for the fix-classification and score-category lookups in
# core/security_levels.sh. These maps are the contract between guide-mode UI and
# scoring: a regression auto-applies a fix that needs confirmation, or misscores.

load helpers

setup() {
    _vpssec_load core/security_levels.sh
}

# ---- get_fix_safety -------------------------------------------------

@test "get_fix_safety: known SAFE fix is 'safe'" {
    run get_fix_safety "ssh.disable_empty_password"
    [ "$status" -eq 0 ]
    [ "$output" = "safe" ]
}

@test "get_fix_safety: known CONFIRM fix is 'confirm'" {
    run get_fix_safety "ssh.harden_algorithms"
    [ "$output" = "confirm" ]
}

@test "get_fix_safety: known RISKY fix is 'risky'" {
    run get_fix_safety "ssh.disable_password_auth"
    [ "$output" = "risky" ]
}

@test "get_fix_safety: known ALERT_ONLY fix is 'alert_only'" {
    run get_fix_safety "malware.crypto_miner"
    [ "$output" = "alert_only" ]
}

@test "get_fix_safety: unknown fix_id is 'unknown'" {
    run get_fix_safety "nope.does_not_exist"
    [ "$output" = "unknown" ]
}

# ---- can_fix --------------------------------------------------------

@test "can_fix: safe fix can be auto-applied" {
    run can_fix "ssh.disable_empty_password"
    [ "$status" -eq 0 ]
}

@test "can_fix: alert-only fix cannot be auto-applied" {
    run can_fix "malware.crypto_miner"
    [ "$status" -ne 0 ]
}

@test "can_fix: unknown fix_id cannot be auto-applied" {
    run can_fix "totally.fake"
    [ "$status" -ne 0 ]
}

# ---- fix_requires_confirmation --------------------------------------

@test "fix_requires_confirmation: safe fix does NOT require confirm" {
    run fix_requires_confirmation "ssh.disable_empty_password"
    [ "$status" -ne 0 ]
}

@test "fix_requires_confirmation: confirm-class fix DOES require confirm" {
    run fix_requires_confirmation "ssh.harden_algorithms"
    [ "$status" -eq 0 ]
}

@test "fix_requires_confirmation: risky fix DOES require confirm" {
    run fix_requires_confirmation "ssh.disable_password_auth"
    [ "$status" -eq 0 ]
}

# ---- fix_is_risky ---------------------------------------------------

@test "fix_is_risky: safe fix is not risky" {
    run fix_is_risky "ssh.disable_empty_password"
    [ "$status" -ne 0 ]
}

@test "fix_is_risky: ufw enable IS risky" {
    run fix_is_risky "ufw.enable"
    [ "$status" -eq 0 ]
}

# ---- CHECK_SCORE_CATEGORY (unlisted ids: test_score.bats) -------------

@test "score category: SSH password_auth is required" {
    [ "${CHECK_SCORE_CATEGORY[ssh.password_auth_enabled]}" = "required" ]
}

@test "score category: docker.* is conditional" {
    [ "${CHECK_SCORE_CATEGORY[docker.privileged_containers]}" = "conditional" ]
}

@test "score category: ssh.x11 is info-only" {
    [ "${CHECK_SCORE_CATEGORY[ssh.x11_forwarding_enabled]}" = "info" ]
}

@test "score category: a clean cron scan is info, like the heuristic it answers" {
    # A scored pass let a pattern match that finds nothing raise the score.
    [ "${CHECK_SCORE_CATEGORY[filesystem.suspicious_cron]}" = "info" ]
    [ "${CHECK_SCORE_CATEGORY[filesystem.cron_ok]}" = "info" ]
}

@test "get_fix_safety: MaxAuthTries asks first, and its warning names IdentitiesOnly" {
    # Every key a client offers is an attempt; lowering the limit cuts off
    # clients with a full agent, so it may not apply unasked.
    [ "$(get_fix_safety ssh.set_max_auth_tries)" = confirm ]
    i18n_load zh_CN
    [[ "$(get_fix_warning ssh.set_max_auth_tries)" == *IdentitiesOnly* ]]
    i18n_load en_US
    [[ "$(get_fix_warning ssh.set_max_auth_tries)" == *IdentitiesOnly* ]]
}

@test "score category: a check vpssec could not answer scores nothing" {
    # Unknown, unreadable or unavailable is vpssec not seeing, not the host
    # failing: scored, it moves the score of a host nobody looked at.
    local id scored="" seen=0
    for id in "${!CHECK_SCORE_CATEGORY[@]}"; do
        [[ "$id" =~ (unknown|unreadable|unavailable|unreachable|incomplete|_failed)$ ]] || continue
        seen=$((seen + 1))
        [[ "${CHECK_SCORE_CATEGORY[$id]}" == "info" ]] || scored+="$id "
    done
    [ "$seen" -gt 10 ]
    [ -z "$scored" ] || { echo "scored though unanswered: $scored" >&2; return 1; }
}

@test "score category: a pass scores only where a failure of its check does" {
    # A scored pass on an unscored heuristic lets "nothing found" raise the score.
    # Ids pair by the function emitting them; an id held in a variable is unseen.
    # apparmor_enabled is exempt: its scored failure has a function of its own.
    local out pairs stray id
    out=$(awk '
        FNR == NR { cat[$1] = $2; next }
        FNR == 1 { file = FILENAME; sub(/.*\//, "", file) }
        /^[a-zA-Z_][a-zA-Z0-9_]*\(\) *\{/ { fn = file ":" substr($0, 1, index($0, "(") - 1) }
        match($0, /(^|[ \t])(check_emit|_malware_emit_finding) "[a-zA-Z0-9_.]+" [^ ]+ "?(passed|failed)"?/) {
            s = substr($0, RSTART, RLENGTH); split(s, q, "\"")
            c = (q[2] in cat) ? cat[q[2]] : "info"
            if (s ~ /passed"?$/) { if (c != "info") pass[fn] = pass[fn] " " q[2] }
            else { fails[fn]++; if (c != "info") scored[fn] = 1 }
        }
        END {
            for (f in pass) if (f in fails) n++
            print "pairs", n + 0
            for (f in pass) if ((f in fails) && !(f in scored)) print f ":" pass[f]
        }
    ' <(for id in "${!CHECK_SCORE_CATEGORY[@]}"; do echo "$id ${CHECK_SCORE_CATEGORY[$id]}"; done) \
        "$(_vpssec_repo_root)"/modules/*.sh)
    pairs=$(sed -n 's/^pairs //p' <<<"$out")
    stray=$(grep -v -e '^pairs ' -e '^baseline\.sh:_baseline_audit_apparmor:' <<<"$out" || true)
    [ "$pairs" -gt 30 ]
    [ -z "$stray" ] || { echo "scored pass, unscored failures: $stray" >&2; return 1; }
}

# Coverage invariant: the malware module is alert-only for everything it detects,
# so any malware.* fix_id referenced as a check's fix_id MUST land in
# FIX_ALERT_ONLY.

@test "malware.* findings are all alert_only or absent" {
    # Iterate over every fix_id we ship in any of the four maps and
    # confirm none of the malware ones fall outside ALERT_ONLY.
    local id
    for id in "${!FIX_SAFE[@]}" "${!FIX_CONFIRM[@]}" "${!FIX_RISKY[@]}"; do
        if [[ "$id" == malware.* ]]; then
            printf 'malware fix_id %s leaked out of ALERT_ONLY\n' "$id" >&2
            return 1
        fi
    done
}

# Every malware failure the module can emit, by id: the intrusion indicators must
# be drawn from these, and each of these must be one or a state of the tool itself.
_malware_failures() {
    grep -oE '_malware_emit_finding "malware\.[a-z0-9_]+" [^ ]+ failed' \
        "$(_vpssec_repo_root)/modules/malware.sh" | cut -d'"' -f2 | LC_ALL=C sort -u
}

@test "intrusion indicators: the malware hits score nothing, any other is a failure its module emits" {
    # Heuristic hits are unscored: the score measures configuration. A definite finding
    # (a second UID 0 account) keeps its category; an id nothing emits would lead nothing.
    local id stray=""
    (( ${#INTRUSION_CHECKS[@]} > 10 ))
    for id in "${INTRUSION_CHECKS[@]}"; do
        if [[ "$id" == malware.* ]]; then
            grep -qx "$id" <<<"$(_malware_failures)" || stray+="$id (not emitted as a failure) "
            [[ "${CHECK_SCORE_CATEGORY[$id]:-}" == info ]] || stray+="$id (scored) "
        else
            grep -qE "check_emit \"${id//./\\.}\" [a-z]+ failed" \
                "$(_vpssec_repo_root)/modules/${id%%.*}.sh" || stray+="$id (not emitted as a failure) "
        fi
    done
    [ -z "$stray" ] || { echo "$stray" >&2; return 1; }
}

@test "intrusion indicators: every malware failure is one, or a state of the scan itself" {
    # A new detector left out of the table would sit unscored and unseen among the lows.
    local id missing=""
    while read -r id; do
        [[ " ${INTRUSION_CHECKS[*]} " == *" $id "* ]] && continue
        [[ "$id" =~ _(packaged|unreadable|missing|incomplete)$ ]] && continue
        missing+="$id "
    done < <(_malware_failures)
    [ "$(_malware_failures | wc -l)" -gt 15 ]
    [ -z "$missing" ] || { echo "neither an indicator nor a tool state: $missing" >&2; return 1; }
}

@test "users.* findings are all alert_only or absent" {
    # Same contract: the users module must NEVER auto-modify users.
    local id
    for id in "${!FIX_SAFE[@]}" "${!FIX_CONFIRM[@]}" "${!FIX_RISKY[@]}"; do
        if [[ "$id" == users.* ]]; then
            printf 'users fix_id %s leaked out of ALERT_ONLY\n' "$id" >&2
            return 1
        fi
    done
}

# fix_needs_engine_confirmation is the single switch execute_fix branches on to
# decide whether to prompt. True for every confirm/risky fix except those that
# confirm themselves (FIX_SELF_CONFIRMED), false for safe and alert-only.

@test "fix_needs_engine_confirmation: ufw.set_default_deny asks itself, after naming what it cuts off" {
    run fix_needs_engine_confirmation "ufw.set_default_deny"
    [ "$status" -ne 0 ]
}

@test "fix_needs_engine_confirmation: risky non-self-confirming fix is gated by the engine" {
    # update.apply_security is FIX_RISKY but has no confirm_critical of its
    # own — the engine MUST gate it (the gap this change closes).
    run fix_needs_engine_confirmation "update.apply_security"
    [ "$status" -eq 0 ]
}

@test "fix_needs_engine_confirmation: self-confirming risky fix is NOT gated by the engine" {
    run fix_needs_engine_confirmation "ssh.disable_password_auth"
    [ "$status" -ne 0 ]
}

@test "fix_needs_engine_confirmation: self-confirming confirm fix is NOT gated by the engine" {
    run fix_needs_engine_confirmation "docker.enable_no_new_privileges"
    [ "$status" -ne 0 ]
}

@test "fix_needs_engine_confirmation: safe fix is NOT gated" {
    run fix_needs_engine_confirmation "ssh.disable_empty_password"
    [ "$status" -ne 0 ]
}

@test "fix_needs_engine_confirmation: alert-only fix is NOT gated" {
    run fix_needs_engine_confirmation "malware.crypto_miner"
    [ "$status" -ne 0 ]
}

# ---- FIX_SELF_CONFIRMED invariants ----------------------------------

@test "FIX_SELF_CONFIRMED: every entry is confirm- or risky-class" {
    # A safe/alert-only fix in the skip set would mean the engine never
    # gates it AND it has no business self-confirming — a silent hole.
    local id safety
    for id in "${!FIX_SELF_CONFIRMED[@]}"; do
        safety=$(get_fix_safety "$id")
        if [[ "$safety" != "confirm" && "$safety" != "risky" ]]; then
            printf 'FIX_SELF_CONFIRMED entry %s is %s, expected confirm/risky\n' \
                "$id" "$safety" >&2
            return 1
        fi
    done
}

@test "FIX_SELF_CONFIRMED: the five known self-confirming fixes are present" {
    local id
    for id in ssh.disable_password_auth ssh.disable_root_login \
              ufw.enable ufw.set_default_deny docker.enable_no_new_privileges; do
        [[ -n "${FIX_SELF_CONFIRMED[$id]:-}" ]] || {
            printf 'expected %s in FIX_SELF_CONFIRMED\n' "$id" >&2
            return 1
        }
    done
}

@test "FIX_SELF_CONFIRMED: each listed fix still calls confirm_critical itself" {
    # The engine never prompts for these, so each one's own function must.
    # Per fix, comments excluded: ssh.sh has two such fixes, and one keeping
    # its prompt must not vouch for the other.
    local root id module src fn
    root=$(_vpssec_repo_root)
    for id in "${!FIX_SELF_CONFIRMED[@]}"; do
        module="${id%%.*}"
        src="$root/modules/$module.sh"
        # The function the module's <module>_fix dispatcher runs for this id.
        fn=$(awk -v id="$id" -v f="${module}_fix" '
            $0 ~ ("^" f "\\(\\)") { inf = 1; next }
            inf && /^}/ { exit }
            inf && $1 == id ")" { arm = 1; next }
            arm { print $1; exit }' "$src")
        if [[ -z "$fn" ]] || ! sed -n "/^${fn}() {/,/^}/p" "$src" \
                | grep -v '^[[:space:]]*#' | grep -q 'confirm_critical'; then
            printf '%s is in FIX_SELF_CONFIRMED but %s does not call confirm_critical\n' \
                "$id" "${fn:-its dispatch arm}" >&2
            return 1
        fi
    done
}

# ---- the warning the operator reads ----------------------------------

@test "fixwarn: the English text is the warning in this file, word for word" {
    # get_fix_warning prefers the i18n key, so a warning edited only in the
    # maps above never reaches the confirmation prompt.
    i18n_load en_US
    local key id want n=0 bad=0
    for key in "${!VPSSEC_I18N[@]}"; do
        [[ "$key" == fixwarn.* ]] || continue
        id="${key#fixwarn.}"
        n=$((n + 1))
        want="${FIX_CONFIRM[$id]:-${FIX_RISKY[$id]:-${FIX_ALERT_ONLY[$id]:-}}}"
        if [[ "${VPSSEC_I18N[$key]}" != "$want" ]]; then
            printf '%s\n  i18n: %s\n  maps: %s\n' "$id" "${VPSSEC_I18N[$key]}" "$want" >&2
            bad=1
        fi
    done
    (( n > 0 && bad == 0 ))
}
