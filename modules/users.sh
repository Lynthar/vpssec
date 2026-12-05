#!/usr/bin/env bash
# User security audit. AUDIT ONLY: this module never modifies, deletes or
# resets an account — every finding is alert-only.

# --- Configuration ---

# Named, not inlined: the seams that let a test point this module's readers
# at fixtures instead of the host's real files.
USERS_SHADOW_FILE="/etc/shadow"
# GCP's guest agent: the accounts it created from metadata keys, and its sudo rule.
USERS_GCP_AGENT_USERS="/var/lib/google/google_users"
USERS_GCP_SUDOERS="/etc/sudoers.d/google_sudoers"

# System users that should have shells (whitelist)
declare -ga ALLOWED_SHELL_USERS=(
    "root"
    "sync"  # Has /bin/sync as shell
)

# Known system accounts (should not have login shells)
declare -ga SYSTEM_ACCOUNTS=(
    "daemon" "bin" "sys" "games" "man" "lp" "mail" "news" "uucp"
    "proxy" "www-data" "backup" "list" "irc" "gnats" "nobody"
    "systemd-network" "systemd-resolve" "systemd-timesync"
    "messagebus" "syslog" "sshd" "mysql" "postgres" "redis"
    "mongodb" "nginx" "apache" "httpd" "ftp" "postfix" "dovecot"
    "_apt" "uuidd" "tcpdump" "landscape" "pollinate"
    "lxd" "usbmux" "dnsmasq" "libvirt-qemu" "libvirt-dnsmasq"
    "colord" "geoclue" "pulse" "rtkit" "saned" "avahi" "cups"
)

# Suspicious username patterns. Dotted names are deliberately absent:
# firstname.lastname is the standard LDAP/AD convention. Spaces stay,
# since shell-metacharacter usernames are genuinely unusual.
declare -ga SUSPICIOUS_USERNAMES=(
    "^admin[0-9]*$"
    "^test[0-9]*$"
    "^guest[0-9]*$"
    "^user[0-9]*$"
    "^temp[0-9]*$"
    "^tmp[0-9]*$"
    "^backup[0-9]+$"
    "^ftp[0-9]+$"
    "^mysql[0-9]+$"
    "^postgres[0-9]+$"
    "^oracle[0-9]*$"
    "^support[0-9]*$"
    "^service[0-9]*$"
    "^daemon[0-9]+$"
    ".*[[:space:]].*"  # Contains whitespace
)

# Days to consider a user "recently created"
RECENT_USER_DAYS=7

# --- Detection Functions ---

# Can this account log in? sshd needs only an executable shell (/etc/shells is
# never consulted) and an empty field means /bin/sh, so only these names say no;
# shutdown and halt, like sync, are RHEL system accounts, not shells.
_has_login_shell() {
    local shell="$1"
    case "$shell" in
        */nologin|*/false|/bin/sync|*/shutdown|*/halt)
            return 1
            ;;
        *)
            return 0
            ;;
    esac
}

# Check if username is in system accounts list
_is_system_account() {
    local user="$1"
    for sys_user in "${SYSTEM_ACCOUNTS[@]}"; do
        [[ "$user" == "$sys_user" ]] && return 0
    done
    return 1
}

# Check if username matches suspicious patterns
_is_suspicious_username() {
    local user="$1"
    for pattern in "${SUSPICIOUS_USERNAMES[@]}"; do
        if [[ "$user" =~ $pattern ]]; then
            return 0
        fi
    done
    return 1
}

# All non-root UID 0 accounts. Uses getent, never /etc/passwd directly: a
# UID-0 entry from an LDAP/AD backend never appears in that file, which is
# exactly the backdoor this check exists for.
_find_uid0_users() {
    local pw
    pw=$(getent passwd 2>/dev/null) || return 1
    awk -F: '$3 == 0 && $1 != "root" { print $1 }' <<<"$pw"
}

# Login-capable users with an empty password. Returns 1 when shadow or the
# account database could not be read: what was found is still printed, but an
# empty list is then no proof of "none".
_find_empty_password_users() {
    local users=() pw="" rc=0 entry
    pw=$(getent passwd 2>/dev/null) || rc=1

    if [[ -r "$USERS_SHADOW_FILE" ]]; then
        while IFS=: read -r user pass rest; do
            # Only truly empty hashes. `!` / `!!` / `*` mean a locked
            # account, which cannot log in and is safe.
            [[ -z "$pass" ]] || continue
            # No passwd entry (a NIS "+" line, an orphan): no such login.
            entry=$(getent passwd "$user" 2>/dev/null) || continue
            if _has_login_shell "$(cut -d: -f7 <<<"$entry")"; then
                users+=("$user")
            fi
        done < "$USERS_SHADOW_FILE"
    else
        rc=1
    fi

    # Inline empty passwords too: an empty second passwd field means the
    # account needs no password, and such an entry NEVER appears in
    # /etc/shadow, so the scan above misses this backdoor form entirely.
    while IFS=: read -r user pass _ _ _ _ shell; do
        [[ -n "$user" && -z "$pass" ]] || continue
        if _has_login_shell "$shell"; then
            users+=("$user")
        fi
    done <<<"$pw"

    # Dedup: an account could surface from both scans.
    { printf '%s\n' "${users[@]}" | grep -v '^$' | sort -u; } || true
    return "$rc"
}

# Get system users with interactive shells
_find_system_users_with_shells() {
    local suspicious=()

    while IFS=: read -r user pass uid gid gecos home shell; do
        # Skip malformed lines (non-numeric UID would abort under set -u).
        [[ "$uid" =~ ^[0-9]+$ ]] || continue
        # Skip non-system users (UID >= 1000) and every UID 0 account: a
        # non-root one is users.uid0_found's, not a second finding here.
        [[ "$uid" -ge 1000 || "$uid" -eq 0 ]] && continue

        # Skip allowed shell users
        local allowed=false
        for allowed_user in "${ALLOWED_SHELL_USERS[@]}"; do
            [[ "$user" == "$allowed_user" ]] && allowed=true && break
        done
        [[ "$allowed" == "true" ]] && continue

        # Check if has login shell
        if _has_login_shell "$shell"; then
            suspicious+=("$user|$uid|$shell")
        fi
    done < <(getent passwd 2>/dev/null)

    printf '%s\n' "${suspicious[@]}"
}

# Each passwordless grant (NOPASSWD rules, authenticate Defaults off; not root's alone:
# sudo never asks root) as "<file>: <who> NOPASSWD: <command paths>", never arguments,
# which can hold a password. `rule`: the whole rule instead; `cmd`: its one command or "-".
_find_nopasswd_sudo() {
    local recs
    recs=$(_sudoers_records)
    MODE="${1:-}" awk -F'\t' '
        function root_only(who) { return who == "+root" || who == "+#0" }
        function out(rule, cmd, shown) { print (ENVIRON["MODE"] == "cmd" ? cmd : $2 ": " (ENVIRON["MODE"] == "rule" ? rule : shown)) }
        $1 == "T" && !root_only($3) { out($4, $5, $6) }
        $1 == "D" && $5 == "0" && !($3 == "u" && root_only($4)) { out($6, "-", $6) }' <<<"$recs"
}

# Shells, interpreters and launchers: as the one sudo command, any runs anything.
USERS_SUDO_RUNS_ANYTHING='^(ash|bash|busybox|csh|dash|fish|ksh|mksh|sh|tcsh|zsh|env|sudo|sudoedit|su|doas|runuser|xargs|nohup|nice|setsid|script|chroot|timeout|systemd-run|expect|[gmn]?awk|perl.*|python.*|ruby.*|php.*|node|nodejs|lua.*|tclsh.*)$'

# $1 and every directory above it belong to root and only root can write them.
_users_root_held() {
    local p="$1" st
    while :; do
        st=$(stat -c '%u %a' -- "$p" 2>/dev/null) || return 1
        [[ "${st%% *}" == 0 ]] && (( (8#${st##* } & 8#022) == 0 )) || return 1
        [[ "$p" == / ]] && return 0
        p=$(dirname -- "$p")
    done
}

# Every passwordless rule is one command that root alone can change or replace,
# and that is no shell or interpreter: a deploy hook, not root for the asking.
_nopasswd_all_narrow() {
    local cmd path real
    while IFS= read -r cmd; do
        path="${cmd%% *}"
        [[ "$path" == /* ]] || return 1
        real=$(realpath -e -- "$path" 2>/dev/null) || return 1
        _users_root_held "$real" && _users_root_held "$(dirname -- "$path")" || return 1
        [[ "${path##*/}" =~ $USERS_SUDO_RUNS_ANYTHING || "${real##*/}" =~ $USERS_SUDO_RUNS_ANYTHING ]] && return 1
    done < <(_find_nopasswd_sudo cmd)
    return 0
}

# Regex of cloud-init default usernames FOR THE DETECTED PROVIDER; the union
# when the provider is unknown. This is why an --include that reaches this
# module must also load cloud.sh.
_cloudinit_default_users_for_provider() {
    case "$(vpssec_cloud_provider)" in
        aws)
            echo "^(ec2-user|ubuntu|debian|admin|fedora|al2023-user|amzn-user|centos|rocky|almalinux|opensuse|root)$" ;;
        azure)
            echo "^(azureuser|ubuntu|debian|admin|root)$" ;;
        gcp)
            echo "^(ubuntu|debian|root)$" ;;
        alibaba)
            echo "^(root|ecs-user|aliyun)$" ;;
        tencent)
            echo "^(ubuntu|root|lighthouse)$" ;;
        huawei)
            echo "^(root|admin|ubuntu|debian)$" ;;
        oracle)
            echo "^(opc|oracle|ubuntu|root)$" ;;
        digitalocean|vultr|linode|hetzner|ovh|scaleway)
            # Mid-tier managed VPS: image defaults are usually root or
            # the distro's stock user (debian/ubuntu).
            echo "^(root|debian|ubuntu)$" ;;
        *)
            # Independent / unrecognized VPS — keep the union list so
            # NOPASSWD-classification behavior is unchanged from before
            # cloud-awareness was added.
            echo "^(debian|ubuntu|ec2-user|centos|rocky|almalinux|fedora|opensuse|admin|azureuser|cloud-user|cloud_user|clouduser|root|opc|arch|linaro|gardenlinux|core)$" ;;
    esac
}

# The recognised provider's default accounts, which the name and recency heuristics
# skip: its cloud-init user, or on GCP each account the guest agent registered. An
# unrecognised provider has none, so an `admin` on a plain VPS is still reported.
_is_provider_default_user() {
    [[ "$(vpssec_cloud_tier)" != unknown ]] || return 1
    [[ "$1" =~ $(_cloudinit_default_users_for_provider) ]] && return 0
    [[ "$(vpssec_cloud_provider)" == gcp ]] && grep -qxF -- "$1" "$USERS_GCP_AGENT_USERS" 2>/dev/null
}

# True only when every NOPASSWD line has exactly one principal, that
# principal is a cloud-init default user, and it is the SAME one throughout.
# Anything else — groups, aliases, wildcards, two default users — is medium.
_nopasswd_is_cloudinit_only() {
    local findings="$1"
    local cloudinit_users
    cloudinit_users=$(_cloudinit_default_users_for_provider)
    local seen_user=""

    while IFS= read -r entry; do
        [[ -z "$entry" ]] && continue

        # Strip "/path/to/sudoers: " prefix to get the grant.
        local rule="${entry#*: }"

        # Trim leading whitespace.
        rule="${rule#"${rule%%[![:space:]]*}"}"

        # First token is the principal. If it starts with `%`, it's
        # a group — we don't want to special-case groups even if the
        # group looks safe.
        local principal="${rule%%[[:space:]]*}"
        [[ -z "$principal" ]] && return 1
        [[ "$principal" == %* ]] && return 1

        # Comma in principal means multiple users on one line.
        [[ "$principal" == *,* ]] && return 1

        # Alias and Defaults lines are not grants themselves, but NOPASSWD
        # in one affects everyone that later references it.
        case "$principal" in
            Cmnd_Alias|User_Alias|Host_Alias|Runas_Alias|Defaults*) return 1 ;;
        esac

        if ! [[ "$principal" =~ $cloudinit_users ]]; then
            return 1
        fi

        if [[ -z "$seen_user" ]]; then
            seen_user="$principal"
        elif [[ "$seen_user" != "$principal" ]]; then
            # Multiple cloud-init users with NOPASSWD in the same
            # sudoers tree is unusual; surface as high.
            return 1
        fi
    done <<< "$findings"

    [[ -n "$seen_user" ]]
}

# True only on GCP when the one NOPASSWD rule is the guest agent's for its
# google-sudoers group, verbatim in the agent's own file; any other wording is medium.
_nopasswd_is_gcp_agent_only() {
    [[ "$(vpssec_cloud_provider)" == gcp ]] &&
        [[ "$(_find_nopasswd_sudo rule)" == "$USERS_GCP_SUDOERS: %google-sudoers ALL=(ALL:ALL) NOPASSWD:ALL" ]]
}

# Emits "user|uid|date|home|evidence" for recently created accounts. POSIX
# records no creation time, so every signal is a proxy and the one that fired is
# reported. password-set only for homeless accounts: a rotated password moves it.
_find_recent_users() {
    local recent=()
    local cutoff_date
    cutoff_date=$(date -d "$RECENT_USER_DAYS days ago" +%s 2>/dev/null || date -v-"${RECENT_USER_DAYS}"d +%s 2>/dev/null)
    [[ "$cutoff_date" =~ ^[0-9]+$ ]] || return 0

    # One pass over shadow instead of a grep per account.
    local -A shadow_lstchg=()
    if [[ -r "$USERS_SHADOW_FILE" ]]; then
        local s_user s_lstchg
        while IFS=: read -r s_user _ s_lstchg _; do
            # 0 means "must change at next login", not a date.
            [[ "$s_lstchg" =~ ^[0-9]+$ ]] && (( s_lstchg > 0 )) && \
                shadow_lstchg["$s_user"]="$s_lstchg"
        done < "$USERS_SHADOW_FILE"
    fi

    while IFS=: read -r user pass uid gid gecos home shell; do
        [[ "$uid" =~ ^[0-9]+$ ]] || continue
        # Skip system users
        [[ "$uid" -lt 1000 ]] && continue
        # "UID >= 1000" alone is not enough once the shadow fallback exists:
        # `nobody` is 65534, has no home, and carries a shadow entry stamped
        # at image build, so it reads as a new account on every cloud image.
        (( uid >= 65534 )) && continue
        _is_system_account "$user" && continue
        _is_provider_default_user "$user" && continue

        local epoch="" evidence=""
        if [[ -d "$home" ]]; then
            local btime
            btime=$(stat -L -c %W "$home" 2>/dev/null) || btime=""
            if [[ "$btime" =~ ^[0-9]+$ ]] && (( btime > 0 )); then
                epoch="$btime"
                evidence="home-created"
            else
                local mtime
                mtime=$(stat -L -c %Y "$home" 2>/dev/null || stat -L -f %m "$home" 2>/dev/null) || mtime=""
                if [[ "$mtime" =~ ^[0-9]+$ ]]; then
                    epoch="$mtime"
                    evidence="home-modified"
                fi
            fi
        elif [[ -n "${shadow_lstchg[$user]:-}" ]]; then
            epoch=$(( shadow_lstchg[$user] * 86400 ))
            evidence="password-set"
        fi

        [[ -n "$epoch" ]] || continue
        (( epoch > cutoff_date )) || continue

        local created
        created=$(date -d "@$epoch" "+%Y-%m-%d" 2>/dev/null || date -r "$epoch" "+%Y-%m-%d" 2>/dev/null)
        recent+=("$user|$uid|$created|$home|$evidence")
    done < <(getent passwd 2>/dev/null)

    printf '%s\n' "${recent[@]}"
}

# One line per user with keys, "user|keys|suspicious", over every key file sshd
# reads for that user; "user|unread|path" for a file too large to read.
_analyze_ssh_keys() {
    local findings=()

    while IFS=: read -r user pass uid gid gecos home shell; do
        [[ "$uid" =~ ^[0-9]+$ ]] || continue
        # Skip system users without login shells
        [[ "$uid" -lt 1000 && "$user" != "root" ]] && continue
        ! _has_login_shell "$shell" && continue

        local authkeys key_count=0 n suspicious_keys=0 line comment
        while IFS= read -r authkeys; do
            [[ -f "$authkeys" ]] || continue
            # Counted via the shared helper, which recognises ECDSA and FIDO keys
            # and options-prefixed lines that a `^ssh-` match would miss.
            if ! n=$(count_authorized_keys "$authkeys"); then
                findings+=("$user|unread|$authkeys")
                continue
            fi
            (( n > 0 )) || continue
            key_count=$(( key_count + n ))

            # Check for suspicious key comments
            while read -r line; do
                [[ "$line" =~ ^[[:space:]]*# ]] && continue
                [[ "$line" =~ (^|[[:space:]])(ssh-|ecdsa-|sk-) ]] || continue
                comment=$(echo "$line" | awk '{print $NF}')
                if [[ "$comment" =~ (test|temp|backup|admin@|root@unknown) ]]; then
                    ((suspicious_keys++)) || true
                fi
            done < "$authkeys"
        done < <(sshd_authorized_keys_files "$user")

        (( key_count > 0 )) && findings+=("$user|$key_count|$suspicious_keys")
    done < <(getent passwd 2>/dev/null)

    printf '%s\n' "${findings[@]}"
}

# Find users with suspicious usernames
_find_suspicious_users() {
    local suspicious=()

    while IFS=: read -r user pass uid gid gecos home shell; do
        [[ "$uid" =~ ^[0-9]+$ ]] || continue
        # Only check regular users
        [[ "$uid" -lt 1000 ]] && continue

        if _is_suspicious_username "$user" && ! _is_provider_default_user "$user"; then
            local has_shell="no"
            _has_login_shell "$shell" && has_shell="yes"
            suspicious+=("$user|$uid|$shell|$has_shell")
        fi
    done < <(getent passwd 2>/dev/null)

    printf '%s\n' "${suspicious[@]}"
}

# Find users with home directories in unusual locations
_find_unusual_home() {
    local unusual=()

    while IFS=: read -r user pass uid gid gecos home shell; do
        [[ "$uid" =~ ^[0-9]+$ ]] || continue
        # Skip system users, and accounts that cannot log in: where their home
        # is means nothing (nobody's is / on RHEL and Arch).
        [[ "$uid" -lt 1000 && "$user" != "root" ]] && continue
        _has_login_shell "$shell" || continue

        # Normal locations
        case "$home" in
            /root|/home/*|/var/lib/*|/nonexistent|/var/empty)
                continue
                ;;
            *)
                if [[ -d "$home" ]]; then
                    unusual+=("$user|$uid|$home")
                fi
                ;;
        esac
    done < <(getent passwd 2>/dev/null)

    printf '%s\n' "${unusual[@]}"
}

# Accounts sharing a non-zero UID: either accidental aliasing or a deliberate
# backdoor. Output: "UID:user1,user2". A shared UID 0 is users.uid0_found's.
_find_duplicate_uids() {
    # Read via getent, not /etc/passwd directly, so a duplicate UID injected
    # through an NSS backend (LDAP/SSSD) — the same backdoor vector
    # _find_uid0_users deliberately uses getent for — is visible too.
    getent passwd 2>/dev/null | awk -F: '$3 != "" && $3 != "0" {
        if (uids[$3]) uids[$3] = uids[$3] "," $1
        else          uids[$3] = $1
        count[$3]++
    }
    END {
        for (u in count) if (count[u] > 1) print u ":" uids[u]
    }'
}

# Weak password hash methods, from two sources: the live hashes in
# /etc/shadow, and the configured method for NEW passwords (pam_unix,
# falling back to ENCRYPT_METHOD in login.defs).
_check_hash_method() {
    local issues=()

    if [[ -r "$USERS_SHADOW_FILE" ]]; then
        local weak="" user hash _rest
        while IFS=: read -r user hash _rest; do
            case "$hash" in
                '$y$'*|'$6$'*|'$2'*|'$5$'*) ;;   # yescrypt / sha512 / bcrypt / sha256: OK
                '$1$'*) weak+="${user}(md5) " ;;
                '!'*|'*'|'') ;;                   # locked / unset
                *)
                    # Bare 13-char crypt = traditional DES. Anything
                    # else that doesn't start with $ is treated as
                    # non-hash (NIS hint, blank, etc.) and skipped.
                    if [[ "$hash" =~ ^[A-Za-z0-9./]{13}$ ]]; then
                        weak+="${user}(des) "
                    fi
                    ;;
            esac
        done < "$USERS_SHADOW_FILE"
        [[ -n "$weak" ]] && issues+=("$(i18n 'users.hash_weak_shadow' "users=${weak% }")")
    fi

    local pam_method="" f
    for f in /etc/pam.d/common-password /etc/pam.d/system-auth /etc/pam.d/password-auth; do
        [[ -f "$f" ]] || continue
        pam_method=$(grep -E '^password[[:space:]]+(\[[^]]*\]|\S+)[[:space:]]+pam_unix\.so' "$f" 2>/dev/null \
            | grep -oiE '\b(yescrypt|sha512|sha256|md5|blowfish|bigcrypt|des)\b' \
            | head -1 | tr '[:upper:]' '[:lower:]')
        [[ -n "$pam_method" ]] && break
    done

    case "$pam_method" in
        yescrypt|sha512) ;;
        sha256) issues+=("$(i18n 'users.hash_pam_sha256')") ;;
        md5|blowfish|bigcrypt|des) issues+=("$(i18n 'users.hash_pam_weak' "method=$pam_method")") ;;
        "")
            local enc
            enc=$(grep -E '^ENCRYPT_METHOD' /etc/login.defs 2>/dev/null | awk '{print tolower($2)}')
            case "$enc" in
                yescrypt|sha512|"") ;;
                sha256) issues+=("$(i18n 'users.hash_defs_sha256')") ;;
                md5|blowfish|bigcrypt|des) issues+=("$(i18n 'users.hash_defs_weak' "method=$enc")") ;;
            esac
            ;;
    esac

    printf '%s\n' "${issues[@]}"
}

# sudoers integrity via visudo -c. A syntax error either locks operators out
# entirely or, in parser corner cases, widens privileges. Checking the main file
# follows its includes, so it is named only when visudo names it.
_check_sudoers_syntax() {
    command -v visudo >/dev/null 2>&1 || return 0
    local issues=() drop out line named=0

    for drop in "$SUDOERS_FILE.d"/*; do
        [[ -f "$drop" ]] || continue
        _sudoers_dropin_ignored "$drop" && continue
        if ! visudo -c -f "$drop" >/dev/null 2>&1; then
            issues+=("$(i18n 'users.sudoers_file_invalid' "file=$drop")")
        fi
    done
    if ! out=$(visudo -c -f "$SUDOERS_FILE" 2>&1); then
        while IFS= read -r line; do
            [[ "$line" == *"parsed OK"* ]] && continue
            [[ "$line" == *"$SUDOERS_FILE" || "$line" == *"$SUDOERS_FILE"[!./A-Za-z0-9_~-]* ]] && named=1
        done <<<"$out"
        # An output naming no file at all still blames the file that was asked about.
        if (( named || ${#issues[@]} == 0 )); then
            issues=("$(i18n 'users.sudoers_file_invalid' "file=$SUDOERS_FILE")" ${issues[@]+"${issues[@]}"})
        fi
    fi
    printf '%s\n' ${issues[@]+"${issues[@]}"}
}

# --- Audit Functions ---

users_audit() {
    log_info "Running user security audit"

    # 1. Check for UID 0 users (besides root) - CRITICAL. An unreadable account
    # database is reported as such, never as a scored pass.
    local uid0_users uid0_count uid0_read=1
    uid0_users=$(_find_uid0_users) || uid0_read=0
    uid0_count=$(count_lines "$uid0_users")

    if (( !uid0_read )); then
        check_emit "users.uid0_unknown" low failed \
            desc="$(i18n 'users.accounts_unreadable_desc' "what=getent passwd")" \
            suggestion="$(i18n 'users.accounts_unreadable_fix')"
    elif [[ -n "$uid0_users" && "$uid0_count" -gt 0 ]]; then
        check_emit "users.uid0_found" high failed \
            title="$(i18n 'users.uid0_found'): $uid0_count" \
            desc="$(echo "$uid0_users" | tr '\n' ', ' | sed 's/,$//')" \
            suggestion="$(i18n 'users.uid0_review')"
    else
        check_emit "users.uid0_ok" info passed \
            desc="$(i18n 'users.uid0_ok_desc')"
    fi

    # 2. Check for empty password users - CRITICAL
    local empty_pass empty_count empty_read=1
    empty_pass=$(_find_empty_password_users) || empty_read=0
    empty_count=$(count_lines "$empty_pass")

    if [[ -n "$empty_pass" && "$empty_count" -gt 0 ]]; then
        check_emit "users.empty_password" high failed \
            title="$(i18n 'users.empty_password'): $empty_count" \
            desc="$(echo "$empty_pass" | tr '\n' ', ' | sed 's/,$//')" \
            suggestion="$(i18n 'users.set_password')"
    elif (( !empty_read )); then
        check_emit "users.empty_password_unknown" low failed \
            desc="$(i18n 'users.accounts_unreadable_desc' "what=$USERS_SHADOW_FILE, getent passwd")" \
            suggestion="$(i18n 'users.accounts_unreadable_fix')"
    else
        check_emit "users.no_empty_password" info passed \
            desc="$(i18n 'users.no_empty_password_desc')"
    fi

    # 3. Check system users with shells - MEDIUM
    local sys_shells=$(_find_system_users_with_shells)
    local sys_shell_count=$(count_lines "$sys_shells" '|')

    if [[ -n "$sys_shells" && "$sys_shell_count" -gt 0 ]]; then
        local user_list
        user_list=$(awk -F'|' 'length($1) { print $1 " (" $3 ")" }' <<<"$sys_shells" | join_lines ", ")

        check_emit "users.system_with_shell" low failed \
            title="$(i18n 'users.system_with_shell'): $sys_shell_count" \
            desc="$user_list" \
            suggestion="$(i18n 'users.change_shell')"
    fi

    # sudo_count includes root, so it is never zero. The title must carry the
    # NON-ROOT count: "Privileged Users: 1" reads as "safe to disable root
    # login" when that 1 is root itself.
    local sudo_users=$(sudo_admin_users)
    local sudo_count=$(count_lines "$sudo_users")
    local non_root_count=$(echo "$sudo_users" | grep -vx 'root' | grep -c .)

    if [[ -n "$sudo_users" && "$sudo_count" -gt 0 ]]; then
        local label="$(i18n 'users.sudo_users')"
        local title
        # The qualifier used to be an English literal appended to a
        # translated label, producing "✓ 特权用户: 1 (root only — no
        # non-root admin)" in Chinese output.
        if [[ "$non_root_count" -eq 0 ]]; then
            title="${label}: ${sudo_count} ($(i18n 'users.sudo_root_only'))"
        else
            title="${label}: ${sudo_count} ($(i18n 'users.sudo_non_root' "count=${non_root_count}"))"
        fi
        check_emit "users.sudo_users" info passed \
            title="$title" \
            desc="$(echo "$sudo_users" | tr '\n' ', ' | sed 's/,$//')" \
            suggestion="$(i18n 'users.review_sudo')"
    fi

    # Cloud images ship NOPASSWD for their default account, so calling every fresh
    # VM medium destroys the signal: a single cloud-init default user, GCP's
    # guest-agent group rule alone, or nothing but root-held single commands is low.
    local nopasswd=$(_find_nopasswd_sudo)
    local nopasswd_count=$(count_lines "$nopasswd")

    if [[ -n "$nopasswd" && "$nopasswd_count" -gt 0 ]]; then
        local nopasswd_list
        nopasswd_list=$(join_lines "; " <<<"$nopasswd")

        local sev="medium"
        local title_key="users.nopasswd_sudo"
        if _nopasswd_is_cloudinit_only "$nopasswd"; then
            sev="low"
            title_key="users.nopasswd_sudo_cloudinit"
        elif _nopasswd_is_gcp_agent_only; then
            sev="low"
            title_key="users.nopasswd_sudo_gcp_agent"
        elif _nopasswd_all_narrow; then
            sev="low"
            title_key="users.nopasswd_sudo_single_command"
        fi

        check_emit "users.nopasswd_sudo" "$sev" failed \
            title="$(i18n "$title_key"): $nopasswd_count" \
            desc="$nopasswd_list" \
            suggestion="$(i18n 'users.review_nopasswd')"
    fi

    # 5. Check recently created users - INFO/LOW
    local recent=$(_find_recent_users)
    local recent_count=$(count_lines "$recent" '|')

    if [[ -n "$recent" && "$recent_count" -gt 0 ]]; then
        # Carry the evidence token (the last field): "home-modified" on a busy box is
        # far weaker than "home-created", and triage needs to know which one fired.
        local recent_list
        recent_list=$(awk -F'|' 'length($1) { print $1 " (" $3 ", " $NF ")" }' <<<"$recent" \
            | join_lines ", ")

        check_emit "users.recent_users" low failed \
            title="$(i18n 'users.recent_users'): $recent_count" \
            desc="$recent_list" \
            suggestion="$(i18n 'users.verify_recent')"
    fi

    # 6. Analyze SSH authorized_keys - MEDIUM
    local ssh_keys=$(_analyze_ssh_keys)
    local suspicious_keys=0
    local users_with_keys=0
    local unread=()

    while IFS='|' read -r user key_count rest; do
        [[ -z "$user" ]] && continue
        [[ "$key_count" == unread ]] && { unread+=("$rest"); continue; }
        ((users_with_keys++)) || true
        ((suspicious_keys += rest)) || true
    done <<< "$ssh_keys"

    # Not read, so a local user cannot stall the audit with one; the size alone
    # is worth a look.
    if (( ${#unread[@]} )); then
        local unread_list
        unread_list=$(printf '%s, ' "${unread[@]}")
        check_emit "users.ssh_keys_unread" low failed \
            title="$(i18n 'users.ssh_keys_unread'): ${#unread[@]}" \
            desc="$(i18n 'users.ssh_keys_unread_desc' "list=${unread_list%, }" "max=$AUTHKEYS_MAX_BYTES")" \
            suggestion="$(i18n 'users.review_ssh_keys_unread')"
    fi

    if [[ "$users_with_keys" -gt 0 ]]; then
        check_emit "users.ssh_keys_info" info passed \
            title="$(i18n 'users.ssh_keys_info'): $users_with_keys" \
            desc="$(i18n 'users.ssh_keys_info_desc')"
    fi

    # 7. Check for suspicious usernames - LOW (strict only)
    local suspicious=$(_find_suspicious_users)
    local sus_count=$(count_lines "$suspicious" '|')

    if [[ -n "$suspicious" && "$sus_count" -gt 0 ]]; then
        local sus_list
        sus_list=$(cut -d'|' -f1 <<<"$suspicious" | join_lines ", ")

        check_emit "users.suspicious_names" low failed \
            title="$(i18n 'users.suspicious_names'): $sus_count" \
            desc="$sus_list" \
            suggestion="$(i18n 'users.review_names')"
    fi

    # 8. Check for unusual home directories - LOW
    local unusual=$(_find_unusual_home)
    local unusual_count=$(count_lines "$unusual" '|')

    if [[ -n "$unusual" && "$unusual_count" -gt 0 ]]; then
        # The home is everything after the second "|", so one holding "|" stays whole.
        local unusual_list
        unusual_list=$(awk -F'|' 'length($1) { h = $0; sub(/^[^|]*\|[^|]*\|/, "", h); print $1 ":" h }' \
            <<<"$unusual" | join_lines ", ")

        check_emit "users.unusual_home" low failed \
            title="$(i18n 'users.unusual_home'): $unusual_count" \
            desc="$unusual_list" \
            suggestion="$(i18n 'users.review_home')"
    fi

    # Medium, not high: a duplicate UID 0 — the actual backdoor pattern — is
    # reported separately and at high by users.uid0_found. A collision among
    # regular UIDs is ambiguous file ownership.
    local dup_uids
    dup_uids=$(_find_duplicate_uids)
    if [[ -n "$dup_uids" ]]; then
        local dup_list
        dup_list=$(awk 'length { print "UID=" $0 }' <<<"$dup_uids" | join_lines "; ")
        check_emit "users.duplicate_uids" medium failed \
            desc="$dup_list" \
            suggestion="$(i18n 'users.review_duplicate_uids')"
    fi

    # 13. Weak password hash method (Lynis AUTH-9229) - MEDIUM
    local hash_issues
    hash_issues=$(_check_hash_method)
    if [[ -n "$hash_issues" ]]; then
        local hash_list
        hash_list=$(join_lines "; " <<<"$hash_issues")
        check_emit "users.weak_hash_method" low failed \
            desc="$hash_list" \
            suggestion="$(i18n 'users.fix_hash_method')"
    fi

    # Medium: sudo logs and skips a malformed drop-in rather than failing
    # open, so this is configuration integrity, not an exploitable hole.
    local sudoers_issues
    sudoers_issues=$(_check_sudoers_syntax)
    if [[ -n "$sudoers_issues" ]]; then
        local su_list
        su_list=$(join_lines "; " <<<"$sudoers_issues")
        check_emit "users.sudoers_syntax_invalid" medium failed \
            desc="$su_list" \
            suggestion="$(i18n 'users.fix_sudoers_syntax')"
    fi

    return 0
}

# --- Fix Function ---

# vpssec never creates, deletes or edits an account: nothing here is
# auto-fixable. The entry point stays because the engine dispatches
# <module>_fix by name, and a missing one reads as a fix that did nothing.
users_fix() {
    log_warn "users has no automatic fix; every finding needs human review: ${1:-}"
    return 1
}
