#!/usr/bin/env bash
# vpssec - VPS Security Check & Hardening Tool
# UFW firewall module
# Copyright (c) 2024

# --- Firewall Helper Functions ---

# Check if UFW is installed
_ufw_installed() {
    check_command ufw
}

# LC_ALL=C is load-bearing on every ufw parse here: ufw gettext-translates
# "Status: active", and a translated locale makes an active UFW read as
# inactive, after which every UFW-specific check is silently skipped.
_ufw_enabled() {
    LC_ALL=C ufw status 2>/dev/null | grep -q "Status: active"
}

# UFW default incoming/outgoing policy. The verbose line reads
# "Default: deny (incoming), ...", so the policy word PRECEDES the paren —
# parse backwards from "(incoming)". LC_ALL=C: ufw translates "Default:".
_ufw_get_default_incoming() {
    LC_ALL=C ufw status verbose 2>/dev/null | grep "Default:" | grep -oP '\w+(?=\s*\(incoming\))'
}

# Pass condition of the default-policy check: incoming deny or reject. $1 is
# the policy already read; omitted, ufw is asked.
_ufw_default_deny() {
    local incoming="${1-$(_ufw_get_default_incoming)}"
    [[ "${incoming,,}" == "deny" || "${incoming,,}" == "reject" ]]
}

# Get UFW default outgoing policy
_ufw_get_default_outgoing() {
    LC_ALL=C ufw status verbose 2>/dev/null | grep "Default:" | grep -oP '\w+(?=\s*\(outgoing\))'
}

# ufw's own rule store. Its `### tuple ###` lines hold every added rule
# whether or not ufw is active, with app profiles already resolved to ports;
# `ufw status` lists nothing while inactive.
UFW_USER_RULES="/etc/ufw/user.rules"
UFW_USER6_RULES="/etc/ufw/user6.rules"

# The readable ones of the rule stores of families $@ (v4, v6; default both), one
# per line.
_ufw_rule_files() {
    local fam f
    (( $# )) || set -- v4 v6
    for fam; do
        f="$UFW_USER_RULES"
        [[ "$fam" == v6 ]] && f="$UFW_USER6_RULES"
        [[ -r "$f" ]] && printf '%s\n' "$f"
    done
    return 0
}

# The families ufw filters, one per line: v4, and v6 only when its defaults say IPV6=yes
# and the kernel has IPv6, as ufw itself decides. Otherwise ufw loads no IPv6 rule, filters
# no IPv6 packet, and refuses to add an IPv6-only one.
_ufw_families() {
    echo v4
    fw_ufw_ipv6_on && [[ -d /proc/sys/net/ipv6 ]] && echo v6
    return 0
}

# Inbound rules of family $3 for protocol $2 (tcp, udp) on port $1, in the order ufw tries
# them: "<admit|block>\t<src>\t<sport>\t<dst>\t<interface or ->"; $1 or $2 "any" asks for
# rules covering every one. Never OUT or routed: outbound read as inbound is a lockout.
_ufw_inbound_rules() {
    local file
    file=$(_ufw_rule_files "$3")
    [[ -n "$file" ]] || return 0
    P="$1" PROTO="$2" awk '
        function covers(ports, p,    k, i, items, r) {
            if (ports == "any") return 1
            if (p == "any") return 0
            k = split(ports, items, ",")
            for (i = 1; i <= k; i++) {
                if (split(items[i], r, ":") == 2) {
                    if (p + 0 >= r[1] + 0 && p + 0 <= r[2] + 0) return 1
                } else if (items[i] + 0 == p + 0) return 1
            }
            return 0
        }
        $1 == "###" && $2 == "tuple" && $3 == "###" {
            n = NF
            if ($n ~ /^comment=/) n--
            if ($n !~ /^in(_|$)/) next
            if ($4 ~ /^(allow|limit)(_log(-all)?)?$/) v = "admit"
            else if ($4 ~ /^(deny|reject)(_log(-all)?)?$/) v = "block"
            else next
            if ($5 != ENVIRON["PROTO"] && $5 != "any") next
            if (!covers($6, ENVIRON["P"])) next
            printf "%s\t%s\t%s\t%s\t%s\n", v, $9, $8, $7, ($n == "in") ? "-" : substr($n, 4)
        }
    ' "$file"
}

_ufw_wild() { [[ "$1" == 0.0.0.0/0 || "$1" == ::/0 ]]; }

# Is port $1 let in by an inbound ALLOW/LIMIT rule of family $4 (default: any ufw
# filters)? $2 "any" (default) counts rules confined to an interface, address or
# source port, "open" only rules from anywhere; $3 is tcp or udp.
_ufw_admits_port() {
    local port="$1" scope="${2:-any}" proto="${3:-tcp}" fam v src sport dst iface
    for fam in ${4:-$(_ufw_families)}; do
        while IFS=$'\t' read -r v src sport dst iface; do
            [[ "$v" == admit ]] || continue
            [[ "$scope" == any ]] && return 0
            [[ "$sport" == any && "$iface" == - ]] && _ufw_wild "$src" && _ufw_wild "$dst" && return 0
        done < <(_ufw_inbound_rules "$port" "$proto" "$fam")
    done
    return 1
}

# Does the first rule ufw would try for source $2 on TCP port $1 let it in? A rule the
# address cannot settle (interface, destination, source port) is passed over if it admits
# and ends the search if it blocks. No for an address of a family ufw does not filter.
_ufw_admits_source() {
    local port="$1" ip="$2" fam=v4 v src sport dst iface
    [[ "$ip" == *:* ]] && fam=v6
    [[ "$fam" == v4 || "$(_ufw_families)" == *v6* ]] || return 1
    while IFS=$'\t' read -r v src sport dst iface; do
        ip_in_cidr "$ip" "$src" || continue
        if [[ "$sport" == any && "$iface" == - ]] && _ufw_wild "$dst"; then
            [[ "$v" == admit ]]
            return
        fi
        [[ "$v" == block ]] && return 1
    done < <(_ufw_inbound_rules "$port" tcp "$fam")
    return 1
}

# Does an ALLOW/LIMIT rule let address $1 in on every port, protocol and interface? The
# rescue rule is then left out: ufw would rewrite the operator's rule for that address in place.
_ufw_admits_everywhere() {
    local fam=v4 v src sport dst iface
    [[ "$1" == *:* ]] && fam=v6
    while IFS=$'\t' read -r v src sport dst iface; do
        [[ "$v" == admit && "$sport" == any && "$iface" == - ]] && _ufw_wild "$dst" \
            && ip_in_cidr "$1" "$src" && return 0
    done < <(_ufw_inbound_rules any any "$fam")
    return 1
}

# The ALLOW/LIMIT rules of family $3 letting port $1 ($2: tcp, udp) in from only some
# sources, interfaces or addresses, one per line in ufw's words: "in on wg0 from 10.0.0.0/8".
_ufw_confined_rules() {
    local v src sport dst iface from
    local -a w=()
    while IFS=$'\t' read -r v src sport dst iface; do
        [[ "$v" == admit ]] || continue
        w=()
        from=""
        [[ "$iface" == - ]] || w+=("in on $iface")
        _ufw_wild "$src" || from="$src"
        [[ "$sport" == any ]] || from="${from:-any} port $sport"
        [[ -n "$from" ]] && w+=("from $from")
        _ufw_wild "$dst" || w+=("to $dst")
        (( ${#w[@]} == 0 )) || echo "${w[*]}"
    done < <(_ufw_inbound_rules "$1" "$2" "$3")
    return 0
}

# Pass condition of the SSH rule check, and FIX_VERIFY's: every port sshd
# listens on is admitted inbound by some rule.
_ufw_ssh_allowed() {
    local port
    while read -r port; do
        _ufw_admits_port "$port" || return 1
    done < <(get_ssh_ports)
    return 0
}

# The SSH rules enable and set_default_deny add before incoming turns to deny: per sshd port
# no rule opens to anywhere, "<port>", or "<port> <family>" when only that family lacks one.
# Not a port session source $1 is let in on, nor one a LIMIT rule opens (kept, not rewritten).
_ufw_ssh_ports_unopened() {
    local src="${1:-}" port fam
    local -a fams=() lacking=()
    mapfile -t fams < <(_ufw_families)
    while read -r port; do
        [[ -n "$src" ]] && _ufw_admits_source "$port" "$src" && continue
        lacking=()
        for fam in "${fams[@]}"; do
            _ufw_admits_port "$port" open tcp "$fam" || lacking+=("$fam")
        done
        if (( ${#lacking[@]} == ${#fams[@]} )); then
            echo "$port"
        elif (( ${#lacking[@]} > 0 )); then
            echo "$port ${lacking[0]}"
        fi
    done < <(get_ssh_ports)
}

# Pure-data variant. Returns 0 if input contains a global-scope inet6
# entry (output of `ip -6 addr show scope global`).
_host_has_global_ipv6_from_text() {
    grep -qE 'inet6[[:space:]]+[0-9a-fA-F:]+/[0-9]+.*scope[[:space:]]+global' <<<"$1"
}

_host_has_global_ipv6() {
    command -v ip >/dev/null 2>&1 || return 1
    local out
    out=$(ip -6 addr show scope global 2>/dev/null)
    _host_has_global_ipv6_from_text "$out"
}

# What app profile $1 opens, as ufw resolved it into its rule store: one
# "<ports>[/<proto>]" per inbound ALLOW/LIMIT tuple naming it (ufw writes a
# space in the name as %20). Nothing when no tuple names it.
_ufw_app_ports() {
    local -a files=()
    mapfile -t files < <(_ufw_rule_files)
    (( ${#files[@]} > 0 )) || return 0
    APP="$1" awk '
        $1 == "###" && $2 == "tuple" && $3 == "###" {
            n = NF
            if ($n ~ /^comment=/) n--
            if (n < 12 || ($4 != "allow" && $4 != "limit") || $n !~ /^in(_|$)/) next
            app = $10
            gsub(/%20/, " ", app)
            if (app != ENVIRON["APP"]) next
            p = $6 (($5 == "any") ? "" : "/" $5)
            if (!(p in seen)) { seen[p] = 1; print p }
        }
    ' "${files[@]}"
}

# Is every port in the "<ports>[/<proto>]" lines of $2 in the space-padded list
# $1? A range is never in it.
_ufw_ports_expected() {
    local ok="$1" t list p
    while read -r t; do
        list="${t%%/*}"
        for p in ${list//,/ }; do
            [[ "$ok" == *" $p "* ]] || return 1
        done
    done <<<"$2"
}

# Inbound rules open to Anywhere, one line each: sensitive ports first, then the
# others to review. With argument `sensitive`, only the lines that set the
# severity: sensitive ports and rules opening every port.
_ufw_find_permissive_rules() {
    local issues=()

    # Sensitive ports that shouldn't be open to the world
    local sensitive_ports=(
        "3306:MySQL"
        "5432:PostgreSQL"
        "6379:Redis"
        "27017:MongoDB"
        "11211:Memcached"
        "5672:RabbitMQ"
        "9200:Elasticsearch"
        "2375:Docker"
        "2376:Docker TLS"
        "8080:HTTP Proxy"
        "23:Telnet"
        "21:FTP"
        "1433:MSSQL"
        "3389:RDP"
        "5900:VNC"
    )

    # Get UFW status (LC_ALL=C: ufw translates "Anywhere"/"ALLOW" under a
    # non-C locale, which would defeat the matches below).
    local ufw_output
    ufw_output=$(LC_ALL=C ufw status 2>/dev/null)

    # Check for sensitive ports open to Anywhere
    for entry in "${sensitive_ports[@]}"; do
        local port="${entry%%:*}"
        local service="${entry#*:}"

        # ALLOW or LIMIT from Anywhere: a rate limit still lets the world in.
        if echo "$ufw_output" | grep -qE "^${port}(/tcp)?\s+(ALLOW|LIMIT)\s+(IN\s+)?Anywhere"; then
            issues+=("$(i18n 'ufw.f_open_anywhere' "port=$port ($service)")")
        fi
        if echo "$ufw_output" | grep -qE "^${port}/udp\s+(ALLOW|LIMIT)\s+(IN\s+)?Anywhere"; then
            issues+=("$(i18n 'ufw.f_open_anywhere' "port=$port/udp ($service)")")
        fi
    done

    # Any other inbound ALLOW/LIMIT from anywhere is listed for review by the port
    # it ends in, an app profile by the ports ufw resolved it to. Not SSH (each
    # port sshd listens on) or web; not interface-bound rules or "(v6)" copies.
    local open_ok=" 22 80 443 $(get_ssh_ports | tr '\n' ' ')"
    local line to tok ports
    local -a review=() every=()
    while IFS= read -r line; do
        # Without its comment: one reading "ALLOW Anywhere" would be matched instead.
        line="${line%%#*}"
        [[ "$line" =~ ^(.*[^[:space:]])[[:space:]]+(ALLOW|LIMIT)[[:space:]]+(IN[[:space:]]+)?Anywhere ]] || continue
        to="${BASH_REMATCH[1]}"
        [[ "$to" == *" on "* || "$to" == *" (v6)" ]] && continue
        tok="${to##* }"
        if _ufw_to_every_port "$to"; then
            review+=("$(i18n 'ufw.f_open_anywhere_review' "port=$to")")
            every+=("${review[-1]}")
            continue
        elif [[ "$tok" =~ ^[0-9][0-9,:]*(/(tcp|udp))?$ ]]; then
            [[ "$open_ok" == *" ${tok%%/*} "* ]] && continue
            [[ " ${sensitive_ports[*]%%:*} " == *" ${tok%%/*} "* ]] && continue
        else
            # An app profile: what the rule store resolves it to decides; one it
            # cannot resolve is listed by name.
            ports=$(_ufw_app_ports "$to")
            if [[ -n "$ports" ]]; then
                _ufw_ports_expected "$open_ok" "$ports" && continue
                tok="$to ($(paste -sd' ' - <<<"$ports"))"
            else
                tok="$to"
            fi
        fi
        review+=("$(i18n 'ufw.f_open_anywhere_review' "port=$tok")")
    done <<< "$ufw_output"

    # `sensitive`: the lines that set the finding's severity. A rule opening every
    # port is listed for review, yet opens the sensitive ones too.
    if [[ "${1:-}" == sensitive ]]; then
        printf '%s\n' "${issues[@]}" "${every[@]}"
    else
        printf '%s\n' "${issues[@]}" "${review[@]}"
    fi
}

# Does ufw status's To column $1 name no port: every port of anywhere or of one
# address or network ("Anywhere/udp", "198.51.0.0/16/tcp", "2001:db8::20")? A
# port list never has two colons without a comma between them.
_ufw_to_every_port() {
    local a="${1%/tcp}"
    a="${a%/udp}"
    [[ "$a" =~ ^(.*)/[0-9]{1,3}$ ]] && a="${BASH_REMATCH[1]}"
    [[ "$a" == Anywhere || "$a" =~ ^[0-9]+(\.[0-9]+){3}$ ]] && return 0
    [[ "$a" == *:*:* && "$a" =~ ^[0-9A-Fa-f:.]+$ ]]
}

# Clouds whose network firewall drops what a new instance's rules do not allow, by each vendor's
# docs (2026-12); not the cloud tier, which is about IMDS credentials. tencent and huawei stay
# out: an API-made CVM gets an allow-all group, and Huawei creates Sys-FullAccess for an ECS.
declare -ga UFW_DEFAULT_DENY_CLOUDS=(
    aws       # docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html
    azure     # learn.microsoft.com/azure/virtual-network/ip-services/public-ip-addresses (Standard)
    gcp       # docs.cloud.google.com/firewall/docs/firewalls (implied deny ingress)
    alibaba   # help.aliyun.com/zh/ecs/user-guide/default-security-groups
    oracle    # docs.oracle.com/en-us/iaas/Content/Network/Concepts/securitylists.htm
)

# The cloud this host runs on when it is one of UFW_DEFAULT_DENY_CLOUDS, else nothing.
_ufw_default_deny_cloud() {
    local provider c
    provider=$(vpssec_cloud_provider)
    for c in "${UFW_DEFAULT_DENY_CLOUDS[@]}"; do
        [[ "$provider" == "$c" ]] && echo "$provider"
    done
    return 0
}

# --- UFW Audit ---

ufw_audit() {
    local module="ufw"
    # A host with no firewall of its own: low behind a cloud firewall that denies by default
    # (named, as defence in depth), medium where the audit cannot tell what filters before it.
    local severity=medium note="" provider

    # First, detect what firewall is active
    print_item "$(i18n 'ufw.check_firewall_status')"
    local active_fw
    active_fw=$(fw_backend) || active_fw="unknown"

    case "$active_fw" in
        ufw)
            check_emit "ufw.firewall_active" low passed \
                title="$(i18n 'ufw.firewall_active' "type=UFW")"
            print_ok "$(i18n 'ufw.firewall_active' "type=UFW")"
            ;;
        firewalld)
            check_emit "ufw.firewall_active" low passed \
                title="$(i18n 'ufw.firewall_active' "type=firewalld")" \
                desc="$(i18n 'ufw.other_firewall_note')"
            print_ok "$(i18n 'ufw.firewall_active' "type=firewalld")"
            # Skip UFW-specific checks
            return
            ;;
        nftables)
            check_emit "ufw.firewall_active" low passed \
                title="$(i18n 'ufw.firewall_active' "type=nftables")" \
                desc="$(i18n 'ufw.other_firewall_note')"
            print_ok "$(i18n 'ufw.firewall_active' "type=nftables")"
            return
            ;;
        iptables)
            check_emit "ufw.firewall_active" low passed \
                title="$(i18n 'ufw.firewall_active' "type=iptables")" \
                desc="$(i18n 'ufw.other_firewall_note')"
            print_ok "$(i18n 'ufw.firewall_active' "type=iptables")"
            return
            ;;
        none|partial)
            provider=$(_ufw_default_deny_cloud)
            note=$(i18n 'ufw.cloud_fw_unknown')
            if [[ -n "$provider" ]]; then
                severity=low
                note=$(i18n 'ufw.cloud_fw_default_deny' "fw=$(i18n "cloud.firewall_name_${provider}")")
            fi
            # Rules that drop only some packets are no firewall: said, and the findings
            # of a host without one follow.
            if [[ "$active_fw" == partial ]]; then
                check_emit "ufw.firewall_unknown" low failed \
                    title="$(i18n 'ufw.firewall_partial')" \
                    desc="$(i18n 'ufw.firewall_partial_desc')"
                print_severity "low" "$(i18n 'ufw.firewall_partial')"
            fi
            # One fact, one finding, carried by the id whose fix resolves it:
            # ufw.disabled when UFW is installed (below), ufw.not_installed on
            # Debian/Ubuntu, else ufw.no_firewall, with no UFW fix to offer.
            if ! _ufw_installed; then
                if [[ "${VPSSEC_DISTRO_FAMILY:-debian}" == "debian" ]]; then
                    check_emit "ufw.not_installed" "$severity" failed \
                        desc="$(i18n 'ufw.not_installed_desc') $note" \
                        suggestion="$(i18n 'ufw.fix_install')" \
                        fix="ufw.install"
                    print_severity "$severity" "$(i18n 'ufw.not_installed')"
                else
                    check_emit "ufw.no_firewall" "$severity" failed \
                        desc="$(i18n 'ufw.no_firewall_desc') $note" \
                        suggestion="$(i18n 'ufw.fix_enable_firewall')"
                    print_severity "$severity" "$(i18n 'ufw.no_firewall')"
                fi
                return
            fi
            ;;
        unknown)
            # A status query failed: nothing is claimed, UFW's own state included.
            check_emit "ufw.firewall_unknown" low failed \
                desc="$(i18n 'ufw.firewall_unknown_desc')"
            print_severity "low" "$(i18n 'ufw.firewall_unknown')"
            return
            ;;
    esac

    # Only an installed UFW gets here: active, or installed with nothing active.
    print_item "$(i18n 'ufw.check_installed')"
    print_ok "$(i18n 'ufw.ufw_installed')"

    # Check if UFW is enabled
    print_item "$(i18n 'ufw.check_enabled')"
    _ufw_audit_enabled "$severity" "$note"

    # Check default policy
    print_item "$(i18n 'ufw.check_default_policy')"
    _ufw_audit_default_policy

    # Rule checks only while UFW is enabled: an inactive `ufw status` lists no
    # rules at all. ufw.disabled carries that host, and ufw.enable allows every
    # sshd port before it enables, so no rule finding is lost.
    if _ufw_enabled; then
        print_item "$(i18n 'ufw.check_ssh_rule')"
        _ufw_audit_ssh_rule

        print_item "$(i18n 'ufw.check_permissive_rules')"
        _ufw_audit_permissive_rules

        # IPv6 consistency: with IPV6 not on in /etc/default/ufw, does ufw drop all of
        # a host's global IPv6, or let it bypass every rule?
        print_item "$(i18n 'ufw.check_ipv6_consistency')"
        _ufw_audit_ipv6_consistency
    fi
}


# An enabled UFW is ufw.firewall_active's pass, never a second one. $1 and $2: the severity and
# the cloud sentence ufw_audit chose for a host with no firewall of its own.
_ufw_audit_enabled() {
    local severity="$1" note="$2"
    _ufw_enabled && return 0
    check_emit "ufw.disabled" "$severity" failed \
        desc="$(i18n 'ufw.disabled_desc') $note" \
        suggestion="$(i18n 'ufw.fix_enable')" \
        fix="ufw.enable"
    print_severity "$severity" "$(i18n 'ufw.disabled')"
}

_ufw_audit_default_policy() {
    local incoming=$(_ufw_get_default_incoming)

    if _ufw_default_deny "$incoming"; then
        check_emit "ufw.default_deny" low passed \
            title="$(i18n 'ufw.default_incoming_deny')" \
            desc="$(i18n 'ufw.default_deny_desc' "incoming=$incoming")"
        print_ok "$(i18n 'ufw.default_incoming_deny')"
    elif [[ "${incoming,,}" == "allow" ]]; then
        check_emit "ufw.default_accept" medium failed \
            title="$(i18n 'ufw.default_incoming_accept')" \
            desc="$(i18n 'ufw.default_accept_desc')" \
            suggestion="$(i18n 'ufw.fix_default_deny')" \
            fix="ufw.set_default_deny"
        print_severity "medium" "$(i18n 'ufw.default_incoming_accept')"
    fi
}

_ufw_audit_ssh_rule() {
    local ssh_port
    ssh_port=$(get_ssh_ports | paste -sd, -)

    if _ufw_ssh_allowed; then
        check_emit "ufw.ssh_allowed" low passed \
            title="$(i18n 'ufw.ssh_rule_exists' "port=$ssh_port")"
        print_ok "$(i18n 'ufw.ssh_rule_exists' "port=$ssh_port")"
    else
        check_emit "ufw.no_ssh_rule" low failed \
            desc="$(i18n 'ufw.no_ssh_rule_desc' "ssh_port=$ssh_port")" \
            suggestion="$(i18n 'ufw.fix_allow_ssh')" \
            fix="ufw.allow_ssh"
        print_severity "low" "$(i18n 'ufw.no_ssh_rule')"
    fi
}

_ufw_audit_ipv6_consistency() {
    if fw_ufw_ipv6_on; then
        check_emit "ufw.ipv6_managed" low passed
        print_ok "$(i18n 'ufw.ipv6_managed')"
        return
    fi

    # IPV6 off: ufw dropped all IPv6 where ip6tables worked when it started, else filters none.
    if ! _host_has_global_ipv6; then
        check_emit "ufw.ipv6_no_traffic" info passed
    elif fw_ufw_ipv6_dropped now; then
        check_emit "ufw.ipv6_dropped" low failed \
            desc="$(i18n 'ufw.ipv6_dropped_desc')" \
            suggestion="$(i18n 'ufw.fix_ipv6_dropped')"
        print_severity "low" "$(i18n 'ufw.ipv6_dropped')"
    else
        check_emit "ufw.ipv6_bypass" medium failed \
            desc="$(i18n 'ufw.ipv6_bypass_desc')" \
            suggestion="$(i18n 'ufw.fix_enable_ipv6')"
        print_severity "medium" "$(i18n 'ufw.ipv6_bypass')"
    fi
}

_ufw_audit_permissive_rules() {
    local issues
    issues=$(_ufw_find_permissive_rules)
    local issue_count=$(count_lines "$issues")

    if [[ -n "$issues" && "$issue_count" -gt 0 ]]; then
        local issue_list=""
        while IFS= read -r issue; do
            [[ -z "$issue" ]] && continue
            issue_list+="$issue; "
        done <<< "$issues"
        issue_list="${issue_list%; }"

        # Review items alone are a list, not a fault: often the services the host exists for. A
        # sensitive port or every port open to anywhere is medium, a database or Docker port high.
        local sensitive severity=medium
        sensitive=$(_ufw_find_permissive_rules sensitive)
        if [[ -z "$sensitive" ]]; then
            check_emit "ufw.rules_to_review" low failed \
                title="$(i18n 'ufw.rules_to_review' "count=$issue_count")" \
                desc="$issue_list" \
                suggestion="$(i18n 'ufw.fix_review_rules')"
            print_severity "low" "$(i18n 'ufw.rules_to_review' "count=$issue_count")"
            return 0
        fi
        grep -qE "(MySQL|PostgreSQL|Redis|MongoDB|Elasticsearch|Docker)" <<<"$sensitive" && severity=high

        check_emit "ufw.permissive_rules" "$severity" failed \
            title="$(i18n 'ufw.permissive_rules_found' "count=$issue_count")" \
            desc="$issue_list" \
            suggestion="$(i18n 'ufw.fix_restrict_rules')"
        print_severity "$severity" "$(i18n 'ufw.permissive_rules_found' "count=$issue_count")"
    else
        check_emit "ufw.rules_ok" low passed \
            title="$(i18n 'ufw.no_permissive_rules')"
        print_ok "$(i18n 'ufw.no_permissive_rules')"
    fi
}

# --- UFW Fix Functions ---

ufw_fix() {
    local fix_id="$1"

    case "$fix_id" in
        ufw.install)
            _ufw_fix_install
            ;;
        ufw.enable)
            _ufw_fix_enable
            ;;
        ufw.set_default_deny)
            _ufw_fix_default_deny
            ;;
        ufw.allow_ssh)
            _ufw_fix_allow_ssh
            ;;
        *)
            log_error "Unknown UFW fix: $fix_id"
            return 1
            ;;
    esac
}

_ufw_fix_install() {
    print_info "$(i18n 'ufw.installing_ufw')"

    apt_refresh_index
    if apt_install ufw; then
        print_ok "$(i18n 'ufw.ufw_installed')"
        record_undo ufw.install "apt purge ufw"
        return 0
    else
        print_error "$(i18n 'ufw.ufw_install_failed')"
        return 1
    fi
}

# DENY or REJECT, when a rule of family $2 blocks TCP port $1 from anywhere on exactly the
# tuple `ufw allow` would add: ufw matches rules without their action and rewrites it to ALLOW.
_ufw_blocking_tuple() {
    local file
    file=$(_ufw_rule_files "$2")
    [[ -n "$file" ]] || return 1
    P="$1" awk '
        $1 == "###" && $2 == "tuple" && $3 == "###" {
            n = NF
            if ($n ~ /^comment=/) n--
            if ($4 ~ /^(deny|reject)/ && $5 == "tcp" && $6 == ENVIRON["P"] && $8 == "any" &&
                $7 ~ /^(0\.0\.0\.0|::)\/0$/ && $9 ~ /^(0\.0\.0\.0|::)\/0$/ && $n == "in") {
                sub(/_.*/, "", $4)
                print toupper($4)
                found = 1
                exit
            }
        }
        END { exit !found }
    ' "$file"
}

# Add an SSH rule open to anywhere per stdin line, "<port>" for every family ufw filters
# or "<port> <v4|v6>" for one, appending its delete command to the array named $1. Fails
# on the first rule ufw refuses, or would turn from a block into ALLOW.
_ufw_allow_ssh_ports() {
    local -n _undo=$1
    local p fam rule f act
    while read -r p fam; do
        [[ -n "$p" ]] || continue
        for f in ${fam:-$(_ufw_families)}; do
            if act=$(_ufw_blocking_tuple "$p" "$f"); then
                print_error "$(i18n 'ufw.ssh_rule_would_unblock' "port=$p" "action=$act")"
                return 1
            fi
        done
        case "$fam" in
            v4) rule="from 0.0.0.0/0 to any port $p proto tcp" ;;
            v6) rule="from ::/0 to any port $p proto tcp" ;;
            *)  rule="$p/tcp" ;;
        esac
        # Word splitting is intended: $rule is a plain ufw argv.
        # shellcheck disable=SC2086
        if ! ufw allow $rule comment "SSH (vpssec)" >/dev/null; then
            print_error "$(i18n 'ufw.ssh_rule_failed')"
            return 1
        fi
        print_ok "$(i18n 'ufw.rule_added' "rule=${p}/tcp${fam:+ ($fam)} ALLOW")"
        _undo+=("ufw delete allow $rule")
    done
}

# Does ufw drop inbound traffic no rule admits once it is enabled? Its defaults
# file says: an inactive ufw's `status verbose` prints no policy. Unset is the
# DROP ufw ships.
_ufw_input_policy_drops() {
    [[ "$(fw_ufw_default DEFAULT_INPUT_POLICY)" != ACCEPT ]]
}

# Public listeners some family ufw filters does not open to anywhere, "<kind>\t<label>\t<the
# confined rules still letting some in>" each; fails when sockets cannot be listed. kind: cut, or
# ephemeral (UDP in the ephemeral range). Not DHCP clients (before.rules) nor docker-proxy (DNAT).
_ufw_unadmitted_listeners() {
    if [[ "${VPSSEC_MODULE_LOADED[networking]:-0}" != 1 ]]; then
        module_load networking || return 1
    fi
    local listeners ephemeral
    listeners=$(_net_list_listeners) || return 1
    ephemeral=$(_net_ephemeral_range) || ephemeral=""

    # Each family's listeners on their own; ss prints a dual-stack socket's address as `*`.
    local -A on=() cut=() reach=()
    local -a keys=()
    local fam proto port addr proc pid key kind
    for fam in $(_ufw_families); do
        while IFS=$'\t' read -r proto port addr proc pid; do
            _net_dhcp_client_port "$proto" "$port" && continue
            [[ "$proc" == docker-proxy ]] && continue
            key="$proto"$'\t'"$port"$'\t'"$addr"$'\t'"$proc"
            [[ -n "${on[$key]:-}" ]] || keys+=("$key")
            on[$key]+=" $fam"
            _ufw_admits_port "$port" open "${proto%6}" "$fam" && continue
            cut[$key]+=" $fam"
            reach[$key]+="$(_ufw_confined_rules "$port" "${proto%6}" "$fam")"$'\n'
        done < <(FAM="$fam" awk -F'\t' '$2 == ENVIRON["FAM"] || $3 == "*"' <<< "$listeners" \
                     | _net_public_listeners)
    done

    for key in "${keys[@]}"; do
        [[ -n "${cut[$key]:-}" ]] || continue
        IFS=$'\t' read -r proto port addr proc <<< "$key"
        # A wildcard listener cut off in one of its two families is named by that family's address.
        if [[ "$addr" == "*" && "${cut[$key]}" != "${on[$key]}" ]]; then
            addr=0.0.0.0
            [[ "${cut[$key]}" == " v6" ]] && addr=::
        fi
        kind="cut"
        _net_udp_in_ephemeral "$proto" "$port" "$ephemeral" && kind=ephemeral
        printf '%s\t%s\t%s\n' "$kind" "$(_net_listener_label "$proto" "$port" "$addr" "$proc")" \
            "$(awk 'NF && !seen[$0]++ { printf "%s%s", n++ ? "; " : "", $0 }' <<< "${reach[$key]}")"
    done
}

# Named before the confirmation, never opened on the operator's behalf: which to
# serve is theirs. $1 is what _ufw_unadmitted_listeners printed, $2 its status.
_ufw_say_cut_off() {
    if (( $2 )); then
        tty_warn "$(i18n 'ufw.listeners_unknown')"
        return
    fi
    local kind label rules entry cut="" ephemeral=""
    while IFS=$'\t' read -r kind label rules; do
        entry="  $label"$'\n'
        [[ -n "$rules" ]] && entry+="    $(i18n 'ufw.listener_confined' "rules=$rules")"$'\n'
        case "$kind" in
            cut)       cut+="$entry" ;;
            ephemeral) ephemeral+="$entry" ;;
        esac
    done <<< "$1"
    if [[ -n "$cut" ]]; then
        tty_warn "$(i18n 'ufw.listeners_cut_off')"
        printf '%s' "$cut" | tty_out
    fi
    if [[ -n "$ephemeral" ]]; then
        tty_warn "$(i18n 'ufw.listeners_ephemeral')"
        printf '%s' "$ephemeral" | tty_out
    fi
}

# Said before the confirmation: the SSH rules in plan $1 (from _ufw_ssh_ports_unopened)
# open SSH to everyone, which a confinement the operator chose would not survive.
_ufw_say_ssh_opened() {
    [[ -n "$1" ]] || return 0
    tty_warn "$(i18n 'ufw.ssh_opened_to_all' "port=$(awk '{ print $1 }' <<< "$1" | paste -sd, -)")"
}

_ufw_fix_enable() {
    local current_ip=$(get_current_ssh_ip)
    local -a undo=()
    local plan

    # With IPV6 off, enabled ufw drops all IPv6, and neither the SSH rules nor the rescue
    # rule reach it (ufw refuses an IPv6 source): a session over IPv6 would be cut.
    if [[ "$current_ip" == *:* ]] && ! fw_ufw_ipv6_on; then
        print_error "$(i18n 'ufw.ipv6_session_refused' "ip=$current_ip")"
        return 1
    fi

    # Every sshd port this session is not shown to be let in on, in each family no rule
    # opens it to anywhere: enabling default-deny without it locks the operator out.
    # Any failure MUST abort before the firewall comes up.
    plan=$(_ufw_ssh_ports_unopened "$current_ip")
    if ! _ufw_allow_ssh_ports undo <<< "$plan"; then
        _ufw_run_undo "${undo[@]}"
        return 1
    fi

    # Read before the rescue rule exists: it admits every port from one address.
    local cut_off="" cut_rc=0
    if _ufw_input_policy_drops; then
        cut_off=$(_ufw_unadmitted_listeners) || cut_rc=$?
    fi

    # Second safety net behind the port rules above. Its failure does not abort, but
    # claiming the rule exists when it does not would mislead. None over a rule already
    # letting this address in everywhere: ufw would rewrite it, and a decline delete it.
    if [[ -z "$current_ip" ]]; then
        # No source address (tmux, mosh, no utmp entry): said before the question,
        # since it is part of what is being confirmed.
        tty_warn "$(i18n 'ufw.operator_ip_unknown')"
    elif _ufw_admits_everywhere "$current_ip"; then
        print_info "$(i18n 'ufw.rescue_rule_exists' "ip=$current_ip")"
        current_ip=""
    elif ufw allow from "$current_ip" comment "Current session (vpssec rescue)" >/dev/null 2>&1; then
        print_info "$(i18n 'ufw.current_ip_whitelisted' "ip=$current_ip")"
        undo+=("ufw delete allow from $current_ip")
    else
        # Said on the terminal: it is part of what is being confirmed.
        tty_warn "$(i18n 'ufw.rescue_rule_failed' "ip=$current_ip")"
        current_ip=""
    fi

    # The rules about to be enforced are what the confirmation is about.
    tty_say ""
    tty_warn "$(i18n 'ufw.current_rules')"
    LC_ALL=C ufw show added 2>/dev/null | head -20 | tty_out

    _ufw_say_ssh_opened "$plan"
    _ufw_say_cut_off "$cut_off" "$cut_rc"
    # Every IPv6 service and session is cut too, the rules above reaching IPv4 alone.
    if ! fw_ufw_ipv6_on && fw_ufw_ipv6_dropped && _host_has_global_ipv6; then
        tty_warn "$(i18n 'ufw.ipv6_dropped_on_enable')"
    fi

    if ! confirm_critical "$(i18n 'ufw.confirm_ufw_enable')"; then
        _ufw_run_undo "${undo[@]}"
        return 1
    fi

    # Enabling applies ufw's sysctl file, now and at every boot: without this, a
    # key hardened before ufw was installed comes back weaker.
    local aligned=0
    if [[ "${VPSSEC_MODULE_LOADED[kernel]:-0}" == 1 ]] || module_load kernel; then
        _kernel_ufw_align_persisted && aligned=1
    fi
    (( aligned )) || print_warn "$(i18n 'ufw.sysctl_not_aligned')"

    print_info "$(i18n 'ufw.enabling_ufw')"
    if echo "y" | ufw enable >/dev/null; then
        print_ok "$(i18n 'ufw.ufw_enabled')"

        # NEVER auto-delete the rescue rule: if the port rule does not cover
        # the live connection, removing it is the lockout. Tell the operator
        # to remove it after a fresh login is confirmed.
        if [[ -n "$current_ip" ]]; then
            print_warn "$(i18n 'ufw.rescue_rule_kept' "ip=$current_ip")"
        fi
        record_undo ufw.enable "$(undo_join "ufw disable" "${undo[@]}")"
        return 0
    else
        print_error "$(i18n 'ufw.ufw_enable_failed')"
        # Not up: the rules added for it go, as on a "no". Up after all, they stay:
        # removing them under a live default-deny is the lockout.
        if _ufw_enabled; then
            record_undo ufw.enable "$(undo_join "ufw disable" "${undo[@]}")"
        else
            _ufw_run_undo "${undo[@]}"
        fi
        return 1
    fi
}

# Run the undo commands of rules this fix added (a declined or failed fix
# leaves ufw as it found it).
_ufw_run_undo() {
    local cmd
    for cmd in "$@"; do
        # Word splitting is intended: each entry is a plain ufw argv.
        # shellcheck disable=SC2086
        $cmd >/dev/null 2>&1 || log_warn "ufw cleanup failed: $cmd"
    done
}

_ufw_fix_default_deny() {
    local old_in old_out plan
    old_in=$(_ufw_get_default_incoming)
    old_out=$(_ufw_get_default_outgoing)
    local -a undo=()

    # As for ufw.enable, the SSH rules go in before the flip to deny-all, or the
    # policy cuts the next login. Abort on any failure BEFORE the flip.
    plan=$(_ufw_ssh_ports_unopened "$(get_current_ssh_ip)")
    if ! _ufw_allow_ssh_ports undo <<< "$plan"; then
        _ufw_run_undo "${undo[@]}"
        return 1
    fi

    # What the flip cuts off is what the confirmation is about, as for ufw.enable.
    local cut_off cut_rc=0
    cut_off=$(_ufw_unadmitted_listeners) || cut_rc=$?
    _ufw_say_ssh_opened "$plan"
    _ufw_say_cut_off "$cut_off" "$cut_rc"
    if ! confirm_critical "$(i18n 'ufw.confirm_default_deny')"; then
        _ufw_run_undo "${undo[@]}"
        return 1
    fi

    # Set default deny incoming
    if ufw default deny incoming >/dev/null; then
        print_ok "$(i18n 'ufw.default_deny_set')"

        # Set default allow outgoing (standard)
        ufw default allow outgoing >/dev/null 2>&1 || true

        local -a revert=()
        [[ -n "$old_in" ]] && revert+=("ufw default ${old_in,,} incoming")
        [[ -n "$old_out" && "${old_out,,}" != "allow" ]] && revert+=("ufw default ${old_out,,} outgoing")
        record_undo ufw.set_default_deny "$(undo_join "${revert[@]}" "${undo[@]}")"
        return 0
    else
        print_error "$(i18n 'ufw.default_deny_failed')"
        _ufw_run_undo "${undo[@]}"
        return 1
    fi
}

_ufw_fix_allow_ssh() {
    # Only the ports no rule admits yet: SSH already confined to a VPN
    # interface or an admin address must not gain a rule open to anywhere.
    local -a undo=()
    local p missing=""
    while read -r p; do
        _ufw_admits_port "$p" || missing+="$p"$'\n'
    done < <(get_ssh_ports)
    [[ -n "$missing" ]] || return 0

    if ! _ufw_allow_ssh_ports undo <<<"$missing"; then
        _ufw_run_undo "${undo[@]}"
        return 1
    fi
    record_undo ufw.allow_ssh "$(undo_join "${undo[@]}")"
    return 0
}

# --- UFW Utility Functions for Other Modules ---

