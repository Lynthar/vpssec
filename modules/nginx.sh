#!/usr/bin/env bash
# vpssec - VPS Security Check & Hardening Tool
# Nginx catchall module
# Copyright (c) 2024

# --- Nginx Paths ---

NGINX_CONF_DIR="/etc/nginx"
NGINX_SITES_ENABLED="${NGINX_CONF_DIR}/sites-enabled"
# A regular file, never a link into sites-available: rollback deletes the files
# a fix created but not links, and a link left pointing at nothing fails nginx -t.
NGINX_CATCHALL_CONF="${NGINX_SITES_ENABLED}/99-catchall.conf"
NGINX_SSL_DIR="${NGINX_CONF_DIR}/ssl"
# Names no operator picks, because an existing file is reused as is: an
# operator's own default.crt would show unknown SNI clients the real hostname.
NGINX_CATCHALL_CERT="${NGINX_SSL_DIR}/vpssec-catchall.crt"
NGINX_CATCHALL_KEY="${NGINX_SSL_DIR}/vpssec-catchall.key"

# --- Nginx Helper Functions ---

# Catchall coverage per listen address:port, each with its own default server: "<needed> <have>",
# needed (both|80|443|none) the ports nginx serves outside loopback, have the ports whose defaults
# all answer 444. $2 = groups: "<addr:port> <probe at> covered|missing rival|unnamed|ok|- <names>", tabbed.
_nginx_catchall_coverage_from_text() {
    nginx_statements <<<"$1" | WANT="${2:-coverage}" LC_ALL=C awk -F'\t' "$NGINX_AWK_LISTEN"'
        # Server s on group K (P, A from nginx_listen): nginx gives a group only the servers
        # listing it, so *:80 servers never answer a.b.c.d:80. Loopback needs no catchall.
        function join(s, dflt,   a) {
            a = substr(K, 1, length(K) - length(P) - 1)
            if ((P != "80" && P != "443") || (a !~ /^(\*|\[::\])$/ && (A ~ /^127\./ || A == "::1"))) return
            if (!(K in port)) { order[++ng] = K; port[K] = P; at[K] = A }
            on[K, s] = 1
            if (!(K in first) || s + 0 < first[K] + 0) first[K] = s
            if (dflt) dflt_of[K] = s
        }
        # A name a Host header can carry: not empty, _, localhost, nor punctuation alone.
        function named(list,   n, w, i) {
            n = split(list, w, " ")
            for (i = 1; i <= n; i++) if (w[i] ~ /^~/ || (w[i] ~ /[A-Za-z0-9]/ && tolower(w[i]) != "localhost")) return 1
            return 0
        }
        # Answers 444 whatever the Host, so it serves nothing; one refusing only unknown hosts does.
        function pure(s, p) { return (s in ret) || (p == "443" && (s in rej)) }
        $1 == 0 || $2 ~ /^(stream|mail)(\/|$)/ { next }
        { c = $2; sub(/^http\//, "", c); srv[$1] = 1 }
        $3 == "listen" {
            n = split($4, w, " "); udp = 0; dflt = 0; listens[$1] = 1
            for (i = 2; i <= n; i++) {
                if (w[i] == "quic" || w[i] == "udp") udp = 1
                if (w[i] == "default_server" || w[i] == "default") dflt = 1
            }
            if (!udp && nginx_listen(w[1])) join($1, dflt)
        }
        # 444 answers unknown hosts at server level, in an if there negating the Host, or
        # in a lone location /: one in /.git beside paths it serves lets them in.
        c == "server" && $3 == "return" && $4 ~ /^444( |$)/ { ret[$1] = 1 }
        c == "server" && $3 == "return" && $4 ~ /^[45][0-9][0-9]( |$)/ { deny[$1] = 1 }
        c == "server" && $3 == "if" { hostif[$1] = ($4 ~ /^\(\$(http_)?host / && $4 ~ / !(~\*?|=) /) }
        c == "server/if" && $3 == "return" && $4 ~ /^444( |$)/ && hostif[$1] { hret[$1] = 1 }
        c == "server" && $3 == "location" { nloc[$1]++; if ($4 == "/") root[$1] = $5 }
        c == "server/location" && $3 == "return" && $4 ~ /^444( |$)/ { locret[$1, $5] = 1 }
        # nginx >= 1.19.4 refuses an unknown SNI outright; that covers 443 too.
        $3 == "ssl_reject_handshake" && $4 == "on" { rej[$1] = 1 }
        # Tested before the assignment: mawk creates name[$1] before evaluating the right side.
        $3 == "server_name" { if ($1 in name) name[$1] = name[$1] " " $4; else name[$1] = $4 }
        END {
            for (s in nloc) if (nloc[s] == 1 && (s in root) && ((s, root[s]) in locret)) ret[s] = 1
            # A server without listen is on *:80.
            K = "*:80"; P = "80"; A = "127.0.0.1"
            for (s in srv) if (!(s in listens)) join(s, 0)
            for (g = 1; g <= ng; g++) {
                K = order[g]; P = port[K]
                d = (K in dflt_of) ? dflt_of[K] : first[K]
                cov = pure(d, P) || (d in hret)
                for (s in srv) if (((K, s) in on) && !pure(s, P)) need[P] = 1
                if (cov) hit[P] = 1; else miss[P] = 1
                # A default no request names is a site only the default reaches, unless it refuses all.
                v = (K in dflt_of) ? "rival" : (named(name[d]) || (d in deny)) ? "ok" : "unnamed"
                v = cov ? "covered\t-" : "missing\t" v
                if (ENVIRON["WANT"] == "groups") print K "\t" at[K] "\t" v "\t" name[d]
            }
            if (ENVIRON["WANT"] == "groups") exit
            c80 = hit["80"] && !miss["80"]; c443 = hit["443"] && !miss["443"]
            have = (c80 && c443) ? "both" : c80 ? "80only" : c443 ? "443only" : "none"
            needed = (need["80"] && need["443"]) ? "both" : need["80"] ? "80" : need["443"] ? "443" : "none"
            print needed " " have
        }
    '
}

# Does "<needed> <have>" cover what is needed? A port needs a catchall only where nginx serves
# it outside loopback: one added elsewhere opens the port to the world, or fails to bind.
_nginx_catchall_covered() {
    case "$1" in
        none\ *|"80 both"|"80 80only"|"443 both"|"443 443only"|"both both") return 0 ;;
    esac
    return 1
}

# The groups the fix writes to, "<addr:port>\t<probe at>" a line: each nginx serves without a
# catchall. Fails, printing why, where one cannot go: a default_server answering there, a default
# no request names (it would lose its whole site), or an address nginx holds no socket for.
_nginx_catchall_targets() {
    local missing k verdict names unloaded unheld=""
    missing=$(_nginx_catchall_coverage_from_text "$NGINX_DUMP" groups | awk -F'\t' '$3 == "missing"')
    [[ -n "$missing" ]] || return 0
    while IFS=$'\t' read -r k _ _ verdict names; do
        case "$verdict" in
            rival)   i18n 'nginx.catchall_rival' "port=${k##*:}" "names=${names:--}"; return 1 ;;
            unnamed) i18n 'nginx.catchall_unnamed' "addr=$k" "names=${names:--}"; return 1 ;;
        esac
    done <<< "$missing"
    if unloaded=$(_nginx_unloaded_listens); then
        unloaded=$(cut -d' ' -f1 <<< "$unloaded")
        while IFS=$'\t' read -r k _; do
            grep -qxF -- "$k" <<< "$unloaded" && unheld+="${unheld:+, }$k"
        done <<< "$missing"
    fi
    if [[ -n "$unheld" ]]; then
        i18n 'nginx.catchall_unheld' "list=$unheld"
        return 1
    fi
    cut -f1,2 <<< "$missing"
}

# FIX_VERIFY predicate for nginx.add_catchall: the audit's own rule, re-read.
_nginx_has_catchall() {
    nginx_dump_reset
    nginx_dump_load || return 1
    _nginx_catchall_covered "$(_nginx_catchall_coverage_from_text "$NGINX_DUMP")"
}

# Validate the merged config. Returns nginx's own diagnostic on stdout as well
# as its status, because "configuration test failed" on its own is not
# something an operator can act on — see the fix's use of it.
_nginx_test_config() {
    nginx -t 2>&1
}

# --- DoS hardening. nginx_statements inlines every include, so one pass sees
# every value a directive takes. The largest is the finding: one served
# location weaker than policy, named so the fix lands where the value is. ---

# Every value directive $2 takes in nginx_statements output $1, "<value>\t<where>" a line
# (http{} or "server <name>[, location <path>]"); the default $3 too where it applies (no
# http{} value, a server setting none): at the first such server, $4 after its label.
_nginx_directive_values() {
    K="$2" D="$3" DFLT="$4" awk -F'\t' '
        { c = $2; sub(/^http\//, "", c) }
        $1 > 0 { if ($1 > last) last = $1 }
        $1 > 0 && c == "server" && $3 == "server_name" && !($1 in nm) { nm[$1] = $4 }
        $1 > 0 && c == "server" && $3 == "listen" && !($1 in ls) { ls[$1] = $4 }
        $3 == "location" { path[$5] = $4 }
        $3 == ENVIRON["K"] {
            n++; val[n] = $4; sid[n] = $1; lid[n] = (c ~ /location/) ? $5 : ""
            if (c == "http") top = 1
            if (c == "server") own[$1] = 1
        }
        function label(s, l,   x) {
            if (s == 0) return "http{}"
            x = nm[s]; sub(/ .*/, "", x)
            if (x == "" || x == "_") { x = ls[s]; sub(/ .*/, "", x) }
            return "server " x (l != "" ? ", location " path[l] : "")
        }
        END {
            for (i = 1; i <= n; i++) print val[i] "\t" label(sid[i], lid[i])
            if (top) exit
            for (s = 1; s <= last; s++) if (!(s in own)) { print ENVIRON["D"] "\t" label(s, "") " " ENVIRON["DFLT"]; exit }
            if (!n) print ENVIRON["D"] "\thttp{} " ENVIRON["DFLT"]
        }' <<< "$1"
}

# The largest value directive $2 takes anywhere in $1 (default $3), as
# "<seconds>\t<as written>\t<where>".
_nginx_directive_max() {
    local raw where secs best=-1 line=""
    while IFS=$'\t' read -r raw where; do
        secs=$(_nginx_parse_seconds "$raw")
        if (( secs > best )); then
            best=$secs
            line="$secs"$'\t'"$raw"$'\t'"$where"
        fi
    done < <(_nginx_directive_values "$1" "$2" "$3" "$(i18n 'nginx.dos_where_default')")
    echo "$line"
}

# The last value of a directive in nginx_statements output, or the default when
# nothing sets it.
_nginx_get_directive_value() {
    local stmts="$1" key="$2" default="$3"
    local value
    value=$(awk -F'\t' -v k="$key" '$3 == k { last = $4 } END { if (last != "") print last }' <<<"$stmts")
    echo "${value:-$default}"
}

# Does the directive appear at least once in nginx_statements output?
_nginx_has_directive() {
    awk -F'\t' -v k="$2" '$3 == k { found = 1; exit } END { exit !found }' <<<"$1"
}

# nginx time values: a bare integer of seconds, or an ms/s/m/h suffix. The
# first token wins where a directive takes several. Anything unparseable
# returns 0 — safe, rather than a fabricated number that would false-flag.
_nginx_parse_seconds() {
    local val="$1"
    # First whitespace-separated token only.
    val="${val%% *}"
    val="${val%;}"
    case "$val" in
        ''|0)         echo 0 ;;
        *[!0-9]*)
            if   [[ "$val" =~ ^([0-9]+)ms$ ]]; then echo $(( BASH_REMATCH[1] / 1000 ))
            elif [[ "$val" =~ ^([0-9]+)s$  ]]; then echo "${BASH_REMATCH[1]}"
            elif [[ "$val" =~ ^([0-9]+)m$  ]]; then echo $(( BASH_REMATCH[1] * 60 ))
            elif [[ "$val" =~ ^([0-9]+)h$  ]]; then echo $(( BASH_REMATCH[1] * 3600 ))
            elif [[ "$val" =~ ^([0-9]+)d$  ]]; then echo $(( BASH_REMATCH[1] * 86400 ))
            else                                    echo 0
            fi
            ;;
        *)            echo "$val" ;;
    esac
}

# --- Nginx Audit ---

nginx_audit() {
    local module="nginx"

    # Check if Nginx is installed
    print_item "$(i18n 'nginx.check_installed')"
    if ! nginx_present; then
        check_emit "nginx.not_installed" low passed
        print_ok "$(i18n 'nginx.not_installed')"
        return
    fi

    # Re-read: a fix since the last audit may have rewritten the config. A config
    # nginx itself rejects gets one finding, not a grade read from its files, and
    # the audit is marked incomplete: none of the nginx checks ran.
    nginx_dump_reset
    if ! nginx_dump_load; then
        check_emit "nginx.config_unreadable" info failed \
            desc="$(i18n 'nginx.config_unreadable_desc' "error=${NGINX_DUMP_ERROR:-nginx -t}")" \
            suggestion="$(i18n 'nginx.config_unreadable_fix')"
        print_warn "$(i18n 'nginx.config_unreadable')"
        _module_record_failure nginx query
        return
    fi

    _nginx_audit_listen_loaded

    # Check default server / catchall
    print_item "$(i18n 'nginx.check_default_server')"
    _nginx_audit_catchall

    # Timeouts, rate limiting and slow-attack defences, per CIS NGINX
    # Benchmark 5.2.1 and nginx's own DDoS-mitigation guidance.
    print_item "$(i18n 'nginx.check_dos_hardening')"
    _nginx_audit_dos_hardening
}

# TCP listen addresses in NGINX_DUMP nginx holds no socket for, "<address> (<server_name>)"
# per line, each once. Fails when sockets cannot be listed or none in view is nginx's (not
# running, or no root to see owners): then every listen would read as not loaded.
_nginx_unloaded_listens() {
    if [[ "${VPSSEC_MODULE_LOADED[networking]:-0}" != 1 ]]; then
        module_load networking || return 1
    fi
    local listeners held
    listeners=$(_net_list_listeners) || return 1
    held=$(awk -F'\t' '$1 ~ /^tcp/ && $5 == "nginx" { print $3 "\t" $4 }' <<< "$listeners")
    [[ -n "$held" ]] || return 1
    nginx_statements <<< "$NGINX_DUMP" | HELD="$held" LC_ALL=C awk -F'\t' "$NGINX_AWK_LISTEN"'
        BEGIN {
            n = split(ENVIRON["HELD"], rows, "\n")
            for (i = 1; i <= n; i++) {
                split(rows[i], f, "\t")
                if (f[1] == "*" || f[1] == "0.0.0.0") held["*:" f[2]] = 1
                if (f[1] == "*" || f[1] == "::") held["[::]:" f[2]] = 1
                held[(f[1] ~ /:/ ? "[" f[1] "]" : f[1]) ":" f[2]] = 1
            }
        }
        $2 ~ /server$/ && $3 == "server_name" && !($1 in name) { split($4, w, " "); name[$1] = w[1] }
        $2 ~ /server$/ && $3 == "listen" { srv[++nl] = $1; spec[nl] = $4 }
        END {
            for (i = 1; i <= nl; i++) {
                n = split(spec[i], w, " "); udp = 0
                for (j = 2; j <= n; j++) if (w[j] == "quic" || w[j] == "udp") udp = 1
                if (udp || !nginx_listen(w[1]) || K ~ /^localhost:/) continue
                # A wildcard socket on the port answers every address of its family.
                wild = (A ~ /:/ ? "[::]:" : "*:") P
                if ((K in held) || (wild in held) || seen[K]++) continue
                print K (name[srv[i]] != "" ? " (" name[srv[i]] ")" : "")
            }
        }'
}

# One unscored finding: the checks below read the files, and here they say something
# nginx has not loaded. Not judged when nginx's sockets cannot be seen.
_nginx_audit_listen_loaded() {
    local unloaded count list
    if ! unloaded=$(_nginx_unloaded_listens); then
        log_debug "nginx: its listening sockets could not be seen; loaded listens not compared"
        return 0
    fi
    [[ -n "$unloaded" ]] || return 0
    count=$(grep -c . <<< "$unloaded")
    list=$(paste -sd ';' - <<< "$unloaded")
    check_emit "nginx.listen_not_loaded" info failed \
        title="$(i18n 'nginx.listen_not_loaded' "count=$count")" \
        desc="$(i18n 'nginx.listen_not_loaded_desc' "list=${list//;/; }")" \
        suggestion="$(i18n 'nginx.listen_not_loaded_fix')"
    print_warn "$(i18n 'nginx.listen_not_loaded' "count=$count")"
}

_nginx_audit_catchall() {
    local coverage title="" desc_key
    coverage=$(_nginx_catchall_coverage_from_text "$NGINX_DUMP")

    if _nginx_catchall_covered "$coverage"; then
        case "${coverage%% *}" in
            both) desc_key='nginx.catchall_both_desc' ;;
            80)   desc_key='nginx.catchall_80_desc' ;;
            443)  desc_key='nginx.catchall_443_desc' ;;
            *)    desc_key='nginx.catchall_not_needed_desc'; title=$(i18n 'nginx.catchall_not_needed') ;;
        esac
        check_emit "nginx.catchall_exists" low passed title="$title" desc="$(i18n "$desc_key")"
        print_ok "${title:-$(i18n 'nginx.catchall_exists')}"
        return
    fi

    # The fix is offered only where it can succeed; otherwise the suggestion names
    # what stands in its way, and the fix does not edit another site's config.
    local fix_id="nginx.add_catchall" suggestion list
    list=$(_nginx_catchall_coverage_from_text "$NGINX_DUMP" groups \
        | awk -F'\t' '$3 == "missing" { print $1 }' | join_lines ', ')
    if ! suggestion=$(_nginx_catchall_targets); then
        fix_id=""
    else
        suggestion=$(i18n 'nginx.fix_add_catchall')
    fi

    case "${coverage#* }" in
        80only)
            check_emit "nginx.catchall_partial_80" low failed \
                desc="$(i18n 'nginx.catchall_partial_80_desc' "list=$list")" \
                suggestion="$suggestion" \
                fix="$fix_id"
            print_severity "low" "$(i18n 'nginx.catchall_partial_80')"
            ;;
        443only)
            check_emit "nginx.catchall_partial_443" low failed \
                desc="$(i18n 'nginx.catchall_partial_443_desc' "list=$list")" \
                suggestion="$suggestion" \
                fix="$fix_id"
            print_severity "low" "$(i18n 'nginx.catchall_partial_443')"
            ;;
        *)
            check_emit "nginx.no_catchall" low failed \
                desc="$(i18n 'nginx.no_catchall_desc' "list=$list")" \
                suggestion="$suggestion" \
                fix="$fix_id"
            print_severity "low" "$(i18n 'nginx.no_catchall')"
            ;;
    esac
}

_nginx_audit_dos_hardening() {
    local effective
    effective=$(nginx_statements <<<"$NGINX_DUMP")

    local issues=()

    # 1. client_header_timeout — CIS 5.2.1, default 60s, recommended ≤10s.
    local cht_raw cht cht_where
    IFS=$'\t' read -r cht cht_raw cht_where <<< "$(_nginx_directive_max "$effective" client_header_timeout 60s)"
    if (( cht > 10 )); then
        check_emit "nginx.client_header_timeout_high" low failed \
            desc="$(i18n 'nginx.client_header_timeout_high_desc' "cht_raw=$cht_raw" "where=$cht_where")" \
            suggestion="$(i18n 'nginx.fix_dos_timeouts')"
        issues+=("client_header_timeout=$cht_raw")
        print_severity "low" "$(i18n 'nginx.client_header_timeout_high'): $cht_raw"
    fi

    # 2. client_body_timeout — CIS 5.2.1, default 60s, recommended ≤10s.
    local cbt_raw cbt cbt_where
    IFS=$'\t' read -r cbt cbt_raw cbt_where <<< "$(_nginx_directive_max "$effective" client_body_timeout 60s)"
    if (( cbt > 10 )); then
        check_emit "nginx.client_body_timeout_high" low failed \
            desc="$(i18n 'nginx.client_body_timeout_high_desc' "cbt_raw=$cbt_raw" "where=$cbt_where")" \
            suggestion="$(i18n 'nginx.fix_dos_timeouts')"
        issues+=("client_body_timeout=$cbt_raw")
        print_severity "low" "$(i18n 'nginx.client_body_timeout_high'): $cbt_raw"
    fi

    # 3. keepalive_timeout — default 75s, recommended ≤30s (F5 NGINX STIG).
    local kt_raw kt kt_where
    IFS=$'\t' read -r kt kt_raw kt_where <<< "$(_nginx_directive_max "$effective" keepalive_timeout 75s)"
    if (( kt > 30 )); then
        check_emit "nginx.keepalive_timeout_high" low failed \
            desc="$(i18n 'nginx.keepalive_timeout_high_desc' "kt_raw=$kt_raw" "where=$kt_where")" \
            suggestion="$(i18n 'nginx.fix_dos_keepalive')"
        issues+=("keepalive_timeout=$kt_raw")
        print_severity "low" "$(i18n 'nginx.keepalive_timeout_high'): $kt_raw"
    fi

    # 4. send_timeout — default 60s, recommended ≤10s.
    local st_raw st st_where
    IFS=$'\t' read -r st st_raw st_where <<< "$(_nginx_directive_max "$effective" send_timeout 60s)"
    if (( st > 10 )); then
        check_emit "nginx.send_timeout_high" low failed \
            desc="$(i18n 'nginx.send_timeout_high_desc' "st_raw=$st_raw" "where=$st_where")" \
            suggestion="$(i18n 'nginx.fix_dos_timeouts')"
        issues+=("send_timeout=$st_raw")
        print_severity "low" "$(i18n 'nginx.send_timeout_high'): $st_raw"
    fi

    # 5. Rate limiting presence — no severity escalation: many static
    # / internal sites legitimately don't need it. Recorded as low.
    if ! _nginx_has_directive "$effective" "limit_req_zone"; then
        check_emit "nginx.no_rate_limiting" low failed \
            desc="$(i18n 'nginx.no_rate_limiting_desc')" \
            suggestion="$(i18n 'nginx.fix_dos_rate_limit')"
        issues+=("no_rate_limiting")
        print_severity "low" "$(i18n 'nginx.no_rate_limiting')"
    fi

    # 6. reset_timedout_connection — default off, nginx mitigation guide
    # explicitly recommends "on" to close lingering misbehaving clients.
    local rtc
    rtc=$(_nginx_get_directive_value "$effective" "reset_timedout_connection" "off")
    if [[ "$rtc" != "on" ]]; then
        check_emit "nginx.reset_timedout_connection_off" low failed \
            desc="$(i18n 'nginx.reset_timedout_connection_off_desc')" \
            suggestion="$(i18n 'nginx.fix_dos_reset_timedout')"
        issues+=("reset_timedout_connection=off")
        print_severity "low" "$(i18n 'nginx.reset_timedout_connection_off')"
    fi

    # Positive companion — only when EVERY directive met the threshold.
    if (( ${#issues[@]} == 0 )); then
        check_emit "nginx.dos_hardening_ok" low passed \
            desc="$(i18n 'nginx.dos_hardening_ok_desc')"
        print_ok "$(i18n 'nginx.dos_hardening_ok')"
    fi
}

# --- Nginx Fix Functions ---

nginx_fix() {
    local fix_id="$1"

    case "$fix_id" in
        nginx.add_catchall)
            _nginx_fix_add_catchall
            ;;
        *)
            log_error "Unknown nginx fix: $fix_id"
            return 1
            ;;
    esac
}

# The catchall config text for the groups in $@ ("*:80", "[::]:443", "203.0.113.5:80"), one
# server per port. A function so the certificate paths come from the module variables. The
# heredocs EXPAND, so no backslash continuations: they glue lines together.
_nginx_catchall_config() {
    local k on80="" on443=""
    for k; do
        case "$k" in
            *:80)  on80+="    listen ${k#\*:} default_server;"$'\n' ;;
            *:443) on443+="    listen ${k#\*:} ssl default_server;"$'\n' ;;
        esac
    done
    cat <<EOF
# vpssec - Nginx catchall configuration
# Prevents certificate/hostname leakage for unknown requests
EOF
    if [[ -n "$on80" ]]; then
        cat <<EOF

server {
${on80}    server_name _;

    # Return 444 (connection closed without response)
    return 444;
}
EOF
    fi
    [[ -n "$on443" ]] || return 0
    cat <<EOF

server {
${on443}    server_name _;

    # Self-signed certificate for rejecting unknown hosts. Regenerate with:
    # openssl req -x509 -nodes -days 365 -newkey rsa:2048 -keyout ${NGINX_CATCHALL_KEY} -out ${NGINX_CATCHALL_CERT} -subj "/CN=invalid"
    ssl_certificate ${NGINX_CATCHALL_CERT};
    ssl_certificate_key ${NGINX_CATCHALL_KEY};

    # Return 444 (connection closed without response)
    return 444;
}
EOF
}

# Takes this run's file back out. One that existed before stays, left to `vpssec rollback`
# and its snapshot: removing it is not this fix's call. Fails when it stays.
_nginx_catchall_unstage() {
    if (( $1 )); then
        print_warn "$(i18n 'nginx.catchall_conf_kept' "file=$NGINX_CATCHALL_CONF")"
        return 1
    fi
    rm -f "$NGINX_CATCHALL_CONF" || return 1
    print_info "$(i18n 'nginx.catchall_unstaged' "file=$NGINX_CATCHALL_CONF")"
}

_nginx_fix_add_catchall() {
    print_info "$(i18n 'nginx.creating_catchall')"

    # Checked FIRST, before anything is written: without it every later step
    # would succeed while nothing reads the catchall. Refuse, and print the
    # include line instead.
    if [[ ! -d "$NGINX_SITES_ENABLED" ]]; then
        print_error "$(i18n 'nginx.sites_enabled_missing' "dir=$NGINX_SITES_ENABLED")"
        print_info "$(i18n 'nginx.sites_enabled_hint' "dir=$NGINX_SITES_ENABLED")"
        log_error "nginx.add_catchall: $NGINX_SITES_ENABLED does not exist; refusing to stage a config nothing would read"
        return 1
    fi

    # Where nginx serves decides what to write, so a config nginx cannot read
    # is refused here, before anything is staged.
    nginx_dump_reset
    if ! nginx_dump_load; then
        print_error "$(i18n 'nginx.config_unreadable_desc' "error=${NGINX_DUMP_ERROR:-nginx -t}")"
        return 1
    fi
    _nginx_catchall_covered "$(_nginx_catchall_coverage_from_text "$NGINX_DUMP")" && return 0
    local targets
    if ! targets=$(_nginx_catchall_targets); then
        print_error "$targets"
        return 1
    fi

    # The groups still uncovered, plus those this file covers already: it is
    # rewritten whole, while a group another file covers would be a duplicate.
    local own="" k a
    local -a groups=() addrs=()
    if [[ -f "$NGINX_CATCHALL_CONF" ]]; then
        own=$(_nginx_catchall_coverage_from_text "$(cat "$NGINX_CATCHALL_CONF")" groups \
            | awk -F'\t' '$3 == "covered" { print $1 "\t" $2 }')
    fi
    while IFS=$'\t' read -r k a; do
        [[ -n "$k" && " ${groups[*]} " != *" $k "* ]] || continue
        groups+=("$k")
        addrs+=("$a")
    done <<< "$targets"$'\n'"$own"
    print_info "$(i18n 'nginx.catchall_targets' "list=$(printf '%s\n' "${groups[@]}" | join_lines ', ')")"

    # Decides what the failure paths may delete. A dangling link here
    # (what an older version's rollback left) counts as absent: the write
    # replaces it, and all it ever did was fail nginx -t.
    local conf_existed=0
    [[ -e "$NGINX_CATCHALL_CONF" ]] && conf_existed=1

    # UNCONDITIONAL: recording an absent path in .vpssec_created is the only
    # thing that lets a rollback delete what this fix creates, and on a first
    # run — the common case — none of these exist yet.
    backup_file "$NGINX_CATCHALL_CONF" >/dev/null || return 1
    # write_file_atomic creates the parent directory and reports its own
    # failures, so no separate mkdir with a status to discard.
    if ! write_file_atomic "$NGINX_CATCHALL_CONF" "$(_nginx_catchall_config "${groups[@]}")"; then
        print_error "$(i18n 'nginx.catchall_write_failed' "file=$NGINX_CATCHALL_CONF")"
        return 1
    fi

    if [[ " ${groups[*]} " == *":443 "* ]] && ! _nginx_ensure_catchall_cert; then
        return 1
    fi

    # On failure, undo only what THIS invocation staged: deleting
    # unconditionally costs an operator their own pre-existing file.
    local test_output
    if ! test_output=$(_nginx_test_config); then
        print_error "$(i18n 'nginx.nginx_test_failed')"
        # Surface nginx's own message: on a stock Debian host this branch is
        # the COMMON outcome, and "configuration test failed" alone names
        # neither the file nor the line the operator must decide about.
        [[ -n "$test_output" ]] && print_info "$(i18n 'nginx.nginx_test_output' "msg=$test_output")"
        _nginx_catchall_unstage "$conf_existed"
        return 1
    fi
    print_ok "$(i18n 'nginx.catchall_created' "path=$NGINX_CATCHALL_CONF")"

    # A failed reload leaves the catchall staged but NOT live, so the host is
    # still exposed. That must return 1: `if reload; then return 0; fi` falls
    # through to a successful `if` and records the fix as done.
    if ! systemctl reload nginx 2>/dev/null; then
        print_error "$(i18n 'nginx.reload_failed_staged')"
        return 1
    fi
    print_ok "$(i18n 'nginx.nginx_reloaded')"

    # Two postconditions, because the files and the running server can differ:
    # nginx -t passes and the reload signal returns 0 even when the new config
    # then fails to bind and the old one keeps serving. Each :80 group is asked.
    local coverage="" live=0 i
    nginx_dump_reset
    nginx_dump_load && coverage=$(_nginx_catchall_coverage_from_text "$NGINX_DUMP")
    if ! _nginx_catchall_covered "$coverage"; then
        print_error "$(i18n 'nginx.catchall_postcondition_failed' "state=${coverage#* }")"
    else
        for i in "${!groups[@]}"; do
            [[ "${groups[i]}" == *:80 ]] || continue
            _nginx_catchall_live 80 "${addrs[i]}" || { live=$?; break; }
        done
        case "$live" in
            0) return 0 ;;
            2) print_error "$(i18n 'nginx.catchall_unverified')" ;;
            *) print_error "$(i18n 'nginx.catchall_not_live')" ;;
        esac
    fi
    # Not in force: left on disk it loads at nginx's next start, where a port it
    # could not bind now keeps nginx from starting at all.
    if _nginx_catchall_unstage "$conf_existed" && ! systemctl reload nginx 2>/dev/null; then
        log_warn "nginx.add_catchall: reload after removing $NGINX_CATCHALL_CONF failed"
    fi
    return 1
}

# Ask the running nginx, not its files: an unknown Host on <$2, 127.0.0.1>:<$1, 80> must get
# no answer. 0 = closed unanswered, 1 = answered or refused, 2 = held open. An answer is
# retried briefly: a reload hands over to new workers async.
_nginx_catchall_live() {
    local port="${1:-80}" addr="${2:-127.0.0.1}" host="vpssec-$RANDOM$RANDOM.invalid" try rc=1
    for try in 1 2 3 4 5; do
        # A subshell: a peer that closes before the request is written raises
        # SIGPIPE there, not in vpssec, and 141 is exactly that unanswered close.
        (
            exec 3<>"/dev/tcp/$addr/$port" || exit 1
            printf 'GET / HTTP/1.0\r\nHost: %s\r\n\r\n' "$host" >&3
            IFS= read -r -n 1 -t 3 _ <&3 && exit 1
            (( $? > 128 )) && exit 2
            exit 0
        ) 2>/dev/null
        rc=$?
        (( rc == 141 )) && rc=0
        (( rc == 1 )) || break
        (( try < 5 )) && sleep 0.5
    done
    return "$rc"
}

# Create the SSL directory and self-signed certificate the 443 catchall needs.
# Split out so each status is checked: errexit is off inside a fix, so a
# failing openssl otherwise continues into the reload.
_nginx_ensure_catchall_cert() {
    [[ -f "$NGINX_CATCHALL_CERT" ]] && return 0

    if ! backup_mkdir "$NGINX_SSL_DIR" 2>/dev/null; then
        print_error "$(i18n 'nginx.ssl_dir_failed' "dir=$NGINX_SSL_DIR")"
        return 1
    fi

    print_info "$(i18n 'nginx.generating_cert')"
    # Unconditional for the reason given at the config write: inside this
    # branch neither file is in a state worth keeping, and on a first run
    # .vpssec_created is what lets a rollback remove them.
    backup_file "$NGINX_CATCHALL_CERT" >/dev/null || return 1
    backup_file "$NGINX_CATCHALL_KEY" >/dev/null || return 1

    if ! openssl req -x509 -nodes -days 3650 -newkey rsa:2048 \
            -keyout "$NGINX_CATCHALL_KEY" \
            -out "$NGINX_CATCHALL_CERT" \
            -subj "/CN=invalid" 2>/dev/null; then
        print_error "$(i18n 'nginx.cert_generate_failed' "file=$NGINX_CATCHALL_CERT")"
        return 1
    fi

    # The private key must not be world-readable. A failure here is reported
    # rather than swallowed: the alternative is a 644 key on disk under a
    # fix that told the operator it had hardened the host.
    if ! chmod 600 "$NGINX_CATCHALL_KEY" 2>/dev/null; then
        print_error "$(i18n 'nginx.cert_chmod_failed' "file=$NGINX_CATCHALL_KEY")"
        return 1
    fi
    return 0
}
