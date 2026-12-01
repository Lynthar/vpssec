#!/usr/bin/env bash
# Web application security: nginx, Apache, PHP, SSL/TLS and sensitive-file
# exposure. Some fixes auto-apply; others write a template the operator must
# wire in and are listed in FIX_TEMPLATE_ONLY.

# --- Configuration ---

# Nginx configuration paths the fixes write to. The audit reads nginx -T
# (core nginx_dump_load), which finds the config wherever nginx keeps it.
NGINX_CONF="/etc/nginx/nginx.conf"
NGINX_CONFD="/etc/nginx/conf.d"
# Snippets are NOT auto-included, unlike conf.d/*. SSL directives belong in a
# server{} block, and writing them to conf.d duplicates what nginx.conf already
# sets in http{} — a "duplicate directive" emerg on the next reload.
NGINX_SNIPPETS="/etc/nginx/snippets"

# Apache configuration paths
APACHE_CONF="/etc/apache2/apache2.conf"
APACHE_CONF_ALT="/etc/httpd/conf/httpd.conf"
APACHE_MODS_ENABLED="/etc/apache2/mods-enabled"
APACHE_SITES_ENABLED="/etc/apache2/sites-enabled"
# Where Apache includes *.conf from after the main file, in that order.
APACHE_CONF_DIRS="/etc/apache2/conf-enabled /etc/apache2/conf.d /etc/httpd/conf.d"

# SERVER certificate paths only. /etc/ssl/certs is deliberately absent: it is
# the package-managed CA trust store, where expired roots are normal and not
# an operator action. _webapp_cert_is_ca guards CA certs found here.
SSL_CERT_PATHS=(
    "/etc/nginx/ssl"
    "/etc/letsencrypt/live"
    "/etc/apache2/ssl"
    "/etc/pki/tls/certs"       # RHEL-family: httpd's localhost.crt lives here
)

# Default web roots, walked besides every root nginx and Apache name. Not /var/www:
# it holds sites whose docroot is a subdirectory, with .env and .git above it.
WEB_ROOTS=(
    "/var/www/html"
    "/usr/share/nginx/html"
    "/home/*/public_html"
)

# Files that should not be reachable in a web root, matched by name. HIGH: they
# hold secrets or open an admin interface; MEDIUM: they only disclose information.
SENSITIVE_HIGH_PATHS=(
    ".git"
    ".svn"
    ".env"
    ".env.local"
    ".env.production"
    ".htpasswd"
    "wp-config.php.bak"
    "config.php.bak"
    "backup.sql"
    "dump.sql"
    "database.sql"
    "adminer.php"
    # Not composer.json / package.json (manifests, routine in a web root) nor
    # .htaccess (every WordPress / Laravel site ships one; deleting it, as the old
    # suggestion said, breaks its routes): flagged, they diluted the entries above.
)
SENSITIVE_MEDIUM_PATHS=(
    "phpinfo.php"
    "info.php"
    "test.php"
    ".DS_Store"
    "Thumbs.db"
)
SENSITIVE_PATHS=("${SENSITIVE_HIGH_PATHS[@]}" "${SENSITIVE_MEDIUM_PATHS[@]}")

# Nginx security headers the audit asks every site for, and the value the fix
# sends where one is missing. X-XSS-Protection 0 turns the legacy XSS auditor
# off, as OWASP advises: where it survives, "1; mode=block" can open XSS.
declare -gA NGINX_SECURITY_HEADERS=(
    ["X-Frame-Options"]="SAMEORIGIN"
    ["X-Content-Type-Options"]="nosniff"
    ["X-XSS-Protection"]="0"
    ["Referrer-Policy"]="strict-origin-when-cross-origin"
)

# Seconds the headers check may spend on requests in one audit; sites left
# when it runs out are reported as not checked instead of holding the audit up.
WEBAPP_PROBE_BUDGET=60

# Weak SSL protocols
WEAK_SSL_PROTOCOLS=(
    "SSLv2"
    "SSLv3"
    "TLSv1"
    "TLSv1.0"
    "TLSv1.1"
)

# Weak cipher patterns
WEAK_CIPHER_PATTERNS=(
    "DES"
    "3DES"
    "RC4"
    "MD5"
    "NULL"
    "EXPORT"
    "anon"
    "SEED"
    "IDEA"
    "PSK"
)

# Apache dangerous modules
APACHE_DANGEROUS_MODULES=(
    "mod_info"
    "mod_status"
    "mod_userdir"
    "mod_autoindex"
)

# Functions that run commands or disclose the setup, each one disable_functions can
# turn off and a site can do without. Not eval (a language construct), assert (no
# string code since PHP 8), create_function (gone in 8) nor curl_exec (HTTP clients).
PHP_DANGEROUS_FUNCTIONS=(
    "exec"
    "passthru"
    "shell_exec"
    "system"
    "proc_open"
    "popen"
    "show_source"
    "phpinfo"
)

# Where PHP SAPIs read their settings: PHP_ETC_DIR holds Debian's directory per
# version and SAPI; RHEL and Arch share one php.ini, "<php.ini> <scan dir>", per layout.
PHP_ETC_DIR="/etc/php"
PHP_SHARED_INIS=(
    "/etc/php.ini /etc/php.d"
    "/etc/php/php.ini /etc/php/conf.d"
)

# The settings the PHP checks judge, as PHP names them.
WEBAPP_PHP_KEYS=(expose_php display_errors allow_url_include disable_functions open_basedir
    session.cookie_httponly session.cookie_secure session.use_strict_mode
    session.upload_progress.enabled)

# Filled by _webapp_php_load: the SAPIs read, by label; their settings, keyed
# "<label>|<setting>"; and the SAPIs PHP reported no settings for.
WEBAPP_PHP_SAPIS=()
WEBAPP_PHP_UNREAD=()
declare -gA WEBAPP_PHP_CONF=()

# Certificate expiry warning threshold (days)
CERT_EXPIRY_WARNING_DAYS=30

# --- Helper Functions ---

# Web servers this module does NOT audit, but whose presence makes "no web
# server detected" a false statement about the host. Detected by binary only:
# the point is not to audit them, but to stop claiming the host serves nothing.
_webapp_other_webserver() {
    local found=() candidate
    for candidate in caddy openresty lighttpd traefik haproxy; do
        # check_command + `if` rather than `command -v ... &&`: see the note in
        # docker.sh's _docker_unaudited_runtime. Same two reasons — steerable
        # from a test, and no non-zero status left lying around.
        if check_command "$candidate"; then found+=("$candidate"); fi
    done
    printf '%s' "${found[*]:-}"
}

_webapp_apache_installed() {
    (check_command apache2 || check_command httpd) && \
    ([[ -f "$APACHE_CONF" ]] || [[ -f "$APACHE_CONF_ALT" ]])
}

# Is PHP installed, as a binary or a SAPI that serves web requests? Production PHP
# often ships php-fpm alone, so `command -v php` would skip it where it matters most.
_webapp_php_installed() {
    [[ -n "$(_webapp_php_bins)" || -n "$(_webapp_php_sapis)" ]]
}

# PHP SAPIs that serve web requests, one per line: "<sapi>\t<php.ini>\t<scan dir>\t<binary>",
# "-" for none. FPM is asked with its own binary, which reads what the daemon does;
# Debian's enabled mod_php and a shared php.ini with the CLI, pointed at their files.
_webapp_php_sapis() {
    local bin real load v row ini scan
    local -A seen=()
    while IFS= read -r bin; do
        [[ "${bin##*/}" == php-fpm* && -x "$bin" ]] || continue
        real=$(readlink -f -- "$bin") || continue
        [[ -z "${seen[$real]:-}" ]] || continue
        seen[$real]=1
        printf 'FPM\t-\t-\t%s\n' "$bin"
    done < <(_webapp_php_bins)
    for load in "$APACHE_MODS_ENABLED"/php*.load; do
        [[ -e "$load" && "${load##*/}" =~ ^php([0-9]+\.[0-9]+)\.load$ ]] || continue
        v="${BASH_REMATCH[1]}"
        ini="$PHP_ETC_DIR/$v/apache2/php.ini"
        printf 'mod_php\t%s\t%s\t%s\n' "$ini" "${ini%/*}/conf.d" "$(command_path "php$v" || echo -)"
    done
    for row in ${PHP_SHARED_INIS[@]+"${PHP_SHARED_INIS[@]}"}; do
        read -r ini scan <<<"$row"
        [[ -f "$ini" ]] || continue
        printf 'PHP\t%s\t%s\t%s\n' "$ini" "$scan" "$(command_path php || echo -)"
    done
}

# PHP's own report of its settings (`<command> -i`, phpinfo as text): "<name>\t<value>"
# per "name => local value => master value" line and per configuration-file line,
# "no value" as empty. Fails when no directive came back: not PHP, or PHP failed.
_webapp_php_info() {
    "$@" -i 2>/dev/null | LC_ALL=C awk -F' => ' '
        NF >= 2 && !($1 in seen) { seen[$1] = 1; print $1 "\t" ($2 == "no value" ? "" : $2) }
        END { exit !("expose_php" in seen) }'
}

# FPM pool overrides for directive $1 in pool directory $2: php_admin_value /
# php_admin_flag force, php_value / php_flag allow runtime override (flag is the
# boolean form). The LAST value across all pools wins: one weakened pool exposes the host.
_webapp_read_pool_directive() {
    local key="$1"
    local pool_d="$2"
    [[ -d "$pool_d" ]] || return 0
    grep -hE "^[[:space:]]*php_(admin_)?(value|flag)\[${key}\][[:space:]]*=" \
        "$pool_d"/*.conf 2>/dev/null | \
        tail -1 | \
        sed -E 's/^[^=]*=[[:space:]]*//; s/[[:space:]]*$//; s/^"(.*)"$/\1/; s/^'\''(.*)'\''$/\1/'
}

# Asks every SAPI in _webapp_php_sapis for WEBAPP_PHP_KEYS, filling the WEBAPP_PHP_*
# globals; call it in this shell. A SAPI is labelled "<php.ini> (<sapi>)", and one
# PHP gave nothing for is listed unread, never judged on PHP's defaults.
_webapp_php_load() {
    WEBAPP_PHP_SAPIS=()
    WEBAPP_PHP_UNREAD=()
    WEBAPP_PHP_CONF=()
    local sapi ini scan bin info label name value conf_dir pools pooled
    local -A loaded=() got=()
    while IFS=$'\t' read -r sapi ini scan bin; do
        # A shared php.ini an FPM binary reported loading is judged as that FPM's.
        [[ -z "${loaded[$ini]:-}" ]] || continue
        info=""
        if [[ "$sapi" == FPM ]]; then
            info=$(_webapp_php_info "$bin") || info=""
        elif [[ "$bin" != - ]]; then
            info=$(_webapp_php_info env PHP_INI_SCAN_DIR="$scan" "$bin" -c "$ini") || info=""
        fi
        if [[ -z "$info" ]]; then
            [[ "$sapi" == FPM ]] && ini="$bin"
            WEBAPP_PHP_UNREAD+=("$ini ($sapi)")
            continue
        fi
        got=()
        while IFS=$'\t' read -r name value; do
            if [[ -n "$name" ]]; then got[$name]="$value"; fi
        done <<<"$info"
        pools=""
        if [[ "$sapi" == FPM ]]; then
            conf_dir="${got[Configuration File (php.ini) Path]:-}"
            ini="${got[Loaded Configuration File]:-}"
            [[ "$ini" == /* ]] || ini="$conf_dir/php.ini"
            loaded[$ini]=1
            # Debian names the pool directory pool.d, RHEL and Arch php-fpm.d.
            pools="$conf_dir/pool.d"
            [[ -d "$pools" ]] || pools="$conf_dir/php-fpm.d"
        fi
        label="$ini ($sapi)"
        WEBAPP_PHP_SAPIS+=("$label")
        for name in "${WEBAPP_PHP_KEYS[@]}"; do
            value="${got[$name]:-}"
            if [[ -n "$pools" ]]; then
                pooled=$(_webapp_read_pool_directive "$name" "$pools") || pooled=""
                [[ -z "$pooled" ]] || value="$pooled"
            fi
            WEBAPP_PHP_CONF["$label|$name"]="$value"
        done
    done < <(_webapp_php_sapis)
}

# Setting $2 of SAPI $1, as _webapp_php_load read it.
_webapp_php_conf() {
    printf '%s' "${WEBAPP_PHP_CONF["$1|$2"]:-}"
}

# --- Nginx Security Check Functions ---
# Each reads NGINX_DUMP, which webapp_audit (or the predicate) has loaded.

# server{} blocks whose effective server_tokens is not off, by name: their own
# value, else the http{} one, else nginx's default of on; or on in a location.
_webapp_nginx_server_tokens() {
    nginx_statements <<<"$NGINX_DUMP" | awk -F'\t' '
        $1 == 0 && $2 == "http" && $3 == "server_tokens" { top = $4; next }
        $1 == 0 || $2 !~ /^http\/server/ { next }
        { srv[$1] = 1 }
        $2 == "http/server" && $3 == "server_name" && !($1 in name) { split($4, w, " "); name[$1] = w[1] }
        $2 == "http/server" && $3 == "server_tokens" { own[$1] = $4; next }
        $3 == "server_tokens" && $4 != "off" { leak[$1] = 1 }
        END {
            for (s in srv) {
                v = (s in own) ? own[s] : (top != "" ? top : "on")
                if (v != "off" || (s in leak)) print s "\t" ((s in name) ? name[s] : "_")
            }
        }
    ' | sort -n | cut -f2
}

# The http servers the headers check requests, one per line: "url\t<url>\t<curl --resolve entry,
# or ->\t<own: http{}'s add_header may not reach its /, or ->", or "unchecked\t<name>\t<listen|name>"
# for one this host cannot address. One with ssl_reject_handshake on serves no page.
_webapp_nginx_header_targets() {
    nginx_statements <<<"$NGINX_DUMP" | LC_ALL=C awk -F'\t' "$NGINX_AWK_LISTEN"'
        # A location of server s with args a: its id ends path p, its parent is the one before.
        function loc(s, a, p,   n, w, id, up) {
            n = split(p, w, "/"); id = w[n]; up = (n > 1) ? w[n - 1] : 0
            kid[s, up, ++nk[s, up]] = id
            if (match(a, /^(=|\^~|~\*|~) /)) { mod[id] = substr(a, 1, RLENGTH - 1); uri[id] = substr(a, RLENGTH + 1) }
            else if (a ~ /^~\*/) { mod[id] = "~*"; uri[id] = substr(a, 3) }
            else if (a ~ /^[=~]/) { mod[id] = substr(a, 1, 1); uri[id] = substr(a, 2) }
            else { mod[id] = ""; uri[id] = a }
        }
        # Does a level hand down the add_header it inherits? Not where it sets its own,
        # unless add_header_inherit is merge, and never under off.
        function passes(own, m) { return m == "merge" || (m != "off" && !own) }
        # Location c entered under add_header_inherit m: one that may block is noted
        # in BLOCK; returns the mode c hands to its own locations.
        function level(c, m) {
            if (c in inh) m = inh[c]
            if (!passes((c in hdr), m)) BLOCK = 1
            return m
        }
        # The literal text a regex anchored by ^ must begin with: up to its first
        # metacharacter, less a last character a quantifier may drop. "" when it is
        # not anchored or an alternation outside any group lets a branch begin anywhere.
        function lead(re,   i, n, c, out, depth, cls) {
            if (substr(re, 1, 1) != "^") return ""
            n = length(re); depth = cls = 0
            for (i = 2; i <= n; i++) {
                c = substr(re, i, 1)
                if (c == "\\") { i++; continue }
                if (cls) { if (c == "]") cls = 0; continue }
                if (c == "[") cls = 1
                else if (c == "(") depth++
                else if (c == ")") depth--
                else if (c == "|" && !depth) return ""
            }
            out = ""
            for (i = 2; i <= n; i++) {
                c = substr(re, i, 1)
                if (index(".[]()*+?{}|\\$^", c)) break
                out = out c
            }
            if (i <= n && index("*?{", c)) out = substr(out, 1, length(out) - 1)
            return out
        }
        # Does regex location re match "/"? 2 = cannot tell: awk reads PCRE the same
        # way only without (?, \ before a letter or digit, braces, stacked quantifiers or
        # empty |. A literal start "/" does not begin with rules it out first.
        function rx(re,   p) {
            p = lead(re)
            if (p != "" && index("/", p) != 1) return 0
            if (re ~ /\(\?|\\[[:alnum:]]|[{}]|[*+?][*+]|\(\)|\(\||\|\)|^\||\|$|\|\|/) return 2
            return "/" ~ re
        }
        # The locations under p (0 = the server) that may serve "/", as nginx picks: "= /"
        # ends it; a prefix "/" is taken and searched, then, unless ^~, regexes in order.
        # 1 when the pick is certain; an unreadable regex that would block sets UNSURE.
        function slash(s, p, m,   k, c, e, pre, r, b) {
            e = pre = 0
            for (k = 1; k <= nk[s, p]; k++) {
                c = kid[s, p, k]
                if (uri[c] != "/") continue
                if (mod[c] == "=") e = c
                else if (mod[c] == "" || mod[c] == "^~") pre = c
            }
            if (e) { level(e, m); return 1 }
            if (pre) {
                if (slash(s, pre, level(pre, m))) return 1
                if (mod[pre] == "^~") return 0
            }
            for (k = 1; k <= nk[s, p]; k++) {
                c = kid[s, p, k]
                if (mod[c] != "~" && mod[c] != "~*") continue
                if (!(r = rx(uri[c]))) continue
                b = BLOCK
                slash(s, c, level(c, m))
                if (r == 1) return 1
                if (BLOCK && !b) { UNSURE = 1; BLOCK = 0 }
            }
            return 0
        }
        $1 == 0 && $2 == "http" && $3 == "add_header_inherit" { top = $4 }
        $2 ~ /^http\/server(\/|$)/ { seen[$1] = 1; if ($1 > last) last = $1 }
        $2 ~ /^http\/server/ && $3 == "location" { loc($1, $4, $5); next }
        # In an if{} the location may or may not take it: counted as its own.
        $2 ~ /^http\/server\// && NF > 4 && ($3 == "add_header" || $3 == "add_header_inherit") {
            n = split($5, w, "/")
            if ($3 == "add_header" || ($2 ~ /\/if$/ && $4 == "off")) hdr[w[n]] = 1
            else if ($2 !~ /\/if$/) inh[w[n]] = $4
            next
        }
        $2 != "http/server" { next }
        $3 == "listen" { L[$1, ++nl[$1]] = $4 }
        $3 == "server_name" { names[$1] = names[$1] " " $4 }
        $3 == "ssl" && $4 == "on" { sslon[$1] = 1 }
        $3 == "ssl_reject_handshake" && $4 == "on" { reject[$1] = 1 }
        $3 == "add_header" { own[$1] = 1 }
        $3 == "add_header_inherit" { sinh[$1] = $4 }
        END {
            # A request with no matching name goes to the default_server of its
            # socket, else to the first server that listens there.
            for (s = 1; s <= last; s++) {
                if (!(s in seen)) continue
                split(names[s], w, " "); ++named[w[1]]
                if (!nl[s]) L[s, ++nl[s]] = "80"
                for (i = 1; i <= nl[s]; i++) {
                    n = split(L[s, i], w, " ")
                    if (!nginx_listen(w[1])) continue
                    if (!(K in first)) first[K] = s
                    for (j = 2; j <= n; j++) if (w[j] == "default_server" || w[j] == "default") dflt[K] = s
                }
            }
            for (s = 1; s <= last; s++) {
                if (!(s in seen) || (s in reject)) continue
                best = 0
                for (i = 1; i <= nl[s]; i++) {
                    n = split(L[s, i], w, " ")
                    tls = (s in sslon); bad = 0
                    for (j = 2; j <= n; j++) {
                        if (w[j] == "ssl") tls = 1
                        else if (w[j] == "quic" || w[j] == "proxy_protocol") bad = 1
                    }
                    if (bad || !nginx_listen(w[1])) continue
                    score = (tls ? 2 : 0) + (A ~ /:/ ? 1 : 2)
                    if (score > best) { best = score; bA = A; bP = P; bK = K; bT = tls }
                }
                name = ""; label = ""
                m = split(names[s], w, " ")
                for (j = 1; j <= m; j++) {
                    if (label == "") label = w[j]
                    if (name == "" && w[j] != "_" && w[j] !~ /^~/ && w[j] !~ /\*/) { name = w[j]; sub(/^\./, "", name) }
                }
                split(L[s, 1], w, " ")
                if (label == "") label = w[1]
                # Two servers by one name (a fallback pair on two ports) by their address too.
                else if (named[label] > 1) label = label " (" w[1] ")"
                if (!best) { print "unchecked\t" label "\tlisten"; continue }
                addr = (bA ~ /:/) ? "[" bA "]" : bA
                if (name == "") {
                    if (((bK in dflt) ? dflt[bK] : first[bK]) != s) { print "unchecked\t" label "\tname"; continue }
                    host = addr; resolve = "-"
                } else {
                    host = name; resolve = name ":" bP ":" addr
                }
                mode = (s in sinh) ? sinh[s] : (top != "" ? top : "on")
                BLOCK = !passes((s in own), mode); UNSURE = 0
                slash(s, 0, mode)
                if (UNSURE && !BLOCK) { print "unchecked\t" label "\tregex"; continue }
                print "url\t" (bT ? "https" : "http") "://" host (bP == (bT ? "443" : "80") ? "" : ":" bP) "/\t" resolve "\t" (BLOCK ? "own" : "-")
            }
        }
    '
}

# Print the lowercased names of the headers $1 answers with (curl --resolve $2,
# or -), comma-joined, following same-origin redirects up to three; and
# csp:frame-ancestors when an enforced CSP holds that directive. 0 = a page;
# 1 = no page (empty reply, redirect elsewhere); 2 = curl failed, its code printed.
_webapp_probe_headers() {
    local url="$1" origin="" out rc hops=0 code location names
    # -q first, so no .curlrc applies, and no proxy: the request must reach this host.
    local -a opts=(-q --noproxy '*' -gsk -o /dev/null -D - -A vpssec --connect-timeout 2 --max-time 5)
    [[ "$2" == - ]] || opts+=(--resolve "$2")
    [[ "$url" =~ ^[a-z]+://[^/]+ ]] && origin="${BASH_REMATCH[0]}"
    while :; do
        rc=0
        out=$(curl "${opts[@]}" "$url" 2>/dev/null) || rc=$?
        (( rc != 52 )) || return 1
        (( rc == 0 )) || { echo "$rc"; return 2; }
        { read -r code; read -r location; read -r names; } < <(LC_ALL=C awk '
            # Does CSP value v hold a frame-ancestors directive (names are case-insensitive)?
            function ancestors(v,   d, k, j, w) {
                k = split(tolower(v), d, ";")
                for (j = 1; j <= k; j++) if (split(d[j], w, " ") && w[1] == "frame-ancestors") return 1
                return 0
            }
            { sub(/\r$/, "") }
            /^HTTP\// { split($0, f, " "); code = f[2]; loc = ""; names = ""; next }
            (i = index($0, ":")) > 1 {
                n = tolower(substr($0, 1, i - 1))
                if (n == "location") { loc = substr($0, i + 1); sub(/^[ \t]+/, "", loc) }
                if (n == "content-security-policy" && ancestors(substr($0, i + 1))) n = n ",csp:frame-ancestors"
                names = names (names == "" ? "" : ",") n
            }
            END { print code; print loc; print names }
        ' <<<"$out")
        if [[ "$code" != 3[0-9][0-9] || -z "$location" ]]; then
            echo "$names"
            return 0
        fi
        (( ++hops <= 3 )) || return 1
        [[ "$location" == //* ]] && location="${origin%%//*}$location"
        if [[ "$location" == /* ]]; then
            url="$origin$location"
        elif [[ "${location,,}" == "${origin,,}" || "${location,,}" == "${origin,,}"/* ]]; then
            url="$location"
        else
            return 1
        fi
    done
}

# One line per http server: "ok\t<url>", "missing\t<url>\t<headers>" ("own" from a server
# whose own add_header keeps http{}'s out), or "unchecked\t<url or name>\t<reason>" (listen,
# name, curl, budget, or curl's exit code). A server that answers with no page is left out.
_webapp_nginx_header_results() {
    local kind where how own out rc header joined deadline=$((SECONDS + WEBAPP_PROBE_BUDGET))
    local -a keys=() missing=()
    mapfile -t keys < <(printf '%s\n' "${!NGINX_SECURITY_HEADERS[@]}" | LC_ALL=C sort)
    while IFS=$'\t' read -r kind where how own; do
        if [[ "$kind" == unchecked ]]; then
            printf 'unchecked\t%s\t%s\n' "$where" "$how"
            continue
        elif (( SECONDS >= deadline )); then
            printf 'unchecked\t%s\tbudget\n' "$where"
            continue
        fi
        rc=0
        out=$(_webapp_probe_headers "$where" "$how") || rc=$?
        case "$rc" in
            0) ;;
            1) continue ;;
            *) printf 'unchecked\t%s\t%s\n' "$where" "$out"; continue ;;
        esac
        missing=()
        for header in "${keys[@]}"; do
            [[ ",$out," == *",${header,,},"* ]] && continue
            # Browsers ignore X-Frame-Options under an enforced CSP frame-ancestors.
            [[ "$header" == X-Frame-Options && ",$out," == *",csp:frame-ancestors,"* ]] && continue
            missing+=("$header")
        done
        if (( ${#missing[@]} == 0 )); then
            printf 'ok\t%s\n' "$where"
        else
            printf -v joined '%s, ' "${missing[@]}"
            kind=missing
            [[ "$own" == own ]] && kind=own
            printf '%s\t%s\t%s\n' "$kind" "$where" "${joined%, }"
        fi
    done < <(_webapp_nginx_header_targets)
}

# Header names (lowercased) the operator's own add_header sets in http{}, leaving
# out the drop-in at $1, which the headers fix rewrites.
_webapp_nginx_http_headers() {
    OWN="$1" LC_ALL=C awk '
        /^# configuration file .*:$/ { skip = (substr($0, 22, length($0) - 22) == ENVIRON["OWN"]) }
        !skip
    ' <<<"$NGINX_DUMP" | nginx_statements | LC_ALL=C awk -F'\t' '
        $1 == 0 && $2 == "http" && $3 == "add_header" { split($4, w, " "); print tolower(w[1]) }
    '
}

# Pass conditions of the two checks above, re-read: a re-check after a fix must
# see the new config, not the audit-time dump.
_webapp_nginx_server_tokens_ok() {
    nginx_dump_reset
    nginx_dump_load || return 1
    [[ -z "$(_webapp_nginx_server_tokens)" ]]
}

# No site the drop-in reaches lacks a header, and one was seen with all of them.
# nginx's reload returns before its new workers take over, so a request right
# after a fix can still meet the old configuration: ask again before failing.
_webapp_nginx_security_headers_ok() {
    local try results
    for try in 1 2 3; do
        nginx_dump_reset
        nginx_dump_load || return 1
        results=$(_webapp_nginx_header_results)
        if ! grep -q $'^missing\t' <<<"$results"; then
            grep -q $'^ok\t' <<<"$results"
            return
        fi
        (( try == 3 )) || sleep 1
    done
    return 1
}

# HSTS: missing / weak (no `always`, so error responses go without it) /
# configured. Asked only where a TLS server exists: HSTS on plain HTTP is ignored.
_webapp_nginx_hsts() {
    nginx_statements <<<"$NGINX_DUMP" | awk -F'\t' '
        $3 == "add_header" {
            n = split($4, w, " ")
            if (tolower(w[1]) == "strict-transport-security") { seen = 1; if (w[n] == "always") always = 1 }
        }
        END { print (!seen ? "missing" : always ? "configured" : "weak") }
    '
}

_webapp_nginx_directory_listing() {
    nginx_statements <<<"$NGINX_DUMP" | awk -F'\t' '$3 == "autoindex" && $4 == "on" { print "autoindex on"; exit }'
}

# Servers speaking TLS (a listen with ssl or quic, or the old `ssl on`), one per
# line: "<name>\t<protocols>\t<from>\t<ciphers>\t<from>", <from> being where the
# value is set (server, http, stream); "-" stands for unset in either field.
_webapp_nginx_tls_servers() {
    nginx_statements <<<"$NGINX_DUMP" | awk -F'\t' '
        $1 == 0 && ($2 == "http" || $2 == "stream") && ($3 == "ssl_protocols" || $3 == "ssl_ciphers") { top[$2, $3] = $4; next }
        $1 == 0 || $2 !~ /^(http|stream)\/server/ { next }
        { kind[$1] = substr($2, 1, index($2, "/") - 1) }
        $2 !~ /\/server$/ { next }
        $3 == "listen" && (" " $4 " ") ~ / (ssl|quic) / { tls[$1] = 1 }
        $3 == "ssl" && $4 == "on" { tls[$1] = 1 }
        $3 == "server_name" && !($1 in name) { split($4, w, " "); name[$1] = w[1] }
        $3 == "ssl_protocols" || $3 == "ssl_ciphers" { own[$1, $3] = $4 }
        END {
            split("ssl_protocols ssl_ciphers", keys, " ")
            for (s in tls) {
                line = s "\t" ((s in name) ? name[s] : "_")
                for (d = 1; d <= 2; d++) {
                    if ((s, keys[d]) in own)               line = line "\t" own[s, keys[d]] "\tserver"
                    else if ((kind[s], keys[d]) in top)    line = line "\t" top[kind[s], keys[d]] "\t" kind[s]
                    else                                   line = line "\t-\t-"
                }
                print line
            }
        }
    ' | sort -n | cut -f2-
}

# One finding line per TLS server: what it allows, and where that is set when
# the server inherits it, since that is the line the operator must change.
_webapp_tls_finding() {
    local server="$1" items="$2" from="$3"
    if [[ "$from" == server ]]; then
        i18n 'webapp.f_tls_server' "server=$server" "items=$items"
    else
        i18n 'webapp.f_tls_inherited' "server=$server" "items=$items" "block=$from"
    fi
}

# The major version of the OpenSSL nginx was built with (nginx -V); empty for
# another TLS library. Built and running versions share a major: the soname differs.
_webapp_nginx_openssl_major() {
    nginx -V 2>&1 | LC_ALL=C sed -n 's/^built with OpenSSL \([0-9][0-9]*\)\..*/\1/p'
}

# True when cipher string $1 leaves OpenSSL at security level 0: the last
# @SECLEVEL= in it wins, and without one the library's default (1 or more) holds.
_webapp_seclevel_zero() {
    local lvl
    lvl=$(grep -oE '@SECLEVEL=[0-9]+' <<<"$1" | tail -1)
    [[ "${lvl#@SECLEVEL=}" =~ ^0+$ ]]
}

# TLS servers that can negotiate a protocol in WEAK_SSL_PROTOCOLS, one finding line
# each. OpenSSL 3 refuses TLS 1.1 and older above security level 0, so there a weak
# name counts only where the server's ciphers drop to it; any other library, by name.
_webapp_nginx_ssl_protocols() {
    local name protos pfrom ciphers _cf tok wl weak major by_name=1
    major=$(_webapp_nginx_openssl_major)
    [[ "$major" =~ ^[0-9]+$ ]] && (( major >= 3 )) && by_name=0
    while IFS=$'\t' read -r name protos pfrom ciphers _cf; do
        [[ "$protos" == - ]] && continue
        (( by_name )) || _webapp_seclevel_zero "$ciphers" || continue
        weak=()
        # Each token compared EXACTLY: a substring match makes the weak
        # "TLSv1" match "TLSv1.2", flagging every correctly hardened server.
        for tok in $protos; do
            for wl in "${WEAK_SSL_PROTOCOLS[@]}"; do
                [[ "${tok,,}" == "${wl,,}" ]] && weak+=("$wl")
            done
        done
        (( ${#weak[@]} )) || continue
        _webapp_tls_finding "$name" "$(printf '%s, ' "${weak[@]}" | sed 's/, $//')" "$pfrom"
    done < <(_webapp_nginx_tls_servers)
}

# TLS servers whose cipher list offers a WEAK_CIPHER_PATTERNS entry.
_webapp_nginx_ssl_ciphers() {
    local name _p _pf ciphers cfrom filtered pat weak
    while IFS=$'\t' read -r name _p _pf ciphers cfrom; do
        [[ "$ciphers" == - ]] && continue
        # Excluded tokens are dropped first: OpenSSL uses `!FOO` / `-FOO` to
        # REMOVE a cipher, so a hardened list that disables MD5 and RC4 would
        # otherwise match as though it offered them.
        filtered=$(tr ':' '\n' <<<"$ciphers" | grep -vE '^[!-]' | paste -sd':' -)
        weak=()
        for pat in "${WEAK_CIPHER_PATTERNS[@]}"; do
            grep -qi -- "$pat" <<<"$filtered" && weak+=("$pat")
        done
        (( ${#weak[@]} )) || continue
        _webapp_tls_finding "$name" "$(printf '%s, ' "${weak[@]}" | sed 's/, $//')" "$cfrom"
    done < <(_webapp_nginx_tls_servers)
}

# --- Apache Security Check Functions ---

# Get Apache main configuration file (single-file callers)
_webapp_get_apache_conf() {
    [[ -f "$APACHE_CONF" ]] && echo "$APACHE_CONF" && return
    [[ -f "$APACHE_CONF_ALT" ]] && echo "$APACHE_CONF_ALT" && return
    echo ""
}

# Every Apache config where the global hardening directives may live. On
# Debian they are conventionally in conf-enabled/security.conf, not
# apache2.conf. Main file first, includes after — later includes win.
_webapp_apache_conf_files() {
    local files=()
    [[ -f "$APACHE_CONF" ]] && files+=("$APACHE_CONF")
    [[ -f "$APACHE_CONF_ALT" ]] && files+=("$APACHE_CONF_ALT")
    local d f
    for d in $APACHE_CONF_DIRS; do
        [[ -d "$d" ]] || continue
        for f in "$d"/*.conf; do
            [[ -f "$f" ]] && files+=("$f")
        done
    done
    printf '%s\n' "${files[@]}"
}

# The file to tell the operator to edit for global directive $1: the last one
# that sets it, since a later file overrides an earlier one, else the main file.
_webapp_apache_setting_file() {
    local f last=""
    while IFS= read -r f; do
        grep -qiE "^[^#]*$1[[:space:]]" "$f" 2>/dev/null && last="$f"
    done < <(_webapp_apache_conf_files)
    echo "${last:-$(_webapp_get_apache_conf)}"
}

# The last uncommented value of Apache global directive $1 across the config
# files in the order Apache reads them (a later one overrides); empty if unset.
# Every global directive is read through here, so none judges differently.
_webapp_apache_directive() {
    local last="" f v
    while IFS= read -r f; do
        [[ -f "$f" ]] || continue
        v=$(grep -ioP "^[^#]*$1\\s+\\K\\w+" "$f" 2>/dev/null | tail -1)
        [[ -n "$v" ]] && last="$v"
    done < <(_webapp_apache_conf_files)
    echo "$last"
}

# ServerSignature, lowercased; off, Apache's default, when unset.
_webapp_apache_server_signature() {
    local v
    v=$(_webapp_apache_directive ServerSignature)
    v="${v,,}"
    echo "${v:-off}"
}

# ServerTokens as written; Full, Apache's default, when unset.
_webapp_apache_server_tokens() {
    local v
    v=$(_webapp_apache_directive ServerTokens)
    echo "${v:-Full}"
}

# TraceEnable, lowercased; on, Apache's default, when unset.
_webapp_apache_trace() {
    local v
    v=$(_webapp_apache_directive TraceEnable)
    v="${v,,}"
    echo "${v:-on}"
}

# Absolute DocumentRoots of an installed Apache, one per line, quotes removed: from
# the files the directives are read from, and Debian's enabled sites (RHEL keeps
# its virtual hosts in conf.d). Config left by a removed Apache names no site.
_webapp_apache_docroots() {
    _webapp_apache_installed || return 0
    local f
    {
        _webapp_apache_conf_files
        for f in "$APACHE_SITES_ENABLED"/*.conf; do
            if [[ -f "$f" ]]; then printf '%s\n' "$f"; fi
        done
    } | while IFS= read -r f; do
        LC_ALL=C awk 'tolower($1) == "documentroot" {
            v = $0; sub(/^[ \t]*[^ \t]+[ \t]+/, "", v); sub(/[ \t\r]+$/, "", v)
            if (v ~ /^".*"$/) v = substr(v, 2, length(v) - 2)
            if (v ~ /^\//) print v
        }' "$f"
    done
}

# Check directory indexing
_webapp_apache_directory_index() {
    local findings=()
    local conf=$(_webapp_get_apache_conf)
    [[ -z "$conf" ]] && return

    if grep -q "Options.*Indexes" "$conf" 2>/dev/null; then
        if ! grep -q "Options.*-Indexes" "$conf" 2>/dev/null; then
            findings+=("$(i18n 'webapp.f_indexes_enabled' "file=$conf")")
        fi
    fi

    # Check sites-enabled
    if [[ -d "$APACHE_SITES_ENABLED" ]]; then
        for site in "$APACHE_SITES_ENABLED"/*; do
            [[ -f "$site" ]] || continue
            if grep -q "Options.*Indexes" "$site" 2>/dev/null; then
                if ! grep -q "Options.*-Indexes" "$site" 2>/dev/null; then
                    findings+=("$(i18n 'webapp.f_indexes_enabled' "file=$site")")
                fi
            fi
        done
    fi

    printf '%s\n' "${findings[@]}"
}

# Check dangerous modules
_webapp_apache_modules() {
    local dangerous=()

    if [[ -d "$APACHE_MODS_ENABLED" ]]; then
        for mod in "${APACHE_DANGEROUS_MODULES[@]}"; do
            local mod_name="${mod#mod_}"
            if [[ -f "$APACHE_MODS_ENABLED/${mod_name}.load" ]]; then
                dangerous+=("$mod")
            fi
        done
    fi

    # Alternative: check with apachectl
    if command -v apachectl &>/dev/null; then
        local loaded=$(apachectl -M 2>/dev/null)
        for mod in "${APACHE_DANGEROUS_MODULES[@]}"; do
            local mod_name="${mod#mod_}_module"
            if echo "$loaded" | grep -qi "$mod_name"; then
                if ! printf '%s\n' "${dangerous[@]}" | grep -q "$mod"; then
                    dangerous+=("$mod")
                fi
            fi
        done
    fi

    printf '%s\n' "${dangerous[@]}"
}

# --- PHP Security Check Functions ---

# True when a PHP boolean ini value is enabled. PHP accepts On/True/Yes/1 in
# ANY case, so a case-sensitive comparison misreads it in both directions.
_webapp_php_is_true() {
    local v="${1,,}"
    [[ "$v" == "1" || "$v" == "on" || "$v" == "true" || "$v" == "yes" ]]
}

# True when display_errors value $1 shows errors to the client: on in any boolean
# spelling, or stdout, as the CLI reports it. stderr goes to the server's log.
_webapp_php_displays_errors() {
    _webapp_php_is_true "$1" || [[ "${1,,}" == stdout ]]
}

# The patch release that fixed php2shell (CVE-2026-109618 / 109619) on each
# branch, from PHP's 2026-10-21 notice. Older branches have no official fix.
declare -gA WEBAPP_PHP2SHELL_FIXED=([8.2]=35 [8.3]=36 [8.4]=27 [8.5]=12)

# True when PHP version $1 ("8.3.6", "8.1.2-1ubuntu2.22", "8.6.0RC3") is
# upstream-older than the fix. Distribution backports keep the old number.
_webapp_php2shell_affected() {
    [[ "$1" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(.*)$ ]] || return 1
    local major=${BASH_REMATCH[1]} minor=${BASH_REMATCH[2]} patch=${BASH_REMATCH[3]} rest=${BASH_REMATCH[4]}
    local fixed="${WEBAPP_PHP2SHELL_FIXED[$major.$minor]:-}"
    [[ -n "$fixed" ]] && return $(( patch < fixed ? 0 : 1 ))
    (( major < 8 || (major == 8 && minor < 2) )) && return 0
    # 8.6.0 took the fix in RC4; its earlier pre-releases do not have it.
    (( major == 8 && minor == 6 && patch == 0 )) && [[ "$rest" =~ ^(alpha|beta|RC[1-3]$) ]]
}

# Candidate PHP executables, one path per line: the CLI and FPM on PATH, and the
# versioned FPM binaries (php-fpm8.2, ...). No probe may fail: read through < <(...)
# under errexit, a failed one ends the list there, and an FPM-only host lists nothing.
_webapp_php_bins() {
    command_path php || true
    command_path php-fpm || true
    compgen -G '/usr/sbin/php-fpm*' || true
}

# "binary<TAB>version" for each PHP executable on the host, FPM and CLI, as
# its own -v reports it.
_webapp_php_versions() {
    local bin real v
    local -A seen=()
    while IFS= read -r bin; do
        [[ -x "$bin" ]] || continue
        real=$(readlink -f -- "$bin") || continue
        [[ -z "${seen[$real]:-}" ]] || continue
        seen[$real]=1
        v=$("$bin" -v 2>/dev/null | sed -n '1s/^PHP \([0-9][^ ]*\) .*/\1/p')
        [[ -n "$v" ]] && printf '%s\t%s\n' "$bin" "$v"
    done < <(_webapp_php_bins)
}

# PHP in php2shell's upstream range is an unscored note: a distribution may have
# backported the fix under the old number. It says how to confirm that, and
# whether the partial stopgap session.upload_progress.enabled=0 is set.
_webapp_audit_php2shell() {
    local bin v pkg hint confirm stopgap joined
    local -a found=() checks=()
    while IFS=$'\t' read -r bin v; do
        _webapp_php2shell_affected "$v" || continue
        if [[ "$v" =~ ^([0-7]|8\.[01])\. ]]; then
            found+=("$bin $v ($(i18n 'webapp.php2shell_no_fix'))")
        else
            found+=("$bin $v")
        fi
        if pkg=$(file_package_verified "$bin") \
           && hint=$(pkg_changelog_grep_hint "$pkg" 'CVE-2026-10961[89]') \
           && [[ " ${checks[*]} " != *" $hint "* ]]; then
            checks+=("$hint")
        fi
    done < <(_webapp_php_versions)
    (( ${#found[@]} )) || return 0

    if (( ${#checks[@]} )); then
        printf -v joined '%s; ' "${checks[@]}"
        confirm=$(i18n 'webapp.php2shell_confirm' "cmd=${joined%; }")
    else
        confirm=$(i18n 'webapp.php2shell_confirm_unknown')
    fi
    local label
    local -a open=()
    for label in ${WEBAPP_PHP_SAPIS[@]+"${WEBAPP_PHP_SAPIS[@]}"}; do
        if _webapp_php_is_true "$(_webapp_php_conf "$label" session.upload_progress.enabled)"; then
            open+=("$label")
        fi
    done
    if (( ${#open[@]} )); then
        printf -v joined '%s; ' "${open[@]}"
        stopgap=$(i18n 'webapp.php2shell_stopgap_on' "sapis=${joined%; }")
    elif (( ${#WEBAPP_PHP_SAPIS[@]} )); then
        stopgap=$(i18n 'webapp.php2shell_stopgap_off')
    else
        stopgap=$(i18n 'webapp.php2shell_stopgap_unread')
    fi
    printf -v joined '%s; ' "${found[@]}"
    check_emit "webapp.php2shell" info failed \
        title="$(i18n 'webapp.php2shell')" \
        desc="$(i18n 'webapp.php2shell_desc' "versions=${joined%; }" "confirm=$confirm" "stopgap=$stopgap")" \
        suggestion="$(i18n 'webapp.php2shell_fix')"
    print_warn "$(i18n 'webapp.php2shell')"
}

# PHP_DANGEROUS_FUNCTIONS missing from disable_functions value $1, matched as
# comma-separated TOKENS. A substring match reports `popen` as disabled whenever
# `proc_open` is in the list, masking the real exposure.
_webapp_php_disable_functions() {
    local disabled="$1" func
    local not_disabled=()

    for func in "${PHP_DANGEROUS_FUNCTIONS[@]}"; do
        # Match `func` as a whole token: at start-of-string OR after a
        # comma (with optional surrounding whitespace), and at
        # end-of-string OR before another comma/whitespace.
        if ! echo "$disabled" | grep -qiE "(^|,)[[:space:]]*${func}[[:space:]]*(,|$)"; then
            not_disabled+=("$func")
        fi
    done

    (( ${#not_disabled[@]} == 0 )) || printf '%s\n' "${not_disabled[@]}"
}

# Session settings SAPI $1 leaves off, one finding line each.
_webapp_php_session_security() {
    local issues=()
    if ! _webapp_php_is_true "$(_webapp_php_conf "$1" session.cookie_httponly)"; then
        issues+=("$(i18n 'webapp.f_php_not_enabled' "key=session.cookie_httponly")")
    fi
    if ! _webapp_php_is_true "$(_webapp_php_conf "$1" session.cookie_secure)"; then
        issues+=("$(i18n 'webapp.f_php_cookie_secure')")
    fi
    if ! _webapp_php_is_true "$(_webapp_php_conf "$1" session.use_strict_mode)"; then
        issues+=("$(i18n 'webapp.f_php_not_enabled' "key=session.use_strict_mode")")
    fi
    (( ${#issues[@]} == 0 )) || printf '%s\n' "${issues[@]}"
}

# The php.ini checks, each SAPI judged on its own settings and named in the finding
# ("<php.ini> (<sapi>): ..."); a title counts the distinct items across SAPIs.
_webapp_audit_php() {
    local label line joined
    local -a items=() sec=() funcs=() session=() basedir=()
    local -A sec_n=() funcs_n=() session_n=()
    for label in ${WEBAPP_PHP_SAPIS[@]+"${WEBAPP_PHP_SAPIS[@]}"}; do
        items=()
        _webapp_php_is_true "$(_webapp_php_conf "$label" expose_php)" && items+=("expose_php=On")
        _webapp_php_displays_errors "$(_webapp_php_conf "$label" display_errors)" && items+=("display_errors=On")
        _webapp_php_is_true "$(_webapp_php_conf "$label" allow_url_include)" \
            && items+=("allow_url_include=On $(i18n 'webapp.f_dangerous')")
        if (( ${#items[@]} )); then
            for line in "${items[@]}"; do sec_n[$line]=1; done
            printf -v joined '%s, ' "${items[@]}"
            sec+=("$label: ${joined%, }")
        fi

        mapfile -t items < <(_webapp_php_disable_functions "$(_webapp_php_conf "$label" disable_functions)")
        if (( ${#items[@]} )); then
            for line in "${items[@]}"; do funcs_n[$line]=1; done
            printf -v joined '%s, ' "${items[@]}"
            funcs+=("$label: ${joined%, }")
        fi

        mapfile -t items < <(_webapp_php_session_security "$label")
        if (( ${#items[@]} )); then
            for line in "${items[@]}"; do session_n[$line]=1; done
            printf -v joined '%s, ' "${items[@]}"
            session+=("$label: ${joined%, }")
        fi

        [[ -n "$(_webapp_php_conf "$label" open_basedir)" ]] || basedir+=("$label")
    done

    if (( ${#sec[@]} )); then
        printf -v joined '%s; ' "${sec[@]}"
        check_emit "webapp.php_security_issues" medium failed \
            title="$(i18n 'webapp.php_security_issues'): ${#sec_n[@]}" \
            desc="${joined%; }" \
            suggestion="$(i18n 'webapp.fix_php_settings')"
    fi
    # Any one left enabled is a finding: the list holds only functions a site can lose.
    if (( ${#funcs[@]} )); then
        printf -v joined '%s; ' "${funcs[@]}"
        check_emit "webapp.php_dangerous_functions" medium failed \
            title="$(i18n 'webapp.dangerous_functions'): ${#funcs_n[@]}" \
            desc="${joined%; }" \
            suggestion="$(i18n 'webapp.disable_functions')"
    fi
    if (( ${#session[@]} )); then
        printf -v joined '%s; ' "${session[@]}"
        check_emit "webapp.php_session_security" low failed \
            title="$(i18n 'webapp.session_security'): ${#session_n[@]}" \
            desc="${joined%; }" \
            suggestion="$(i18n 'webapp.fix_session_settings')"
    fi
    if (( ${#basedir[@]} )); then
        printf -v joined '%s; ' "${basedir[@]}"
        check_emit "webapp.php_open_basedir" low failed \
            title="$(i18n 'webapp.open_basedir_not_set')" \
            desc="$(i18n 'webapp.php_open_basedir_desc' "sapis=${joined%; }")" \
            suggestion="$(i18n 'webapp.set_open_basedir')"
    fi
    # Not measured, so not scored: no setting of these is judged on PHP's defaults.
    if (( ${#WEBAPP_PHP_UNREAD[@]} )); then
        printf -v joined '%s; ' "${WEBAPP_PHP_UNREAD[@]}"
        check_emit "webapp.php_config_unreadable" info failed \
            title="$(i18n 'webapp.php_config_unreadable')" \
            desc="$(i18n 'webapp.php_config_unreadable_desc' "sapis=${joined%; }")" \
            suggestion="$(i18n 'webapp.php_config_unreadable_fix')"
    fi
}

# --- SSL/TLS Security Check Functions ---

# Is $1 a CA certificate? An expired CA is not an operator action item —
# trust stores are package-managed and intermediates are renewed by the ACME
# client. Needs OpenSSL 1.1.1+; older builds fall back to the text dump.
_webapp_cert_is_ca() {
    local cert="$1"
    local bc
    bc=$(openssl x509 -noout -ext basicConstraints -in "$cert" 2>/dev/null) || bc=""
    if [[ -z "$bc" ]]; then
        bc=$(openssl x509 -noout -text -in "$cert" 2>/dev/null \
             | grep -A1 'X509v3 Basic Constraints' || true)
    fi
    [[ "$bc" == *"CA:TRUE"* ]]
}

# Certificates nginx serves (ssl_certificate in NGINX_DUMP), one path per line.
# A relative path resolves against the main config file's directory, as nginx's
# own does; a path built from a variable cannot be known here and is skipped.
_webapp_nginx_served_certs() {
    [[ -n "$NGINX_DUMP" ]] || return 0
    local conf_dir
    conf_dir=$(sed -n '1s|^# configuration file \(.*\)/[^/]*:$|\1|p' <<<"$NGINX_DUMP")
    nginx_statements <<<"$NGINX_DUMP" | CONF_DIR="$conf_dir" awk -F'\t' '
        $3 == "ssl_certificate" && $4 !~ /[$]/ { print (($4 ~ /^\//) ? $4 : ENVIRON["CONF_DIR"] "/" $4) }
    ' | sort -u
}

# Days until certificate $1 expires, negative once it has; fails if unreadable.
_webapp_cert_days_left() {
    local expiry epoch
    expiry=$(openssl x509 -enddate -noout -in "$1" 2>/dev/null | cut -d= -f2)
    [[ -n "$expiry" ]] || return 1
    epoch=$(date -d "$expiry" +%s 2>/dev/null) || return 1
    echo $(( (epoch - $(date +%s)) / 86400 ))
}

# Check certificate expiry: every certificate nginx serves, CA:TRUE or not and
# wherever it lives (OpenSSL 3 makes `req -x509` self-signed ones CA:TRUE), then
# the server certificates under SSL_CERT_PATHS, CA ones skipped. Each once.
_webapp_ssl_cert_expiry() {
    local findings=() certs=() served=() cert dir days fp
    local -A seen=()
    mapfile -t served < <(_webapp_nginx_served_certs)
    certs=(${served[@]+"${served[@]}"})

    for dir in "${SSL_CERT_PATHS[@]}"; do
        [[ -d "$dir" ]] || continue
        while IFS= read -r -d '' cert; do
            _webapp_cert_is_ca "$cert" && continue
            certs+=("$cert")
        # -L is required: Let's Encrypt exposes live/<domain>/*.pem as
        # SYMLINKS into archive/, so without it `-type f` rejects every
        # LE certificate, expired ones included.
        done < <(find -L "$dir" -maxdepth 3 \( -name "*.pem" -o -name "*.crt" -o -name "*.cer" \) -type f -print0 2>/dev/null)
    done

    for cert in ${certs[@]+"${certs[@]}"}; do
        [[ -f "$cert" ]] || continue
        # By the first certificate's fingerprint, not the path: Let's Encrypt's
        # cert.pem and fullchain.pem both start with the same leaf.
        fp=$(openssl x509 -noout -fingerprint -sha256 -in "$cert" 2>/dev/null) || continue
        [[ -n "$fp" && -z "${seen[$fp]:-}" ]] || continue
        seen[$fp]=1
        days=$(_webapp_cert_days_left "$cert") || continue
        if (( days < 0 )); then
            findings+=("$cert|expired|$(( -days ))")
        elif (( days < CERT_EXPIRY_WARNING_DAYS )); then
            findings+=("$cert|expiring|$days")
        fi
    done

    printf '%s\n' "${findings[@]}"
}

# There is deliberately no self-signed-certificate check: `issuer == subject`
# is the definition of a root CA, so a directory walk would report the whole
# trust store. A real one must start from the cert the server actually serves.

# --- Sensitive File Exposure Check Functions ---

# The web roots that exist, one per line, each directory once: WEB_ROOTS with its
# globs expanded, every absolute nginx root/alias (one holding a variable names no
# directory; a relative one is under nginx's prefix), then Apache's DocumentRoots.
_webapp_web_roots() {
    local pattern root
    {
        for pattern in "${WEB_ROOTS[@]}"; do
            # shellcheck disable=SC2086 # WEB_ROOTS holds glob patterns to expand
            for root in $pattern; do printf '%s\n' "$root"; done
        done
        if [[ -n "$NGINX_DUMP" ]]; then
            nginx_statements <<<"$NGINX_DUMP" | awk -F'\t' '
                ($3 == "root" || $3 == "alias") && $4 ~ /^\// { print $4 }'
        fi
        _webapp_apache_docroots
    } | while IFS= read -r root; do
        if [[ -d "$root" ]]; then printf '%s\n' "$root"; fi
    done | _webapp_unique_real
}

# The paths on stdin, each real file or directory once: the first name that
# reaches it is kept. Overlapping roots otherwise report one file twice.
_webapp_unique_real() {
    local path real
    local -A seen=()
    while IFS= read -r path; do
        [[ -n "$path" ]] || continue
        real=$(readlink -f -- "$path") || real="$path"
        [[ -z "${seen[$real]:-}" ]] || continue
        seen[$real]=1
        printf '%s\n' "$path"
    done
}

# Check for sensitive files in web roots
_webapp_sensitive_files() {
    local findings=() cut=0

    # One find name-expression, built once. Per-pattern finds also bypass
    # _fs_run_find and _FS_PRUNE_PATHS, which every walk must go through.
    local name_expr=()
    local first=1 path
    for path in "${SENSITIVE_PATHS[@]}"; do
        if (( first )); then
            name_expr+=( -name "$path" )
            first=0
        else
            name_expr+=( -o -name "$path" )
        fi
    done

    local prune_args=()
    _fs_build_prune_args prune_args

    local -a roots=()
    local root
    mapfile -t roots < <(_webapp_web_roots)
    for root in ${roots[@]+"${roots[@]}"}; do
        while IFS= read -r -d '' found; do
            [[ "$found" == *"$_FS_WALK_CUT" ]] && { cut=1; continue; }
            findings+=("$found")
        # -H: a root that is a symlink (current -> releases/<ver>) is walked.
        done < <(_fs_run_find "webapp-sensitive" \
            find -H "$root" -maxdepth 3 "${prune_args[@]}" \
            \( "${name_expr[@]}" \) -print0 2>/dev/null)
    done

    printf '%s\n' "${findings[@]}" | sort -u | _webapp_unique_real | head -50
    return "$cut"
}

# Check for backup files
_webapp_backup_files() {
    local findings=() cut=0

    local prune_args=()
    _fs_build_prune_args prune_args

    local -a roots=()
    local root
    mapfile -t roots < <(_webapp_web_roots)
    for root in ${roots[@]+"${roots[@]}"}; do
        # Common backup patterns
        while IFS= read -r -d '' file; do
            [[ "$file" == *"$_FS_WALK_CUT" ]] && { cut=1; continue; }
            findings+=("$file")
        done < <(_fs_run_find "webapp-backup" \
            find -H "$root" -maxdepth 4 "${prune_args[@]}" \( \
            -name "*.bak" -o \
            -name "*.backup" -o \
            -name "*.old" -o \
            -name "*~" -o \
            -name "*.save" -o \
            -name "*.orig" -o \
            -name "*.swp" -o \
            -name "*.sql" -o \
            -name "*.tar.gz" -o \
            -name "*.zip" \
        \) -type f -print0 2>/dev/null | head -30)
    done

    printf '%s\n' "${findings[@]}" | _webapp_unique_real
    return "$cut"
}

# nginx2root (2026-11-18): five nginx flaws, each a way to run code as a worker
# behind a configuration feature. nginx fixed all five in 1.31.9 and 1.30.7, per
# its security advisories; the rows are CVE, first affected release, feature.
declare -ga WEBAPP_NGINX2ROOT_CVES=(
    "CVE-2026-123007 1.9.5 http2"
    "CVE-2026-123633 1.19.7 http2_proxy"
    "CVE-2026-121810 1.25.0 http3"
    "CVE-2026-123634 0.6.18 subrequest"
    "CVE-2026-113425 0.5.33 mail"
)
declare -gA WEBAPP_NGINX2ROOT_FIXED=([1.31]=9 [1.30]=7)

# True when nginx version $1 ("1.31.8", "1.26.3") is upstream-older than the fix:
# a maintained branch before its fixed release, or any older branch at all.
_webapp_nginx2root_affected() {
    [[ "$1" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || return 1
    local major=${BASH_REMATCH[1]} minor=${BASH_REMATCH[2]} patch=${BASH_REMATCH[3]}
    local fixed="${WEBAPP_NGINX2ROOT_FIXED[$major.$minor]:-}"
    [[ -n "$fixed" ]] && return $(( patch < fixed ? 0 : 1 ))
    (( major < 1 || (major == 1 && minor < 31) ))
}

# The version the nginx on PATH reports; empty for a fork that numbers its own.
_webapp_nginx_version() {
    nginx -v 2>&1 | sed -n 's|^nginx version: nginx/\([0-9][0-9.]*\).*|\1|p'
}

# The nginx2root features NGINX_DUMP turns on, one per line: http2, http2_proxy
# (with a backend behind it), http3, subrequest (a resolver, a proxy_pass naming
# a variable, and a mirror or SSI subrequest) and mail (the mail proxy).
_webapp_nginx2root_features() {
    nginx_statements <<< "$NGINX_DUMP" | awk -F'\t' '
        $2 ~ /^http(\/|$)/ {
            if (($3 == "http2" && $4 == "on") || ($3 == "listen" && (" " $4 " ") ~ / http2 /)) h2 = 1
            if ($3 == "listen" && (" " $4 " ") ~ / quic /) h3 = 1
            if ($3 == "proxy_pass" || $3 == "grpc_pass") { up = 1; if (index($4, "$")) var = 1 }
            if ($3 == "resolver") res = 1
            if (($3 == "mirror" && $4 != "off") || ($3 == "ssi" && $4 == "on")) subreq = 1
        }
        $2 ~ /^mail(\/|$)/ { mail = 1 }
        END {
            if (h2) print "http2"
            if (h2 && up) print "http2_proxy"
            if (h3) print "http3"
            if (res && var && subreq) print "subrequest"
            if (mail) print "mail"
        }'
}

# nginx in nginx2root's upstream range, with a feature one of its flaws needs, is
# an unscored note: a distribution may have backported the fixes under the old
# number. It names the CVEs that apply, how to confirm a backport, and stopgaps.
_webapp_audit_nginx2root() {
    local v
    v=$(_webapp_nginx_version)
    [[ -n "$v" ]] && _webapp_nginx2root_affected "$v" || return 0

    local -a features=() cves=() stopgaps=()
    mapfile -t features < <(_webapp_nginx2root_features)
    local row cve first feature
    for row in "${WEBAPP_NGINX2ROOT_CVES[@]}"; do
        read -r cve first feature <<< "$row"
        [[ " ${features[*]} " == *" $feature "* ]] || continue
        [[ "$(printf '%s\n' "$first" "$v" | sort -V | head -1)" == "$first" ]] || continue
        cves+=("$cve")
        [[ " ${stopgaps[*]} " == *" ${feature%_proxy} "* ]] || stopgaps+=("${feature%_proxy}")
    done
    (( ${#cves[@]} )) || return 0

    local joined confirm pkg hint list stop=""
    printf -v joined '%s|' "${cves[@]#CVE-2026-}"
    if pkg=$(file_package_verified "$(command_path nginx)") \
       && hint=$(pkg_changelog_grep_hint "$pkg" "CVE-2026-(${joined%|})"); then
        confirm=$(i18n 'webapp.nginx2root_confirm' "cmd=$hint")
    else
        confirm=$(i18n 'webapp.nginx2root_confirm_unknown')
    fi
    for feature in "${stopgaps[@]}"; do
        case "$feature" in
            http2) stop+="$(i18n 'webapp.nginx2root_stop_http2'); " ;;
            http3) stop+="$(i18n 'webapp.nginx2root_stop_http3'); " ;;
            subrequest) stop+="$(i18n 'webapp.nginx2root_stop_subrequest'); " ;;
            mail) stop+="$(i18n 'webapp.nginx2root_stop_mail'); " ;;
        esac
    done
    printf -v list '%s, ' "${cves[@]}"
    check_emit "webapp.nginx2root" info failed \
        title="$(i18n 'webapp.nginx2root')" \
        desc="$(i18n 'webapp.nginx2root_desc' "version=$v" "cves=${list%, }" "confirm=$confirm")" \
        suggestion="$(i18n 'webapp.nginx2root_fix' "stopgaps=${stop%; }")"
    print_warn "$(i18n 'webapp.nginx2root')"
}

# --- Audit Function ---

# The nginx half of the audit, against the NGINX_DUMP webapp_audit loaded.
_webapp_audit_nginx() {
    # 1. Server tokens
    local server_tokens=$(_webapp_nginx_server_tokens)
    local tokens_count=$(count_lines "$server_tokens")

    if [[ -n "$server_tokens" && "$tokens_count" -gt 0 ]]; then
        check_emit "webapp.nginx_server_tokens" low failed \
            title="$(i18n 'webapp.nginx_version_exposed')" \
            desc="$(i18n 'webapp.nginx_server_tokens_desc')" \
            suggestion="$(i18n 'webapp.add_server_tokens_off')" \
            fix="webapp.nginx_server_tokens"
    else
        check_emit "webapp.nginx_server_tokens_ok" info passed \
            title="$(i18n 'webapp.nginx_version_hidden')" \
            desc="$(i18n 'webapp.nginx_server_tokens_ok_desc')"
    fi

    # 2. Security headers, as each site's response carries them: an application
    # behind proxy_pass may send them itself, which no nginx directive shows.
    local kind where what joined headers_ok=0 suggestion
    local -a headers_missing=() headers_own=() headers_unchecked=()
    while IFS=$'\t' read -r kind where what; do
        case "$kind" in
            missing) headers_missing+=("$where: $what") ;;
            own) headers_own+=("$where: $what ($(i18n 'webapp.headers_own_add_header'))") ;;
            ok) headers_ok=1 ;;
            unchecked)
                case "$what" in
                    listen) what=$(i18n 'webapp.headers_unchecked_listen') ;;
                    name) what=$(i18n 'webapp.headers_unchecked_name') ;;
                    budget) what=$(i18n 'webapp.headers_unchecked_budget') ;;
                    regex) what=$(i18n 'webapp.headers_unchecked_regex') ;;
                    7) what=$(i18n 'webapp.headers_unchecked_refused') ;;
                    *) what=$(i18n 'webapp.headers_unchecked_failed' "rc=$what") ;;
                esac
                headers_unchecked+=("$where: $what") ;;
        esac
    done < <(_webapp_nginx_header_results)

    # The fix's drop-in sits in http{}: offered only where a site it reaches lacks one.
    if (( ${#headers_missing[@]} + ${#headers_own[@]} > 0 )); then
        local fix_id="webapp.nginx_security_headers"
        suggestion=$(i18n 'webapp.add_security_headers')
        if (( ${#headers_missing[@]} == 0 )); then
            fix_id=""
            suggestion=$(i18n 'webapp.add_security_headers_in_server')
        fi
        printf -v joined '%s; ' "${headers_missing[@]}" "${headers_own[@]}"
        check_emit "webapp.nginx_security_headers" low failed \
            title="$(i18n 'webapp.missing_security_headers' "count=$(( ${#headers_missing[@]} + ${#headers_own[@]} ))")" \
            desc="${joined%; }" \
            suggestion="$suggestion" \
            fix="$fix_id"
    elif (( headers_ok )); then
        check_emit "webapp.nginx_security_headers_ok" info passed \
            title="$(i18n 'webapp.security_headers_ok')" \
            desc="$(i18n 'webapp.nginx_security_headers_ok_desc')"
    fi
    if (( ${#headers_unchecked[@]} > 0 )); then
        printf -v joined '%s; ' "${headers_unchecked[@]}"
        check_emit "webapp.nginx_security_headers_not_checked" low failed \
            title="$(i18n 'webapp.security_headers_not_checked')" \
            desc="${joined%; }"
    fi

    # 3. Directory listing
    local dir_listing=$(_webapp_nginx_directory_listing)
    if [[ -n "$dir_listing" ]]; then
        check_emit "webapp.nginx_directory_listing" medium failed \
            title="$(i18n 'webapp.directory_listing_on')" \
            desc="$dir_listing" \
            suggestion="$(i18n 'webapp.disable_autoindex')"
    fi

    _webapp_audit_nginx2root

    # TLS checks only where nginx serves TLS: Debian 12 and Ubuntu 22.04 / 24.04
    # ship weak protocols at http{} level, which matters only to a server that
    # inherits them, and HSTS means nothing on plain HTTP.
    [[ -n "$(_webapp_nginx_tls_servers)" ]] || return 0

    # 4. HSTS — three-way: missing / weak (no `always`) / configured.
    local hsts=$(_webapp_nginx_hsts)
    if [[ "$hsts" == "missing" ]]; then
        check_emit "webapp.nginx_hsts_missing" low failed \
            title="$(i18n 'webapp.hsts_missing')" \
            desc="$(i18n 'webapp.nginx_hsts_missing_desc')" \
            suggestion="$(i18n 'webapp.add_hsts')" \
            fix="webapp.nginx_hsts"
    elif [[ "$hsts" == "weak" ]]; then
        check_emit "webapp.nginx_hsts_weak" low failed \
            title="$(i18n 'webapp.hsts_weak')" \
            desc="$(i18n 'webapp.nginx_hsts_weak_desc')" \
            suggestion="$(i18n 'webapp.fix_hsts_always')" \
            fix="webapp.nginx_hsts"
    fi

    # 5. SSL protocols, per TLS server
    local weak_ssl=$(_webapp_nginx_ssl_protocols)
    local weak_ssl_count=$(count_lines "$weak_ssl")

    if [[ -n "$weak_ssl" && "$weak_ssl_count" -gt 0 ]]; then
        check_emit "webapp.nginx_weak_ssl" medium failed \
            title="$(i18n 'webapp.weak_ssl_protocols'): $weak_ssl_count" \
            desc="$(echo "$weak_ssl" | tr '\n' ';' | sed 's/;$//; s/;/; /g')" \
            suggestion="$(i18n 'webapp.disable_weak_ssl')" \
            fix="webapp.nginx_ssl_protocols"
    fi

    # 6. SSL ciphers, per TLS server
    local weak_ciphers=$(_webapp_nginx_ssl_ciphers)
    local weak_cipher_count=$(count_lines "$weak_ciphers")

    if [[ -n "$weak_ciphers" && "$weak_cipher_count" -gt 0 ]]; then
        check_emit "webapp.nginx_weak_ciphers" medium failed \
            title="$(i18n 'webapp.weak_ciphers'): $weak_cipher_count" \
            desc="$(echo "$weak_ciphers" | tr '\n' ';' | sed 's/;$//; s/;/; /g')" \
            suggestion="$(i18n 'webapp.update_ciphers')" \
            fix="webapp.nginx_ssl_ciphers"
    fi
}

webapp_audit() {
    log_info "Running web application security audit"

    local has_webserver=false
    _FS_CUT_WALKS=()

    # === Nginx Security ===
    # The binary alone says nginx is here, as for the nginx module: its config
    # may live anywhere, and nginx -T finds it.
    if nginx_present; then
        has_webserver=true
        print_item "$(i18n 'webapp.checking_nginx')"
        nginx_dump_reset
        if nginx_dump_load; then
            _webapp_audit_nginx
        else
            # As in the nginx module: one finding, and the audit is incomplete.
            check_emit "webapp.nginx_config_unreadable" info failed \
                desc="$(i18n 'nginx.config_unreadable_desc' "error=${NGINX_DUMP_ERROR:-nginx -t}")" \
                suggestion="$(i18n 'nginx.config_unreadable_fix')"
            _module_record_failure webapp query
        fi
    # Running off PATH: not audited, and said so rather than "no web server".
    elif nginx_running; then
        has_webserver=true
        check_emit "webapp.nginx_not_on_path" info failed \
            title="$(i18n 'nginx.not_on_path')" \
            desc="$(i18n 'nginx.not_on_path_desc')" \
            suggestion="$(i18n 'nginx.not_on_path_fix')"
    fi

    # === Apache Security ===
    if _webapp_apache_installed; then
        has_webserver=true
        print_item "$(i18n 'webapp.checking_apache')"

        # 7. ServerSignature
        local sig=$(_webapp_apache_server_signature)
        if [[ "$sig" != "off" ]]; then
            check_emit "webapp.apache_server_signature" low failed \
                title="$(i18n 'webapp.apache_signature_on')" \
                desc="$(i18n 'webapp.apache_server_signature_desc')" \
                suggestion="$(i18n 'webapp.set_signature_off' "conf=$(_webapp_apache_setting_file ServerSignature)")"
        fi

        # 8. ServerTokens
        local tokens=$(_webapp_apache_server_tokens)
        if [[ "$tokens" != "Prod" && "$tokens" != "ProductOnly" ]]; then
            check_emit "webapp.apache_server_tokens" low failed \
                title="$(i18n 'webapp.apache_tokens_verbose')" \
                desc="$(i18n 'webapp.apache_server_tokens_desc' "tokens=$tokens")" \
                suggestion="$(i18n 'webapp.set_tokens_prod' "conf=$(_webapp_apache_setting_file ServerTokens)")"
        fi

        # 9. TraceEnable
        local trace=$(_webapp_apache_trace)
        if [[ "$trace" != "off" ]]; then
            check_emit "webapp.apache_trace_enabled" low failed \
                title="$(i18n 'webapp.apache_trace_on')" \
                desc="$(i18n 'webapp.apache_trace_enabled_desc')" \
                suggestion="$(i18n 'webapp.disable_trace' "conf=$(_webapp_apache_setting_file TraceEnable)")"
        fi

        # 10. Directory indexing
        local dir_idx=$(_webapp_apache_directory_index)
        local dir_idx_count=$(count_lines "$dir_idx")

        if [[ -n "$dir_idx" && "$dir_idx_count" -gt 0 ]]; then
            check_emit "webapp.apache_directory_index" medium failed \
                title="$(i18n 'webapp.apache_indexes_on')" \
                desc="$(echo "$dir_idx" | tr '\n' '; ' | sed 's/;$//')" \
                suggestion="$(i18n 'webapp.disable_indexes')"
        fi

        # 11. Dangerous modules
        local danger_mods=$(_webapp_apache_modules)
        local danger_count=$(count_lines "$danger_mods")

        if [[ -n "$danger_mods" && "$danger_count" -gt 0 ]]; then
            check_emit "webapp.apache_dangerous_modules" low failed \
                title="$(i18n 'webapp.dangerous_modules'): $danger_count" \
                desc="$(echo "$danger_mods" | tr '\n' ', ' | sed 's/,$//')" \
                suggestion="$(i18n 'webapp.review_modules')"
        fi
    fi

    # === PHP Security ===
    if _webapp_php_installed; then
        print_item "$(i18n 'webapp.checking_php')"
        _webapp_php_load
        _webapp_audit_php
        _webapp_audit_php2shell
    fi

    # === SSL/TLS Certificate Checks ===
    print_item "$(i18n 'webapp.checking_ssl')"

    # 18. Certificate expiry
    local expiring=$(_webapp_ssl_cert_expiry)
    local expiring_count=$(count_lines "$expiring" '|')

    if [[ -n "$expiring" && "$expiring_count" -gt 0 ]]; then
        local expired_list=""
        while IFS='|' read -r cert status days; do
            [[ -z "$cert" ]] && continue
            if [[ "$status" == "expired" ]]; then
                expired_list+="$cert ($(i18n 'webapp.f_days_ago' "n=$days")); "
            else
                expired_list+="$cert ($(i18n 'webapp.f_days_left' "n=$days")); "
            fi
        done <<< "$expiring"

        local severity="low"
        echo "$expiring" | grep -q "|expired|" && severity="medium"

        check_emit "webapp.ssl_cert_expiry" "$severity" failed \
            title="$(i18n 'webapp.cert_expiring'): $expiring_count" \
            desc="${expired_list%;*}" \
            suggestion="$(i18n 'webapp.renew_certs')"
    fi

    # === Sensitive File Exposure ===
    print_item "$(i18n 'webapp.checking_exposure')"

    # 19. Sensitive files
    # Declared apart from the assignment: `local x=$(…)` returns local's status.
    local sensitive walked=1
    sensitive=$(_webapp_sensitive_files) || { walked=0; _FS_CUT_WALKS+=(webapp-sensitive); }
    local sensitive_count=$(count_lines "$sensitive")

    if [[ -n "$sensitive" && "$sensitive_count" -gt 0 ]]; then
        # High as soon as one found name is on the high list, medium otherwise.
        local sensitive_sev=medium found name
        while IFS= read -r found; do
            for name in "${SENSITIVE_HIGH_PATHS[@]}"; do
                if [[ "${found##*/}" == "$name" ]]; then sensitive_sev=high; fi
            done
        done <<<"$sensitive"
        check_emit "webapp.sensitive_files" "$sensitive_sev" failed \
            title="$(i18n 'webapp.sensitive_files_found'): $sensitive_count" \
            desc="$(echo "$sensitive" | head -5 | tr '\n' '; ' | sed 's/;$//')" \
            suggestion="$(i18n 'webapp.remove_sensitive')"
    # No web root at all scanned nothing, and a pass here would score.
    elif (( walked )) && [[ -n "$(_webapp_web_roots)" ]]; then
        check_emit "webapp.sensitive_files_ok" info passed \
            title="$(i18n 'webapp.no_sensitive_files')" \
            desc="$(i18n 'webapp.sensitive_files_ok_desc')"
    fi

    # 20. Backup files
    local backups
    backups=$(_webapp_backup_files) || _FS_CUT_WALKS+=(webapp-backup)
    local backup_count=$(count_lines "$backups")

    if [[ -n "$backups" && "$backup_count" -gt 0 ]]; then
        check_emit "webapp.backup_files" medium failed \
            title="$(i18n 'webapp.backup_files_found'): $backup_count" \
            desc="$(echo "$backups" | head -5 | tr '\n' '; ' | sed 's/;$//')" \
            suggestion="$(i18n 'webapp.remove_backups')"
    fi

    # Same rule as filesystem_audit: a cut-short walk proves nothing absent.
    if (( ${#_FS_CUT_WALKS[@]} > 0 )); then
        check_emit "webapp.scan_incomplete" info failed \
            desc="$(i18n 'common.walk_incomplete_desc' "walks=${_FS_CUT_WALKS[*]}" "timeout=$_FS_FIND_TIMEOUT")" \
            suggestion="$(i18n 'common.walk_incomplete_fix')"
        _module_record_failure webapp walk
    fi

    # "No web server detected" is a claim about the host, and it is false on
    # one running caddy or openresty. Name what is there and say vpssec does
    # not audit it, so the gap reads as the tool's, not the host's.
    if [[ "$has_webserver" == "false" ]]; then
        local other
        other=$(_webapp_other_webserver)
        if [[ -n "$other" ]]; then
            check_emit "webapp.other_webserver" info failed \
                title="$(i18n 'webapp.other_webserver' "server=$other")" \
                desc="$(i18n 'webapp.other_webserver_desc' "server=$other")" \
                suggestion="$(i18n 'webapp.other_webserver_fix')"
        else
            check_emit "webapp.no_webserver" info passed \
                desc="$(i18n 'webapp.no_webserver_desc')"
        fi
    fi

    return 0
}

# --- Fix Functions ---

webapp_fix() {
    local fix_id="$1"

    case "$fix_id" in
        webapp.nginx_server_tokens)
            _webapp_fix_nginx_server_tokens
            ;;

        webapp.nginx_security_headers)
            _webapp_fix_nginx_security_headers
            ;;

        webapp.nginx_hsts)
            _webapp_fix_nginx_hsts
            ;;

        webapp.nginx_ssl_protocols|webapp.nginx_ssl_ciphers)
            _webapp_fix_nginx_ssl
            ;;

        *)
            log_warn "Unknown fix_id: $fix_id"
            return 1
            ;;
    esac
}

# Fix: Nginx server_tokens
_webapp_fix_nginx_server_tokens() {
    print_info "$(i18n 'webapp.fixing_server_tokens')"

    # Must be UNCOMMENTED: Debian's default nginx.conf ships the directive
    # commented out, so a bare match makes this FIX_SAFE fix report "already
    # configured", change nothing, and be re-flagged forever.
    if grep -qE '^[^#]*server_tokens[[:space:]]+off' "$NGINX_CONF" 2>/dev/null; then
        print_ok "$(i18n 'webapp.already_configured')"
        return 0
    fi

    # Backup, capturing the path so we can restore it if the edit fails to
    # validate. NGINX_CONF exists (we grep'd it above), so backup_file echoes
    # the backup path.
    local bak
    bak=$(backup_file "$NGINX_CONF") || return 1

    local updated
    if grep -qE '^[^#]*server_tokens[[:space:]]' "$NGINX_CONF" 2>/dev/null; then
        # Rewritten in place, never appended: a second server_tokens in the
        # same http{} is a duplicate directive, so nginx -t fails and the fix
        # rolls back — on exactly the hosts that opted into leaking.
        updated=$(sed -E 's/^([^#]*)server_tokens[[:space:]]+[^;]*;/\1server_tokens off;/' "$NGINX_CONF")
    elif grep -qE '^http[[:space:]]*\{' "$NGINX_CONF" 2>/dev/null; then
        updated=$(sed '/^http[[:space:]]*{/a\    server_tokens off;' "$NGINX_CONF")
    else
        # Fall back to the first http block opened at any indentation.
        updated=$(sed '/http[[:space:]]*{/a\    server_tokens off;' "$NGINX_CONF")
    fi

    if ! write_file_atomic "$NGINX_CONF" "$updated"; then
        print_error "$(i18n 'common.failed')"
        return 1
    fi

    # Test and reload. On failure, restore the backup before returning: this
    # fix is auto-applied (FIX_SAFE), so a broken nginx.conf left live would
    # silently fail the next reload/restart/reboot.
    local test_output
    if ! test_output=$(nginx -t 2>&1); then
        print_error "$(i18n 'webapp.nginx_test_failed')"
        # nginx names the file and the line; "configuration test failed" alone
        # is not something the operator can act on.
        [[ -n "$test_output" ]] && print_info "$(i18n 'webapp.nginx_test_output' "msg=$test_output")"
        if [[ -n "$bak" && -f "$bak" ]]; then
            cp -p "$bak" "$NGINX_CONF" && \
                print_warn "$(i18n 'webapp.nginx_restored')"
        fi
        return 1
    fi

    # A failed reload leaves the edit on disk but NOT live. Returning 0 here
    # records the fix as complete while the host still leaks its version.
    if ! systemctl reload nginx 2>/dev/null; then
        print_error "$(i18n 'webapp.reload_failed')"
        return 1
    fi

    print_ok "$(i18n 'webapp.server_tokens_fixed')"
    return 0
}

# Fix: Nginx security headers. Each goes out only where the response lacks it:
# a map on the upstream's copy leaves an application's own value alone, and one
# the operator sets in http{} is not written a second time beside theirs.
_webapp_fix_nginx_security_headers() {
    print_info "$(i18n 'webapp.adding_headers')"

    local headers_conf="$NGINX_CONFD/security-headers.conf"
    local pre_existed="false" bak="" header name src declared block content=""
    [[ -f "$headers_conf" ]] && pre_existed="true"

    nginx_dump_reset
    if ! nginx_dump_load; then
        print_error "$(i18n 'webapp.nginx_test_failed')"
        [[ -n "$NGINX_DUMP_ERROR" ]] && print_info "$(i18n 'webapp.nginx_test_output' "msg=$NGINX_DUMP_ERROR")"
        return 1
    fi
    declared=$(_webapp_nginx_http_headers "$headers_conf")
    while IFS= read -r header; do
        name="${header,,}"
        grep -qxF "$name" <<<"$declared" && continue
        name="${name//-/_}"
        src="\$upstream_http_$name"
        block=""
        # X-Frame-Options is also left out where the upstream's CSP has frame-ancestors:
        # browsers ignore it there, and one predating CSP would refuse the framing.
        if [[ "$header" == X-Frame-Options ]]; then
            printf -v block 'map $upstream_http_content_security_policy $vpssec_csp_frame_ancestors {\n    %s "1";\n    default "";\n}\n' \
                '"~*(^|;)\s*frame-ancestors(\s|;|$)"'
            src="\"$src\$vpssec_csp_frame_ancestors\""
        fi
        printf -v block '%smap %s $vpssec_%s {\n    ""      "%s";\n    default "";\n}\nadd_header %s $vpssec_%s always;\n' \
            "$block" "$src" "$name" "${NGINX_SECURITY_HEADERS[$header]}" "$header" "$name"
        content+=$'\n'"$block"
    done < <(printf '%s\n' "${!NGINX_SECURITY_HEADERS[@]}" | LC_ALL=C sort)
    # Every header is already set in http{}: a site still without one has its own
    # add_header, which stops http{}'s from reaching it, and no drop-in can help.
    if [[ -z "$content" ]]; then
        print_error "$(i18n 'webapp.headers_all_declared')"
        return 1
    fi
    printf -v content '%s\n%s\n%s\n%s' '# Security headers - added by vpssec' \
        '# Each header is sent only when the response does not already carry it,' \
        '# so one the application behind proxy_pass sets is left as it is.' "$content"

    # backup_file is UNCONDITIONAL: for an absent path it records the file as
    # fix-created, the only thing that lets a rollback delete this drop-in.
    # pre_existed is separate: the failure path chooses restore or remove.
    bak=$(backup_file "$headers_conf") || return 1

    if ! write_file_atomic "$headers_conf" "$content"; then
        print_error "$(i18n 'common.failed')"
        return 1
    fi

    # Test and reload. On failure, restore the prior drop-in or remove the one
    # we just wrote so an auto-included broken file can't fail the next reload.
    local test_output
    if ! test_output=$(nginx -t 2>&1); then
        print_error "$(i18n 'webapp.nginx_test_failed')"
        [[ -n "$test_output" ]] && print_info "$(i18n 'webapp.nginx_test_output' "msg=$test_output")"
        if [[ "$pre_existed" == "true" && -n "$bak" && -f "$bak" ]]; then
            cp -p "$bak" "$headers_conf"
        else
            rm -f "$headers_conf"
        fi
        print_warn "$(i18n 'webapp.nginx_restored')"
        return 1
    fi

    # Same reason as server_tokens: written is not live.
    if ! systemctl reload nginx 2>/dev/null; then
        print_error "$(i18n 'webapp.reload_failed')"
        return 1
    fi

    # "created" would be a lie on a host that already had this drop-in: the
    # operator's own file is gone and only the backup path leads back to it.
    if [[ "$pre_existed" == "true" && -n "$bak" ]]; then
        print_warn "$(i18n 'webapp.template_replaced' "file=$headers_conf" "backup=$bak")"
    else
        print_ok "$(i18n 'webapp.headers_added'): $headers_conf"
    fi
    print_info "$(i18n 'webapp.include_headers')"
    return 0
}

# Fix: Nginx HSTS
_webapp_fix_nginx_hsts() {
    print_info "$(i18n 'webapp.adding_hsts')"

    local hsts_conf="$NGINX_CONFD/hsts.conf"

    # Unconditional, as in the headers fix above: an absent path has to be
    # recorded as fix-created or a rollback cannot delete this file.
    local pre_existed="false" bak=""
    [[ -f "$hsts_conf" ]] && pre_existed="true"
    bak=$(backup_file "$hsts_conf") || return 1

    # Atomic writer, not `cat >`: this lands in auto-included conf.d, so a
    # truncated file is config nginx must parse on its next reload.
    local content
    content=$(cat << 'EOF'
# HSTS - added by vpssec
# Only enable for HTTPS sites!
# Uncomment in your SSL server blocks:
#
# add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
#
# Warning: Once enabled, browsers will refuse HTTP connections
# Make sure HTTPS is working properly before enabling
EOF
)

    if ! write_file_atomic "$hsts_conf" "$content"; then
        print_error "$(i18n 'common.failed')"
        return 1
    fi

    # An operator's own hsts.conf may have held a live header; say it is gone.
    if [[ "$pre_existed" == "true" && -n "$bak" ]]; then
        print_warn "$(i18n 'webapp.template_replaced' "file=$hsts_conf" "backup=$bak")"
    else
        print_ok "$(i18n 'webapp.hsts_template_created'): $hsts_conf"
    fi
    print_warn "$(i18n 'webapp.hsts_warning')"
    # The header is written commented out, so the finding is NOT resolved —
    # but the template was created. FIX_TEMPLATE_ONLY withholds the completion
    # record; this exit status is about the work.
    return 0
}

# Write a hardened SSL snippet for the operator to include in their server{}
# block. snippets/, NOT conf.d/: these directives are already set in the
# default http{} block, so an auto-included copy is a duplicate emerg.
_webapp_fix_nginx_ssl() {
    print_info "$(i18n 'webapp.updating_ssl')"

    if ! backup_mkdir "$NGINX_SNIPPETS" 2>/dev/null; then
        print_error "$(i18n 'common.failed')"
        return 1
    fi
    local ssl_conf="$NGINX_SNIPPETS/ssl-security.conf"

    # Unconditional: see _webapp_fix_nginx_security_headers. A snippet this
    # fix created must be deletable by a rollback.
    local pre_existed="false" bak=""
    [[ -f "$ssl_conf" ]] && pre_existed="true"
    bak=$(backup_file "$ssl_conf") || return 1

    local content
    content=$(cat << 'EOF'
# Secure SSL configuration - added by vpssec
# Include inside each SSL server{} block:  include snippets/ssl-security.conf;
# Do NOT include at http{} level: nginx.conf already sets ssl_protocols /
# ssl_prefer_server_ciphers there, and a second copy in the same context is a
# fatal "duplicate directive" error.

# Only use TLS 1.2 and 1.3
ssl_protocols TLSv1.2 TLSv1.3;

# Prefer server ciphers
ssl_prefer_server_ciphers on;

# Modern cipher suite
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384;

# Enable session resumption
ssl_session_cache shared:SSL:10m;
ssl_session_timeout 1d;
ssl_session_tickets off;

# OCSP Stapling
ssl_stapling on;
ssl_stapling_verify on;
resolver 8.8.8.8 8.8.4.4 valid=300s;
resolver_timeout 5s;

# DH parameters (generate with: openssl dhparam -out /etc/nginx/dhparam.pem 2048)
# ssl_dhparam /etc/nginx/dhparam.pem;
EOF
)

    if ! write_file_atomic "$ssl_conf" "$content"; then
        print_error "$(i18n 'common.failed')"
        return 1
    fi

    # Sanity-check the whole nginx config still parses. The snippet is not
    # included anywhere yet, so this only confirms we did not disturb the live
    # config; if nginx -t is available and fails, surface it.
    local test_output
    if check_command nginx && ! test_output=$(nginx -t 2>&1); then
        print_error "$(i18n 'webapp.nginx_test_failed')"
        [[ -n "$test_output" ]] && print_info "$(i18n 'webapp.nginx_test_output' "msg=$test_output")"
        return 1
    fi

    if [[ "$pre_existed" == "true" && -n "$bak" ]]; then
        print_warn "$(i18n 'webapp.template_replaced' "file=$ssl_conf" "backup=$bak")"
    else
        print_ok "$(i18n 'webapp.ssl_config_created'): $ssl_conf"
    fi
    print_warn "$(i18n 'webapp.include_in_ssl'): include snippets/ssl-security.conf;"
    # The snippet is inert until the operator includes it, so the finding is
    # NOT resolved — but the write succeeded. FIX_TEMPLATE_ONLY is what stops
    # the completion record; this exit status is about the work.
    return 0
}
