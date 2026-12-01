#!/usr/bin/env bats
# Each PHP SAPI that serves web requests is judged on what PHP reports for it: FPM
# through its own binary, mod_php and a shared RHEL / Arch php.ini through the CLI.
# One PHP reports nothing for is named as not read, never judged on PHP's defaults.

load helpers.bash

setup() {
    _vpssec_load core/state.sh core/security_levels.sh core/engine.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/webapp.sh"
    etc=$(_vpssec_fake_etc)
    PHP_ETC_DIR="$etc/php"
    PHP_SHARED_INIS=("$etc/php.ini $etc/php.d")
    APACHE_MODS_ENABLED="$etc/apache2/mods-enabled"
    APACHE_CONF="$etc/absent/apache2.conf"
    APACHE_CONF_ALT="$etc/absent/httpd.conf"
    WEB_ROOTS=("$BATS_TEST_TMPDIR/absent-www")
    _vpssec_absent_command nginx
    _vpssec_stub pgrep 1
    _webapp_other_webserver() { :; }
    _webapp_ssl_cert_expiry() { :; }
    # Only the PHP a test plants: the host's own (a CI runner ships one) stays out.
    _webapp_php_bins() { compgen -G "$(_vpssec_stub_dir)/php*" || true; }
    _vpssec_absent_command php "$(_vpssec_stub_dir)/php"
    _vpssec_absent_command php8.2 "$(_vpssec_stub_dir)/php8.2"
}

# A fake PHP binary $1 answering -i as PHP does: from the php.ini named by -c, else
# $2, and the *.ini in PHP_INI_SCAN_DIR, else the conf.d beside it. $3 is cli or fpm:
# the CLI shows display_errors on as STDOUT. Unset settings show PHP's defaults.
_fake_php() {
    {
        printf 'ini=%q sapi=%q\n' "$2" "${3:-cli}"
        cat <<'SH'
while (( $# )); do
    case "$1" in
        -c) ini="$2"; shift ;;
        -i) ;;
        *) exit 1 ;;
    esac
    shift
done
scan="${PHP_INI_SCAN_DIR-${ini%/*}/conf.d}"
loaded='(none)'
[[ -f "$ini" ]] && loaded="$ini"
printf 'phpinfo()\nConfiguration File (php.ini) Path => %s\nLoaded Configuration File => %s\n' "${ini%/*}" "$loaded"
cat "$ini" "$scan"/*.ini 2>/dev/null | awk -v sapi="$sapi" '
    BEGIN {
        n = split("expose_php=On display_errors=On allow_url_include=Off disable_functions= open_basedir= session.cookie_httponly=Off session.cookie_secure=Off session.use_strict_mode=Off session.upload_progress.enabled=On", d, " ")
        for (i = 1; i <= n; i++) { e = index(d[i], "="); v[substr(d[i], 1, e - 1)] = substr(d[i], e + 1) }
    }
    /^[a-z_.]+[ \t]*=/ { k = $0; sub(/[ \t]*=.*/, "", k); x = $0; sub(/^[^=]*=[ \t]*/, "", x); sub(/[ \t]+$/, "", x); v[k] = x }
    END {
        for (k in v) {
            x = v[k]
            if (k == "display_errors" && tolower(x) ~ /^(on|1|true|yes)$/) x = (sapi == "cli" ? "STDOUT" : "On")
            if (x == "") x = "no value"
            print k " => " x " => " x
        }
    }'
SH
    } | _vpssec_stub_script "$1"
}

_HARD='expose_php = Off
display_errors = Off
allow_url_include = Off
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,show_source,phpinfo
open_basedir = /var/www
session.cookie_httponly = 1
session.cookie_secure = 1
session.use_strict_mode = 1'

_WEAK='expose_php = On
display_errors = On
allow_url_include = On
disable_functions =
session.cookie_httponly = 1
session.cookie_secure = 1
session.use_strict_mode = 1'

# php.ini $1 holding $2.
_ini() {
    mkdir -p "${1%/*}"
    printf '%s\n' "$2" > "$1"
}

_audit() { if webapp_audit >/dev/null; then :; fi; }
_ids() { jq -r '.[].id' "$STATE_CHECKS_FILE"; }
_field() { jq -r --arg id "$1" --arg f "$2" '.[] | select(.id == $id) | .[$f] // ""' "$STATE_CHECKS_FILE"; }
_desc() { _field "$1" desc; }
_php_ids() { _ids | grep '^webapp\.php' || true; }

@test "mod_php: settings follow apache2/php.ini and its conf.d, not the CLI's" {
    local d="$etc/php/8.2"
    mkdir -p "$APACHE_MODS_ENABLED"
    : > "$APACHE_MODS_ENABLED/php8.2.load"
    _ini "$d/cli/php.ini" "$_HARD"
    _ini "$d/apache2/php.ini" "$_WEAK"
    _ini "$d/apache2/conf.d/99-site.ini" 'display_errors = Off'
    _fake_php php8.2 "$d/cli/php.ini"
    _fake_php php "$d/cli/php.ini"
    _audit
    [ "$(_desc webapp.php_security_issues)" = "$d/apache2/php.ini (mod_php): expose_php=On, allow_url_include=On (DANGEROUS)" ]
    [ "$(_desc webapp.php_open_basedir)" = "No directory restriction for PHP file access: $d/apache2/php.ini (mod_php)" ]

    state_init
    _ini "$d/cli/php.ini" "$_WEAK"
    _ini "$d/apache2/php.ini" "$_HARD"
    _audit
    [ -z "$(_php_ids)" ]
}

@test "RHEL: a php-fpm that reports nothing is named, not judged on PHP's defaults" {
    _vpssec_stub_script php-fpm <<<'exit 1'
    _audit
    [ "$(_php_ids)" = webapp.php_config_unreadable ]
    [ "$(_field webapp.php_config_unreadable status)" = failed ]
    [ "${CHECK_SCORE_CATEGORY[webapp.php_config_unreadable]}" = info ]
    [[ "$(_desc webapp.php_config_unreadable)" == "PHP reported no settings for $(_vpssec_stub_dir)/php-fpm (FPM), "* ]]

    # Succeeding is not enough: what answers must name PHP's settings.
    state_init
    _vpssec_stub_script php-fpm <<<'printf "phpinfo()\nPHP Version => 8.0.30\n"'
    _audit
    [ "$(_php_ids)" = webapp.php_config_unreadable ]
}

@test "RHEL: the shared php.ini through the CLI, where display_errors on reads STDOUT and unset reads no value" {
    _ini "$etc/php.ini" "$(sed 's/^expose_php = .*/expose_php = Off/; s/^allow_url_include = .*/allow_url_include = Off/' <<<"$_WEAK")"
    _fake_php php "$etc/php.ini"
    _audit
    [ "$(_desc webapp.php_security_issues)" = "$etc/php.ini (PHP): display_errors=On" ]
    [ "$(_desc webapp.php_open_basedir)" = "No directory restriction for PHP file access: $etc/php.ini (PHP)" ]
}

@test "RHEL: a shared php.ini FPM reports loading is judged once, as FPM's, with php-fpm.d pools" {
    _ini "$etc/php.ini" "$_WEAK"
    mkdir -p "$etc/php-fpm.d"
    printf '[www]\nphp_admin_value[open_basedir] = /srv/www\n' > "$etc/php-fpm.d/www.conf"
    _fake_php php-fpm "$etc/php.ini" fpm
    _fake_php php "$etc/php.ini"
    _audit
    [ "$(_desc webapp.php_security_issues)" = "$etc/php.ini (FPM): expose_php=On, display_errors=On, allow_url_include=On (DANGEROUS)" ]
    _vpssec_refute grep -qxF webapp.php_open_basedir <<<"$(_ids)"
}

@test "an FPM that loads no php.ini is judged on what it reports, named by where its php.ini goes" {
    _fake_php php-fpm8.3 "$etc/php/8.3/fpm/php.ini" fpm
    _audit
    [ "$(_desc webapp.php_security_issues)" = "$etc/php/8.3/fpm/php.ini (FPM): expose_php=On, display_errors=On" ]
}

@test "several SAPIs: each judged on its own, an FPM pool override counted, the failing one named" {
    local d="$etc/php/8.2"
    mkdir -p "$APACHE_MODS_ENABLED" "$d/fpm/pool.d"
    : > "$APACHE_MODS_ENABLED/php8.2.load"
    _ini "$d/fpm/php.ini" "$_HARD"
    printf '[www]\nphp_admin_flag[display_errors] = on\n' > "$d/fpm/pool.d/www.conf"
    _ini "$d/apache2/php.ini" "$_HARD"
    _fake_php php-fpm8.2 "$d/fpm/php.ini" fpm
    _fake_php php8.2 "$d/cli/php.ini"
    _audit
    [ "$(_php_ids)" = webapp.php_security_issues ]
    [ "$(_desc webapp.php_security_issues)" = "$d/fpm/php.ini (FPM): display_errors=On" ]
}

@test "mod_php with no CLI of its version to read it is named as not read" {
    mkdir -p "$APACHE_MODS_ENABLED"
    : > "$APACHE_MODS_ENABLED/php8.2.load"
    _ini "$etc/php/8.2/apache2/php.ini" "$_WEAK"
    _audit
    [ "$(_php_ids)" = webapp.php_config_unreadable ]
    [[ "$(_desc webapp.php_config_unreadable)" == "PHP reported no settings for $etc/php/8.2/apache2/php.ini (mod_php), "* ]]
}

@test "the CLI alone, and a mod_php that is not enabled, serve no web request to judge" {
    _ini "$etc/php/8.2/cli/php.ini" "$_WEAK"
    _ini "$etc/php/8.2/apache2/php.ini" "$_WEAK"
    _fake_php php "$etc/php/8.2/cli/php.ini"
    _fake_php php8.2 "$etc/php/8.2/cli/php.ini"
    _audit
    [ -z "$(_php_ids)" ]
}

@test "dangerous functions: all eight disabled is no finding, though eval and curl_exec are not" {
    _ini "$etc/php.ini" "$_HARD"
    _fake_php php "$etc/php.ini"
    _audit
    _vpssec_refute grep -qxF webapp.php_dangerous_functions <<<"$(_ids)"
}

@test "dangerous functions: padding the list does not hide exec, shell_exec and system" {
    _ini "$etc/php.ini" "$(sed 's/^disable_functions = .*/disable_functions = passthru,proc_open,popen,show_source,phpinfo,eval,assert,create_function,curl_exec,curl_multi_exec,pcntl_exec/' <<<"$_HARD")"
    _fake_php php "$etc/php.ini"
    _audit
    [ "$(_field webapp.php_dangerous_functions title)" = "Dangerous PHP Functions Enabled: 3" ]
    [ "$(_desc webapp.php_dangerous_functions)" = "$etc/php.ini (PHP): exec, shell_exec, system" ]
}
