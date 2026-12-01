#!/usr/bin/env bats
# Apache's global directives, read the way Apache reads them: across the main
# file and the included conf directories in order, the last uncommented value
# wins. ServerSignature, ServerTokens and TraceEnable share that one reader.

load helpers.bash

setup() {
    _vpssec_load core/state.sh core/security_levels.sh core/engine.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/webapp.sh"
    etc=$(_vpssec_fake_etc)
    APACHE_CONF="$etc/apache2/apache2.conf"
    APACHE_CONF_ALT="$etc/httpd/conf/httpd.conf"
    APACHE_CONF_DIRS="$etc/httpd/conf.d"
    APACHE_SITES_ENABLED="$etc/apache2/sites-enabled"
    APACHE_MODS_ENABLED="$etc/apache2/mods-enabled"
    mkdir -p "${APACHE_CONF_ALT%/*}" "$APACHE_CONF_DIRS"
    : > "$APACHE_CONF_ALT"
}

_ids() { jq -r '.[].id' "$STATE_CHECKS_FILE"; }

# webapp_audit on a host whose only web server is the Apache under $etc.
_audit_apache_only() {
    _vpssec_stub_script httpd <<<'exit 0'
    _vpssec_absent_command apache2
    _vpssec_absent_command nginx
    _vpssec_stub pgrep 1
    _webapp_php_installed() { return 1; }
    _webapp_other_webserver() { :; }
    WEB_ROOTS=("$BATS_TEST_TMPDIR/absent-www")
    if webapp_audit >/dev/null; then :; fi
}

@test "trace: a later file that turns TraceEnable back on wins" {
    printf 'TraceEnable Off\n' >> "$APACHE_CONF_ALT"
    printf 'TraceEnable On\n' > "$APACHE_CONF_DIRS/zz-site.conf"
    run _webapp_apache_trace
    [ "$output" = "on" ]
}

@test "trace: the last Off wins over an earlier On" {
    printf 'TraceEnable On\n' >> "$APACHE_CONF_ALT"
    printf 'TraceEnable Off\n' > "$APACHE_CONF_DIRS/security.conf"
    run _webapp_apache_trace
    [ "$output" = "off" ]
}

@test "trace: a commented-out Off is not a setting, and the default is on" {
    printf '#TraceEnable Off\n' >> "$APACHE_CONF_ALT"
    run _webapp_apache_trace
    [ "$output" = "on" ]
}

@test "signature and tokens: the same last-value rule, and their defaults" {
    run _webapp_apache_server_signature
    [ "$output" = "off" ]
    run _webapp_apache_server_tokens
    [ "$output" = "Full" ]
    printf 'ServerSignature Off\nServerTokens Prod\n' >> "$APACHE_CONF_ALT"
    printf 'ServerSignature On\nServerTokens OS\n' > "$APACHE_CONF_DIRS/zz-site.conf"
    run _webapp_apache_server_signature
    [ "$output" = "on" ]
    run _webapp_apache_server_tokens
    [ "$output" = "OS" ]
}

@test "signature: unset is Apache's default Off and raises nothing; On is reported" {
    # RHEL's stock httpd.conf sets no ServerSignature.
    _audit_apache_only
    _vpssec_refute grep -qxF webapp.apache_server_signature <<<"$(_ids)"

    state_init
    printf 'ServerSignature On\n' > "$APACHE_CONF_DIRS/security.conf"
    _audit_apache_only
    grep -qxF webapp.apache_server_signature <<<"$(_ids)"
}

@test "docroot: DocumentRoot in the main file, Debian's enabled sites and RHEL's conf.d is walked" {
    local t="$BATS_TEST_TMPDIR"
    mkdir -p "$t/main" "$t/deb/public" "$t/rhel site/html" "$t/off" "$APACHE_SITES_ENABLED"
    printf 'DocumentRoot "%s"\n' "$t/main" >> "$APACHE_CONF_ALT"
    printf '<VirtualHost *:80>\n\tDocumentRoot %s\n\t#DocumentRoot %s\n</VirtualHost>\n' \
        "$t/deb/public" "$t/off" > "$APACHE_SITES_ENABLED/000-default.conf"
    printf '<VirtualHost *:80>\n  documentroot "%s"\n</VirtualHost>\n' "$t/rhel site/html" \
        > "$APACHE_CONF_DIRS/vhost.conf"
    local d
    for d in main deb/public "rhel site/html" off deb; do printf 'K=x\n' > "$t/$d/.env"; done
    _audit_apache_only
    [ "$(jq -r '.[] | select(.id == "webapp.sensitive_files") | .desc' "$STATE_CHECKS_FILE")" \
        = "$t/deb/public/.env;$t/main/.env;$t/rhel site/html/.env" ]
}

@test "docroot: an Apache whose binary is gone leaves its config's DocumentRoots alone" {
    mkdir -p "$BATS_TEST_TMPDIR/left"
    printf 'DocumentRoot %s\n' "$BATS_TEST_TMPDIR/left" >> "$APACHE_CONF_ALT"
    _vpssec_absent_command httpd
    _vpssec_absent_command apache2
    run _webapp_web_roots
    [ "$status" -eq 0 ]
    [[ "$output" != *"$BATS_TEST_TMPDIR/left"* ]]
}
