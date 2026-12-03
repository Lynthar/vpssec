#!/usr/bin/env bats
# Every webapp check webapp_audit records on two hosts, pinned as a whole: the stock
# Debian 12 nginx serving one HTTPS site, and an Ubuntu 24.04 Apache. Each test starts
# from a clean host and breaks what its name says, so a changed line names the check that moved.

load helpers.bash

setup() {
    _vpssec_load core/state.sh core/security_levels.sh core/engine.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/webapp.sh"
    etc=$(_vpssec_fake_etc)
    www="$BATS_TEST_TMPDIR/var/www/shop"
    APACHE_CONF="$etc/apache2/apache2.conf"
    APACHE_CONF_ALT="$etc/httpd/conf/httpd.conf"
    APACHE_CONF_DIRS="$etc/apache2/conf-enabled"
    APACHE_MODS_ENABLED="$etc/apache2/mods-enabled"
    APACHE_SITES_ENABLED="$etc/apache2/sites-enabled"
    SSL_CERT_PATHS=("$etc/nginx/ssl" "$etc/letsencrypt/live" "$etc/apache2/ssl" "$etc/pki/tls/certs")
    WEB_ROOTS=("$BATS_TEST_TMPDIR/var/www/html")
    PHP_ETC_DIR="$etc/php"
    PHP_SHARED_INIS=("$etc/php.ini $etc/php.d")
    # The host's own PHP stays out (the CI runner ships 8.3): this enumerator globs
    # /usr/sbin/php-fpm*, which no path variable redirects.
    _webapp_php_bins() { :; }
    _vpssec_stub pgrep 1
    mkdir -p "$www"
}

# webapp_audit as the engine runs it, in a condition; it must return 0.
_audit() {
    local rc=0
    webapp_audit >/dev/null || rc=$?
    [ "$rc" -eq 0 ]
}

# ---- nginx: the stock Debian 12 package, its default site removed, one HTTPS site --------

# nginx.conf's server_tokens line and the site's HSTS line; a test sets one before _nginx_host.
NGINX_TOKENS=$'\tserver_tokens off;'
NGINX_HSTS='add_header Strict-Transport-Security "max-age=31536000" always;'

# The certificate the site serves, where acme.sh keeps it: outside every directory the
# certificate scan walks, so only nginx's ssl_certificate leads the audit to it.
_site_cert() {
    printf '%s\n' "$BATS_TEST_TMPDIR/root/.acme.sh/shop.example_ecc/fullchain.cer"
}

# A self-signed leaf for shop.example valid 90 days from now, an ACME certificate's lifetime.
_fresh_cert() {
    command -v openssl >/dev/null || skip "openssl not installed"
    local cert dir
    cert=$(_site_cert)
    dir="${cert%/*}"
    mkdir -p "$dir"
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=shop.example \
        -keyout "$dir/shop.example.key" -out "$dir/shop.example.csr" 2>/dev/null
    openssl x509 -req -in "$dir/shop.example.csr" -signkey "$dir/shop.example.key" -days 90 \
        -out "$cert" 2>/dev/null
}

# What curl gets back from URL $1: exit code $2, then the header lines, CRLF-ended.
_answer() {
    local url="$1" rc="$2"
    shift 2
    { printf '%s\n' "$rc"; printf '%s\r\n' "$@"; } > "$CURL_ANSWERS/$(printf '%s' "$url" | tr -c 'A-Za-z0-9' _)"
}

# The nginx -T text for the host, the stub nginx that prints it, and the answers the
# site gives: the plain-HTTP server redirects, the TLS one sends the headers it sets.
_nginx_host() {
    local cert server=nginx/1.22.1
    cert=$(_site_cert)
    [[ -f "$cert" ]] || _fresh_cert
    printf '<?php require __DIR__ . "/wp-config.php";\n' > "$www/index.php"
    printf '<?php define("DB_PASSWORD", "s3cret");\n' > "$www/wp-config.php"
    {
        TOKENS="$NGINX_TOKENS" awk '
            $0 == "# configuration file /etc/nginx/sites-enabled/default:" { exit }
            $0 == "\t# server_tokens off;" { print ENVIRON["TOKENS"]; next }
            { print }' "$(_vpssec_repo_root)/tests/fixtures/nginx-T-debian12.txt"
        cat <<NGX
# configuration file /etc/nginx/sites-enabled/shop:
server {
	listen 80;
	listen [::]:80;
	server_name shop.example;
	return 301 https://\$host\$request_uri;
}

server {
	listen 443 ssl;
	listen [::]:443 ssl;
	server_name shop.example;
	ssl_certificate $cert;
	ssl_certificate_key ${cert%/*}/shop.example.key;
	ssl_protocols TLSv1.2 TLSv1.3;
	$NGINX_HSTS
	add_header X-Frame-Options SAMEORIGIN always;
	add_header X-Content-Type-Options nosniff always;
	add_header X-XSS-Protection 0 always;
	add_header Referrer-Policy strict-origin-when-cross-origin always;
	root $www;
	index index.php;
	location / {
		try_files \$uri \$uri/ /index.php?\$args;
	}
	location ~ \.php\$ {
		fastcgi_pass 127.0.0.1:9000;
		fastcgi_param SCRIPT_FILENAME \$document_root\$fastcgi_script_name;
	}
}

NGX
    } > "$BATS_TEST_TMPDIR/nginx-T"

    _vpssec_stub_script nginx <<SH
case "\$1" in
    -T) cat "$BATS_TEST_TMPDIR/nginx-T"
        printf '%s\n' 'nginx: the configuration file /etc/nginx/nginx.conf syntax is ok' \
            'nginx: configuration file /etc/nginx/nginx.conf test is successful' >&2 ;;
    -V) printf '%s\n' 'nginx version: nginx/1.22.1' \
            'built with OpenSSL 3.0.20 7 Apr 2026 (running with OpenSSL 3.0.22 25 Aug 2026)' \
            'TLS SNI support enabled' >&2 ;;
    -v) echo 'nginx version: nginx/1.22.1' >&2 ;;
esac
exit 0
SH

    export CURL_ANSWERS="$BATS_TEST_TMPDIR/curl"
    mkdir -p "$CURL_ANSWERS"
    _vpssec_stub_script curl <<'SH'
f="$CURL_ANSWERS/$(printf '%s' "${@: -1}" | tr -c 'A-Za-z0-9' _)"
[[ -f "$f" ]] || exit 7
tail -n +2 "$f"
exit "$(head -1 "$f")"
SH
    [[ "$NGINX_TOKENS" == $'\tserver_tokens off;' ]] && server=nginx
    local -a hsts=()
    [[ -n "$NGINX_HSTS" ]] && hsts=('Strict-Transport-Security: max-age=31536000')
    _answer 'http://shop.example/' 0 'HTTP/1.1 301 Moved Permanently' "Server: $server" \
        'Content-Type: text/html' 'Location: https://shop.example/'
    _answer 'https://shop.example/' 0 'HTTP/1.1 200 OK' "Server: $server" \
        'Content-Type: text/html; charset=UTF-8' ${hsts[@]+"${hsts[@]}"} \
        'X-Frame-Options: SAMEORIGIN' 'X-Content-Type-Options: nosniff' \
        'X-XSS-Protection: 0' 'Referrer-Policy: strict-origin-when-cross-origin'
}

@test "nginx: a hardened HTTPS site records the three passes and nothing else" {
    _nginx_host
    _audit
    [ "$(_vpssec_emitted webapp.)" = "$(printf '%s\n' \
        'webapp.nginx_security_headers_ok passed info' \
        'webapp.nginx_server_tokens_ok passed info' \
        'webapp.sensitive_files_ok passed info')" ]
}

@test "nginx: server_tokens left at nginx's default of on is a low failure" {
    NGINX_TOKENS=$'\t# server_tokens off;'
    _nginx_host
    _audit
    [ "$(_vpssec_emitted webapp.)" = "$(printf '%s\n' \
        'webapp.nginx_security_headers_ok passed info' \
        'webapp.nginx_server_tokens failed low' \
        'webapp.sensitive_files_ok passed info')" ]
}

@test "nginx: HSTS sent without always is weak, a low failure" {
    NGINX_HSTS='add_header Strict-Transport-Security "max-age=31536000";'
    _nginx_host
    _audit
    [ "$(_vpssec_emitted webapp.)" = "$(printf '%s\n' \
        'webapp.nginx_hsts_weak failed low' \
        'webapp.nginx_security_headers_ok passed info' \
        'webapp.nginx_server_tokens_ok passed info' \
        'webapp.sensitive_files_ok passed info')" ]
}

@test "nginx: a TLS site that sends no HSTS at all is missing it, not weak" {
    NGINX_HSTS=''
    _nginx_host
    _audit
    [ "$(_vpssec_emitted webapp.)" = "$(printf '%s\n' \
        'webapp.nginx_hsts_missing failed low' \
        'webapp.nginx_security_headers_ok passed info' \
        'webapp.nginx_server_tokens_ok passed info' \
        'webapp.sensitive_files_ok passed info')" ]
}

@test "nginx: an expired certificate the site serves is a medium failure" {
    local cert
    cert=$(_site_cert)
    mkdir -p "${cert%/*}"
    cp "$(_vpssec_repo_root)/tests/fixtures/cert-shop.example-expired-20250530.pem" "$cert"
    _nginx_host
    _audit
    [ "$(_vpssec_emitted webapp.)" = "$(printf '%s\n' \
        'webapp.nginx_security_headers_ok passed info' \
        'webapp.nginx_server_tokens_ok passed info' \
        'webapp.sensitive_files_ok passed info' \
        'webapp.ssl_cert_expiry failed medium')" ]
}

@test "nginx: an editor's copy of wp-config.php in the docroot is a medium backup-file failure" {
    # Only *.php goes to PHP: nginx serves this copy, credentials included, as text.
    _nginx_host
    cp "$www/wp-config.php" "$www/wp-config.php.old"
    _audit
    [ "$(_vpssec_emitted webapp.)" = "$(printf '%s\n' \
        'webapp.backup_files failed medium' \
        'webapp.nginx_security_headers_ok passed info' \
        'webapp.nginx_server_tokens_ok passed info' \
        'webapp.sensitive_files_ok passed info')" ]
}

# ---- Apache: Ubuntu 24.04's package, the only web server, version banner hardened ---------

# Apache with $1 as the Options of its <Directory> for the web roots, and every module
# Ubuntu 24.04 enables but those named after it, as `a2dismod` leaves mods-enabled.
_apache_host() {
    local options="$1" name
    shift
    _vpssec_absent_command nginx
    _vpssec_stub apache2
    mkdir -p "$APACHE_CONF_DIRS" "$APACHE_MODS_ENABLED" "$APACHE_SITES_ENABLED"
    cat > "$APACHE_CONF" <<CONF
DefaultRuntimeDir \${APACHE_RUN_DIR}
PidFile \${APACHE_PID_FILE}
Timeout 300
User \${APACHE_RUN_USER}
Group \${APACHE_RUN_GROUP}
ErrorLog \${APACHE_LOG_DIR}/error.log
LogLevel warn
IncludeOptional mods-enabled/*.load
IncludeOptional mods-enabled/*.conf
Include ports.conf

<Directory />
	Options FollowSymLinks
	AllowOverride None
	Require all denied
</Directory>

<Directory /usr/share>
	AllowOverride None
	Require all granted
</Directory>

<Directory $BATS_TEST_TMPDIR/var/www/>
	Options $options
	AllowOverride None
	Require all granted
</Directory>

AccessFileName .htaccess
<FilesMatch "^\.ht">
	Require all denied
</FilesMatch>

IncludeOptional conf-enabled/*.conf
IncludeOptional sites-enabled/*.conf
CONF
    printf 'ServerTokens Prod\nServerSignature Off\nTraceEnable Off\n' > "$APACHE_CONF_DIRS/security.conf"
    printf '<VirtualHost *:80>\n\tServerName shop.example\n\tDocumentRoot %s\n</VirtualHost>\n' "$www" \
        > "$APACHE_SITES_ENABLED/000-default.conf"
    printf '<!doctype html><title>shop</title>\n' > "$www/index.html"

    while read -r name _; do
        name="${name%_module}"
        printf 'LoadModule %s_module /usr/lib/apache2/modules/mod_%s.so\n' "$name" "$name" \
            > "$APACHE_MODS_ENABLED/$name.load"
    done < <(grep ' (shared)$' "$(_vpssec_repo_root)/tests/fixtures/apachectl-M-ubuntu2404.txt")
    printf '<Location /server-status>\n\tSetHandler server-status\n\tRequire all granted\n</Location>\n' \
        > "$APACHE_MODS_ENABLED/status.conf"
    for name in "$@"; do
        rm -f "$APACHE_MODS_ENABLED/$name.load" "$APACHE_MODS_ENABLED/$name.conf"
    done

    # apachectl -M lists what Apache loads: its static modules and those mods-enabled names.
    _vpssec_stub_script apachectl <<SH
[[ "\$1" == -M ]] || exit 1
while IFS= read -r line; do
    case "\$line" in
        *' (shared)') mod="\${line# }"; mod="\${mod%_module (shared)}"
            [[ -e "$APACHE_MODS_ENABLED/\$mod.load" ]] || continue ;;
    esac
    printf '%s\n' "\$line"
done < "$(_vpssec_repo_root)/tests/fixtures/apachectl-M-ubuntu2404.txt"
SH
}

@test "apache: no Indexes and mod_status / mod_autoindex disabled record only the docroot pass" {
    _apache_host FollowSymLinks status autoindex
    _audit
    [ "$(_vpssec_emitted webapp.)" = 'webapp.sensitive_files_ok passed info' ]
}

@test "apache: Options Indexes on the web roots and a server-status open to all both fail" {
    # Ubuntu's own <Directory /var/www/> line, with mod_autoindex loaded to act on it.
    _apache_host 'Indexes FollowSymLinks'
    _audit
    [ "$(_vpssec_emitted webapp.)" = "$(printf '%s\n' \
        'webapp.apache_dangerous_modules failed low' \
        'webapp.apache_directory_index failed medium' \
        'webapp.sensitive_files_ok passed info')" ]
}
