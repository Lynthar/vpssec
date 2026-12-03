#!/usr/bin/env bats
# Every nginx check nginx_audit records, pinned as a whole, on the stock Debian 12 nginx
# (its default site removed) running one site on 80 and 443, every listen loaded. The
# timeouts are the package's own; the catchall is what the tests vary.

load helpers.bash

setup() {
    _vpssec_load core/state.sh core/security_levels.sh core/engine.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/nginx.sh"
    # nginx holds a socket for every listen in the config, as `ss -tulnpH` shows it.
    _vpssec_stub_script ss <<'SH'
for a in 0.0.0.0:80 '[::]:80' 0.0.0.0:443 '[::]:443'; do
    printf 'tcp   LISTEN 0      511    %s      %s    users:(("nginx",pid=641,fd=6),("nginx",pid=640,fd=6))\n' \
        "$a" "${a%:*}:*"
done
SH
}

# The stock Debian 12 nginx -T text without its default site, plus sites-enabled/shop
# holding $1 and then shop.example on 80 and 443; the stub nginx prints it.
_nginx_with() {
    {
        awk '$0 == "# configuration file /etc/nginx/sites-enabled/default:" { exit } { print }' \
            "$(_vpssec_repo_root)/tests/fixtures/nginx-T-debian12.txt"
        cat <<NGX
# configuration file /etc/nginx/sites-enabled/shop:
$1
server {
	listen 80;
	listen [::]:80;
	server_name shop.example;
	root /var/www/shop;
	location / {
		try_files \$uri \$uri/ =404;
	}
}

server {
	listen 443 ssl;
	listen [::]:443 ssl;
	server_name shop.example;
	ssl_certificate /etc/letsencrypt/live/shop.example/fullchain.pem;
	ssl_certificate_key /etc/letsencrypt/live/shop.example/privkey.pem;
	root /var/www/shop;
	location / {
		try_files \$uri \$uri/ =404;
	}
}

NGX
    } > "$BATS_TEST_TMPDIR/nginx-T"
    _vpssec_stub_script nginx <<SH
case "\$1" in
    -T) cat "$BATS_TEST_TMPDIR/nginx-T"
        printf '%s\n' 'nginx: the configuration file /etc/nginx/nginx.conf syntax is ok' \
            'nginx: configuration file /etc/nginx/nginx.conf test is successful' >&2 ;;
    -t) printf '%s\n' 'nginx: the configuration file /etc/nginx/nginx.conf syntax is ok' \
            'nginx: configuration file /etc/nginx/nginx.conf test is successful' >&2 ;;
    -v) echo 'nginx version: nginx/1.22.1' >&2 ;;
esac
exit 0
SH
}

# nginx_audit as the engine runs it, in a condition; it must return 0.
_audit() {
    local rc=0
    nginx_audit >/dev/null || rc=$?
    [ "$rc" -eq 0 ]
}

# The package's timeouts are its own defaults and it sets no rate limit: these always fail here.
_DOS_DEFAULTS=(
    'nginx.client_body_timeout_high failed low'
    'nginx.client_header_timeout_high failed low'
    'nginx.keepalive_timeout_high failed low'
    'nginx.no_rate_limiting failed low'
    'nginx.reset_timedout_connection_off failed low'
    'nginx.send_timeout_high failed low'
)

_expect() {
    printf '%s\n' "${_DOS_DEFAULTS[@]}" "$@" | LC_ALL=C sort
}

@test "catchall: a 443 default refusing unknown names while the site answers them on 80 is partial_443" {
    # A request on port 80 naming any other host gets shop.example's pages.
    _nginx_with 'server {
	listen 443 ssl default_server;
	listen [::]:443 ssl default_server;
	server_name _;
	ssl_reject_handshake on;
}
'
    _audit
    [ "$(_vpssec_emitted nginx.)" = "$(_expect 'nginx.catchall_partial_443 failed low')" ]
}

@test "catchall: a 444 default on 80 beside the 443 one covers both ports and passes" {
    _nginx_with 'server {
	listen 80 default_server;
	listen [::]:80 default_server;
	server_name _;
	return 444;
}

server {
	listen 443 ssl default_server;
	listen [::]:443 ssl default_server;
	server_name _;
	ssl_reject_handshake on;
}
'
    _audit
    [ "$(_vpssec_emitted nginx.)" = "$(_expect 'nginx.catchall_exists passed low')" ]
}
