#!/usr/bin/env bats
# Regression tests for word-boundary matching in _webapp_php_disable_functions
# and the strict HSTS check in _webapp_nginx_hsts.

load helpers.bash

setup() {
    _vpssec_load
    # webapp.sh sources clean (no top-level side effects) and exposes
    # the helpers we want to exercise.
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/webapp.sh"
}

# --- disable_functions ---

@test "disable_functions: 'popen' is NOT considered disabled when only proc_open is listed" {
    # Original substring grep falsely matched 'popen' against
    # 'proc_open' — masking real exposure.
    PHP_DANGEROUS_FUNCTIONS=("popen")
    run _webapp_php_disable_functions "proc_open"
    [ "$status" -eq 0 ]
    [[ "$output" == *"popen"* ]]
}

@test "disable_functions: exact 'popen' in list IS considered disabled" {
    PHP_DANGEROUS_FUNCTIONS=("popen")
    run _webapp_php_disable_functions "popen,exec"
    [ "$status" -eq 0 ]
    [[ "$output" != *"popen"* ]]
}

@test "disable_functions: tolerates spaces around tokens" {
    PHP_DANGEROUS_FUNCTIONS=("popen")
    run _webapp_php_disable_functions "exec , popen ,system"
    [ "$status" -eq 0 ]
    [[ "$output" != *"popen"* ]]
}

@test "disable_functions: 'exec' is NOT disabled when only mb_exec_dir is listed" {
    PHP_DANGEROUS_FUNCTIONS=("exec")
    run _webapp_php_disable_functions "mb_exec_dir"
    [ "$status" -eq 0 ]
    [[ "$output" == *"exec"* ]]
}

@test "disable_functions: token at start of list works" {
    PHP_DANGEROUS_FUNCTIONS=("exec")
    run _webapp_php_disable_functions "exec,popen,system"
    [ "$status" -eq 0 ]
    [[ "$output" != *"exec"* ]]
}

@test "disable_functions: token at end of list works" {
    PHP_DANGEROUS_FUNCTIONS=("exec")
    run _webapp_php_disable_functions "popen,system,exec"
    [ "$status" -eq 0 ]
    [[ "$output" != *"exec"* ]]
}

# --- HSTS ---

@test "HSTS: commented-out add_header is reported as missing" {
    NGINX_DUMP=$(cat <<'EOF'
# add_header Strict-Transport-Security "max-age=31536000" always;
EOF
)
    run _webapp_nginx_hsts
    [ "$status" -eq 0 ]
    [ "$output" = "missing" ]
}

@test "HSTS: bare mention without add_header is reported as missing" {
    NGINX_DUMP=$(cat <<'EOF'
# Note: Strict-Transport-Security recommended for HTTPS sites
EOF
)
    run _webapp_nginx_hsts
    [ "$status" -eq 0 ]
    [ "$output" = "missing" ]
}

@test "HSTS: add_header without 'always' is reported as weak" {
    NGINX_DUMP=$(cat <<'EOF'
add_header Strict-Transport-Security "max-age=31536000";
EOF
)
    run _webapp_nginx_hsts
    [ "$status" -eq 0 ]
    [ "$output" = "weak" ]
}

@test "HSTS: add_header with 'always' is reported as configured" {
    NGINX_DUMP=$(cat <<'EOF'
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
EOF
)
    run _webapp_nginx_hsts
    [ "$status" -eq 0 ]
    [ "$output" = "configured" ]
}

@test "HSTS: indented add_header is still detected" {
    NGINX_DUMP=$(cat <<'EOF'
    add_header Strict-Transport-Security "max-age=63072000" always;
EOF
)
    run _webapp_nginx_hsts
    [ "$status" -eq 0 ]
    [ "$output" = "configured" ]
}

# --- FPM pool overrides ---

# A pool.d/www.conf holding $1, in the pool directory the reader is given.
_pool_says() {
    fpm="$BATS_TEST_TMPDIR/php/8.2/fpm"
    mkdir -p "$fpm/pool.d"
    printf '[www]\n%s\n' "$1" > "$fpm/pool.d/www.conf"
}

@test "pool: php_admin_flag, the boolean form, is read" {
    # Debian's stock www.conf documents booleans with php_admin_flag.
    _pool_says 'php_admin_flag[allow_url_include] = on'
    run _webapp_read_pool_directive allow_url_include "$fpm/pool.d"
    [ "$output" = "on" ]
}

@test "pool: php_flag is read too" {
    _pool_says 'php_flag[display_errors] = On'
    run _webapp_read_pool_directive display_errors "$fpm/pool.d"
    [ "$output" = "On" ]
}

@test "pool: php_admin_value is still read" {
    _pool_says 'php_admin_value[allow_url_include] = 1'
    run _webapp_read_pool_directive allow_url_include "$fpm/pool.d"
    [ "$output" = "1" ]
}
