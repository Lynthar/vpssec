#!/usr/bin/env bats
# The cloudflared checks a host emits, pinned as whole sets: id, status and severity
# of every cloudflared.* check one audit records. Each tunnel runs from a token, as
# `cloudflared service install <token>` sets it up, with no cert.pem to list tunnels.

load helpers.bash

setup() {
    _vpssec_load core/state.sh core/security_levels.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/cloudflared.sh"
    CLOUDFLARED_CONFIG_DIRS=("$BATS_TEST_TMPDIR/etc-cloudflared")
    # No account has a home holding ~/.cloudflared.
    _vpssec_stub getent 0
    # Without cert.pem, `tunnel list` cannot ask the API.
    _vpssec_stub cloudflared 1
    export VPSSEC_TEST_PROCS="$BATS_TEST_TMPDIR/procs" VPSSEC_TEST_UNIT=none
    : > "$VPSSEC_TEST_PROCS"
    # pgrep as procps-ng: an ERE on the comm, on the whole command line with -f, the
    # whole name with -x; -a prints the command line after each pid; 1 when none matches.
    _vpssec_stub_script pgrep <<'SH'
mode=comm list=0 exact=0
while [[ "$1" == -* ]]; do
    case "$1" in -a) list=1 ;; -f) mode=full ;; -x) exact=1 ;; esac
    shift
done
PAT="$1" MODE="$mode" LIST="$list" EXACT="$exact" awk '
    { cmd = $0; sub(/^[^ ]+ [^ ]+ /, "", cmd)
      s = (ENVIRON["MODE"] == "full") ? cmd : $2
      if (ENVIRON["EXACT"] == 1 ? s == ENVIRON["PAT"] : s ~ ENVIRON["PAT"]) {
          print (ENVIRON["LIST"] == 1) ? $1 " " cmd : $1; n++ } }
    END { exit !n }' "$VPSSEC_TEST_PROCS"
SH
    # cloudflared.service as `service install <token>` writes it, when $VPSSEC_TEST_UNIT
    # is active or stopped; no other unit exists.
    _vpssec_stub_script systemctl <<'SH'
case "$*" in
    "is-active --quiet cloudflared")
        [[ "$VPSSEC_TEST_UNIT" == active ]] && exit 0
        exit 3 ;;
    "cat cloudflared.service")
        [[ "$VPSSEC_TEST_UNIT" == none ]] && exit 1
        printf '%s\n' '# /etc/systemd/system/cloudflared.service' '[Unit]' \
            'Description=cloudflared' 'After=network-online.target' \
            'Wants=network-online.target' '' '[Service]' 'TimeoutStartSec=0' 'Type=notify' \
            'ExecStart=/usr/bin/cloudflared --no-autoupdate tunnel run --token eyJhIjoiZXhhbXBsZSJ9' \
            'Restart=on-failure' 'RestartSec=5s' '' '[Install]' 'WantedBy=multi-user.target'
        exit 0 ;;
    "list-units "*) exit 0 ;;
esac
exit 3
SH
}

# Running processes, one "<pid> <comm> <command line>" argument each.
_procs() { printf '%s\n' "$@" > "$VPSSEC_TEST_PROCS"; }

# As the engine runs an audit: in a condition, which turns errexit off inside it.
_audit() { if "$@"; then :; fi; }

@test "the installed unit is active: the service passes" {
    VPSSEC_TEST_UNIT=active
    _procs '812 cloudflared /usr/bin/cloudflared --no-autoupdate tunnel run --token eyJhIjoiZXhhbXBsZSJ9'
    _audit cloudflared_audit
    [ "$(_vpssec_emitted cloudflared.)" = "$(printf '%s\n' \
        'cloudflared.config_remote failed info' \
        'cloudflared.service_active passed low' \
        'cloudflared.tunnel_list_unavailable failed info')" ]
}

@test "no unit, a tunnel started by hand: the tunnel is running" {
    _procs '1204 cloudflared cloudflared tunnel run --token eyJhIjoiZXhhbXBsZSJ9'
    _audit cloudflared_audit
    [ "$(_vpssec_emitted cloudflared.)" = "$(printf '%s\n' \
        'cloudflared.config_remote failed info' \
        'cloudflared.tunnel_list_unavailable failed info' \
        'cloudflared.tunnel_running passed low')" ]
}

@test "the installed unit is stopped and no tunnel runs: the service is inactive" {
    VPSSEC_TEST_UNIT=stopped
    _audit cloudflared_audit
    [ "$(_vpssec_emitted cloudflared.)" = "$(printf '%s\n' \
        'cloudflared.config_remote failed info' \
        'cloudflared.service_inactive failed low' \
        'cloudflared.tunnel_list_unavailable failed info')" ]
}
