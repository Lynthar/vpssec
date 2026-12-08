#!/usr/bin/env bats
# What docker_audit reports from what the docker CLI shows: published ports as
# the CLI prints them, the socket a symlink points at, and podman-docker, whose
# `docker` has no dockerd behind it.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh core/security_levels.sh core/engine.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/docker.sh"
    etc=$(_vpssec_fake_etc)
    DOCKER_DAEMON_JSON="$etc/docker/daemon.json"
    DOCKER_SOCK="$BATS_TEST_TMPDIR/docker.sock"
    _vpssec_stub systemctl
    _vpssec_stub getent 0 ""
    # ufw installed but not enabled unless a test turns it on: the host's own does not decide.
    _vpssec_stub ufw 0 "Status: inactive"
}

_emitted() {
    jq -r '.[] | "\(.id) \(.status)"' "$VPSSEC_STATE/checks.json" 2>/dev/null
}

_field() {
    jq -r --arg id "$1" --arg f "$2" '.[] | select(.id == $id) | .[$f] // ""' \
        "$VPSSEC_STATE/checks.json"
}

# A Docker 29 CLI whose `docker ps --format {{.Names}}\t{{.Ports}}` prints the lines $@.
_docker_with_ports() {
    printf '%s\n' "$@" > "$BATS_TEST_TMPDIR/ports"
    _vpssec_stub_script docker <<SH
case "\$*" in
    "--version") echo "Docker version 29.1.3, build f52814d" ;;
    "ps --format {{.Names}}\\t{{.Ports}}") cat "$BATS_TEST_TMPDIR/ports" ;;
    *ServerVersion*) echo "29.1.3" ;;
    *LiveRestoreEnabled*) echo true ;;
    *SecurityOptions*) echo '["name=no-new-privileges"]' ;;
    "network ls"*) printf 'bridge\nhost\nnone\n' ;;
    "network inspect bridge"*) echo false ;;
    *) echo "" ;;
esac
exit 0
SH
}

# ---- published ports ---------------------------------------------------

@test "ports: a range the CLI merged is reported, not dropped" {
    # Recorded from Docker 29.8.2 for -p 39000-39001:39000-39001 plus a
    # loopback range and one single port.
    _docker_with_ports $'web\t0.0.0.0:39000-39001->39000-39001/tcp, [::]:39000-39001->39000-39001/tcp, 127.0.0.1:39020-39021->39020-39021/tcp, 0.0.0.0:39010->80/tcp, [::]:39010->80/tcp'
    docker_audit >/dev/null
    _emitted | grep -qx 'docker.exposed_ports failed'
    [ "$(_field docker.exposed_ports desc)" = \
        "Published on non-loopback addresses, by container: web: 39000-39001, 39010." ]
}

@test "ports: only ranges published is not 'no exposed ports'" {
    _docker_with_ports $'web\t0.0.0.0:9000-9001->9000-9001/tcp, [::]:9000-9001->9000-9001/tcp'
    docker_audit >/dev/null
    _emitted | grep -qx 'docker.exposed_ports failed'
    _vpssec_refute grep -q 'docker.no_exposed_ports' <<<"$(_emitted)"
}

@test "ports: loopback-only bindings, ranges included, are not exposed" {
    _docker_with_ports $'web\t127.0.0.1:39020-39021->39020-39021/tcp, [::1]:9000-9001->9000-9001/tcp, 127.0.0.1:8080->80/tcp'
    docker_audit >/dev/null
    _emitted | grep -qx 'docker.no_exposed_ports passed'
}

# Six containers as Docker 29.8.2 listed them (traefik on 80 and 443, app with a range, netdata
# on loopback, three publishing nothing), and a database bound to one address of each family.
_PS_RECORDED=(
    $'app\t0.0.0.0:9000-9001->9000-9001/tcp, [::]:9000-9001->9000-9001/tcp, 0.0.0.0:8080->80/tcp, [::]:8080->80/tcp'
    $'sockmount\t'
    $'netdata\t127.0.0.1:19999->19999/tcp'
    $'rooter\t'
    $'backup\t'
    $'traefik\t0.0.0.0:80->80/tcp, [::]:80->80/tcp, 0.0.0.0:443->443/tcp, [::]:443->443/tcp'
    $'db\t203.0.113.5:5432->5432/tcp, [2001:db8::5]:5432->5432/tcp'
)

@test "ports: each port is named with its container, and with its address when bound to one" {
    _docker_with_ports "${_PS_RECORDED[@]}"
    docker_audit >/dev/null
    [ "$(_field docker.exposed_ports title)" = "$(i18n docker.exposed_ports count=6)" ]
    [ "$(_field docker.exposed_ports desc)" = "$(i18n docker.exposed_ports_desc \
        'list=app: 9000-9001, 8080; traefik: 80, 443; db: 203.0.113.5:5432, [2001:db8::5]:5432')" ]
}

# ufw active, as fw_backend reads it; iptables -S DOCKER-USER answers $1.
_ufw_active_docker_user() {
    _vpssec_stub ufw 0 "Status: active"
    _vpssec_stub iptables 0 "$1"
}

_EXPOSED_DESC="Published on non-loopback addresses, by container: traefik: 80, 443."

@test "ports: under an active ufw the finding says ufw's inbound rules do not reach them" {
    # DOCKER-USER as Docker 29.8.2 creates it (empty), and as earlier releases did (one RETURN).
    local chain
    for chain in '-N DOCKER-USER' $'-N DOCKER-USER\n-A DOCKER-USER -j RETURN'; do
        state_init
        _ufw_active_docker_user "$chain"
        _docker_with_ports "${_PS_RECORDED[5]}"
        docker_audit >/dev/null
        [ "$(_field docker.exposed_ports desc)" = "$_EXPOSED_DESC $(i18n docker.exposed_ports_bypass_ufw)" ]
    done
}

@test "ports: rules in DOCKER-USER are named as not checked against these ports" {
    # Recorded from Docker 29.8.2 after iptables -I DOCKER-USER ... --dport 8080 -j DROP.
    _ufw_active_docker_user $'-N DOCKER-USER\n-A DOCKER-USER ! -s 203.0.113.0/24 -i eth0 -p tcp -m tcp --dport 8080 -j DROP\n-A DOCKER-USER -j RETURN'
    _docker_with_ports "${_PS_RECORDED[5]}"
    docker_audit >/dev/null
    [ "$(_field docker.exposed_ports desc)" = \
        "$_EXPOSED_DESC $(i18n docker.exposed_ports_bypass_ufw) $(i18n docker.exposed_ports_docker_user)" ]
}

@test "ports: dockerd configured with iptables false adds no NAT, and nothing is said to bypass ufw" {
    _ufw_active_docker_user '-N DOCKER-USER'
    mkdir -p "${DOCKER_DAEMON_JSON%/*}"
    printf '{"iptables": false}\n' > "$DOCKER_DAEMON_JSON"
    _docker_with_ports "${_PS_RECORDED[5]}"
    docker_audit >/dev/null
    [ "$(_field docker.exposed_ports desc)" = "$_EXPOSED_DESC $(i18n docker.exposed_ports_no_nat)" ]
}

@test "ports: with ufw not the firewall, nothing is said about it" {
    _docker_with_ports "${_PS_RECORDED[5]}"
    docker_audit >/dev/null
    [ "$(_field docker.exposed_ports desc)" = "$_EXPOSED_DESC" ]
}

# ---- the socket --------------------------------------------------------

@test "socket: a symlinked docker.sock is judged by the socket it points at" {
    # podman-docker links /run/docker.sock to podman.sock; the link itself is 777.
    command -v python3 >/dev/null 2>&1 || skip "python3 is needed to create the test socket"
    local real="$BATS_TEST_TMPDIR/real.sock"
    python3 -c "import socket,sys; s=socket.socket(socket.AF_UNIX); s.bind(sys.argv[1])" \
        "$real" || skip "cannot create an AF_UNIX socket here"
    chmod 660 "$real"
    ln -s "$real" "$DOCKER_SOCK"
    _docker_with_ports ''

    docker_audit >/dev/null
    _emitted | grep -qx 'docker.sock_perms_ok passed'
    [ "$(_field docker.sock_perms_ok title)" = "$(i18n 'docker.sock_perms_ok' 'mode=660')" ]
}

# ---- podman-docker -----------------------------------------------------

# podman-docker's shim, answering as podman 4.3.1 did on Debian 12: `info`
# works, but Docker's template fields do not exist there (rc 125).
_podman_shim() {
    _vpssec_stub_script docker <<'SH'
echo "Emulate Docker CLI using podman. Create /etc/containers/nodocker to quiet msg." >&2
case "$*" in
    "--version") echo "podman version 4.3.1" ;;
    "info") echo "host: {}" ;;
    "info --format"*)
        echo "Error: template: info:1:2: executing \"info\": can't evaluate field in type *define.Info" >&2
        exit 125 ;;
    "network inspect bridge"*) echo "Error: unable to find network with name or ID bridge" >&2; exit 125 ;;
    *) echo "" ;;
esac
exit 0
SH
}

@test "podman-docker: daemon settings are not reported as off, and no daemon fix is offered" {
    _podman_shim
    VPSSEC_QUIET_SCAN=0
    run docker_audit
    # Not even said to be checked, and nothing asked of podman that it cannot answer.
    [[ "$output" != *"$(i18n docker.check_userns_remap)"* ]]
    [[ "$output" != *"$(i18n docker.check_default_bridge_icc)"* ]]
    _vpssec_refute grep -q 'docker.query_incomplete' <<<"$(_emitted)"

    _emitted | grep -qx 'docker.podman_daemon_not_checked failed'
    [ "${CHECK_SCORE_CATEGORY[docker.podman_daemon_not_checked]}" = "info" ]
    local id
    for id in docker.no_new_privileges_disabled \
              docker.daemon_secure docker.userns_not_enabled docker.userns_enabled \
              docker.default_bridge_icc_enabled docker.default_bridge_icc_disabled; do
        _vpssec_refute grep -q "$id" <<<"$(_emitted)"
    done
    _vpssec_refute grep -q 'docker.enable_' "$VPSSEC_STATE/checks.json"
}

@test "podman-docker: container checks still run" {
    _podman_shim
    docker_audit >/dev/null
    _emitted | grep -qx 'docker.no_exposed_ports passed'
    _emitted | grep -qx 'docker.no_privileged passed'
}

@test "a real Docker CLI still gets the daemon checks" {
    _docker_with_ports ''
    docker_audit >/dev/null
    _emitted | grep -qx 'docker.daemon_secure passed'
    _emitted | grep -qx 'docker.default_bridge_icc_disabled passed'
    _vpssec_refute grep -q 'docker.podman_daemon_not_checked' <<<"$(_emitted)"
}

# ---- what the containers run with ---------------------------------------

# Container $1 named $2, as `docker inspect $1` prints it, edited by the jq
# expression $3. Read by _docker_with_containers.
_ctr() {
    mkdir -p "$BATS_TEST_TMPDIR/ctr"
    jq -n --arg n "/$2" "[{Name: \$n, Config: {User: \"\"}, State: {Pid: 0},
        HostConfig: {Privileged: false, CapAdd: null, SecurityOpt: null,
                     NetworkMode: \"bridge\", Memory: 268435456}} | $3]" \
        > "$BATS_TEST_TMPDIR/ctr/$1.json"
}

# A Docker 29 CLI running the containers _ctr wrote; inspect's --format
# queries are answered from the same JSON.
_docker_with_containers() {
    _vpssec_stub_script docker <<SH
dir="$BATS_TEST_TMPDIR/ctr"
case "\$1 \${2:-}" in
    "--version ") echo "Docker version 29.1.3, build f52814d" ;;
    "ps -q"|"ps -aq") ls "\$dir" | sed 's/\.json\$//' ;;
    "inspect "*)
        f="\$dir/\$2.json"
        [[ "\${3:-}" == --format ]] || { cat "\$f"; exit 0; }
        case "\$4" in
            "{{.Name}}") jq -r '.[0].Name' "\$f" ;;
            "{{.Config.User}}") jq -r '.[0].Config.User' "\$f" ;;
            "{{.State.Pid}} {{.Config.User}}") jq -r '"\(.[0].State.Pid) \(.[0].Config.User)"' "\$f" ;;
            "{{.HostConfig.NetworkMode}}") jq -r '.[0].HostConfig.NetworkMode' "\$f" ;;
            "{{.HostConfig.Memory}}") jq -r '.[0].HostConfig.Memory' "\$f" ;;
            "{{range .Config.Env}}{{println .}}{{end}}") jq -r '.[0].Config.Env // [] | .[]' "\$f" ;;
        esac ;;
    "info --format")
        case "\$3" in
            *ServerVersion*) echo "29.1.3" ;;
            *LiveRestoreEnabled*) echo true ;;
            *SecurityOptions*) echo '["name=no-new-privileges"]' ;;
        esac ;;
    "network ls") printf 'bridge\nhost\nnone\n' ;;
    "network inspect") echo false ;;
esac
exit 0
SH
}

@test "seccomp: the colon spelling seccomp:unconfined is unconfined too" {
    # dockerd still accepts the colon and stores it as typed.
    _ctr c1 web '.HostConfig.SecurityOpt = ["seccomp:unconfined"]'
    _ctr c2 db '.HostConfig.SecurityOpt = ["seccomp=unconfined"]'
    _ctr c3 app '.HostConfig.SecurityOpt = ["apparmor:unconfined", "seccomp=/etc/p.json"]'
    _docker_with_containers

    docker_audit >/dev/null
    _emitted | grep -qx 'docker.seccomp_unconfined failed'
    [ "$(_field docker.seccomp_unconfined title)" = "$(i18n docker.seccomp_unconfined count=2)" ]
    [[ "$(_field docker.seccomp_unconfined desc)" != *app* ]]
}

@test "host control: each container is named with what it holds of the host" {
    # Mounts as Docker 29.8.2 recorded them for -v /var/run/docker.sock:/var/run/docker.sock:ro,
    # -v /:/host:ro, a named volume, --mount type=bind,source=/run/docker.sock and -v /:/host.
    _ctr c1 traefik '.Mounts = [{Type: "bind", Source: "/var/run/docker.sock",
        Destination: "/var/run/docker.sock", Mode: "ro", RW: false, Propagation: "rprivate"}]'
    _ctr c2 backup '.Mounts = [{Type: "bind", Source: "/", Destination: "/host", Mode: "ro",
        RW: false, Propagation: "rslave"}]'
    _ctr c3 netdata '.HostConfig.PidMode = "host"'
    _ctr c4 app '.Mounts = [{Type: "volume", Name: "appdata",
        Source: "/var/lib/docker/volumes/appdata/_data", Destination: "/data", Driver: "local",
        Mode: "z", RW: true, Propagation: ""}]'
    _ctr c5 sockmount '.Mounts = [{Type: "bind", Source: "/run/docker.sock",
        Destination: "/run/docker.sock", Mode: "", RW: true, Propagation: "rprivate"}]
        | .HostConfig.PidMode = "host"'
    _ctr c6 rooter '.Mounts = [{Type: "bind", Source: "/", Destination: "/host", Mode: "",
        RW: true, Propagation: "rslave"}]'
    _docker_with_containers

    docker_audit >/dev/null
    [ "$(_field docker.host_control_containers severity)" = high ]
    [ "$(_field docker.host_control_containers title)" = "$(i18n docker.host_control_containers count=5)" ]
    [ "$(_field docker.host_control_containers desc)" = "$(i18n docker.host_control_containers_desc \
        'list=traefik: /var/run/docker.sock; backup: /:ro; netdata: pid=host; sockmount: /run/docker.sock, pid=host; rooter: /:rw')" ]
}

@test "host control: one container holding the host takes the finding to high" {
    _ctr c1 netdata '.HostConfig.PidMode = "host"'
    _ctr c2 portainer '.Mounts = [{Type: "bind", Source: "/var/run/docker.sock",
        Destination: "/var/run/docker.sock", Mode: "", RW: true, Propagation: "rprivate"}]'
    _docker_with_containers

    docker_audit >/dev/null
    [ "$(_field docker.host_control_containers severity)" = high ]
}

@test "host control: a mount of all of /run or /var/run carries the socket with it" {
    _ctr c1 agent '.Mounts = [{Type: "bind", Source: "/var/run", Destination: "/var/run",
        Mode: "ro", RW: false, Propagation: "rprivate"}]'
    _ctr c2 exporter '.Mounts = [{Type: "bind", Source: "/run", Destination: "/host/run",
        Mode: "", RW: true, Propagation: "rprivate"}]'
    _docker_with_containers

    docker_audit >/dev/null
    [ "$(_field docker.host_control_containers severity)" = high ]
    [ "$(_field docker.host_control_containers desc)" = "$(i18n docker.host_control_containers_desc \
        'list=agent: /var/run; exporter: /run')" ]
}

@test "root containers: a user:group whose user is 0 or root runs as root" {
    _ctr c1 web '.Config.User = "0:0"'
    _ctr c2 db '.Config.User = "root:root"'
    _ctr c3 app '.Config.User = "1000:0"'
    _docker_with_containers

    docker_audit >/dev/null
    _emitted | grep -qx 'docker.some_root_containers failed'
    [ "$(_field docker.some_root_containers title)" = "$(i18n docker.some_root_containers count=2 total=3)" ]
}

# Recorded on Debian 13's docker.io 26.1.5: /proc/<pid>/status and uid_map of each
# container's main process, laid out as /proc is.
_recorded_proc() {
    DOCKER_PROC_DIR="$(_vpssec_repo_root)/tests/fixtures/docker-proc-debian13"
}

@test "root containers: one whose entrypoint dropped root is judged by its process" {
    # redis:7-alpine sets no USER: its entrypoint starts as root and su-execs to
    # redis (999). alpine runs sleep as root; --user 1000:1000 runs it as 1000.
    _recorded_proc
    _ctr c1 xredis '.State.Pid = 325509'
    _ctr c2 xroot '.State.Pid = 325596'
    _ctr c3 xuser '.State.Pid = 325675 | .Config.User = "1000:1000"'
    _docker_with_containers

    docker_audit >/dev/null
    [ "$(_field docker.some_root_containers title)" = "$(i18n docker.some_root_containers count=1 total=3)" ]
}

@test "root containers: under userns-remap the uid inside the container decides" {
    # The host sees 165536 for the container's root and 166535 for redis's 999.
    _recorded_proc
    _ctr c1 xredis2 '.State.Pid = 326546'
    _ctr c2 xroot2 '.State.Pid = 326359'
    _docker_with_containers

    docker_audit >/dev/null
    [ "$(_field docker.some_root_containers title)" = "$(i18n docker.some_root_containers count=1 total=2)" ]
}

@test "capabilities: the finding names each container and what it was granted" {
    _ctr c1 web '.HostConfig.CapAdd = ["NET_ADMIN", "SYS_TIME"]'
    _ctr c2 db '.HostConfig.CapAdd = null'
    _ctr c3 proxy '.HostConfig.CapAdd = ["NET_BIND_SERVICE"]'
    _docker_with_containers

    docker_audit >/dev/null
    _emitted | grep -qx 'docker.containers_with_caps failed'
    [ "$(_field docker.containers_with_caps title)" = "$(i18n docker.added_capabilities count=2)" ]
    [ "$(_field docker.containers_with_caps desc)" = \
      "$(i18n docker.added_capabilities_desc 'list=web: NET_ADMIN,SYS_TIME; proxy: NET_BIND_SERVICE')" ]
    [ "$(_field docker.containers_with_caps suggestion)" = "$(i18n docker.added_capabilities_suggestion)" ]
}

@test "env secrets: the sample names each container, joined by '; '" {
    local gh; gh="ghp_$(printf 'a%.0s' {1..36})"
    _ctr c1 web ".Config.Env = [\"GITHUB_TOKEN=$gh\"]"
    _ctr c2 db '.Config.Env = ["AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP"]'
    _ctr c3 app '.Config.Env = ["PATH=/usr/bin"]'
    _docker_with_containers

    docker_audit >/dev/null
    _emitted | grep -qx 'docker.secrets_in_env failed'
    [ "$(_field docker.secrets_in_env desc)" = \
      "$(i18n docker.secrets_in_env_desc 'sample=web: github_token(x1); db: aws_access_key(x1)')" ]
}

@test "env secrets: the sample stops at five containers; the title counts all" {
    local i
    for i in 1 2 3 4 5 6; do
        _ctr "c$i" "app$i" '.Config.Env = ["AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP"]'
    done
    _docker_with_containers

    docker_audit >/dev/null
    [ "$(_field docker.secrets_in_env title)" = "$(i18n docker.secrets_in_env count=6)" ]
    [[ "$(_field docker.secrets_in_env desc)" == *"app5: aws_access_key(x1)."* ]]
}

@test "a daemon that does not answer docker info in time is unreachable, not a hung audit" {
    _vpssec_stub_script docker <<'SH'
[[ "$1" == info ]] && exec sleep 5
exit 0
SH
    DOCKER_PROBE_TIMEOUT=1
    local t0=$SECONDS

    docker_audit >/dev/null
    [ $((SECONDS - t0)) -lt 4 ]
    _emitted | grep -qx 'docker.daemon_unreachable failed'
}

@test "a daemon that hangs after the probe costs one timeout, not one per container" {
    # Every docker call was unbounded past `docker info`: a dockerd that froze
    # mid-audit hung vpssec, and bounding each call alone waits once per call.
    _vpssec_stub_script docker <<'SH'
case "$*" in
    "info") exit 0 ;;
    "ps -q"|"ps -aq") printf 'c1\nc2\nc3\n' ;;
    inspect*|"network inspect"*) exec sleep 5 ;;
esac
exit 0
SH
    DOCKER_PROBE_TIMEOUT=1
    local t0=$SECONDS

    docker_audit >/dev/null
    [ $((SECONDS - t0)) -lt 4 ]
    [[ " ${VPSSEC_MODULES_FAILED[*]} " == *" docker "* ]]
    [ "$(_field docker.query_incomplete status)" = "failed" ]
    [ "$(_field docker.query_incomplete severity)" = "info" ]
}

@test "a check whose docker calls timed out is not reported passed" {
    _vpssec_stub_script docker <<'SH'
case "$*" in
    "info"|"--version") exit 0 ;;
esac
exec sleep 5
SH
    DOCKER_PROBE_TIMEOUT=1

    docker_audit >/dev/null
    local ok
    for ok in no_exposed_ports no_privileged no_host_control no_root_containers no_extra_caps \
              no_seccomp_unconfined no_host_network no_env_secrets memory_limits_set; do
        _vpssec_refute grep -q "^docker.$ok " <<<"$(_emitted)"
    done
}

@test "userns is not called off once docker has stalled" {
    # docker info is its only source: a stall left grep nothing to match, read as "not enabled".
    _vpssec_stub_script docker <<'SH'
case "$*" in
    "info"|"--version") exit 0 ;;
esac
exec sleep 5
SH
    DOCKER_PROBE_TIMEOUT=1

    docker_audit >/dev/null
    _vpssec_refute grep -q '^docker.userns_' <<<"$(_emitted)"
}

# Every check vpssec scores from the daemon's answers: none may pass, nor fail, on
# an answer docker never gave. The socket's mode comes from stat and stays.
_DOCKER_ANSWERED_IDS='^docker\.(no_|memory_limits_set|daemon_secure|userns_|default_bridge_icc_|no_new_privileges_|[a-z_]*root_containers)'

@test "a docker call that fails at once after docker info answered withholds every verdict" {
    # dockerd restarting mid-audit: docker ps is refused, no timeout involved.
    _vpssec_stub_script docker <<'SH'
case "$*" in
    "info"|"--version") exit 0 ;;
    ps*) echo "Cannot connect to the Docker daemon at unix:///var/run/docker.sock" >&2; exit 1 ;;
esac
exit 0
SH
    docker_audit >/dev/null
    _vpssec_refute grep -qE "$_DOCKER_ANSWERED_IDS" <<<"$(_emitted)"
    [ "$(_field docker.query_incomplete status)" = "failed" ]
    [[ " ${VPSSEC_MODULES_FAILED[*]} " == *" docker "* ]]
    grep -q 'docker ps failed (exit 1)' "$VPSSEC_LOGS/vpssec.log"
}

@test "a container docker cannot inspect is not counted as running as root" {
    # It went away between docker ps and docker inspect: its user is no answer.
    _vpssec_stub_script docker <<'SH'
case "$*" in
    "info"|"--version") exit 0 ;;
    "ps -q") printf 'c1\nc2\n' ;;
    "inspect c2 --format {{.State.Pid}} {{.Config.User}}") echo "Error: No such object: c2" >&2; exit 1 ;;
    "inspect c1 --format {{.State.Pid}} {{.Config.User}}") echo "0 1000" ;;
    "inspect c"[12]) echo '[{"HostConfig": {"Privileged": false}}]' ;;
esac
exit 0
SH
    docker_audit >/dev/null
    _vpssec_refute grep -q 'root_containers' <<<"$(_emitted)"
    [ "$(_field docker.query_incomplete status)" = "failed" ]
}

@test "a docker audit that never timed out is complete" {
    _docker_with_ports ''
    docker_audit >/dev/null
    [ "${#VPSSEC_MODULES_FAILED[@]}" -eq 0 ]
    _vpssec_refute grep -q 'docker.query_incomplete' <<<"$(_emitted)"
    _emitted | grep -qx 'docker.no_privileged passed'
}

@test "a failure recorded by an earlier run does not skip this run's docker calls" {
    _docker_with_ports ''
    : > "$DOCKER_QUERY_FAILED_MARK"
    docker_audit >/dev/null
    _emitted | grep -qx 'docker.no_privileged passed'
    _vpssec_refute grep -q 'docker.daemon_unreachable' <<<"$(_emitted)"
}

@test "a host without timeout(1) still asks the daemon, unbounded" {
    _vpssec_stub docker
    _vpssec_absent_command timeout
    timeout() { return 127; }

    run _docker_installed
    [ "$status" -eq 0 ]
}

# ---- ICC on the default bridge ----------------------------------------------

# Docker 29.9's answers about docker0: enable_icc $1 and $2 running containers
# on it ("fail" for a query that fails).
_docker_bridge() {
    _vpssec_stub_script docker <<SH
case "\$*" in
    "network ls"*) printf 'bridge\\nhost\\nnone\\n' ;;
    *enable_icc*) [[ "$1" == fail ]] && exit 1; echo "$1" ;;
    *"len .Containers"*) [[ "$2" == fail ]] && exit 1; echo "$2" ;;
esac
exit 0
SH
}

@test "icc: on, with no container on docker0, is info and unscored" {
    # Every compose deployment: its containers sit on networks compose made.
    _docker_bridge true 0
    _docker_audit_default_bridge_icc >/dev/null
    [ "$(_emitted)" = "docker.default_bridge_icc_unused failed" ]
    [ "${CHECK_SCORE_CATEGORY[docker.default_bridge_icc_unused]}" = "info" ]
}

@test "icc: on, with containers on docker0, is scored" {
    _docker_bridge true 2
    _docker_audit_default_bridge_icc >/dev/null
    [ "$(_emitted)" = "docker.default_bridge_icc_enabled failed" ]
}

@test "icc: a setting or a count docker fails to give is no verdict, and the failure is recorded" {
    local answers
    for answers in "true fail" "fail 2"; do
        state_init
        rm -f "$DOCKER_QUERY_FAILED_MARK"
        # shellcheck disable=SC2086
        _docker_bridge $answers
        _docker_audit_default_bridge_icc >/dev/null
        [ -z "$(_emitted)" ] || { echo "$answers: $(_emitted)"; return 1; }
        _docker_query_failed
    done
}

@test "icc: with no default bridge (--bridge=none) there is nothing to judge, and nothing failed" {
    _vpssec_stub_script docker <<'SH'
[[ "$*" == "network ls"* ]] && printf 'host\nnone\n'
[[ "$*" == "network inspect bridge"* ]] && { echo "Error response from daemon: network bridge not found" >&2; exit 1; }
exit 0
SH
    _docker_audit_default_bridge_icc >/dev/null
    [ -z "$(_emitted)" ]
    _vpssec_refute _docker_query_failed
}

@test "icc: off is one passed check" {
    _docker_bridge false 0
    _docker_audit_default_bridge_icc >/dev/null
    [ "$(_emitted)" = "docker.default_bridge_icc_disabled passed" ]
}

# ---- which daemon.json the daemon reads ---------------------------------------

# A Docker 29.8 daemon with every daemon setting at its default, keeping its data under
# $1. SecurityOptions as the docker snap 29.8.0 (revision 3618) answered on Debian 13.
_docker_daemon_defaults() {
    _vpssec_stub_script docker <<SH
case "\$*" in
    "--version") echo "Docker version 29.8.0" ;;
    *DockerRootDir*) echo "$1" ;;
    *ServerVersion*) echo "29.8.0" ;;
    *LiveRestoreEnabled*) echo false ;;
    *SecurityOptions*) echo '["name=apparmor,profile=default","name=seccomp,profile=builtin","name=cgroupns"]' ;;
    "network ls"*) printf 'bridge\nhost\nnone\n' ;;
    *enable_icc*) echo true ;;
    *"len .Containers"*) echo 0 ;;
    *) echo "" ;;
esac
exit 0
SH
}

_daemon_findings="docker.no_new_privileges_disabled
    docker.userns_not_enabled docker.default_bridge_icc_unused"

@test "no-new-privileges: with no container running, the daemon's default alone decides" {
    _docker_daemon_defaults /var/lib/docker
    docker_audit >/dev/null
    _emitted | grep -qx 'docker.no_new_privileges_disabled failed'
    [ "$(_field docker.no_new_privileges_disabled desc)" = "Containers can gain new privileges by default" ]
}

@test "live-restore off is not a finding: on a Swarm node dockerd will not start with it" {
    _docker_daemon_defaults /var/lib/docker
    docker_audit >/dev/null
    _vpssec_refute grep -q 'live_restore' "$VPSSEC_STATE/checks.json"
}

@test "snap: no daemon.json fix is offered, and each suggestion names the snap's file" {
    # The snap's dockerd reads its own daemon.json and runs as snap.docker.dockerd: a fix
    # writing /etc/docker/daemon.json and restarting docker.service changes nothing.
    _docker_daemon_defaults /var/snap/docker/common/var-lib-docker
    docker_audit >/dev/null
    local id
    for id in $_daemon_findings; do
        _emitted | grep -qx "$id failed"
        [[ "$(_field "$id" suggestion)" == *" /var/snap/docker/current/config/daemon.json"* ]]
    done
    [ -z "$(_field docker.no_new_privileges_disabled fix_id)" ]
    [[ "$(_field docker.no_new_privileges_disabled suggestion)" == *": snap restart docker. "* ]]
    _vpssec_refute grep -q "$DOCKER_DAEMON_JSON" "$VPSSEC_STATE/checks.json"
}

@test "a dockerd outside the snap keeps the daemon.json fixes and names that file" {
    _docker_daemon_defaults /var/lib/docker
    docker_audit >/dev/null
    local id
    for id in $_daemon_findings; do
        [[ "$(_field "$id" suggestion)" == *" $DOCKER_DAEMON_JSON"* ]]
    done
    [ "$(_field docker.no_new_privileges_disabled fix_id)" = docker.enable_no_new_privileges ]
    [[ "$(_field docker.no_new_privileges_disabled suggestion)" == *": systemctl restart docker. "* ]]
}
