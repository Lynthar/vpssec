#!/usr/bin/env bats
# Every docker check docker_audit records, pinned as a whole, on a compose host whose
# Docker 29 daemon keeps its defaults: a proxy, an app and redis, no port published.
# Each test starts from that host and changes one container, so a moved line names its check.

load helpers.bash

setup() {
    _vpssec_load core/state.sh core/security_levels.sh core/engine.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/docker.sh"
    etc=$(_vpssec_fake_etc)
    DOCKER_DAEMON_JSON="$etc/docker/daemon.json"
    DOCKER_SOCK="$BATS_TEST_TMPDIR/run/docker.sock"
    DOCKER_SNAP_CLI="$BATS_TEST_TMPDIR/snap/bin/docker"
    # Each container's main process as /proc showed it on Debian 13: root, 1000, and
    # redis after its entrypoint dropped to 999.
    DOCKER_PROC_DIR="$(_vpssec_repo_root)/tests/fixtures/docker-proc-debian13"
    _vpssec_stub systemctl
    CTR_DIR="$BATS_TEST_TMPDIR/containers"
    mkdir -p "$CTR_DIR"
    _ctr 4f1a2b3c5d6e proxy 325596 '.Config.Image = "nginx:1.27" | .HostConfig.Memory = 268435456' 80/tcp
    _ctr 7b8c9d0e1f2a app 325675 '.Config.User = "1000:1000" | .HostConfig.Memory = 536870912' 3000/tcp
    _ctr a1b2c3d4e5f6 redis 325509 '.Config.Image = "redis:7-alpine" | .HostConfig.Memory = 134217728' 6379/tcp
    _docker_cli
}

# Running container $1 named $2, main process pid $3, as `docker inspect $1` prints it after
# the jq edit $4; `docker ps --format {{.Names}}\t{{.Ports}}` shows its ports as $5. Later calls
# edit it again.
_ctr() {
    local f="$CTR_DIR/$1.json"
    [[ -f "$f" ]] || jq -n --arg id "$1" --arg n "/$2" --argjson pid "${3:-0}" '[{
        Id: $id, Name: $n, State: {Status: "running", Running: true, Pid: $pid},
        Config: {User: "", Image: "app:latest",
                 Env: ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]},
        Mounts: [],
        HostConfig: {Privileged: false, CapAdd: null, SecurityOpt: null, PidMode: "",
                     NetworkMode: "shop_default", Memory: 0}}]' > "$f"
    jq "map($4)" "$f" > "$f.new" && mv "$f.new" "$f"
    [[ -z "${5+set}" ]] || printf '%s\t%s\n' "$2" "$5" > "$CTR_DIR/$1.ports"
}

# A Docker 29.1 CLI and daemon at their defaults (SecurityOptions as the daemon prints
# them, the default bridge's ICC on with nothing attached), answering for $CTR_DIR.
_docker_cli() {
    _vpssec_stub_script docker <<SH
dir="$CTR_DIR"
case "\$1 \${2:-}" in
    "--version ") echo "Docker version 29.1.3, build f52814d" ;;
    "info ") echo "Server Version: 29.1.3" ;;
    "info --format")
        case "\$3" in
            "{{.ServerVersion}}") echo "29.1.3" ;;
            "{{.DockerRootDir}}") echo "/var/lib/docker" ;;
            "{{.SecurityOptions}}") echo "[name=apparmor name=seccomp,profile=builtin name=cgroupns]" ;;
            "{{json .SecurityOptions}}") echo '["name=apparmor","name=seccomp,profile=builtin","name=cgroupns"]' ;;
            *) exit 1 ;;
        esac ;;
    "ps -q"|"ps -aq") for f in "\$dir"/*.json; do f="\${f##*/}"; echo "\${f%.json}"; done ;;
    "ps --format") cat "\$dir"/*.ports ;;
    "inspect "*)
        f="\$dir/\$2.json"
        [[ -f "\$f" ]] || { echo "Error: No such object: \$2" >&2; exit 1; }
        [[ "\${3:-}" == --format ]] || { cat "\$f"; exit 0; }
        case "\$4" in
            "{{.Name}}") jq -r '.[0].Name' "\$f" ;;
            "{{.State.Pid}} {{.Config.User}}") jq -r '"\(.[0].State.Pid) \(.[0].Config.User)"' "\$f" ;;
            "{{.HostConfig.NetworkMode}}") jq -r '.[0].HostConfig.NetworkMode' "\$f" ;;
            "{{.HostConfig.Memory}}") jq -r '.[0].HostConfig.Memory' "\$f" ;;
            "{{range .Config.Env}}{{println .}}{{end}}") jq -r '.[0].Config.Env[]' "\$f" ;;
            *) exit 1 ;;
        esac ;;
    "network ls") printf '%s\n' bridge host none shop_default ;;
    "network inspect")
        case "\$5" in
            *enable_icc*) echo true ;;
            "{{len .Containers}}") echo 0 ;;
            *) exit 1 ;;
        esac ;;
    *) exit 1 ;;
esac
exit 0
SH
}

# docker_audit as the engine runs it, in a condition; it must return 0.
_audit() {
    local rc=0
    docker_audit >/dev/null || rc=$?
    [ "$rc" -eq 0 ]
}

# What the defaults leave failing on every host like this one, whatever the containers do.
_DAEMON_DEFAULTS=(
    'docker.default_bridge_icc_unused failed low'
    'docker.no_new_privileges_disabled failed low'
    'docker.userns_not_enabled failed low'
)

# The expected set: the daemon's defaults plus the lines given, sorted as _vpssec_emitted is.
_expect() {
    printf '%s\n' "${_DAEMON_DEFAULTS[@]}" "$@" | LC_ALL=C sort
}

@test "docker: unprivileged, memory-capped containers on a compose network pass those checks" {
    _audit
    [ "$(_vpssec_emitted docker.)" = "$(_expect \
        'docker.memory_limits_set passed low' \
        'docker.no_env_secrets passed low' \
        'docker.no_exposed_ports passed low' \
        'docker.no_extra_caps passed low' \
        'docker.no_host_control passed low' \
        'docker.no_host_network passed low' \
        'docker.no_privileged passed low' \
        'docker.no_seccomp_unconfined passed low' \
        'docker.some_root_containers failed low')" ]
}

@test "docker: a container run with --privileged is a high failure" {
    _ctr 7b8c9d0e1f2a app 325675 '.HostConfig.Privileged = true'
    _audit
    [ "$(_vpssec_emitted docker.)" = "$(_expect \
        'docker.memory_limits_set passed low' \
        'docker.no_env_secrets passed low' \
        'docker.no_exposed_ports passed low' \
        'docker.no_extra_caps passed low' \
        'docker.no_host_control passed low' \
        'docker.no_host_network passed low' \
        'docker.no_seccomp_unconfined passed low' \
        'docker.privileged_containers failed high' \
        'docker.some_root_containers failed low')" ]
}

# The containers' checks below, the host-control pass replaced by finding $1.
_host_control_found() {
    local -a want
    mapfile -t want < <(printf '%s\n' "${_CONTAINERS_CLEAN[@]}" | grep -vx 'docker.no_host_control passed low')
    _expect "${want[@]}" "$1"
}

@test "docker: the Docker socket mounted into a container, read-only too, is a high finding" {
    # As Docker 29.8.2 recorded -v /var/run/docker.sock:/var/run/docker.sock:ro.
    _ctr 4f1a2b3c5d6e proxy 325596 '.Mounts = [{Type: "bind", Source: "/var/run/docker.sock",
        Destination: "/var/run/docker.sock", Mode: "ro", RW: false, Propagation: "rprivate"}]'
    _audit
    [ "$(_vpssec_emitted docker.)" = "$(_host_control_found 'docker.host_control_containers failed high')" ]
}

@test "docker: the host's / mounted writable into a container is a high finding" {
    # As Docker 29.8.2 recorded -v /:/host.
    _ctr 7b8c9d0e1f2a app 325675 '.Mounts = [{Type: "bind", Source: "/", Destination: "/host",
        Mode: "", RW: true, Propagation: "rslave"}]'
    _audit
    [ "$(_vpssec_emitted docker.)" = "$(_host_control_found 'docker.host_control_containers failed high')" ]
}

@test "docker: the host's / mounted read-only into a container is a medium finding" {
    # As Docker 29.8.2 recorded -v /:/host:ro.
    _ctr 7b8c9d0e1f2a app 325675 '.Mounts = [{Type: "bind", Source: "/", Destination: "/host",
        Mode: "ro", RW: false, Propagation: "rslave"}]'
    _audit
    [ "$(_vpssec_emitted docker.)" = "$(_host_control_found 'docker.host_control_containers failed medium')" ]
}

@test "docker: a container in the host's PID namespace is a medium finding" {
    _ctr a1b2c3d4e5f6 redis 325509 '.HostConfig.PidMode = "host"'
    _audit
    [ "$(_vpssec_emitted docker.)" = "$(_host_control_found 'docker.host_control_containers failed medium')" ]
}

@test "docker: a container on the host's network is a medium failure" {
    # A host-network container publishes nothing: docker ps shows it no ports.
    _ctr 4f1a2b3c5d6e proxy 325596 '.HostConfig.NetworkMode = "host"' ''
    _audit
    [ "$(_vpssec_emitted docker.)" = "$(_expect \
        'docker.host_network_used failed medium' \
        'docker.memory_limits_set passed low' \
        'docker.no_env_secrets passed low' \
        'docker.no_exposed_ports passed low' \
        'docker.no_extra_caps passed low' \
        'docker.no_host_control passed low' \
        'docker.no_privileged passed low' \
        'docker.no_seccomp_unconfined passed low' \
        'docker.some_root_containers failed low')" ]
    [[ "$(jq -r '.[] | select(.id == "docker.host_network_used") | .desc' "$STATE_CHECKS_FILE")" == \
        *"reach the services the host binds only to 127.0.0.1"* ]]
}

@test "docker: a container started without a memory limit is a low failure" {
    _ctr a1b2c3d4e5f6 redis 325509 '.HostConfig.Memory = 0'
    _audit
    [ "$(_vpssec_emitted docker.)" = "$(_expect \
        'docker.no_env_secrets passed low' \
        'docker.no_exposed_ports passed low' \
        'docker.no_extra_caps passed low' \
        'docker.no_host_control passed low' \
        'docker.no_host_network passed low' \
        'docker.no_privileged passed low' \
        'docker.no_seccomp_unconfined passed low' \
        'docker.some_root_containers failed low' \
        'docker.unlimited_memory failed low')" ]
}

# The checks every container here passes, and the root one it fails, on the defaults above.
_CONTAINERS_CLEAN=(
    'docker.memory_limits_set passed low'
    'docker.no_env_secrets passed low'
    'docker.no_exposed_ports passed low'
    'docker.no_extra_caps passed low'
    'docker.no_host_control passed low'
    'docker.no_host_network passed low'
    'docker.no_privileged passed low'
    'docker.no_seccomp_unconfined passed low'
    'docker.some_root_containers failed low'
)

@test "docker: no-new-privileges set by every running container passes without the daemon's default" {
    # compose's security_opt, in each spelling dockerd accepts.
    _ctr 4f1a2b3c5d6e proxy 325596 '.HostConfig.SecurityOpt = ["no-new-privileges:true"]'
    _ctr 7b8c9d0e1f2a app 325675 '.HostConfig.SecurityOpt = ["label=disable", "no-new-privileges=1"]'
    _ctr a1b2c3d4e5f6 redis 325509 '.HostConfig.SecurityOpt = ["no-new-privileges"]'
    _audit
    [ "$(_vpssec_emitted docker.)" = "$(printf '%s\n' "${_CONTAINERS_CLEAN[@]}" \
        'docker.daemon_secure passed low' \
        'docker.default_bridge_icc_unused failed low' \
        'docker.userns_not_enabled failed low' | LC_ALL=C sort)" ]
}

@test "docker: a running container without no-new-privileges keeps the finding, and is named" {
    # The last occurrence wins in dockerd, so redis turned it back off.
    _ctr 4f1a2b3c5d6e proxy 325596 '.HostConfig.SecurityOpt = ["no-new-privileges:true"]'
    _ctr a1b2c3d4e5f6 redis 325509 '.HostConfig.SecurityOpt = ["no-new-privileges", "no-new-privileges=false"]'
    _audit
    [ "$(_vpssec_emitted docker.)" = "$(_expect "${_CONTAINERS_CLEAN[@]}")" ]
    [ "$(jq -r '.[] | select(.id == "docker.no_new_privileges_disabled") | .desc' "$STATE_CHECKS_FILE")" = \
        "Not the daemon's default, and these running containers do not set it in their own security_opt: app, redis" ]
}
