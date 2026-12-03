#!/usr/bin/env bats
# The SSH root-login, algorithm and port checks, pinned as whole sets: id, status
# and severity of every ssh.* check one sub-audit records, judged from sshd_config
# as `sshd -T` merges it (the stub in helpers.bash, shaped like OpenSSH 9.2).

load helpers.bash

setup() {
    _vpssec_load core/state.sh core/security_levels.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/ssh.sh"
    local etc
    etc=$(_vpssec_fake_etc)
    SSH_CONFIG="$etc/ssh/sshd_config"
    SSH_DROPIN_DIR="$etc/ssh/sshd_config.d"
    mkdir -p "$SSH_DROPIN_DIR"
    _vpssec_stub_sshd_merging
    # get_ssh_ports asks systemd first; no ssh.socket is active here.
    _vpssec_stub systemctl 3
}

# sshd_config holding the given lines, one per argument.
_sshd_config() { printf '%s\n' "$@" > "$SSH_CONFIG"; }

# As the engine runs an audit: in a condition, which turns errexit off inside it.
_audit() { if "$@"; then :; fi; }

@test "root may log in and PasswordAuthentication is on: root login is a high failure" {
    _sshd_config 'PermitRootLogin yes' 'PasswordAuthentication yes' \
        'KbdInteractiveAuthentication no' 'UsePAM yes'
    _audit _ssh_audit_root_login
    [ "$(_vpssec_emitted ssh.)" = "ssh.root_login_enabled failed high" ]
}

@test "root may log in but every password path is off: root login is a medium failure" {
    _sshd_config 'PermitRootLogin yes' 'PasswordAuthentication no' \
        'KbdInteractiveAuthentication no' 'UsePAM yes'
    _audit _ssh_audit_root_login
    [ "$(_vpssec_emitted ssh.)" = "ssh.root_login_enabled failed medium" ]
}

@test "PermitRootLogin no: root login passes" {
    _sshd_config 'PermitRootLogin no' 'PasswordAuthentication yes' 'UsePAM yes'
    _audit _ssh_audit_root_login
    [ "$(_vpssec_emitted ssh.)" = "ssh.root_login_disabled passed low" ]
}

@test "3DES, HMAC-MD5 and DH group1 added back: weak algorithms is a low failure" {
    _sshd_config 'Ciphers chacha20-poly1305@openssh.com,aes256-ctr,3des-cbc' \
        'MACs hmac-sha2-256-etm@openssh.com,hmac-md5' \
        'KexAlgorithms curve25519-sha256,diffie-hellman-group1-sha1'
    _audit _ssh_audit_algorithms
    [ "$(_vpssec_emitted ssh.)" = "ssh.weak_algorithms failed low" ]
}

@test "only modern ciphers, MACs and key exchanges offered: algorithms pass" {
    _sshd_config 'Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com' \
        'MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com' \
        'KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256'
    _audit _ssh_audit_algorithms
    [ "$(_vpssec_emitted ssh.)" = "ssh.algorithms_ok passed low" ]
}

@test "sshd moved off 22: the custom port passes" {
    _sshd_config 'Port 2200'
    _audit _ssh_audit_port
    [ "$(_vpssec_emitted ssh.)" = "ssh.custom_port passed low" ]
}

@test "sshd on 22: the default port is a low failure" {
    _sshd_config 'Port 22'
    _audit _ssh_audit_port
    [ "$(_vpssec_emitted ssh.)" = "ssh.default_port failed low" ]
}
