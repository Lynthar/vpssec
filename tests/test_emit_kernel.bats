#!/usr/bin/env bats
# The checks the kernel audit emits for core dumps, the kernel.* / fs.* / dev.*
# sysctls and an idle IPv6 stack, pinned as the whole "<id> <status> <severity>"
# set each audit records: a changed verdict, or a check appearing beside it, is red.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh
    i18n_load en_US
    state_init
    # The param table reads the distro when the module is sourced.
    VPSSEC_DISTRO_ID=debian
    VPSSEC_DISTRO_FAMILY=debian
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/kernel.sh"
    # detect_container reads /.dockerenv, which has no path variable; bats may run in a container.
    detect_container() { return 1; }

    etc=$(_vpssec_fake_etc)
    KERNEL_LIMITS_CONF="$etc/security/limits.conf"
    KERNEL_LIMITS_D="$etc/security/limits.d"
    mkdir -p "$KERNEL_LIMITS_D"
    KERNEL_IPV6_CONF_DIR="$BATS_TEST_TMPDIR/ipv6-conf"
    KERNEL_SYS_CLASS_NET="$BATS_TEST_TMPDIR/sys-class-net"

    sysctl_store="$BATS_TEST_TMPDIR/sysctl"
    mkdir -p "$sysctl_store"
    _vpssec_stub_script sysctl <<SH
[[ "\$1" == -n ]] || exit 0
cat "$sysctl_store/\$2" 2>/dev/null || exit 255
SH
}

# Production runs every audit inside a condition, where a failing command does not abort.
_audit() {
    if "$@"; then :; fi
}

# Seed runtime sysctl values, each argument "<param>=<value>"; an unseeded one reads as absent.
_sysctl_is() {
    local kv
    for kv in "$@"; do
        printf '%s\n' "${kv#*=}" > "$sysctl_store/${kv%%=*}"
    done
}

# Every kernel.*, fs.* and dev.* parameter the module judges, at its strictest value.
_kernel_sysctls_hardened() {
    _sysctl_is kernel.dmesg_restrict=1 kernel.kptr_restrict=2 kernel.yama.ptrace_scope=1 \
        fs.protected_hardlinks=1 fs.protected_symlinks=1 kernel.core_uses_pid=1 \
        kernel.unprivileged_userns_clone=0 kernel.unprivileged_bpf_disabled=2 \
        kernel.sysrq=0 kernel.perf_event_paranoid=3 fs.protected_fifos=2 \
        fs.protected_regular=2 kernel.ctrl-alt-del=0 dev.tty.ldisc_autoload=0
}

@test "kernel emit: dumps to a file, setuid dumps off and a hard core limit of 0 is core_dump_ok" {
    _sysctl_is kernel.core_pattern=core fs.suid_dumpable=0
    printf '*    hard core 0\nroot hard core 0\n' > "$KERNEL_LIMITS_CONF"

    _audit _kernel_audit_core_dump

    [ "$(_vpssec_emitted kernel.)" = "kernel.core_dump_ok passed low" ]
}

@test "kernel emit: setuid programs dumping core with no hard limit is core_dump_enabled" {
    _sysctl_is kernel.core_pattern=core fs.suid_dumpable=2
    printf '*    soft core 0\n' > "$KERNEL_LIMITS_CONF"

    _audit _kernel_audit_core_dump

    [ "$(_vpssec_emitted kernel.)" = "kernel.core_dump_enabled failed low" ]
}

@test "kernel emit: every kernel, fs and dev sysctl at its strictest is kernel_params_ok" {
    _kernel_sysctls_hardened

    _audit _kernel_audit_kernel_params

    [ "$(_vpssec_emitted kernel.)" = "kernel.kernel_params_ok passed low" ]
}

@test "kernel emit: dmesg readable by all and symlink protection off is kernel_params_weak" {
    _kernel_sysctls_hardened
    _sysctl_is kernel.dmesg_restrict=0 fs.protected_symlinks=0

    _audit _kernel_audit_kernel_params

    [ "$(_vpssec_emitted kernel.)" = "kernel.kernel_params_weak failed low" ]
}

@test "kernel emit: IPv6 with no global address and RA, redirects, forwarding off is ipv6_enabled_unused" {
    # It tests /proc/sys/net/ipv6 itself, which has no path variable: IPv6 is on.
    _kernel_ipv6_enabled() { return 0; }
    # An ip that finds no global IPv6 address, no default route and no bridge or tunnel;
    # no link under networkd, no unit running, no firewall beyond ACCEPT policies.
    _vpssec_stub ip 0
    _vpssec_stub networkctl 1
    _vpssec_stub systemctl 3
    _vpssec_absent_command ufw
    _vpssec_absent_command nft
    _vpssec_absent_command iptables
    _vpssec_stub_script ip6tables <<<"printf -- '-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n'"
    mkdir -p "$KERNEL_IPV6_CONF_DIR"/{all,default,lo,eth0} "$KERNEL_SYS_CLASS_NET/eth0"
    local name
    for name in default eth0; do
        _sysctl_is "net.ipv6.conf.$name.forwarding=0" "net.ipv6.conf.$name.accept_ra=0" \
            "net.ipv6.conf.$name.accept_redirects=0"
    done
    _sysctl_is net.ipv6.conf.all.forwarding=0

    _audit _kernel_audit_ipv6

    [ "$(_vpssec_emitted kernel.)" = "kernel.ipv6_enabled_unused passed low" ]
}
