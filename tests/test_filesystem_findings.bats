#!/usr/bin/env bats
# What the filesystem audit reports for paths a real host ships or an attacker
# can create: symlinked drop-ins, whitelisted names one directory off, extra
# capability clauses, and names holding a newline or a backslash.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh core/security_levels.sh
    i18n_load en_US
    state_init
    export TMPDIR="$BATS_TEST_TMPDIR"
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/filesystem.sh"
    etc=$(_vpssec_fake_etc)
    FS_SUDOERS_D="$etc/sudoers.d"
    FS_SSHD_CONFIG_D="$etc/ssh/sshd_config.d"
    mkdir -p "$FS_SUDOERS_D" "$FS_SSHD_CONFIG_D" "$etc/lib"
    FS_SENSITIVE_FILES=()
}

_check() {
    jq -r --arg id "$1" '.[] | select(.id == $id) | "\(.status) \(.title)"' "$VPSSEC_STATE/checks.json"
}

_desc() {
    jq -r --arg id "$1" '.[] | select(.id == $id) | .desc' "$VPSSEC_STATE/checks.json"
}

# find answers each walk with these NUL-separated paths.
_walk() {
    local kind="$1"; shift
    printf '%s\0' "$@" > "$BATS_TEST_TMPDIR/walk-$kind"
    _vpssec_stub_script find <<'SH'
d="$TMPDIR"
case "$*" in
    *"-perm -4000"*) f=suid ;;
    *"-perm -2000"*) f=sgid ;;
    *"-type d"*)     f=dirs ;;
    *"-perm -0002"*) f=ww ;;
    *"-nouser"*)     f=noowner ;;
    *) f=none ;;
esac
cat "$d/walk-$f" 2>/dev/null
exit 0
SH
}

# ---- symlinked drop-ins (Arch's systemd ships 20-systemd-userdb.conf as one) ----

@test "a symlinked sshd_config.d drop-in is judged by its 644 target, not the link's 777" {
    printf 'x\n' > "$etc/lib/20-systemd-userdb.conf"; chmod 644 "$etc/lib/20-systemd-userdb.conf"
    ln -s ../../lib/20-systemd-userdb.conf "$FS_SSHD_CONFIG_D/20-systemd-userdb.conf"
    printf 'x\n' > "$etc/lib/90-ops"; chmod 440 "$etc/lib/90-ops"
    ln -s ../lib/90-ops "$FS_SUDOERS_D/90-ops"
    _fs_audit_sensitive_perms
    [ "$(_check filesystem.sensitive_perms_ok)" != "" ]
}

@test "a symlink to a loose target is reported, and the fix converges on the target" {
    printf 'x\n' > "$etc/lib/90-ops"; chmod 666 "$etc/lib/90-ops"
    ln -s ../lib/90-ops "$FS_SUDOERS_D/90-ops"
    _fs_audit_sensitive_perms
    [[ "$(_desc filesystem.sensitive_perms_wrong)" == *"90-ops: mode 666 (expected 440)"* ]]
    _vpssec_begin_backup_session
    _fs_fix_sensitive_perms
    _fs_sensitive_perms_ok
    [ "$(stat -c %a "$etc/lib/90-ops")" = "440" ]
}

@test "the fix never loosens a symlinked drop-in whose target is stricter" {
    printf 'x\n' > "$etc/lib/90-ops"; chmod 400 "$etc/lib/90-ops"
    ln -s ../lib/90-ops "$FS_SUDOERS_D/90-ops"
    _vpssec_begin_backup_session
    _fs_fix_sensitive_perms
    [ "$(stat -c %a "$etc/lib/90-ops")" = "400" ]
}

# ---- whitelist globs stay inside one directory -------------------------------------

@test "a whitelisted SUID name one directory off is reported" {
    _walk suid /usr/sbin/unix_chkpwd /usr/local/bin/unix_chkpwd
    _fs_audit_suid
    [ "$(_check filesystem.suspicious_suid)" = "failed 1 suspicious SUID files found" ]
    [ "$(_desc filesystem.suspicious_suid)" = "Files: /usr/local/bin/unix_chkpwd " ]
}

@test "a whitelisted SGID name at another depth is reported" {
    _walk sgid /usr/lib/x86_64-linux-gnu/utempter/utempter /usr/lib/x/y/utempter/utempter
    _fs_audit_sgid
    [[ "$(_desc filesystem.suspicious_sgid)" == *" /usr/lib/x/y/utempter/utempter " ]]
    [[ "$(_desc filesystem.suspicious_sgid)" != *x86_64* ]]
}

# ---- capabilities: every clause getcap prints counts --------------------------------

_getcap() {
    printf '%s\n' "$@" > "$BATS_TEST_TMPDIR/getcap.out"
    _vpssec_stub_script getcap <<'SH'
cat "$TMPDIR/getcap.out"
SH
}

# file_package_verified's own tests need a real package manager; this answers
# "unmodified copy of package $2" for every path ending in $1, one pair per call.
_owned() {
    _OWNERS+=("$1=$2")
    file_package_verified() {
        local o
        for o in "${_OWNERS[@]}"; do
            [[ "$1" == *"${o%%=*}" ]] && { echo "${o#*=}"; return 0; }
        done
        return 1
    }
}
_OWNERS=()

@test "an extra clause on a whitelisted binary is not hidden by the first" {
    # libcap 2.66 prints a second flag set as its own clause.
    _owned /ping iputils-ping
    _getcap '/usr/bin/ping cap_net_raw=eip cap_sys_admin+ep'
    _fs_audit_caps
    [[ "$(_desc filesystem.dangerous_caps)" == *"/usr/bin/ping:cap_net_raw=eip cap_sys_admin+ep"* ]]
}

@test "every capability (=ep) on a whitelisted binary is reported" {
    _owned /ping iputils-ping
    _getcap '/usr/bin/ping =ep'
    _fs_audit_caps
    [ "$(_check filesystem.caps_ok)" = "" ]
}

@test "the whitelisted capability alone passes, in either getcap format" {
    _owned /ping iputils-ping
    _owned /arping iputils-arping
    _getcap '/usr/bin/ping cap_net_raw=ep' '/usr/sbin/arping = cap_net_raw+ep'
    _fs_audit_caps
    [ "$(_check filesystem.caps_ok)" != "" ]
}

@test "a whitelisted capability name one directory off is reported" {
    _owned /arping iputils-arping
    _getcap '/usr/local/sbin/arping cap_net_raw=ep'
    _fs_audit_caps
    [[ "$(_desc filesystem.non_standard_caps)" == *"/usr/local/sbin/arping"* ]]
}

# ---- every entry is held to its package -------------------------------------------

@test "every capability entry names its packages, base list and each family's" {
    # Path and capabilities alone let a binary swapped in at a whitelisted path
    # keep its capabilities unreported.
    local family entry bad=""
    for family in debian rhel arch suse; do
        VPSSEC_DISTRO_FAMILY=$family
        while IFS= read -r entry; do
            [[ "$entry" =~ ^[^:]+:[^:]+:[^:]+$ ]] || bad+="[$family] $entry "
        done < <(printf '%s\n' "${FS_CAPS_WHITELIST[@]}"; distro_caps_whitelist)
    done
    [ -z "$bad" ] || { echo "no package: $bad"; false; }
}

@test "a whitelisted binary that is not its package's unmodified copy is reported" {
    file_package_verified() { return 1; }
    _getcap '/usr/bin/ping cap_net_raw=ep'
    _fs_audit_caps
    [[ "$(_desc filesystem.non_standard_caps)" == *"/usr/bin/ping"* ]]
}

@test "a whitelisted binary owned by a package the entry does not name is reported" {
    _owned /ping busybox
    _getcap '/usr/bin/ping cap_net_raw=ep'
    _fs_audit_caps
    [[ "$(_desc filesystem.non_standard_caps)" == *"/usr/bin/ping"* ]]
}

@test "each family's spelling of the package passes the same entry" {
    VPSSEC_DISTRO_FAMILY=rhel
    _owned /ping iputils
    _getcap '/usr/bin/ping cap_net_raw=ep'
    _fs_audit_caps
    [ "$(_check filesystem.caps_ok)" != "" ]
}

# ---- snap-confine: snapd's file capabilities, on snapd's own copy only ------------

# What snapd 2.76's snap-confine carries on Ubuntu 22.04 / 24.04.
_SNAP_CONFINE='/usr/lib/snapd/snap-confine cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_setgid,cap_setuid,cap_sys_chroot,cap_sys_ptrace,cap_sys_admin,cap_sys_resource=p'

# file_package_verified's own tests need a dpkg host; this answers for one.
_snapd_owns_it() { file_package_verified() { [[ "$1" == /usr/lib/snapd/snap-confine ]] && echo snapd; }; }

@test "snap-confine: snapd's capability set passes on snapd's unmodified copy" {
    _snapd_owns_it
    _getcap "$_SNAP_CONFINE"
    _fs_audit_caps
    [ "$(_check filesystem.caps_ok)" != "" ]
}

@test "snap-confine: the smaller set of an older snapd passes too" {
    _snapd_owns_it
    _getcap '/usr/lib/snapd/snap-confine cap_chown,cap_dac_override,cap_dac_read_search,cap_fowner,cap_sys_chroot,cap_sys_ptrace,cap_sys_admin=p'
    _fs_audit_caps
    [ "$(_check filesystem.caps_ok)" != "" ]
}

@test "snap-confine: one capability beyond snapd's set is reported" {
    _snapd_owns_it
    _getcap "${_SNAP_CONFINE%=p},cap_sys_module=p"
    _fs_audit_caps
    [[ "$(_desc filesystem.dangerous_caps)" == *"/usr/lib/snapd/snap-confine:"* ]]
}

@test "snap-confine: a copy that is not snapd's unmodified one is reported" {
    file_package_verified() { return 1; }
    _getcap "$_SNAP_CONFINE"
    _fs_audit_caps
    [[ "$(_desc filesystem.dangerous_caps)" == *"/usr/lib/snapd/snap-confine:"* ]]
}

@test "snap-confine: a copy whose package cannot be told is reported" {
    file_package_verified() { return 2; }
    _getcap "$_SNAP_CONFINE"
    _fs_audit_caps
    [[ "$(_desc filesystem.dangerous_caps)" == *"/usr/lib/snapd/snap-confine:"* ]]
}

@test "snap-confine: a copy another package vouches for is reported" {
    file_package_verified() { echo snapd-lookalike; }
    _getcap "$_SNAP_CONFINE"
    _fs_audit_caps
    [[ "$(_desc filesystem.dangerous_caps)" == *"/usr/lib/snapd/snap-confine:"* ]]
}

# ---- RHEL whitelists hold what Rocky 8 / 9 ship ------------------------------------

@test "rhel: mtr-packet's capability at its RHEL path is not reported" {
    VPSSEC_DISTRO_FAMILY=rhel
    _owned /mtr-packet mtr
    _getcap '/usr/sbin/mtr-packet cap_net_raw=ep'
    _fs_audit_caps
    [ "$(_check filesystem.caps_ok)" != "" ]
}

@test "rhel: what Rocky 9's packages carry passes, sssd children under any sssd subpackage" {
    # getcap readings from Rocky 9 with these packages installed.
    VPSSEC_DISTRO_FAMILY=rhel
    _owned /suexec httpd-core
    _owned /krb5_child sssd-krb5-common
    _owned /gst-ptp-helper gstreamer1
    _owned /newuidmap shadow-utils
    _getcap '/usr/sbin/suexec cap_setgid,cap_setuid=ep' \
        '/usr/libexec/sssd/krb5_child cap_dac_read_search=p' \
        '/usr/libexec/gstreamer-1.0/gst-ptp-helper cap_net_bind_service,cap_net_admin,cap_sys_nice=ep' \
        '/usr/bin/newuidmap cap_setuid=ep'
    _fs_audit_caps
    [ "$(_check filesystem.caps_ok)" != "" ]
}

@test "rhel: an sssd child no sssd package vouches for is reported" {
    VPSSEC_DISTRO_FAMILY=rhel
    _owned /krb5_child notsssd-common
    _getcap '/usr/libexec/sssd/krb5_child cap_dac_read_search=p'
    _fs_audit_caps
    [[ "$(_desc filesystem.dangerous_caps)" == *"/usr/libexec/sssd/krb5_child"* ]]
}

@test "arch: what Arch's mtr and gstreamer carry passes" {
    # getcap readings from archlinux:latest with these packages installed.
    VPSSEC_DISTRO_FAMILY=arch
    _owned /mtr-packet mtr
    _owned /gst-ptp-helper gstreamer
    _getcap '/usr/bin/mtr-packet cap_net_bind_service,cap_net_raw=ep' \
        '/usr/lib/gstreamer-1.0/gst-ptp-helper cap_net_bind_service,cap_net_admin=ep'
    _fs_audit_caps
    [ "$(_check filesystem.caps_ok)" != "" ]
}

# No package owns what a test plants, on a host whose rpm answers.
_rhel_unowned() { VPSSEC_DISTRO_FAMILY=rhel; VPSSEC_PKG_MGR=dnf; _vpssec_stub rpm 1; }

@test "rhel: a SUID binary at a polkit path RHEL does not ship is reported" {
    # A whitelisted path nothing ships is a free place to hide a SUID binary;
    # RHEL's polkit helper lives under /usr/lib, which the base list holds.
    _rhel_unowned
    _walk suid /usr/libexec/polkit-1/polkit-agent-helper-1
    _fs_audit_suid
    [[ "$(_desc filesystem.suspicious_suid)" == *"/usr/libexec/polkit-1/polkit-agent-helper-1"* ]]
}

@test "rhel: an SGID unix_chkpwd or screen under /usr/bin is reported" {
    # RHEL's unix_chkpwd is SUID under /usr/sbin, and RHEL 8 / 9 ship no screen.
    _rhel_unowned
    _walk sgid /usr/bin/unix_chkpwd /usr/bin/screen
    _fs_audit_sgid
    [[ "$(_desc filesystem.suspicious_sgid)" == *"/usr/bin/unix_chkpwd"* ]]
    [[ "$(_desc filesystem.suspicious_sgid)" == *"/usr/bin/screen"* ]]
}

# ---- names that must never carry an s bit, packaged or not -------------------------

# Debian: a package owns every file a test plants, dpkg verifies no mode, and
# dpkg-statoverride registers nothing.
_debian_owned() {
    VPSSEC_DISTRO_FAMILY=debian VPSSEC_PKG_MGR=apt
    file_owned_by_package() { return 0; }
    _vpssec_stub dpkg-statoverride 1
}

@test "a packaged shell, interpreter, editor or file tool with an SUID bit is reported" {
    # chmod u+s on any of these is a root shell for every local user.
    _debian_owned
    _walk suid /usr/bin/find /usr/bin/bash /usr/bin/python3.12 /usr/bin/vim.basic \
        /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 /usr/bin/passwd /usr/bin/fusermount3
    _fs_audit_suid
    [ "$(_check filesystem.suspicious_suid)" = "failed 5 suspicious SUID files found" ]
    [ "$(_desc filesystem.suspicious_suid)" = "Files: /usr/bin/find /usr/bin/bash /usr/bin/python3.12 /usr/bin/vim.basic /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 " ]
}

@test "a packaged binary on the never list with an SGID bit is reported, the shipped ones are not" {
    _debian_owned
    _walk sgid /usr/bin/find /usr/bin/crontab /usr/sbin/unix_chkpwd /usr/bin/ssh-agent
    _fs_audit_sgid
    [ "$(_desc filesystem.suspicious_sgid)" = "Files: /usr/bin/find " ]
}

@test "an s bit dpkg-statoverride registers at the owner and mode on disk is honoured" {
    _debian_owned
    local d="$BATS_TEST_TMPDIR/bin" who
    mkdir -p "$d"
    : > "$d/find"; : > "$d/tee"; : > "$d/cp"
    chmod 4755 "$d/find" "$d/tee" "$d/cp"
    who="$(stat -c '%U %G' "$d/find")"
    # find as it is on disk; tee registered without the bit; for cp only a glob matches.
    _vpssec_stub_script dpkg-statoverride <<SH
case "\$2" in
    "$d/find") echo "$who 4755 $d/find" ;;
    "$d/tee") echo "$who 0755 $d/tee" ;;
    "$d/cp") echo "$who 4755 $d/cp-other" ;;
    *) exit 1 ;;
esac
SH
    _walk suid "$d/find" "$d/tee" "$d/cp"
    _fs_audit_suid
    [ "$(_desc filesystem.suspicious_suid)" = "Files: $d/tee $d/cp " ]
}

@test "rhel: a never-listed binary with an s bit is reported even where rpm sees no change" {
    # rpm -V names a mode change only when it answers; the never list does not ask it.
    VPSSEC_DISTRO_FAMILY=rhel VPSSEC_PKG_MGR=dnf
    _vpssec_stub rpm 0 ''
    _walk suid /usr/bin/find /usr/sbin/userhelper
    _fs_audit_suid
    [ "$(_desc filesystem.suspicious_suid)" = "Files: /usr/bin/find " ]
}

@test "no whitelisted SUID or SGID path is a name the never list holds" {
    local fam p bad=""
    for fam in debian rhel arch; do
        VPSSEC_DISTRO_FAMILY=$fam
        while IFS= read -r p; do
            _fs_never_setid "$p" && bad+="[$fam] $p "
        done < <(printf '%s\n' "${FS_SUID_WHITELIST[@]}" "${FS_SGID_WHITELIST[@]}"
                 distro_suid_whitelist; distro_sgid_whitelist)
    done
    [ -z "$bad" ] || { echo "allowed and never at once: $bad"; false; }
}

# ---- names holding a newline or a backslash --------------------------------------

@test "a SUID name with a newline is one finding, shown quoted" {
    _walk suid /usr/bin/passwd $'/tmp/evil\n/usr/bin/passwd'
    _fs_audit_suid
    [ "$(_check filesystem.suspicious_suid)" = "failed 1 suspicious SUID files found" ]
    [ "$(_desc filesystem.suspicious_suid)" = "Files: \$'/tmp/evil\\n/usr/bin/passwd' " ]
}

@test "a backslash in a world-writable name does not cut the list short" {
    _walk ww '/srv/a\cb' /srv/c
    _walk dirs /srv/d
    _fs_audit_world_writable
    [[ "$(_desc filesystem.world_writable)" == *'/srv/a\cb /srv/c /srv/d'* ]]
}

# ---- world-writable items under a directory others cannot enter -----------------

_sev() {
    jq -r --arg id "$1" '.[] | select(.id == $id) | .severity' "$VPSSEC_STATE/checks.json"
}

@test "world-writable items only root can reach are low, and the finding says so" {
    # A tarball unpacked as root under /root (700) leaves 777 files behind.
    local root="$BATS_TEST_TMPDIR/root"
    mkdir -p "$root/lrzsz/src"; chmod 700 "$root"
    _walk ww "$root/lrzsz/config.h"
    _walk dirs "$root/lrzsz/src"
    _fs_audit_world_writable
    [ "$(_sev filesystem.world_writable)" = "low" ]
    [ "$(_desc filesystem.world_writable)" = "$(i18n filesystem.world_writable_root_only_desc "items=$root/lrzsz/config.h $root/lrzsz/src ")" ]
}

@test "one item others can reach keeps the finding medium, the sheltered ones listed apart" {
    local root="$BATS_TEST_TMPDIR/root"
    mkdir -p "$root/lrzsz"; chmod 700 "$root"
    _walk ww /srv/c "$root/lrzsz/config.h"
    _fs_audit_world_writable
    [ "$(_sev filesystem.world_writable)" = "medium" ]
    [ "$(_desc filesystem.world_writable)" = "Items: /srv/c ; $(i18n filesystem.world_writable_root_only_more "items=$root/lrzsz/config.h ")" ]
}

# ---- files with no owner in a running container's mounts --------------------------

# docker ps -q / inspect answering with these lines of the mounts template, as
# Debian 13's docker.io 26.1.5 printed them (name, then each writable source).
_containers_mounting() {
    printf '%s\n' "$@" > "$BATS_TEST_TMPDIR/mounts"
    _vpssec_stub_script docker <<'SH'
case "$1" in
    ps) echo c1 ;;
    inspect) cat "$TMPDIR/mounts" ;;
esac
exit 0
SH
}

@test "no owner: files in a running container's writable mount are listed apart, unscored" {
    # redis su-execs to 999 under userns-remap, so /srv/xdata2 is 166535 on the
    # host. A name that only starts like the source, and a host root mounted in,
    # leave the rest the host's.
    _walk noowner /srv/xdata2 /srv/xdata2/dump.rdb /srv/xdata20 /opt/orphan
    _containers_mounting $'/xro\t/etc/hostname' $'/xredis2\t/srv/xdata2' /xroot2 $'/node\t/'
    _fs_audit_no_owner
    [ "$(_check filesystem.no_owner)" = "failed $(i18n filesystem.no_owner count=2)" ]
    [ "$(_desc filesystem.no_owner)" = "Files: /srv/xdata20 /opt/orphan " ]
    [ "$(_check filesystem.no_owner_container_data)" = "failed $(i18n filesystem.no_owner_container_data count=2)" ]
    [ "$(_desc filesystem.no_owner_container_data)" = "$(i18n filesystem.no_owner_container_data_desc 'list=xredis2: /srv/xdata2 (2)')" ]
    [ "${CHECK_SCORE_CATEGORY[filesystem.no_owner_container_data]}" = "info" ]
}

@test "no owner: container data alone raises no scored finding and no all-clear" {
    _walk noowner /srv/xdata2/dump.rdb
    _containers_mounting $'/xredis2\t/srv/xdata2'
    _fs_audit_no_owner
    _vpssec_refute grep -qE '"filesystem\.(no_owner|owner_ok)"' "$VPSSEC_STATE/checks.json"
    [ "$(_check filesystem.no_owner_container_data)" = "failed $(i18n filesystem.no_owner_container_data count=1)" ]
}

@test "no owner: with no docker to ask, every file stays the host's" {
    _walk noowner /srv/xdata2/dump.rdb
    _vpssec_absent_command docker
    _fs_audit_no_owner
    [ "$(_check filesystem.no_owner)" = "failed $(i18n filesystem.no_owner count=1)" ]
    _vpssec_refute grep -q no_owner_container_data "$VPSSEC_STATE/checks.json"
}
