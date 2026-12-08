#!/usr/bin/env bats
# The update-count primitives in core/distro.sh, against package managers that
# behave like the real ones: apt keeps back an upgrade needing a new package
# unless asked not to, and an apt or dnf query writes to /var unless told not to.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh
    export TMPDIR="$BATS_TEST_TMPDIR"
    written="$BATS_TEST_TMPDIR/written"
    mkdir -p "$written"
}

# apt-get as apt behaves on a Debian 12 host whose kernel security update is an
# ABI bump: the metapackage needs a new linux-image package, so a plain upgrade
# keeps it back. Recorded: a bookworm container, 2026-10-07. Every simulation
# rebuilds stale binary caches and overwrites eipp.log.xz unless told not to.
_apt_kernel_abi_bump() {
    VPSSEC_PKG_MGR=apt
    _vpssec_stub_script apt-get <<SH
args=" \$* "
[[ "\$args" == *" Dir::Cache::pkgcache= "* ]] || touch "$written/pkgcache.bin"
[[ "\$args" == *" Dir::Log::Planner=/dev/null "* ]] || touch "$written/eipp.log.xz"
echo "Inst tzdata [2026b-0+deb12u1] (2026c-0+deb12u1 Debian-Security:12/oldstable-security [all])"
echo "Inst base-files [12.4+deb12u14] (12.4+deb12u15 Debian:12.15/oldstable [arm64])"
if [[ "\$args" == *" --with-new-pkgs "* ]]; then
    echo "Inst apparmor (3.0.8-3 Debian:12.15/oldstable [arm64])"
    echo "Inst linux-image-6.1.0-53-arm64 (6.1.187-1 Debian-Security:12/oldstable-security [arm64])"
    echo "Inst linux-image-arm64 [6.1.176-1] (6.1.187-1 Debian-Security:12/oldstable-security [arm64])"
else
    echo "The following packages have been kept back:"
    echo "  linux-image-arm64"
fi
echo "Conf tzdata (2026c-0+deb12u1 Debian-Security:12/oldstable-security [all])"
exit 0
SH
    local sec=' 500 http://deb.debian.org/debian-security bookworm-security/main arm64 Packages'
    local main=' 500 http://deb.debian.org/debian bookworm/main arm64 Packages'
    {
        printf 'Package files:\n 100 /var/lib/dpkg/status\n     release a=now\n'
        printf '%s\n     release v=12,o=Debian,a=oldstable-security,n=bookworm-security,l=Debian-Security,c=main,b=arm64\n' "$sec"
        printf '%s\n     release v=12.15,o=Debian,a=oldstable,n=bookworm,l=Debian,c=main,b=arm64\n' "$main"
        printf 'Pinned packages:\n'
    } > "$BATS_TEST_TMPDIR/policy"
    {
        printf 'tzdata:\n  Installed: 2026b-0+deb12u1\n  Candidate: 2026c-0+deb12u1\n  Version table:\n'
        printf '     2026c-0+deb12u1 500\n       %s\n' "$sec"
        printf ' *** 2026b-0+deb12u1 500\n       %s\n        100 /var/lib/dpkg/status\n' "$main"
        printf 'base-files:\n  Installed: 12.4+deb12u14\n  Candidate: 12.4+deb12u15\n  Version table:\n'
        printf '     12.4+deb12u15 500\n       %s\n' "$main"
        printf ' *** 12.4+deb12u14 100\n        100 /var/lib/dpkg/status\n'
        printf 'linux-image-arm64:\n  Installed: 6.1.176-1\n  Candidate: 6.1.187-1\n  Version table:\n'
        printf '     6.1.187-1 500\n       %s\n' "$sec"
        printf ' *** 6.1.176-1 100\n        100 /var/lib/dpkg/status\n'
        printf 'linux-image-6.1.0-53-arm64:\n  Installed: (none)\n  Candidate: 6.1.187-1\n'
        printf '  Version table:\n     6.1.187-1 500\n       %s\n' "$sec"
    } > "$BATS_TEST_TMPDIR/versions"
    _apt_policy "$BATS_TEST_TMPDIR/policy" "$BATS_TEST_TMPDIR/versions"
}

@test "apt: an upgrade kept back for a new dependency is still pending" {
    # The kernel security update is the one a plain `apt-get -s upgrade` hid.
    _apt_kernel_abi_bump
    run pkg_update_count
    [ "$status" -eq 0 ]
    [ "$output" = "3" ]
    run pkg_security_update_count
    [ "$output" = "2" ]
}

@test "apt: the new packages an upgrade pulls in are not counted as updates" {
    # apparmor (a Recommends) and the new ABI's image are installs, not
    # upgrades: counting them reported 5 pending where apt lists 3.
    _apt_kernel_abi_bump
    run pkg_update_count
    [ "$output" = "3" ]
}

@test "apt: the query writes neither binary caches nor the planner log" {
    _apt_kernel_abi_bump
    pkg_update_count >/dev/null
    pkg_security_update_count >/dev/null
    [ -z "$(ls -A "$written")" ]
}

@test "apt: a query that fails is a failure, not zero" {
    VPSSEC_PKG_MGR=apt
    _vpssec_stub apt-get 100
    run pkg_update_count
    [ "$status" -ne 0 ]
    [ -z "$output" ]
    run pkg_security_update_count
    [ "$status" -ne 0 ]
    [ -z "$output" ]
}

# An Ubuntu 22.04 host, recorded 2026-12-01: three e2fsprogs libraries back at
# the release version, whose security fix -updates has since superseded, so their
# Inst lines name jammy-updates alone. Ubuntu's apt-check reports 7;7.
_apt_superseded() {
    VPSSEC_PKG_MGR=apt
    fx="$(_vpssec_repo_root)/tests/fixtures"
    _vpssec_stub_script apt-get <<SH
cat "$fx/apt-get-upgrade-superseded-ubuntu2204.txt"
SH
    _apt_policy "$fx/apt-cache-policy-ubuntu2204.txt" "$fx/apt-cache-policy-superseded-ubuntu2204.txt"
}

# apt-cache answering `policy` with file $1, and `policy <packages>` with the
# tables in file $2 of the packages asked for. Exit statuses: $3 for the first
# (default 0), $4 for the second (default $3).
_apt_policy() {
    _vpssec_stub_script apt-cache <<SH
[[ "\$1" == policy ]] || exit 100
if (( \$# == 1 )); then cat "$1"; exit ${3:-0}; fi
shift
awk -v want=" \$* " '/^[^ ]/ { name = \$0; sub(/:\$/, "", name); keep = index(want, " " name " ") } keep' "$2"
exit ${4:-${3:-0}}
SH
}

@test "apt: a security fix a newer -updates version superseded still counts" {
    _apt_superseded
    run pkg_update_count
    [ "$output" = "7" ]
    run pkg_security_update_count
    [ "$status" -eq 0 ]
    [ "$output" = "7" ]
}

# One package, installed at 1.2, whose candidate 1.4 is in -updates. The policy's
# table lists versions newest first and marks the installed one ***.
_apt_one_upgrade() {
    VPSSEC_PKG_MGR=apt
    _vpssec_stub_script apt-get <<'SH'
echo "Inst base-files [1.2] (1.4 Debian:10.13/oldoldstable [amd64])"
SH
    {
        printf 'Package files:\n 100 /var/lib/dpkg/status\n     release a=now\n'
        printf ' 500 http://security.debian.org buster/updates/main amd64 Packages\n'
        printf '     release v=10,o=Debian,a=oldoldstable,n=buster,l=Debian-Security,c=main,b=amd64\n'
        printf ' 500 http://deb.debian.org/debian buster/main amd64 Packages\n'
        printf '     release v=10.13,o=Debian,a=oldoldstable,n=buster,l=Debian,c=main,b=amd64\n'
        printf 'Pinned packages:\n'
    } > "$BATS_TEST_TMPDIR/policy"
    {
        printf 'base-files:\n  Installed: 1.2\n  Candidate: 1.4\n  Version table:\n'
        printf '     1.4 500\n        500 http://deb.debian.org/debian buster/main amd64 Packages\n'
        if [[ "$1" == newer ]]; then
            printf '     1.3 500\n        500 http://security.debian.org buster/updates/main amd64 Packages\n'
        fi
        printf ' *** 1.2 100\n        100 /var/lib/dpkg/status\n'
        if [[ "$1" == older ]]; then
            printf '     1.1 500\n        500 http://security.debian.org buster/updates/main amd64 Packages\n'
        fi
    } > "$BATS_TEST_TMPDIR/versions"
    _apt_policy "$BATS_TEST_TMPDIR/policy" "$BATS_TEST_TMPDIR/versions"
}

@test "apt: Debian's security label counts where its suite was <codename>/updates" {
    _apt_one_upgrade newer
    run pkg_security_update_count
    [ "$output" = "1" ]
}

@test "apt: a security version older than the installed one is no pending fix" {
    _apt_one_upgrade older
    run pkg_security_update_count
    [ "$status" -eq 0 ]
    [ "$output" = "0" ]
}

@test "apt: nothing to upgrade is zero security updates, with no policy to ask" {
    VPSSEC_PKG_MGR=apt
    _vpssec_stub apt-get 0 "Reading package lists..."
    _vpssec_stub apt-cache 100
    run pkg_security_update_count
    [ "$status" -eq 0 ]
    [ "$output" = "0" ]
}

@test "apt: a policy query that fails is a failed count, not zero" {
    # Each query fails in turn, having printed what it would on success.
    _apt_one_upgrade newer
    _apt_policy "$BATS_TEST_TMPDIR/policy" "$BATS_TEST_TMPDIR/versions" 100 0
    run pkg_security_update_count
    [ "$status" -ne 0 ]
    [ -z "$output" ]
    _apt_policy "$BATS_TEST_TMPDIR/policy" "$BATS_TEST_TMPDIR/versions" 0 100
    run pkg_security_update_count
    [ "$status" -ne 0 ]
    [ -z "$output" ]
}

# ---- is there a security suite at all -----------------------------------

@test "security source: Debian's and Ubuntu's security suites are found" {
    VPSSEC_PKG_MGR=apt
    fx="$(_vpssec_repo_root)/tests/fixtures"
    _apt_policy "$fx/apt-cache-policy-nginxorg-debian13.txt" /dev/null
    run pkg_security_source
    [ "$status" -eq 0 ]
    _apt_policy "$fx/apt-cache-policy-ubuntu2204.txt" /dev/null
    run pkg_security_source
    [ "$status" -eq 0 ]
}

@test "security source: sources of a release and its -updates alone have none" {
    # Recorded on Debian 13 with trixie and trixie-updates in sources.list.
    VPSSEC_PKG_MGR=apt
    _apt_policy "$(_vpssec_repo_root)/tests/fixtures/apt-cache-policy-nosecurity-debian13.txt" /dev/null
    run pkg_security_source
    [ "$status" -eq 1 ]
}

@test "security source: nothing fetched, or no answer, cannot tell" {
    VPSSEC_PKG_MGR=apt
    printf 'Package files:\n 100 /var/lib/dpkg/status\n     release a=now\nPinned packages:\n' \
        > "$BATS_TEST_TMPDIR/policy"
    _apt_policy "$BATS_TEST_TMPDIR/policy" /dev/null
    run pkg_security_source
    [ "$status" -eq 2 ]
    # A query that failed, whatever it printed first.
    _apt_policy "$(_vpssec_repo_root)/tests/fixtures/apt-cache-policy-nginxorg-debian13.txt" /dev/null 100
    run pkg_security_source
    [ "$status" -eq 2 ]
}

@test "security source: only apt's sources are asked" {
    _apt_policy "$(_vpssec_repo_root)/tests/fixtures/apt-cache-policy-nginxorg-debian13.txt" /dev/null
    VPSSEC_PKG_MGR=dnf
    run pkg_security_source
    [ "$status" -eq 2 ]
}

# dnf as it behaves on RHEL 8-10: every query appends to dnf.log and friends in
# its logdir, /var/log unless --setopt=logdir moves it.
_dnf_logging() {
    VPSSEC_PKG_MGR=dnf
    _vpssec_stub_script dnf <<SH
logdir="$written/var-log"
for a in "\$@"; do [[ "\$a" == --setopt=logdir=* ]] && logdir="\${a#--setopt=logdir=}"; done
mkdir -p "\$logdir" && echo query >> "\$logdir/dnf.log"
echo "\$logdir" >> "$BATS_TEST_TMPDIR/logdirs"
case " \$* " in
    *" check-update --security "*)
        printf '%s\n' "openssl.x86_64  1:3.0.7-28.el9  baseos"; exit 100 ;;
    *" check-update "*)
        printf '%s\n' "openssl.x86_64  1:3.0.7-28.el9  baseos" "vim-data.noarch  2:9.1-9.el9  baseos"
        exit 100 ;;
esac
exit 1
SH
}

@test "dnf: queries leave no log behind, in /var/log or anywhere else" {
    _dnf_logging
    run pkg_update_count
    [ "$output" = "2" ]
    run pkg_security_update_count
    [ "$output" = "1" ]

    [ ! -e "$written/var-log" ]
    local d
    while read -r d; do [ ! -e "$d" ]; done < "$BATS_TEST_TMPDIR/logdirs"
}

@test "dnf: the security count is the installed packages with a security update" {
    # Not updateinfo's list, which names every package in an applicable
    # advisory: on Rocky 9 that was 155 against 45 packages to update.
    _dnf_logging
    run pkg_security_update_count
    [ "$status" -eq 0 ]
    [ "$output" = "1" ]
    _vpssec_stub_called dnf 'check-update --security'
    _vpssec_refute _vpssec_stub_called dnf 'updateinfo'
}

@test "dnf: a security query that fails is a failure, not zero" {
    VPSSEC_PKG_MGR=dnf
    _vpssec_stub dnf 1
    run pkg_security_update_count
    [ "$status" -ne 0 ]
    [ -z "$output" ]
}

# dnf as on CentOS Stream 9 with EPEL, recorded 2026-12-08: check-update lists 14
# baseos and 2 epel updates, --security none. --security reads updateinfo, which only
# epel publishes. A repository's metadata is cached as <repo id>-<hash>/repodata.
_dnf_stream_epel() {
    VPSSEC_PKG_MGR=dnf
    DISTRO_DNF_CACHE="$BATS_TEST_TMPDIR/dnf-cache"
    _vpssec_stub_script dnf <<SH
case " \$* " in
    *" check-update --security "*) exit 0 ;;
    *" check-update "*) cat '$(_vpssec_repo_root)/tests/fixtures/dnf-check-update-centos-stream9-epel.txt'; exit 100 ;;
esac
exit 1
SH
}

# Cache the recorded repomd.xml tests/fixtures/dnf-repomd-$2.xml as repository dir $1.
_dnf_cached() {
    mkdir -p "$DISTRO_DNF_CACHE/$1/repodata"
    cp "$(_vpssec_repo_root)/tests/fixtures/dnf-repomd-$2.xml" "$DISTRO_DNF_CACHE/$1/repodata/repomd.xml"
}

@test "dnf: zero from repositories that publish no updateinfo is no security channel" {
    # CentOS Stream's own repositories carry none; epel's does, and must not vouch for them.
    _dnf_stream_epel
    _dnf_cached baseos-17d5c38ec23b79da baseos-centos-stream9
    _dnf_cached epel-21ce1e0cf71f4502 epel-el9
    run pkg_security_update_count
    [ "$status" -eq 0 ]
    [ "$output" = "-1" ]
}

@test "dnf: zero vouches when every pending update's repository publishes updateinfo" {
    _dnf_stream_epel
    _dnf_cached baseos-48c60d2c66d6f6e7 baseos-rocky9
    _dnf_cached epel-21ce1e0cf71f4502 epel-el9
    run pkg_security_update_count
    [ "$status" -eq 0 ]
    [ "$output" = "0" ]
}

@test "dnf: a repository's cache is its id whole, not every id it prefixes" {
    _dnf_stream_epel
    _dnf_cached baseos-48c60d2c66d6f6e7 baseos-rocky9
    _dnf_cached epel-21ce1e0cf71f4502 baseos-centos-stream9
    _dnf_cached epel-next-d62ae1eba584499a epel-el9
    run pkg_security_update_count
    [ "$output" = "-1" ]
}

@test "dnf: a pending update's repository with nothing cached cannot vouch" {
    _dnf_stream_epel
    _dnf_cached baseos-48c60d2c66d6f6e7 baseos-rocky9
    run pkg_security_update_count
    [ "$output" = "-1" ]
}

@test "dnf: nothing pending is zero security updates, from any repository" {
    VPSSEC_PKG_MGR=dnf
    DISTRO_DNF_CACHE="$BATS_TEST_TMPDIR/dnf-cache"
    _dnf_cached baseos-17d5c38ec23b79da baseos-centos-stream9
    _vpssec_stub dnf 0
    run pkg_security_update_count
    [ "$status" -eq 0 ]
    [ "$output" = "0" ]
}

@test "dnf: a listing that fails while vouching for zero is a failure" {
    VPSSEC_PKG_MGR=dnf
    _vpssec_stub_script dnf <<'SH'
case " $* " in *" check-update --security "*) exit 0 ;; esac
exit 1
SH
    run pkg_security_update_count
    [ "$status" -ne 0 ]
    [ -z "$output" ]
}

# ---- how old the apt index is -------------------------------------------

# apt sets a list file's mtime to the archive's publish time, so they say when the
# archive last changed. A refresh leaves lists/partial rewritten, and a stamp where
# Ubuntu's update-notifier hook or apt-daily writes one.
_apt_index() {
    VPSSEC_PKG_MGR=apt
    DISTRO_APT_LISTS="$BATS_TEST_TMPDIR/lists"
    DISTRO_APT_STAMP="$BATS_TEST_TMPDIR/periodic/update-success-stamp"
    DISTRO_APT_DAILY_STAMP="$BATS_TEST_TMPDIR/periodic/update-stamp"
    mkdir -p "$DISTRO_APT_LISTS" "${DISTRO_APT_STAMP%/*}"
    touch -d '140 days ago' "$DISTRO_APT_LISTS/deb.debian.org_debian_dists_bookworm_InRelease"
}

@test "index age: a refresh is dated by lists/partial, not by the archive's publish time" {
    # A main suite unchanged since its last point release read as a refresh that
    # long ago, right after the operator refreshed it.
    _apt_index
    mkdir "$DISTRO_APT_LISTS/partial"
    touch -d '2 days ago' "$DISTRO_APT_LISTS/partial"
    run pkg_index_age_days
    [ "$output" = "2" ]
}

@test "index age: Debian's apt-daily update-stamp counts" {
    _apt_index
    touch -d '3 days ago' "$DISTRO_APT_DAILY_STAMP"
    run pkg_index_age_days
    [ "$output" = "3" ]
}

@test "index age: Ubuntu's success stamp counts when it is the newest" {
    _apt_index
    mkdir "$DISTRO_APT_LISTS/partial"
    touch -d '40 days ago' "$DISTRO_APT_LISTS/partial"
    touch -d '1 day ago' "$DISTRO_APT_STAMP"
    run pkg_index_age_days
    [ "$output" = "1" ]
}

@test "index age: lists without any record of a refresh have no age" {
    _apt_index
    run pkg_index_age_days
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "index age: an index never refreshed has no age at all" {
    _apt_index
    rm "$DISTRO_APT_LISTS"/*InRelease
    touch "$DISTRO_APT_LISTS/lock"
    mkdir "$DISTRO_APT_LISTS/partial"
    touch "$DISTRO_APT_STAMP"
    run pkg_index_age_days
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "index age: dnf's is its newest cached repomd.xml" {
    VPSSEC_PKG_MGR=dnf
    DISTRO_DNF_CACHE="$BATS_TEST_TMPDIR/dnf-cache"
    _dnf_cached baseos-48c60d2c66d6f6e7 baseos-rocky9
    _dnf_cached epel-21ce1e0cf71f4502 epel-el9
    touch -d '9 days ago' "$DISTRO_DNF_CACHE"/baseos-*/repodata/repomd.xml
    touch -d '4 days ago' "$DISTRO_DNF_CACHE"/epel-*/repodata/repomd.xml
    run pkg_index_age_days
    [ "$output" = "4" ]
}
