#!/usr/bin/env bash
# Distribution abstraction for the READ-ONLY audit. Detected once at source
# time into VPSSEC_DISTRO_ID / _FAMILY / _PKG_MGR; modules branch on _FAMILY.
# No fix-path primitives: fixes run on Debian/Ubuntu only and call apt directly.

# --- Detection layer ---

declare -g VPSSEC_DISTRO_ID=""      # raw /etc/os-release ID: debian|ubuntu|rocky|almalinux|centos|fedora|arch|...
declare -g VPSSEC_DISTRO_FAMILY=""  # debian|rhel|arch|suse|unknown  (the "tier"-style bucket)
declare -g VPSSEC_PKG_MGR=""        # apt|dnf|pacman|zypper|unknown

# Read one /etc/os-release field without sourcing the file, which would
# define NAME, VERSION_ID, PRETTY_NAME and the rest as our globals.
_distro_osrelease_field() {
    [[ -r /etc/os-release ]] || return 0
    ( . /etc/os-release 2>/dev/null; printf '%s' "${!1:-}" )
}

# Map ID + ID_LIKE to a coarse family, ID first. This resolves Rocky/Alma,
# Manjaro and Mint without enumerating every downstream distro.
_distro_family_from() {
    local id="$1" like="$2" tok
    for tok in "$id" $like; do
        case "$tok" in
            debian|ubuntu|linuxmint|raspbian|pop|devuan|kali)
                echo "debian"; return ;;
            rhel|fedora|centos|rocky|almalinux|ol|oracle|amzn|scientific)
                echo "rhel"; return ;;
            arch|manjaro|endeavouros|arcolinux|garuda)
                echo "arch"; return ;;
            suse|opensuse|opensuse-leap|opensuse-tumbleweed|sles|sled)
                echo "suse"; return ;;
        esac
    done
    echo "unknown"
}

# Is package manager $1's command installed? yum counts as dnf: same CLI.
_distro_pkg_tool_present() {
    case "$1" in
        apt) command -v apt-get >/dev/null 2>&1 ;;
        dnf) command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1 ;;
        *)   command -v "$1" >/dev/null 2>&1 ;;
    esac
}

# Package manager for family $1: its own tool when present (Arch's repositories
# carry apt and dnf too), else the first tool present, which also covers
# downstreams nobody enumerated. A new distro needs a backend, not a case arm.
_distro_pkg_mgr() {
    local -a order=(apt dnf pacman zypper)
    case "$1" in
        rhel) order=(dnf apt pacman zypper) ;;
        arch) order=(pacman apt dnf zypper) ;;
        suse) order=(zypper apt dnf pacman) ;;
    esac
    local mgr
    for mgr in "${order[@]}"; do
        if _distro_pkg_tool_present "$mgr"; then
            echo "$mgr"
            return 0
        fi
    done
    echo "unknown"
}

# Populate the globals once. Idempotent and never returns non-zero, so
# it is safe to call at source time under `set -e`.
distro_detect() {
    [[ -n "$VPSSEC_DISTRO_FAMILY" ]] && return 0
    local id like
    id=$(_distro_osrelease_field ID)
    like=$(_distro_osrelease_field ID_LIKE)
    VPSSEC_DISTRO_ID="$id"
    VPSSEC_DISTRO_FAMILY="$(_distro_family_from "$id" "$like")"
    VPSSEC_PKG_MGR="$(_distro_pkg_mgr "$VPSSEC_DISTRO_FAMILY")"
    export VPSSEC_DISTRO_ID VPSSEC_DISTRO_FAMILY VPSSEC_PKG_MGR
    return 0
}

# --- Package / update primitives ---

# Where the kernel publishes currently-held file locks. A variable rather
# than a literal so the predicate below is reachable from a test.
DISTRO_PROC_LOCKS="${DISTRO_PROC_LOCKS:-/proc/locks}"

# The apt lock files, in the order apt itself takes them.
DISTRO_APT_LOCK_FILES=(
    /var/lib/dpkg/lock-frontend
    /var/lib/apt/lists/lock
    /var/cache/apt/archives/lock
)

# Is a lock held on PATH? Echoes held / free / unknown: /proc/locks, else lsof,
# and "unknown", never "free", when neither can answer. /proc/locks hides a lock
# whose holder process has exited (an inherited fd): test with a live holder.
_pkg_lock_held() {
    local path="$1"

    # A lock file that does not exist cannot be held by anyone.
    [[ -e "$path" ]] || { printf 'free\n'; return 0; }

    if [[ -r "$DISTRO_PROC_LOCKS" ]]; then
        local dev ino major minor
        if dev=$(stat -c '%d' "$path" 2>/dev/null) && \
           ino=$(stat -c '%i' "$path" 2>/dev/null) && \
           [[ "$dev" =~ ^[0-9]+$ && "$ino" =~ ^[0-9]+$ ]]; then
            # glibc's st_dev encoding, which is what /proc/locks prints.
            major=$(( (dev >> 8) & 0xfff ))
            minor=$(( (dev & 0xff) | ((dev >> 12) & ~0xff) ))
            if grep -qE "[[:space:]]$(printf '%02x:%02x:%d' "$major" "$minor" "$ino")[[:space:]]" \
                    "$DISTRO_PROC_LOCKS" 2>/dev/null; then
                printf 'held\n'
            else
                printf 'free\n'
            fi
            return 0
        fi
    fi

    if check_command lsof; then
        if lsof "$path" &>/dev/null; then printf 'held\n'; else printf 'free\n'; fi
        return 0
    fi

    printf 'unknown\n'
}

# Is the package database locked? 0 = locked, 1 = not locked,
# 2 = could not determine. Callers MUST handle all three.
pkg_manager_locked() {
    case "$VPSSEC_PKG_MGR" in
        apt)
            local f state unknown=0
            for f in "${DISTRO_APT_LOCK_FILES[@]}"; do
                state=$(_pkg_lock_held "$f")
                # One held lock settles it; keep looking otherwise, since a
                # later file may be held even if this one was unreadable.
                [[ "$state" == "held" ]] && return 0
                [[ "$state" == "unknown" ]] && unknown=1
            done
            (( unknown )) && return 2
            return 1
            ;;
        dnf)
            # A running dnf/yum/PackageKit process is the reliable read-only
            # signal; the lock file path has moved across rpm versions.
            # pgrep is required, or every probe exits 127 and reads as free.
            check_command pgrep || return 2
            pgrep -x dnf >/dev/null 2>&1 || \
            pgrep -x yum >/dev/null 2>&1 || \
            pgrep -x packagekitd >/dev/null 2>&1
            ;;
        pacman)
            # The only branch that needs no external tool.
            [[ -e /var/lib/pacman/db.lck ]]
            ;;
        # An unrecognised package manager is "cannot determine", not "not
        # locked" — we have not looked at anything.
        *) return 2 ;;
    esac
}

# `apt upgrade`, simulated without writing (a bare -s rebuilds stale caches and
# overwrites eipp.log.xz). --with-new-pkgs: a kernel ABI bump is not kept back
# unseen. Only Inst lines with a [current version] are upgrades.
_distro_apt_simulate_upgrade() {
    apt-get -s -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache= \
        -o Dir::Log::Planner=/dev/null upgrade --with-new-pkgs
}

# The package files in a global `apt-cache policy` ($1), one per line: the path
# that names it in a version table, then its o, a, n, l, c and site, all
# separated by \x1f, which unlike a tab keeps an empty field in its place.
_distro_apt_package_files() {
    awk -v S=$'\x1f' '
        function flush() {
            if (key != "") print key S f["o"] S f["a"] S f["n"] S f["l"] S f["c"] S site
            key = ""
        }
        /^Package files:/ { on = 1; next }
        /^[^ ]/ { flush(); on = 0; next }
        !on { next }
        /^ -?[0-9]+ / { flush(); key = $0; sub(/^ -?[0-9]+ /, "", key); split("", f); site = ""; next }
        /^     release / {
            m = split(substr($0, 14), kv, ",")
            for (i = 1; i <= m; i++) if (e = index(kv[i], "=")) f[substr(kv[i], 1, e - 1)] = substr(kv[i], e + 1)
            next
        }
        /^     origin / { site = substr($0, 13); next }
        END { flush() }
    ' <<< "$1"
}

# Each package version's repository files from `apt-cache policy <packages>` ($1), one
# "<package>\x1f<1 if candidate>\x1f<1 if newer than installed>\x1f<path>" line each; apt
# lists versions newest first, so rows above *** are newer. dpkg's status file is no repository.
_distro_apt_version_files() {
    awk -v S=$'\x1f' '
        /^[^ ]/ { pkg = $0; sub(/:$/, "", pkg); cand = ""; iscand = 0; above = 1; next }
        /^  Candidate: / { cand = $2; next }
        substr($0, 1, 5) == " *** " || (substr($0, 1, 5) == "     " && substr($0, 6, 1) != " ") {
            if (substr($0, 1, 5) == " *** ") above = 0
            v = substr($0, 6); sub(/ -?[0-9]+$/, "", v); iscand = (v == cand); newer = above; next
        }
        substr($0, 1, 8) == "        " {
            f = substr($0, 9); sub(/^-?[0-9]+ /, "", f)
            if (f != "/var/lib/dpkg/status") print pkg S iscand S newer S f
        }
    ' <<< "$1"
}

# The security suites among the package files of a global `apt-cache policy`
# ($1), by path: an archive named *-security, or Debian's security label, which
# its suites carried before Debian 11 named them <codename>/updates.
_distro_apt_security_files() {
    local key a l
    while IFS=$'\x1f' read -r key _ a _ l _; do
        if [[ "$a" == *-security || "$l" == Debian-Security ]]; then
            printf '%s\n' "$key"
        fi
    done < <(_distro_apt_package_files "$1")
}

# Upgradable packages in a simulated upgrade ($1) with a security update pending:
# some version newer than the installed one is in a security suite, whether or not
# a newer one from -updates or a point release is the candidate (apt-check's count).
_distro_apt_security_upgrades() {
    local -a pkgs=()
    mapfile -t pkgs < <(awk '/^Inst [^ ]* \[/ { print $2 }' <<< "$1")
    if (( ${#pkgs[@]} == 0 )); then
        echo 0
        return 0
    fi
    local policy versions p newer f
    local -A security=() hit=()
    policy=$(LC_ALL=C apt-cache policy 2>/dev/null) || return 1
    versions=$(LC_ALL=C apt-cache policy "${pkgs[@]}" 2>/dev/null) || return 1
    while IFS= read -r f; do
        security["$f"]=1
    done < <(_distro_apt_security_files "$policy")
    while IFS=$'\x1f' read -r p _ newer f; do
        if [[ "$newer" == 1 && -n "${security[$f]:-}" ]]; then
            hit["$p"]=1
        fi
    done < <(_distro_apt_version_files "$versions")
    echo "${#hit[@]}"
}

# A cache-only dnf query (-C: a read-only audit must not refresh metadata),
# with dnf's own logs sent to a throwaway directory instead of /var/log.
# Returns dnf's status, so check-update's 100 ("updates exist") survives.
_distro_dnf_query() {
    local logdir rc=0
    logdir=$(mktemp -d) || return 1
    LC_ALL=C dnf -q -C --setopt=logdir="$logdir" "$@" || rc=$?
    rm -rf "$logdir"
    return "$rc"
}

# The package lines `check-update [args]` lists, "<name.arch> <version> <repo>", or
# non-zero when the query failed. Its rc 100 means "some" and is captured in an `if`,
# so set -e does not abort on it. Column-0 lines only; "Obsoleting Packages" ends them.
_distro_dnf_updates() {
    local out rc=0
    if out=$(_distro_dnf_query check-update "$@" 2>/dev/null); then rc=0; else rc=$?; fi
    case "$rc" in
        100) awk '/^Obsoleting Packages/{exit} /^[^[:space:]]/ && NF>=3' <<<"$out" ;;
        0)   ;;
        *)   return 1 ;;
    esac
}

# How many packages `check-update [args]` lists, or non-zero when the query failed.
_distro_dnf_update_count() {
    local list
    list=$(_distro_dnf_updates "$@") || return 1
    grep -c . <<<"$list" || true
}

# Where dnf caches each repository's metadata: <repo id>-<hash>/repodata/repomd.xml.
DISTRO_DNF_CACHE="${DISTRO_DNF_CACHE:-/var/cache/dnf}"

# Whether every repository in a check-update listing ($1) publishes updateinfo, the
# metadata --security filters by, as its cached repomd.xml says. The id must match
# whole: epel-* also globs epel-next's directory.
_distro_dnf_updateinfo_covers() {
    local repo md
    local -a mds
    while read -r repo; do
        mds=()
        for md in "$DISTRO_DNF_CACHE/$repo"-*/repodata/repomd.xml; do
            [[ "${md%-*/repodata/repomd.xml}" == "$DISTRO_DNF_CACHE/$repo" ]] && mds+=("$md")
        done
        if (( ${#mds[@]} == 0 )) || ! grep -qs 'type="updateinfo"' "${mds[@]}"; then
            return 1
        fi
    done < <(awk 'NF && !seen[$NF]++ { print $NF }' <<<"$1")
}

# Count of pending updates. Echoes an integer, or returns NON-ZERO AND PRINTS
# NOTHING when the query failed. Never conflate those: one digit cannot mean
# both "up to date" and "could not ask". Call in a tested context.
pkg_update_count() {
    local n out
    case "$VPSSEC_PKG_MGR" in
        apt)
            # Capture first: the query's own failure (exit 100 on broken
            # sources/lock) must be distinguishable from "zero Inst lines".
            out=$(_distro_apt_simulate_upgrade 2>/dev/null) || return 1
            n=$(grep -c '^Inst [^ ]* \[' <<<"$out") || n=0
            ;;
        dnf)
            n=$(_distro_dnf_update_count) || return 1
            ;;
        pacman)
            # `pacman -Qu` exits 1 for BOTH "no updates" and errors; only
            # stderr tells them apart, so the streams are split.
            local err_file err
            err_file=$(mktemp) || return 1
            out=$(pacman -Qu 2>"$err_file") || true
            err=$(<"$err_file")
            rm -f "$err_file"
            [[ -n "$err" ]] && return 1
            n=$(grep -c . <<<"$out") || n=0
            ;;
        *) return 1 ;;
    esac
    echo "${n:-0}"
}

# Count of pending SECURITY updates, or -1 where no security channel covers the
# pending ones: pacman has none, nor a dnf repository without updateinfo. Callers
# treat <0 as not-applicable, never as zero. Non-zero, no output: the query failed.
pkg_security_update_count() {
    local n out
    case "$VPSSEC_PKG_MGR" in
        apt)
            out=$(_distro_apt_simulate_upgrade 2>/dev/null) || return 1
            n=$(_distro_apt_security_upgrades "$out") || return 1
            ;;
        dnf)
            # Installed packages with a pending security update. Not updateinfo:
            # it names every package in an applicable advisory, installed or not.
            n=$(_distro_dnf_update_count --security) || return 1
            # CentOS Stream's own repositories publish no updateinfo, so zero there
            # says nothing about their updates.
            if (( n == 0 )); then
                out=$(_distro_dnf_updates) || return 1
                _distro_dnf_updateinfo_covers "$out" || n=-1
            fi
            ;;
        pacman)
            echo "-1"; return 0
            ;;
        *) return 1 ;;
    esac
    echo "${n:-0}"
}

# Whether the package sources carry a security suite: 0 they do, 1 they do not,
# 2 no answer (the query failed, nothing was ever fetched to look at, or a package
# manager other than apt, whose sources have no such suite to name).
pkg_security_source() {
    local policy
    [[ "$VPSSEC_PKG_MGR" == apt ]] || return 2
    policy=$(LC_ALL=C apt-cache policy 2>/dev/null) || return 2
    [[ -z "$(_distro_apt_security_files "$policy")" ]] || return 0
    _distro_apt_package_files "$policy" \
        | awk -F $'\x1f' '$1 != "/var/lib/dpkg/status" { n++ } END { exit !n }' || return 2
    return 1
}

# Newest mtime among the files a find yields; prints nothing when there are
# none. Callers ask when the LAST refresh happened, so `find | head -1` —
# whichever file enumeration surfaced first — is the wrong answer.
_distro_newest_mtime() {
    local newest="" f m
    while IFS= read -r f; do
        m=$(stat -c %Y "$f" 2>/dev/null || stat -f %m "$f" 2>/dev/null) || continue
        [[ "$m" =~ ^[0-9]+$ ]] || continue
        if [[ -z "$newest" ]] || (( m > newest )); then
            newest="$m"
        fi
    done < <("$@" 2>/dev/null)
    [[ -n "$newest" ]] && echo "$newest"
}

# Where apt keeps its index, and the stamps a refresh leaves: Ubuntu's update-notifier
# hook writes update-success-stamp, apt-daily update-stamp. Variables rather than
# literals so the age predicate below is reachable from a test.
DISTRO_APT_LISTS="${DISTRO_APT_LISTS:-/var/lib/apt/lists}"
DISTRO_APT_STAMP="${DISTRO_APT_STAMP:-/var/lib/apt/periodic/update-success-stamp}"
DISTRO_APT_DAILY_STAMP="${DISTRO_APT_DAILY_STAMP:-/var/lib/apt/periodic/update-stamp}"

# How many days since the package index was last refreshed, or empty if
# we cannot tell. Used as an "is the operator paying attention" signal.
pkg_index_age_days() {
    local mtime="" now age
    case "$VPSSEC_PKG_MGR" in
        apt)
            # No index at all was never refreshed, whatever a stamp says.
            [[ -n "$(find "$DISTRO_APT_LISTS" -maxdepth 1 -type f \( -name '*Release' \
                -o -name '*Packages*' \) -print -quit 2>/dev/null)" ]] || return 0
            # A list file keeps its archive's publish time, not the fetch's. Every
            # `apt-get update` rewrites lists/partial, one whose fetches failed too.
            mtime=$(_distro_newest_mtime find "$DISTRO_APT_STAMP" "$DISTRO_APT_DAILY_STAMP" \
                "$DISTRO_APT_LISTS/partial" -maxdepth 0)
            ;;
        dnf)
            # Newest cache metadata under the dnf cache tree.
            mtime=$(_distro_newest_mtime find "$DISTRO_DNF_CACHE" -maxdepth 3 -name 'repomd.xml')
            ;;
        pacman)
            [[ -d /var/lib/pacman/sync ]] && \
                mtime=$(_distro_newest_mtime find /var/lib/pacman/sync -maxdepth 1 -type f -name '*.db')
            ;;
    esac
    [[ -z "$mtime" ]] && return 0
    now=$(date +%s)
    age=$(( now - mtime )); (( age < 0 )) && age=0
    echo $(( age / 86400 ))
}

# Where installed kernels and Ubuntu's reboot flag live. Variables rather than
# literals so the reboot answers below are reachable from a test.
DISTRO_MODULES_DIR="${DISTRO_MODULES_DIR:-/usr/lib/modules}"
DISTRO_REBOOT_FLAG="${DISTRO_REBOOT_FLAG:-/var/run/reboot-required}"

# Latest installed kernel-package version, in a form comparable to
# `uname -r`. Empty if the query tool is unavailable or no kernel is installed.
pkg_installed_kernel() {
    local out
    case "$VPSSEC_PKG_MGR" in
        apt)
            command -v dpkg-query >/dev/null 2>&1 || return 0
            dpkg-query -W -f='${Status}\t${Package}\n' 'linux-image-[0-9]*' 2>/dev/null \
                | awk -F'\t' '$1 == "install ok installed" {sub(/^linux-image-/, "", $2); print $2}' \
                | sort -V | tail -1
            ;;
        dnf)
            command -v rpm >/dev/null 2>&1 || return 0
            # "package kernel is not installed" goes to STDOUT, with rc 1, so
            # only a query that succeeded has a version in it.
            out=$(rpm -q --last kernel 2>/dev/null) || return 0
            # `kernel-5.14.0-503.el9.x86_64` -> `5.14.0-503.el9.x86_64`,
            # which is exactly what `uname -r` reports on RHEL.
            awk 'NR==1{sub(/^kernel-/,"",$1); print $1}' <<<"$out"
            ;;
        pacman)
            # Arch's kernel package name varies, so read the modules dir
            # instead: each dir name matches `uname -r` exactly.
            [[ -d "$DISTRO_MODULES_DIR" ]] || return 0
            ls -1 "$DISTRO_MODULES_DIR"/ 2>/dev/null | sort -V | tail -1
            ;;
        *) return 0 ;;
    esac
}

# needrestart's batch-mode kernel state: 0 = a newer kernel awaits a reboot
# (KSTA 2, ABI-compatible, or 3), 1 = the running kernel is the newest,
# 2 = no answer (KSTA 0 is needrestart's own detection failure).
_distro_needrestart_kernel_pending() {
    local ksta
    ksta=$(awk -F': ' '/^NEEDRESTART-KSTA:/ {print $2; exit}' <<<"$1")
    [[ "$ksta" =~ ^[0-9]+$ ]] || return 2
    (( ksta >= 2 )) && return 0
    (( ksta == 1 )) && return 1
    return 2
}

# Running kernel against the newest installed one: 0 = they differ (the change
# is printed), 1 = the same, 2 = nothing to compare with — no kernel package,
# as in a container, whose kernel belongs to the host.
_distro_kernel_reboot_check() {
    local running latest
    running=$(uname -r)
    latest=$(pkg_installed_kernel) || latest=""
    [[ -n "$running" && -n "$latest" ]] || return 2
    [[ "$running" == "$latest" ]] && return 1
    echo "kernel: $running → $latest"
}

DISTRO_PROC="${DISTRO_PROC:-/proc}"
DISTRO_DPKG_INFO="${DISTRO_DPKG_INFO:-/var/lib/dpkg/info}"

# dnf needs-restarting's NEED_REBOOT in Debian's names. The libraries and daemons
# count while a process still maps a deleted file of theirs (the update put the
# new one at the same path); microcode and firmware, mapped by none, once upgraded.
DISTRO_REBOOT_MAPPED_PKGS=(libc6 libsystemd0 libsystemd-shared systemd dbus dbus-daemon dbus-broker)
DISTRO_REBOOT_BOOTED_PKGS=(intel-microcode amd64-microcode linux-firmware)

# Files some process maps although they were deleted, one path per line, each once.
_distro_deleted_mappings() {
    cat "$DISTRO_PROC"/[0-9]*/maps 2>/dev/null | awk '
        / \(deleted\)$/ {
            p = $0
            for (i = 1; i <= 5; i++) sub(/^[^ ]+ +/, "", p)
            sub(/ \(deleted\)$/, "", p)
            if (p ~ /^\/(usr|lib[^\/]*|bin|sbin)\// && !seen[p]++) print p
        }'
}

# Which of the packages named dpkg unpacked since boot: it rewrites a package's
# file list each time.
_distro_pkgs_unpacked_since_boot() {
    local boot p f m
    boot=$(awk '$1 == "btime" {print $2; exit}' "$DISTRO_PROC/stat" 2>/dev/null)
    [[ "$boot" =~ ^[0-9]+$ ]] || return 0
    for p; do
        for f in "$DISTRO_DPKG_INFO/$p.list" "$DISTRO_DPKG_INFO/$p":*.list; do
            m=$(stat -c %Y "$f" 2>/dev/null) || continue
            if (( m > boot )); then echo "$p"; break; fi
        done
    done
}

# The core packages updated under the running system, one name per line, each
# once (the two lists share none). Reading other processes' maps needs root;
# without it fewer are found.
_distro_debian_core_pkgs_pending() {
    local -a paths=()
    mapfile -t paths < <(_distro_deleted_mappings)
    {
        pkg_file_owners "${paths[@]}"
        _distro_pkgs_unpacked_since_boot "${DISTRO_REBOOT_BOOTED_PKGS[@]}"
    } | awk -v want=" ${DISTRO_REBOOT_MAPPED_PKGS[*]} ${DISTRO_REBOOT_BOOTED_PKGS[*]} " \
        'index(want, " " $0 " ")'
}

# Ubuntu's reboot-required.pkgs, which each asking package appends to and nothing
# prunes: every name once, at its last request, without packages since removed.
_distro_reboot_flag_pkgs() {
    local p rc
    tac "$1" 2>/dev/null | awk 'NF && !seen[$0]++' | tac | while IFS= read -r p; do
        rc=0
        pkg_is_installed "$p" || rc=$?
        (( rc == 1 )) || printf '%s\n' "$p"
    done
}

# Does the host need a reboot? 0 = yes, reasons (packages, or the kernel change)
# on stdout one per line, possibly none; 1 = no; 2 = could not tell. Capture
# with `|| rc=$?`: under a bare `if`, "could not tell" reads as "no".
pkg_reboot_required() {
    local out rc=0
    case "$VPSSEC_DISTRO_FAMILY" in
        debian)
            # The flag comes with update-notifier-common (Ubuntu). Debian does
            # not ship it, so its absence alone proves nothing.
            if [[ -f "$DISTRO_REBOOT_FLAG" ]]; then
                _distro_reboot_flag_pkgs "$DISTRO_REBOOT_FLAG.pkgs"
                return 0
            fi
            rc=2
            if command -v needrestart >/dev/null 2>&1 && out=$(needrestart -k -b 2>/dev/null); then
                rc=0
                _distro_needrestart_kernel_pending "$out" || rc=$?
                (( rc == 0 )) && awk -F': ' '/^NEEDRESTART-KCUR:/ && !c {c=$2} /^NEEDRESTART-KEXP:/ && !e {e=$2}
                        END {if (c != "" && e != "" && c != e) print "kernel: " c " → " e}' <<<"$out"
            fi
            if (( rc == 2 )); then
                rc=0
                _distro_kernel_reboot_check || rc=$?
            fi
            # What a kernel comparison cannot see, and dnf's answer covers on RHEL.
            out=$(_distro_debian_core_pkgs_pending)
            [[ -n "$out" ]] && { printf '%s\n' "$out"; return 0; }
            return "$rc"
            ;;
        rhel)
            # Read the text, not the rc: dnf exits 1 both for "reboot required"
            # and for "No such command" when dnf-plugins-core is missing.
            out=$(_distro_dnf_query needs-restarting -r 2>/dev/null) || true
            if grep -q '^Reboot is required' <<<"$out"; then
                sed -n 's/^ *\* //p' <<<"$out"
                return 0
            fi
            grep -q '^Reboot should not be necessary' <<<"$out" && return 1
            _distro_kernel_reboot_check
            ;;
        arch)
            _distro_kernel_reboot_check
            ;;
        *) return 2 ;;
    esac
}

# Parse one answer out of a merged `apt-config dump`; pure functions of their
# argument, so they test without an apt host. auto_update_status below is the
# SINGLE implementation both the audit and the fix's postcondition must use.
_auto_update_apt_dump_value() {
    awk -F'"' -v key="$2 " 'index($0, key) == 1 {print $2; exit}' <<<"$1"
}

# An APT::Periodic interval as apt.systemd.daily reads it: "always", or days
# with an optional s/m/h/d suffix. Only a bare "0" is off; a word such as "yes"
# makes the script abort, so it is off too.
_auto_update_apt_interval_on() {
    [[ "$1" == "always" ]] || { [[ "$1" =~ ^[0-9]+[smhd]?$ ]] && [[ "$1" != "0" ]]; }
}

# The install half. APT::Periodic::Enable at numeric 0 stops apt.systemd.daily
# altogether, the refresh half included.
_auto_update_apt_periodic_from_dump() {
    local enable
    enable=$(_auto_update_apt_dump_value "$1" APT::Periodic::Enable)
    [[ "$enable" =~ ^[0-9]+$ ]] && (( 10#$enable == 0 )) && return 1
    _auto_update_apt_interval_on "$(_auto_update_apt_dump_value "$1" APT::Periodic::Unattended-Upgrade)"
}

# The refresh half, run by apt-daily.service; the install half never refreshes,
# so without it unattended-upgrade keeps reading the index of the last refresh.
_auto_update_apt_refresh_from_dump() {
    _auto_update_apt_interval_on "$(_auto_update_apt_dump_value "$1" APT::Periodic::Update-Package-Lists)"
}

# Match list elements (`Key:: "value";`) only; skip the empty-list anchor
# (`Key "";`), which apt emits for a cleared list and which used to read as
# "origins are configured".
_auto_update_apt_origins_from_dump() {
    grep -qE '^Unattended-Upgrade::(Origins-Pattern|Allowed-Origins):: "[^"]+";' <<<"$1"
}

# dnf-automatic's switch from download-only to install: libdnf reads a boolean
# as 1/yes/true/on, in any case. Pure, like the apt readers above.
_auto_update_dnf_applies() {
    local val
    val=$(awk -F= '/^[[:space:]]*apply_updates[[:space:]]*=/ {v=$2} END {print v}' <<<"$1")
    val=${val//[[:space:]]/}
    [[ "${val,,}" =~ ^(1|yes|true|on)$ ]]
}

# Is an unattended-update mechanism installed? 0 = yes.
auto_update_installed() {
    case "$VPSSEC_PKG_MGR" in
        apt)    dpkg -l unattended-upgrades 2>/dev/null | grep -q '^ii' ;;
        dnf)    rpm -q dnf-automatic &>/dev/null ;;
        pacman) return 1 ;;   # Arch has no native auto-update mechanism
        *)      return 1 ;;
    esac
}

DISTRO_DNF_AUTOMATIC_CONF="${DISTRO_DNF_AUTOMATIC_CONF:-/etc/dnf/automatic.conf}"

# Effective auto-update state. Echoes one of ok|service_disabled|
# refresh_disabled|periodic_off|no_origins|unsupported|unknown;
# returns 0 iff "ok".
auto_update_status() {
    case "$VPSSEC_PKG_MGR" in
        apt)
            # Timers, not services: the u-u service only flushes at shutdown.
            # apt-daily-upgrade installs; apt-daily refreshes the index it reads.
            if ! systemctl is-enabled apt-daily-upgrade.timer &>/dev/null; then
                echo "service_disabled"; return 1
            fi
            if ! systemctl is-enabled apt-daily.timer &>/dev/null; then
                echo "refresh_disabled"; return 1
            fi
            command -v apt-config >/dev/null 2>&1 || { echo "unknown"; return 1; }
            local dump
            dump=$(apt-config dump 2>/dev/null) || { echo "unknown"; return 1; }
            _auto_update_apt_periodic_from_dump "$dump" || { echo "periodic_off"; return 1; }
            _auto_update_apt_refresh_from_dump "$dump"  || { echo "refresh_disabled"; return 1; }
            _auto_update_apt_origins_from_dump "$dump"  || { echo "no_origins"; return 1; }
            echo "ok"; return 0
            ;;
        dnf)
            command -v systemctl >/dev/null 2>&1 || { echo "unknown"; return 1; }
            # The -install timer installs whatever automatic.conf says; the
            # plain one only when apply_updates is true.
            systemctl is-enabled dnf-automatic-install.timer &>/dev/null && { echo "ok"; return 0; }
            if ! systemctl is-enabled dnf-automatic.timer &>/dev/null; then
                echo "service_disabled"; return 1
            fi
            [[ -r "$DISTRO_DNF_AUTOMATIC_CONF" ]] || { echo "unknown"; return 1; }
            _auto_update_dnf_applies "$(<"$DISTRO_DNF_AUTOMATIC_CONF")" \
                || { echo "periodic_off"; return 1; }
            echo "ok"; return 0
            ;;
        pacman)
            echo "unsupported"; return 1   # rolling release; no security-only channel
            ;;
        *) echo "unknown"; return 1 ;;
    esac
}

# Is a specific package installed? 0 = installed, 1 = not installed,
# 2 = cannot determine (no query tool for this pkg manager).
pkg_is_installed() {
    local pkg="$1"
    case "$VPSSEC_PKG_MGR" in
        apt)
            command -v dpkg-query >/dev/null 2>&1 || return 2
            dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -q '^install ok installed$'
            ;;
        dnf)
            command -v rpm >/dev/null 2>&1 || return 2
            rpm -q "$pkg" &>/dev/null
            ;;
        pacman)
            command -v pacman >/dev/null 2>&1 || return 2
            pacman -Q "$pkg" &>/dev/null
            ;;
        *) return 2 ;;
    esac
}

# The packages among $@ not installed now, one per line. "Cannot determine"
# counts as installed, so an undo hint never removes what the host already had.
pkg_missing() {
    local p rc
    for p in "$@"; do
        rc=0
        pkg_is_installed "$p" || rc=$?
        (( rc == 1 )) && echo "$p"
    done
    return 0
}

# The packages dpkg says own the files named, a name per line without its architecture,
# each once, in one query; a /usr path is asked by its pre-merged spelling too. Unowned
# files, and hosts without dpkg, add nothing.
pkg_file_owners() {
    [[ "$VPSSEC_PKG_MGR" == apt ]] && (( $# )) || return 0
    local -a q=()
    local p
    for p; do
        q+=("$p")
        [[ "$p" =~ ^/usr/(lib|lib64|bin|sbin)/ ]] && q+=("${p#/usr}")
    done
    LC_ALL=C dpkg-query -S -- "${q[@]}" 2>/dev/null | awk -F': ' '
        !/^diversion / { n = split($1, o, ", ")
                         for (i = 1; i <= n; i++) { sub(/:.*/, "", o[i]); if (!seen[o[i]]++) print o[i] } }'
    return 0
}

# Does an installed package own this file? 0 = owned, 1 = not, 2 = cannot
# determine. Callers MUST invoke this in a tested context (`if` / `&&`).
file_owned_by_package() {
    local path="$1"
    case "$VPSSEC_PKG_MGR" in
        apt)
            command -v dpkg-query >/dev/null 2>&1 || return 2
            dpkg-query -S "$path" &>/dev/null && return 0
            # usrmerge: dpkg stores some files under the pre-merge path and
            # does not resolve /bin -> /usr/bin, so retry the aliased path
            # before concluding the binary is orphaned.
            local alt=""
            case "$path" in
                /usr/bin/*)  alt="/bin/${path#/usr/bin/}" ;;
                /usr/sbin/*) alt="/sbin/${path#/usr/sbin/}" ;;
                /bin/*)      alt="/usr/bin/${path#/bin/}" ;;
                /sbin/*)     alt="/usr/sbin/${path#/sbin/}" ;;
            esac
            [[ -n "$alt" ]] && dpkg-query -S "$alt" &>/dev/null && return 0
            return 1
            ;;
        dnf)
            command -v rpm >/dev/null 2>&1 || return 2
            rpm -qf "$path" &>/dev/null
            ;;
        pacman)
            command -v pacman >/dev/null 2>&1 || return 2
            pacman -Qo "$path" &>/dev/null
            ;;
        *) return 2 ;;
    esac
}

# Print the package owning the file PATH resolves to, if its content still
# matches that package's recorded sum: 0 = verified, 1 = not owned, modified or
# unsummed, 2 = cannot tell (no tool). Call it in a tested context.
file_package_verified() {
    local real out pkg cand sums want have alt="" db
    real=$(readlink -f -- "$1" 2>/dev/null) && [[ -f "$real" ]] || return 1
    case "$VPSSEC_PKG_MGR" in
        apt)
            command -v dpkg-query >/dev/null 2>&1 || return 2
            # readlink resolved /lib -> /usr/lib, while dpkg may hold the
            # pre-usrmerge spelling: ask for both.
            case "$real" in
                /usr/lib/*|/usr/lib64/*|/usr/bin/*|/usr/sbin/*) alt="${real#/usr}" ;;
            esac
            for cand in "$real" ${alt:+"$alt"}; do
                out=$(dpkg-query -S -- "$cand" 2>/dev/null) || continue
                pkg=$(P="$cand" awk -F': ' '$2 == ENVIRON["P"] && $1 !~ /^diversion by / {
                    sub(/,.*/, "", $1); print $1; exit }' <<<"$out")
                [[ -n "$pkg" ]] || continue
                # dpkg --verify prints nothing for a file it has no sum for, so
                # the sum is read and compared here: md5sums, or for a conffile
                # (anything under /etc a package ships) its Conffiles entry.
                sums=$(dpkg-query --control-show "$pkg" md5sums 2>/dev/null) || sums=""
                want=$(P="${cand#/}" awk 'substr($0, 35) == ENVIRON["P"] { print $1; exit }' <<<"$sums")
                if [[ -z "$want" ]]; then
                    sums=$(dpkg-query -W -f="\${Conffiles}\n" "$pkg" 2>/dev/null) || sums=""
                    want=$(P="$cand" awk '$1 == ENVIRON["P"] && length($2) == 32 { print $2; exit }' <<<"$sums")
                fi
                have=$(md5sum < "$real") || return 2
                [[ -n "$want" && "${have%% *}" == "$want" ]] || return 1
                echo "${pkg%%:*}"
                return 0
            done
            return 1
            ;;
        dnf)
            command -v rpm >/dev/null 2>&1 || return 2
            out=$(rpm -qf --qf '%{NAME}\n' -- "$real" 2>/dev/null) || return 1
            # rpm -V exits non-zero for any file of the package that differs,
            # so its verdict on this one is read from the output.
            sums=$(rpm -Vf -- "$real" 2>/dev/null) || true
            P="$real" awk '$NF == ENVIRON["P"] { bad = 1 } END { exit bad }' <<<"$sums" || return 1
            echo "${out%%$'\n'*}"
            ;;
        pacman)
            command -v pacman >/dev/null 2>&1 || return 2
            pkg=$(pacman -Qqo -- "$real" 2>/dev/null) || return 1
            pkg="${pkg%%$'\n'*}"
            out=$(pacman -Q -- "$pkg" 2>/dev/null) || return 1
            # The sum is read from the local database's mtree, as dpkg's md5sums
            # are: pacman -Qkk names only mismatches, so an unsummed file passes.
            db=$(pacman-conf DBPath 2>/dev/null) || db=/var/lib/pacman/
            sums=$(gzip -dc -- "${db%/}/local/${pkg}-${out#* }/mtree" 2>/dev/null) || return 1
            want=$(P="./${real#/}" awk '$1 == ENVIRON["P"] {
                for (i = 2; i <= NF; i++) if ($i ~ /^sha256digest=/) { print substr($i, 14); exit } }' <<<"$sums")
            have=$(sha256sum < "$real") || return 2
            [[ -n "$want" && "${have%% *}" == "$want" ]] || return 1
            echo "$pkg"
            ;;
        *) return 2 ;;
    esac
}

# A command that searches the changelog of installed package $1 for the
# extended regex $2; status 1 where packages carry no distribution changelog.
pkg_changelog_grep_hint() {
    case "$VPSSEC_PKG_MGR" in
        apt) echo "zgrep -E '$2' /usr/share/doc/$1/changelog.Debian.gz" ;;
        dnf) echo "rpm -q --changelog $1 | grep -E '$2'" ;;
        *) return 1 ;;
    esac
}

# Per-family package names for baseline.sh's insecure-legacy-server scan.
# The RHEL/Arch lists are best-effort and unconfirmed on real hosts.
distro_insecure_packages() {
    case "$VPSSEC_DISTRO_FAMILY" in
        debian)
            echo "telnetd inetutils-telnetd telnet-server rsh-server rsh-redone-server fingerd nis ypbind ypserv tftpd tftpd-hpa atftpd talkd ntalkd rwhod"
            ;;
        rhel)
            echo "telnet-server rsh-server ypserv ypbind tftp-server talk-server finger-server rusers-server rwho"
            ;;
        arch)
            echo "rsh tftp-hpa"
            ;;
        *) echo "" ;;
    esac
}

# The command to SUGGEST to the operator; vpssec never runs these. Never
# write `apt install` into a suggestion: the audit supports three families.
# Returns non-zero and prints nothing when the manager is unknown.
pkg_install_hint() {
    (( $# )) || return 1
    case "$VPSSEC_PKG_MGR" in
        apt)    echo "apt install $*" ;;
        dnf)    echo "dnf install $*" ;;
        pacman) echo "pacman -S $*" ;;
        zypper) echo "zypper install $*" ;;
        *)      return 1 ;;
    esac
}

# Never `pacman -Sy` alone: Arch does not support partial upgrades.
pkg_refresh_hint() {
    case "$VPSSEC_PKG_MGR" in
        apt)    echo "apt-get update" ;;
        dnf)    echo "dnf makecache" ;;
        pacman) echo "pacman -Syu" ;;
        zypper) echo "zypper refresh" ;;
        *)      return 1 ;;
    esac
}

pkg_remove_hint() {
    (( $# )) || return 1
    case "$VPSSEC_PKG_MGR" in
        # purge, not remove: leaving a disabled service's config behind is
        # what makes it come back on the next reinstall.
        apt)    echo "apt purge $*" ;;
        dnf)    echo "dnf remove $*" ;;
        pacman) echo "pacman -Rns $*" ;;
        zypper) echo "zypper remove $*" ;;
        *)      return 1 ;;
    esac
}

# Package names for the given COMMANDS, to feed pkg_install_hint. A command
# name is not a package name — `apt install ss` fails on Debian too.
# Unmapped names pass through, which is right for jq, sed, tar and grep.
distro_packages_for_commands() {
    local cmd pkg out=()
    for cmd in "$@"; do
        case "$cmd" in
            ss)
                # iproute on RHEL, iproute2 everywhere else.
                [[ "$VPSSEC_DISTRO_FAMILY" == "rhel" ]] && pkg=iproute || pkg=iproute2
                ;;
            systemctl) pkg=systemd ;;
            ps|pgrep)
                case "$VPSSEC_DISTRO_FAMILY" in
                    rhel|arch) pkg=procps-ng ;;
                    *)         pkg=procps ;;
                esac
                ;;
            # mawk provides awk on Debian and gawk is available there too;
            # gawk is the one name that resolves on all four families.
            awk)       pkg=gawk ;;
            *)         pkg="$cmd" ;;
        esac
        out+=("$pkg")
    done
    printf '%s\n' "${out[*]}"
}

# The file-integrity package to recommend, or empty where the distro has
# none in its own repositories (AIDE is AUR-only on Arch).
# Empty means "name the tools, do not name a command".
distro_integrity_package() {
    case "$VPSSEC_DISTRO_FAMILY" in
        debian|rhel|suse) echo "aide" ;;
        *)                echo "" ;;
    esac
}

# --- Firewall primitives (read-only) ---

DISTRO_UFW_DEFAULTS="${DISTRO_UFW_DEFAULTS:-/etc/default/ufw}"

# Value of $1 in ufw's defaults file, read as data rather than sourced; empty
# when the file or the key is absent. The last assignment wins, as in a shell.
fw_ufw_default() {
    [[ -r "$DISTRO_UFW_DEFAULTS" ]] || return 0
    K="$1" awk '$0 ~ ("^[ \t]*" ENVIRON["K"] "=") { v = substr($0, index($0, "=") + 1) }
         END { gsub(/^[ \t"\047]+|[ \t"\047]+$/, "", v); print v }' "$DISTRO_UFW_DEFAULTS"
}

# Does ufw's defaults file turn its IPv6 filtering on? Read as ufw reads it: the
# last IPV6= wins, in any case, and no such line is off.
fw_ufw_ipv6_on() {
    local v
    v=$(fw_ufw_default IPV6)
    [[ "${v,,}" == yes ]]
}

# The file ufw hands to `sysctl -p` each time it starts or reloads: IPT_SYSCTL
# in its defaults. Empty when none is named.
fw_ufw_sysctl_file() { fw_ufw_default IPT_SYSCTL; }

# With IPV6 off, ufw drops all IPv6 (policies DROP, loopback alone admitted) each time it starts
# wherever `ip6tables -L INPUT -n` works, and filters no IPv6 where that fails. $1 = now: that
# drop is also in force, the INPUT policy DROP.
fw_ufw_ipv6_dropped() {
    local out
    out=$(ip6tables -L INPUT -n 2>/dev/null) || return 1
    [[ "${1:-}" != now || "$out" == "Chain INPUT (policy DROP"* ]]
}

# Chains walked as netfilter walks them, for the two classifiers below: walk(c) follows chain c's
# rules in order (nrules[c]; verb, uncond, target per rule) to "drop", "accept", or "" when the
# packet falls off its end. A drop that only some packets reach sets `some` instead.
_FW_AWK_WALK='
function walk(c, depth,    i, r, v) {
    if (depth > 8) { some = 1; return "" }
    for (i = 1; i <= nrules[c]; i++) {
        v = verb[c, i]
        if (v == "jump" || v == "goto") {
            if (!(target[c, i] in nrules)) { some = 1; continue }
            r = walk(target[c, i], depth + 1)
            if (!uncond[c, i]) { if (r == "drop") some = 1; continue }
            if (r != "" || v == "goto") return r
        } else if (v == "queue") {
            some = 1
            if (uncond[c, i]) return "accept"
        } else if (!uncond[c, i]) {
            if (v == "drop") some = 1
        } else if (v == "return") {
            return ""
        } else if (v != "") {
            return v
        }
    }
    return ""
}'

# How nft's input hooks (ruleset on stdin) treat a packet no rule admits: 0 dropped (drop policy,
# or an unconditional drop or reject reached), 2 only some dropped, 1 none. $1 = ip6: ip6 and inet
# tables count, else ip and inet. fail2ban's table, ufw's and tailscale's chains are no firewall.
_fw_nft_input_filters() {
    FAM="${1:-ip}" awk "$_FW_AWK_WALK"'
        /^[ \t]*table[ \t]/ {
            skip = ($3 == "f2b-table" || ($2 != "inet" && $2 != ENVIRON["FAM"]))
            tbl = $2 " " $3
            cur = ""
            next
        }
        /^[ \t]*chain[ \t]/ {
            cur = skip ? "" : tbl SUBSEP $2
            if (cur != "") nrules[cur] += 0
            next
        }
        cur == "" { next }
        /^[ \t]*[}][ \t]*$/ { cur = ""; next }
        /^[ \t]*type[ \t]/ {
            if ($0 ~ /hook[ \t]+input/) base[cur] = ($0 ~ /policy[ \t]+drop/) ? "drop" : "accept"
            next
        }
        /(jump|goto)[ \t]+(f2b-|ufw6?-|ts-)/ { next }
        {
            # The rule without what matches nothing: a comment, a counter, a log statement.
            r = $0
            gsub(/comment "[^"]*"|counter( packets [0-9]+ bytes [0-9]+)?/, "", r)
            gsub(/log( (prefix "[^"]*"|level [a-z]+|flags [a-z,]+|group [0-9]+|snaplen [0-9]+|queue-threshold [0-9]+))*/, "", r)
            gsub(/^[ \t]+|[ \t]+$/, "", r)
            n = ++nrules[cur]
            uncond[cur, n] = 1
            if (r ~ /^(drop|reject( with .*)?|xt target "REJECT")$/) verb[cur, n] = "drop"
            else if (r == "accept" || r == "return") verb[cur, n] = r
            else if (r ~ /^queue( |$)/) verb[cur, n] = "queue"
            else if (r ~ /^(jump|goto)[ \t]+[^ \t]+$/) {
                split(r, w, /[ \t]+/)
                verb[cur, n] = w[1]
                target[cur, n] = tbl SUBSEP w[2]
            } else {
                uncond[cur, n] = 0
                if (match(r, /(^|[ \t])(jump|goto)[ \t]+[^ \t;,}]+/)) {
                    j = substr(r, RSTART, RLENGTH)
                    sub(/^[ \t]+/, "", j)
                    split(j, w, /[ \t]+/)
                    verb[cur, n] = w[1]
                    target[cur, n] = tbl SUBSEP w[2]
                } else if (tolower(r) ~ /(^|[^a-z_-])(drop|reject|queue)([^a-z_-]|$)/) verb[cur, n] = "drop"
            }
        }
        END {
            for (c in base) {
                r = walk(c, 0)
                if (r == "") r = base[c]
                if (r == "drop") exit 0
            }
            rc = some ? 2 : 1
            exit rc
        }
    '
}

# The same answer from `iptables -S` (or ip6tables) on stdin, for its INPUT chain. Jumps into
# fail2ban, ufw and tailscale chains are skipped, as above.
_fw_iptables_input_filters() {
    awk "$_FW_AWK_WALK"'
        $1 == "-P" && $2 == "INPUT" { policy = $3; next }
        $1 == "-N" { nrules[$2] += 0; next }
        $1 != "-A" { next }
        {
            # A comment matches nothing: a rule with only that before its target is unconditional.
            r = $0
            gsub(/ -m comment --comment ("[^"]*"|[^ ]+)/, "", r)
            k = split(r, f, " ")
            i = 3
            while (i < k && f[i] != "-j" && f[i] != "-g") i++
            t = (i < k) ? f[i + 1] : ""
            if (t ~ /^(f2b-|ufw6?-|ts-)/) next
            n = ++nrules[$2]
            uncond[$2, n] = (i == 3)
            if (t == "DROP" || t == "REJECT") verb[$2, n] = "drop"
            else if (t == "ACCEPT") verb[$2, n] = "accept"
            else if (t == "RETURN") verb[$2, n] = "return"
            else if (t ~ /^(NF)?QUEUE$/) verb[$2, n] = "queue"
            else if (t != "" && t !~ /^(LOG|NFLOG|ULOG|MARK|CONNMARK|CT|TRACE|AUDIT|SET|CLASSIFY|TCPMSS)$/) {
                verb[$2, n] = (f[i] == "-g") ? "goto" : "jump"
                target[$2, n] = t
            }
        }
        END {
            r = walk("INPUT", 0)
            if (r == "") r = (policy == "DROP") ? "drop" : "accept"
            rc = (r == "drop") ? 0 : (some ? 2 : 1)
            exit rc
        }
    '
}

# firewalld's own CLI ships with it; a seam of its own so tests decide it.
_fw_firewalld_installed() {
    command -v firewall-cmd >/dev/null 2>&1
}

# Active firewall backend, the first of ufw|firewalld|nftables|iptables found; nftables and iptables
# only while their input hook drops what no rule admits. Else partial (rules drop only some packets)
# or none. A failed query with no backend found returns 1 and prints nothing, never "none".
fw_backend() {
    local out failed=0 some=0 rc
    # LC_ALL=C: ufw gettext-translates "Status: active" under a non-C locale
    # (e.g. zh_CN "状态： 激活"); without it an active UFW is misdetected and
    # the probe falls through to "nftables" (ufw's chains make nft non-empty).
    if check_command ufw; then
        if out=$(LC_ALL=C ufw status 2>/dev/null); then
            grep -q "Status: active" <<<"$out" && { echo "ufw"; return 0; }
        else
            failed=1
        fi
    fi
    # is-active exits 3 for inactive, failed or absent units (4 per LSB): a
    # plain "no". Any other failure is a query that failed, which counts only
    # where firewalld is installed; elsewhere it would flag every container.
    local fwd_rc=0
    systemctl is-active --quiet firewalld 2>/dev/null || fwd_rc=$?
    (( fwd_rc == 0 )) && { echo "firewalld"; return 0; }
    if (( fwd_rc != 3 && fwd_rc != 4 )) && _fw_firewalld_installed; then
        failed=1
    fi
    if check_command nft; then
        if out=$(nft list ruleset 2>/dev/null); then
            rc=0
            _fw_nft_input_filters <<<"$out" || rc=$?
            (( rc == 0 )) && { echo "nftables"; return 0; }
            (( rc == 2 )) && some=1
        else
            failed=1
        fi
    fi
    if check_command iptables; then
        if out=$(iptables -S 2>/dev/null); then
            rc=0
            _fw_iptables_input_filters <<<"$out" || rc=$?
            (( rc == 0 )) && { echo "iptables"; return 0; }
            (( rc == 2 )) && some=1
        else
            failed=1
        fi
    fi
    (( failed == 0 )) || return 1
    (( some == 0 )) || { echo "partial"; return 0; }
    echo "none"
}

# Is IPv6 input filtered: 0 yes, 1 no, 2 cannot tell. Built on fw_backend: ufw filters IPv6 by
# rule with IPV6=yes, firewalld covers both stacks; otherwise, ufw's drop of all IPv6 included,
# an ip6/inet input hook or ip6tables' INPUT has to drop what no rule admits.
fw_ipv6_filtered() {
    local backend out failed=0
    backend=$(fw_backend) || return 2
    case "$backend" in
        ufw)
            [[ -r "$DISTRO_UFW_DEFAULTS" ]] || return 2
            fw_ufw_ipv6_on && return 0
            ;;
        firewalld) return 0 ;;
    esac
    if check_command nft; then
        if out=$(nft list ruleset 2>/dev/null); then
            _fw_nft_input_filters ip6 <<<"$out" && return 0
        else
            failed=1
        fi
    fi
    if command -v ip6tables >/dev/null 2>&1; then
        if out=$(ip6tables -S 2>/dev/null); then
            _fw_iptables_input_filters <<<"$out" && return 0
        else
            failed=1
        fi
    fi
    (( failed == 0 )) || return 2
    return 1
}

# --- Path / config-location primitives ---

# syslog-style log files (under /var/log) to existence-check for the
# logrotate audit. RHEL/Arch route most logging through journald, so the
# list is short there.
distro_log_paths() {
    case "$VPSSEC_DISTRO_FAMILY" in
        debian) echo "syslog auth.log dpkg.log" ;;
        rhel)   echo "messages secure" ;;
        arch)   echo "pacman.log" ;;
        *)      echo "" ;;
    esac
}

# Per-user crontab spool directory.
cron_spool_dir() {
    case "$VPSSEC_DISTRO_FAMILY" in
        debian) echo "/var/spool/cron/crontabs" ;;
        *)      echo "/var/spool/cron" ;;   # cronie (RHEL, Arch)
    esac
}

# PAM files where a session-stack pam_umask line can live (newline-separated;
# caller existence-checks each). RHEL ships it in postlogin and Arch in
# system-login, so a Debian-only list reads "not enabled" on both.
pam_session_files() {
    case "$VPSSEC_DISTRO_FAMILY" in
        debian) printf '%s\n' /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive ;;
        rhel)   printf '%s\n' /etc/pam.d/postlogin /etc/pam.d/system-auth /etc/pam.d/password-auth ;;
        arch)   printf '%s\n' /etc/pam.d/system-login ;;
        *)      printf '%s\n' /etc/pam.d/common-session /etc/pam.d/postlogin /etc/pam.d/system-login ;;
    esac
}

# RHEL/Arch SUID paths beyond filesystem.sh's Debian-pathed base whitelist.
# Best-effort; refine against real hosts.
distro_suid_whitelist() {
    case "$VPSSEC_DISTRO_FAMILY" in
        rhel)
            printf '%s\n' \
                /usr/libexec/openssh/ssh-keysign \
                /usr/libexec/dbus-1/dbus-daemon-launch-helper \
                /usr/bin/fusermount /usr/bin/fusermount3 \
                /usr/sbin/mount.nfs /usr/sbin/grub2-set-bootflag \
                /usr/libexec/cockpit-session
            ;;
        arch)
            printf '%s\n' \
                /usr/lib/ssh/ssh-keysign \
                /usr/lib/polkit-1/polkit-agent-helper-1 \
                /usr/lib/dbus-daemon-launch-helper \
                /usr/bin/fusermount /usr/bin/fusermount3 \
                /usr/bin/mount.nfs
            ;;
        *) : ;;   # Debian base list already covers these
    esac
}

# Extra legitimate SGID paths (util-linux / utempter locations differ).
distro_sgid_whitelist() {
    case "$VPSSEC_DISTRO_FAMILY" in
        rhel)
            printf '%s\n' \
                /usr/libexec/utempter/utempter \
                /usr/libexec/openssh/ssh-keysign \
                /usr/bin/write /usr/bin/wall
            ;;
        arch)
            printf '%s\n' \
                /usr/bin/unix_chkpwd \
                /usr/lib/utempter/utempter \
                /usr/bin/write /usr/bin/wall
            ;;
        *) : ;;
    esac
}

# Extra legitimate file-capability entries, in FS_CAPS_WHITELIST's
# "path:caps:packages" form.
distro_caps_whitelist() {
    case "$VPSSEC_DISTRO_FAMILY" in
        rhel)
            printf '%s\n' \
                '/usr/sbin/mtr-packet:cap_net_raw:mtr' \
                '/usr/sbin/suexec:cap_setuid,cap_setgid:httpd-core|httpd' \
                '/usr/bin/newgidmap:cap_setgid:shadow-utils' \
                '/usr/bin/newuidmap:cap_setuid:shadow-utils' \
                '/usr/libexec/sssd/*:cap_dac_read_search:sssd-*' \
                '/usr/libexec/gstreamer-1.0/gst-ptp-helper:cap_net_admin,cap_net_bind_service,cap_sys_nice:gstreamer1'
            ;;
        arch)
            printf '%s\n' \
                '/usr/bin/mtr-packet:cap_net_bind_service,cap_net_raw:mtr' \
                '/usr/bin/newgidmap:cap_setgid:shadow' \
                '/usr/bin/newuidmap:cap_setuid:shadow' \
                '/usr/lib/gstreamer-1.0/gst-ptp-helper:cap_net_admin,cap_net_bind_service:gstreamer'
            ;;
        *) : ;;
    esac
}

# Eager init: populate the globals at source time (parent shell) so every
# module and subshell inherits them. Guarded so it can never abort the
# source under `set -e`.
distro_detect || true
