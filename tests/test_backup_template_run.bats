#!/usr/bin/env bats
# Runs the generated restic / borg scripts against argv-recording stubs: what they
# create, prune and refuse. Real borg 1.2 / 1.4 and restic 0.12–0.18 agree on the
# flags and exit codes asserted here; CI has neither tool.

load helpers.bash

setup() {
    _vpssec_load
    i18n_load en_US
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/backup.sh"
    _backup_fix_generate_templates >/dev/null

    mkdir -p "$BATS_TEST_TMPDIR/present"
    _vpssec_stub hostname 0 db01
}

# Copy template $1 to a runnable script: log into the test dir, back up one path
# that exists and one that does not, and a real passphrase unless $2 is "keep".
_script() {
    local s="$BATS_TEST_TMPDIR/$1"
    sed -e "s|^LOG_FILE=.*|LOG_FILE=\"$BATS_TEST_TMPDIR/backup.log\"|" \
        -e "s|^    \"/etc\"\$|    \"$BATS_TEST_TMPDIR/present\"|" \
        -e "s|^    \"/var/www\"\$|    \"$BATS_TEST_TMPDIR/absent\"|" \
        -e '/^    "\/home"$/d' -e '/^    "\/opt"$/d' \
        "$BACKUP_TEMPLATES_DIR/$1" > "$s"
    [[ "${2:-}" == keep ]] || sed -i 's|"CHANGE-ME-BEFORE-USE"   #|"test-passphrase"   #|' "$s"
    printf '%s\n' "$s"
}

# borg answering `info` with $1 and `create` with $2.
_stub_borg() {
    _vpssec_stub_script borg <<EOF
case "\$1" in
    info) exit $1 ;;
    create) exit $2 ;;
esac
exit 0
EOF
}

# restic answering `cat config` with $1 and `backup` with $2.
_stub_restic() {
    _vpssec_stub_script restic <<EOF
case "\$1" in
    cat) exit $1 ;;
    backup) exit $2 ;;
esac
exit 0
EOF
}

# The word after flag $2 in the first recorded call of `$1 $3`.
_arg_after() {
    _vpssec_stub_calls | awk -v c="$1 $3" -v f="$2" \
        'index($0, c " ") == 1 { for (i = 1; i < NF; i++) if ($i == f) { print $(i + 1); exit } }'
}

# True if `$1 $2` (tool and subcommand) was run.
_sub() {
    grep -qE "^$1 $2( |\$)" "$VPSSEC_STUB_LOG"
}

# ---- borg -------------------------------------------------------------------

@test "borg: prune considers only this host's archives of the script's own naming" {
    _stub_borg 0 0
    run bash "$(_script borg-backup.sh)"
    [ "$status" -eq 0 ]

    local made glob
    made=$(_vpssec_stub_calls | awk '/^borg create / { for (i = 1; i <= NF; i++) if ($i ~ /::/) { sub(/.*::/, "", $i); print $i } }')
    glob=$(_arg_after borg --glob-archives prune)
    [[ -n "$made" && -n "$glob" ]]
    # shellcheck disable=SC2053 # $glob is the pattern under test
    [[ "$made" == $glob ]]
    local other
    for other in db01-b-20260101-030000 other-20260101-030000 db01-manual db01-20260101; do
        # shellcheck disable=SC2053
        [[ "$other" != $glob ]]
    done
}

@test "borg: an unreachable repository fails the run and nothing is initialized or written" {
    # borg info answers 2 both for a missing repository and for a mount point
    # that did not come up, which is the case this must not paper over.
    _stub_borg 2 0
    run bash "$(_script borg-backup.sh)"
    [ "$status" -ne 0 ]
    [[ "$output" == *"repository not reachable"* ]]
    _vpssec_refute _sub borg init
    _vpssec_refute _sub borg create
    _vpssec_refute _sub borg prune
    _vpssec_refute grep -q 'completed successfully' "$BATS_TEST_TMPDIR/backup.log"
}

@test "borg: the placeholder passphrase stops the run before borg is asked anything" {
    _stub_borg 0 0
    run bash "$(_script borg-backup.sh keep)"
    [ "$status" -ne 0 ]
    [[ "$output" == *"placeholder"* ]]
    _vpssec_refute _vpssec_stub_called borg
}

@test "borg: a create warning (exit 1) still prunes and compacts, and the run says so" {
    _stub_borg 0 1
    run bash "$(_script borg-backup.sh)"
    [ "$status" -eq 1 ]
    _sub borg prune
    _sub borg compact
    [[ "$output" == *"completed with warnings"* ]]
}

@test "borg: a create error (exit 2) stops before anything is pruned" {
    _stub_borg 0 2
    run bash "$(_script borg-backup.sh)"
    [ "$status" -eq 2 ]
    _vpssec_refute _sub borg prune
    _vpssec_refute _sub borg compact
}

@test "borg: a listed path this host does not have is left out of the archive" {
    _stub_borg 0 0
    run bash "$(_script borg-backup.sh)"
    [ "$status" -eq 0 ]
    _vpssec_stub_called borg "create .*$BATS_TEST_TMPDIR/present"
    _vpssec_refute _vpssec_stub_called borg "create .*$BATS_TEST_TMPDIR/absent"
    grep -q "Skipping $BATS_TEST_TMPDIR/absent: not present" "$BATS_TEST_TMPDIR/backup.log"
}

# ---- restic -----------------------------------------------------------------

@test "restic: an unreachable repository fails the run and nothing is initialized or written" {
    _stub_restic 10 0
    run bash "$(_script restic-backup.sh)"
    [ "$status" -ne 0 ]
    [[ "$output" == *"repository not reachable"* ]]
    _vpssec_refute _sub restic init
    _vpssec_refute _sub restic backup
    _vpssec_refute _sub restic forget
}

@test "restic: forget is limited to this host and to the snapshots this script tagged" {
    _stub_restic 0 0
    run bash "$(_script restic-backup.sh)"
    [ "$status" -eq 0 ]
    [ "$(_arg_after restic --host forget)" = db01 ]
    local tag
    tag=$(_arg_after restic --tag backup)
    [ -n "$tag" ]
    [ "$(_arg_after restic --tag forget)" = "$tag" ]
}

@test "restic: an incomplete snapshot (exit 3) still prunes; a failed one (exit 1) does not" {
    _stub_restic 0 3
    run bash "$(_script restic-backup.sh)"
    [ "$status" -eq 3 ]
    _sub restic forget
    [[ "$output" == *"completed with warnings"* ]]

    : > "$VPSSEC_STUB_LOG"
    _stub_restic 0 1
    run bash "$(_script restic-backup.sh)"
    [ "$status" -eq 1 ]
    _vpssec_refute _sub restic forget
}
