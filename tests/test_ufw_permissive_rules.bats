#!/usr/bin/env bats
# The permissive-rule audit reads the rule table of `ufw status`, a shape no
# other suite's ufw stub prints. The fixture is real ufw 0.36.2 output
# (Debian 12, LC_ALL=C), trailing spaces and the IPv6 twins included.

load helpers.bash

setup() {
    _vpssec_load core/state.sh core/security_levels.sh
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/ufw.sh"
    i18n_load en_US
    state_init
    unset LC_ALL
    export VPSSEC_TEST_UFW_STATUS="$(_vpssec_repo_root)/tests/fixtures/ufw-status-debian12.txt"
    # sshd on 22 unless a test moves it: SSH's own rules are never "permissive".
    SSH_CONFIG="$BATS_TEST_TMPDIR/sshd_config"
    SSH_DROPIN_DIR="$BATS_TEST_TMPDIR/sshd_config.d"
    : > "$SSH_CONFIG"
    _vpssec_stub_sshd_merging
    # get_ssh_ports asks systemd before sshd: with no stub the host's own
    # ssh.socket answers, and the CI runner's is active on 22.
    _vpssec_stub systemctl 3
    # ufw's rule store, where app profiles are resolved to ports; none unless a
    # test gives one.
    UFW_USER_RULES="$BATS_TEST_TMPDIR/absent/user.rules"
    UFW_USER6_RULES="$BATS_TEST_TMPDIR/absent/user6.rules"
    # Only the C locale gets the English table: ufw translates ALLOW and
    # Anywhere, and a translated table matches nothing below.
    _vpssec_stub_script ufw <<'SH'
[[ "$1" == status && "${LC_ALL:-}" == C ]] && cat "$VPSSEC_TEST_UFW_STATUS"
exit 0
SH
}

_flagged() { _ufw_find_permissive_rules | sort -u; }

@test "permissive rules: a database port open to anywhere is named" {
    run _flagged
    [[ "$output" == *"3306 (MySQL) open to Anywhere"* ]]
}

@test "permissive rules: a non-standard port open to anywhere is listed for review" {
    run _flagged
    [[ "$output" == *"2222/tcp open to Anywhere (review if needed)"* ]]
}

@test "permissive rules: SSH, one admin address and an outbound rule are not flagged" {
    # The table also holds 22/tcp from anywhere, an allow from 203.0.113.9 and
    # ALLOW OUT for 8080 and 9100; none of them exposes a service to the world.
    run _flagged
    [ "$output" = "2222/tcp open to Anywhere (review if needed)
3306 (MySQL) open to Anywhere" ]
}

@test "permissive rules: the port sshd moved to is SSH, not a rule to review" {
    # ufw.enable adds `2222/tcp # SSH (vpssec)` itself; flagging it next audit
    # contradicted the fix that wrote it.
    printf 'Port 2222\n' > "$SSH_CONFIG"
    run _flagged
    [ "$output" = "3306 (MySQL) open to Anywhere" ]
}

# A rule table holding these lines, in ufw 0.36.2's columns.
_ufw_table() {
    printf '%s\n' 'Status: active' '' \
        'To                         Action      From' \
        '--                         ------      ----' "$@" > "$BATS_TEST_TMPDIR/ufw-status"
    VPSSEC_TEST_UFW_STATUS="$BATS_TEST_TMPDIR/ufw-status"
}

@test "permissive rules: a comment that reads like a rule changes nothing" {
    # The match took the comment's "ALLOW Anywhere" for the rule's: one address
    # read as the world, a DENY as an ALLOW, the comment's last word as the port.
    _ufw_table \
        '8443/tcp                   ALLOW       203.0.113.9                # was ALLOW Anywhere' \
        '6379                       DENY        Anywhere                   # DENY, not ALLOW Anywhere'
    run _flagged
    [ "$status" -eq 0 ]
    [ -z "$output" ]
}

@test "permissive rules: a sensitive port rate-limited from anywhere is still open to it" {
    # LIMIT only slows a client down; the generic pass skips sensitive ports,
    # so a LIMIT on one was reported by neither.
    _ufw_table \
        '5432/tcp                   LIMIT       Anywhere                  ' \
        '6379/udp                   LIMIT       Anywhere                  '
    run _flagged
    [[ "$output" == *"5432 (PostgreSQL) open to Anywhere"* ]]
    [[ "$output" == *"6379/udp (Redis) open to Anywhere"* ]]
}

@test "permissive rules: a rule and its (v6) twin are one entry" {
    run _ufw_find_permissive_rules
    [ "$(grep -c '2222/tcp' <<<"$output")" -eq 1 ]
}

# Real ufw 0.36.2 output with app profiles, interface rules (one on a VLAN name
# with a dot), an allow-all, destination-address rules and a range (LC_ALL=C),
# and the tuples the same ufw wrote to user.rules for it.
_apps_host() {
    printf 'Port 2222\n' > "$SSH_CONFIG"
    VPSSEC_TEST_UFW_STATUS="$(_vpssec_repo_root)/tests/fixtures/ufw-status-apps-debian12.txt"
    UFW_USER_RULES="$(_vpssec_repo_root)/tests/fixtures/ufw-user-rules-apps-debian12.txt"
}

@test "permissive rules: interface rules are left out; open ports and apps by their ports are listed" {
    _apps_host
    run _ufw_find_permissive_rules
    [ "$output" = "Samba (137,138/udp 139,445/tcp) open to Anywhere (review if needed)
Anywhere open to Anywhere (review if needed)
8443/tcp open to Anywhere (review if needed)
60000:61000/udp open to Anywhere (review if needed)
9443/tcp open to Anywhere (review if needed)" ]
}

@test "permissive rules: an app profile on SSH or web ports is not one to review" {
    # OpenSSH resolves to 22 and Nginx Full to 80,443.
    _apps_host
    run _ufw_find_permissive_rules
    [ "$status" -eq 0 ]
    _vpssec_refute grep -qE 'OpenSSH|Nginx' <<<"$output"
}

@test "permissive rules: a comment on an app rule leaves it resolved to its ports" {
    # Real ufw 0.36.2 with a comment on every allow: `# <text>` in the table, a
    # trailing comment=<hex> on the tuple; 3306 is denied.
    printf 'Port 2222\n' > "$SSH_CONFIG"
    VPSSEC_TEST_UFW_STATUS="$(_vpssec_repo_root)/tests/fixtures/ufw-status-comments-debian12.txt"
    UFW_USER_RULES="$(_vpssec_repo_root)/tests/fixtures/ufw-user-rules-comments-debian12.txt"
    run _ufw_find_permissive_rules
    [ "$output" = "8443/tcp open to Anywhere (review if needed)" ]
}

# Real ufw 0.36.2: every form a rule opening every port takes in the To column
# (an IPv6 address has no "(v6)"), next to SSH, 8443, a source-bound rule and an
# interface rule.
_every_port_host() {
    VPSSEC_TEST_UFW_STATUS="$(_vpssec_repo_root)/tests/fixtures/ufw-status-every-port-debian12.txt"
}

@test "permissive rules: a rule opening every port is listed for review by its To column" {
    _every_port_host
    run _ufw_find_permissive_rules
    [ "$output" = "8443/tcp open to Anywhere (review if needed)
Anywhere open to Anywhere (review if needed)
Anywhere/udp open to Anywhere (review if needed)
203.0.113.20 open to Anywhere (review if needed)
203.0.113.21/udp open to Anywhere (review if needed)
198.51.100.0/24 open to Anywhere (review if needed)
198.51.0.0/16/tcp open to Anywhere (review if needed)
2001:db8::20 open to Anywhere (review if needed)
2001:db8:1::/48/tcp open to Anywhere (review if needed)" ]
}

@test "permissive rules: each form of a rule opening every port counts toward severity" {
    _every_port_host
    run _ufw_find_permissive_rules sensitive
    [ "$output" = "Anywhere open to Anywhere (review if needed)
Anywhere/udp open to Anywhere (review if needed)
203.0.113.20 open to Anywhere (review if needed)
203.0.113.21/udp open to Anywhere (review if needed)
198.51.100.0/24 open to Anywhere (review if needed)
198.51.0.0/16/tcp open to Anywhere (review if needed)
2001:db8::20 open to Anywhere (review if needed)
2001:db8:1::/48/tcp open to Anywhere (review if needed)" ]
}

@test "permissive rules: an app profile ufw's rule store cannot resolve is listed by name" {
    # No tuples to read: what it opens is unknown, so it is shown, not assumed.
    _apps_host
    UFW_USER_RULES="$BATS_TEST_TMPDIR/absent/user.rules"
    run _ufw_find_permissive_rules
    [[ "$output" == *"OpenSSH open to Anywhere (review if needed)"* ]]
}

# ---- severity ------------------------------------------------------------------

_severity() {
    _ufw_audit_permissive_rules >/dev/null
    jq -r '.[] | select(.id == "ufw.permissive_rules") | .severity' "$VPSSEC_STATE/checks.json"
}

@test "permissive rules: a database port open to anywhere is high" {
    [ "$(_severity)" = "high" ]
}

@test "permissive rules: a sensitive port that is not a database is medium" {
    # Real ufw 0.36.2: 8080 is on the sensitive list, 51820/udp only for review.
    VPSSEC_TEST_UFW_STATUS="$(_vpssec_repo_root)/tests/fixtures/ufw-status-proxy-debian12.txt"
    [ "$(_severity)" = "medium" ]
}

@test "permissive rules: only rules to review are listed apart, low and unscored" {
    # The services a host exists for (XMPP, TURN) land here. Lines of the real
    # table above, without its rule for every port.
    _apps_host
    _ufw_table \
        'Samba                      ALLOW       Anywhere                  ' \
        '203.0.113.10 8443/tcp      ALLOW       Anywhere                  ' \
        '60000:61000/udp            ALLOW       Anywhere                  '
    _ufw_audit_permissive_rules >/dev/null
    [ "$(_vpssec_emitted ufw.)" = "ufw.rules_to_review failed low" ]
    [ "${CHECK_SCORE_CATEGORY[ufw.rules_to_review]}" = info ]
    [ "$(jq -r '.[] | select(.id == "ufw.rules_to_review") | .title' "$STATE_CHECKS_FILE")" = \
        "$(i18n ufw.rules_to_review count=3)" ]
}

@test "permissive rules: a rule opening every port to anywhere is medium" {
    # It opens the sensitive ports along with the rest.
    _every_port_host
    [ "$(_severity)" = "medium" ]
}
