#!/usr/bin/env bats
# Regression tests for _group_all_members: it must include primary-GID
# members, not just getent's secondary `members` field.

load helpers.bash

setup() {
    _vpssec_load
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/users.sh"
}

# ---------- _group_all_members_from_streams ----------

@test "group: secondary members emitted (sudo:x:27:alice,bob)" {
    local group_line='sudo:x:27:alice,bob'
    local passwd_text='root:x:0:0::/root:/bin/bash
daemon:x:1:1::/usr/sbin:/usr/sbin/nologin'
    run _group_all_members_from_streams "$group_line" "$passwd_text"
    [ "$status" -eq 0 ]
    [[ "$output" == *"alice"* ]]
    [[ "$output" == *"bob"* ]]
}

@test "group: primary-GID member emitted even when secondary list is empty (regression)" {
    # bob has primary GID 27 (sudo), so `getent group sudo | cut -d: -f4`
    # returns nothing, but bob still holds sudo membership.
    local group_line='sudo:x:27:'
    local passwd_text='root:x:0:0::/root:/bin/bash
bob:x:1001:27::/home/bob:/bin/bash
alice:x:1002:1002::/home/alice:/bin/bash'
    run _group_all_members_from_streams "$group_line" "$passwd_text"
    [ "$status" -eq 0 ]
    [[ "$output" == *"bob"* ]]
    [[ "$output" != *"alice"* ]]
}

@test "group: combines secondary and primary-GID members" {
    local group_line='sudo:x:27:alice,charlie'
    local passwd_text='root:x:0:0::/root:/bin/bash
alice:x:1001:1001::/home/alice:/bin/bash
bob:x:1002:27::/home/bob:/bin/bash
charlie:x:1003:1003::/home/charlie:/bin/bash'
    run _group_all_members_from_streams "$group_line" "$passwd_text"
    [ "$status" -eq 0 ]
    # Should see all three
    [[ "$output" == *"alice"* ]]
    [[ "$output" == *"bob"* ]]
    [[ "$output" == *"charlie"* ]]
}

@test "group: empty secondary list and no matching primary GIDs → no output" {
    local group_line='sudo:x:27:'
    local passwd_text='root:x:0:0::/root:/bin/bash
alice:x:1001:1001::/home/alice:/bin/bash'
    run _group_all_members_from_streams "$group_line" "$passwd_text"
    [ "$status" -eq 0 ]
    [[ -z "$output" ]]
}

@test "group: primary-GID match is exact (gid 7 must not match 27)" {
    # Defensive against a regex/substring mistake — awk uses == for the
    # comparison, so 27 must not collide with 7 or 270.
    local group_line='sudo:x:27:'
    local passwd_text='root:x:0:0::/root:/bin/bash
seven:x:1001:7::/home/seven:/bin/bash
twoseventy:x:1002:270::/home/twoseventy:/bin/bash
sudoer:x:1003:27::/home/sudoer:/bin/bash'
    run _group_all_members_from_streams "$group_line" "$passwd_text"
    [ "$status" -eq 0 ]
    [[ "$output" == *"sudoer"* ]]
    [[ "$output" != *"seven"* ]]
    [[ "$output" != *"twoseventy"* ]]
}
