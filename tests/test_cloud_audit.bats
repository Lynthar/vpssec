#!/usr/bin/env bats
# What cloud_audit says about the agents it finds and the metadata service it
# asks. Every claim must match the host: an agent is found by the name the
# kernel gives it, and user-data is called clean only after it was read.

load helpers.bash

setup() {
    _vpssec_load core/distro.sh core/state.sh core/security_levels.sh
    i18n_load en_US
    state_init
    # shellcheck source=/dev/null
    source "$(_vpssec_repo_root)/modules/cloud.sh"
    _vpssec_stub systemctl 3
}

_emitted() {
    jq -r '.[] | "\(.id) \(.status)"' "$VPSSEC_STATE/checks.json" 2>/dev/null
}

_field() {
    jq -r --arg id "$1" --arg f "$2" '.[] | select(.id == $id) | .[$f] // ""' \
        "$VPSSEC_STATE/checks.json"
}

# ---- agents ------------------------------------------------------------

# The processes running, by comm. pgrep -x answers as procps-ng 4 does: it
# matches the comm, which the kernel cuts to 15 bytes, and a longer pattern
# matches nothing at all.
_procs() {
    printf '%s\n' "$@" > "$BATS_TEST_TMPDIR/comms"
    _vpssec_stub_script pgrep <<SH
pat="\${*: -1}"
if (( \${#pat} > 15 )); then
    echo "pgrep: pattern that searches for process name longer than 15 characters will result in zero matches" >&2
    exit 1
fi
grep -nxF -- "\$pat" "$BATS_TEST_TMPDIR/comms" | cut -d: -f1 | grep .
SH
    _vpssec_stub_script ps <<SH
case "\$*" in
    "-eo comm=") cat "$BATS_TEST_TMPDIR/comms" ;;
    *) echo root ;;
esac
SH
    # Provider and tier disagree on purpose: tier unknown keeps the metadata
    # service out of these tests.
    VPSSEC_CLOUD_PROVIDER=aws
    VPSSEC_CLOUD_TIER=unknown
}

@test "agents: a name longer than the kernel's 15-byte comm is still found" {
    _procs amazon-ssm-agen amazon-cloudwat bash

    cloud_audit >/dev/null
    _emitted | grep -qx 'cloud.agents_found failed'
    [[ "$(_field cloud.agents_found desc)" == *"amazon-ssm-agent (AWS)"* ]]
    [[ "$(_field cloud.agents_found desc)" == *"amazon-cloudwatch-agent (AWS)"* ]]
}

@test "agents: a known agent's cut comm is not reported as suspicious" {
    _procs OMSAgentForLinu bash

    cloud_audit >/dev/null
    [[ "$(_field cloud.agents_found desc)" == *"OMSAgentForLinux (Azure)"* ]]
    _vpssec_refute grep -q 'cloud.suspicious_agents' <<<"$(_emitted)"
}

@test "agents: an unknown agent-like process is still suspicious" {
    # The twin of the test above: the suspicious scan itself still fires.
    _procs evil-agent bash

    cloud_audit >/dev/null
    _emitted | grep -qx 'cloud.suspicious_agents failed'
    [[ "$(_field cloud.suspicious_agents desc)" == "evil-agent (pid:1, user:root)" ]]
}

@test "agents: GCP's guest telemetry plugin is a listed agent, not a suspicious one" {
    _procs google_guest_ag guest_telemetry core_plugin bash

    cloud_audit >/dev/null
    [[ "$(_field cloud.agents_found desc)" == *"guest_telemetry (GCP): Guest Agent telemetry plugin"* ]]
    _vpssec_refute grep -q 'cloud.suspicious_agents' <<<"$(_emitted)"
}

# systemctl with unit $1 active and no other. is-active succeeds when any unit
# named is active, one unit per argument.
_active_unit() {
    _vpssec_stub_script systemctl <<SH
[[ "\$1" == is-active ]] || exit 3
for unit in "\${@:2}"; do
    [[ "\$unit" == "$1" ]] && exit 0
done
exit 3
SH
}

@test "agents: the snap-packaged SSM agent is found by its service" {
    # Ubuntu's EC2 images ship SSM as a snap, whose unit has its own name.
    _procs bash
    _active_unit snap.amazon-ssm-agent.amazon-ssm-agent

    cloud_audit >/dev/null
    [ "$(_field cloud.agents_found title)" = "$(i18n cloud.agents_found): 1" ]
    [ "$(_field cloud.agents_found desc)" = "amazon-ssm-agent (AWS): Systems Manager Agent" ]
}

# The Azure agent runs as `python3 -u /usr/sbin/waagent -daemon`, so its comm
# is python3 and only its unit finds it: walinuxagent on Ubuntu, waagent on RHEL.
@test "agents: the Azure agent under Ubuntu's unit is listed once" {
    _procs python3 bash
    _active_unit walinuxagent

    cloud_audit >/dev/null
    [ "$(_field cloud.agents_found title)" = "$(i18n cloud.agents_found): 1" ]
    [ "$(_field cloud.agents_found desc)" = "waagent (Azure): Linux VM Agent" ]
}

@test "agents: the telemetry plugin is not listed while only its manager runs" {
    # Metadata can switch the plugin off, and the manager's unit stays active.
    _procs bash
    _active_unit google-guest-agent-manager

    cloud_audit >/dev/null
    _vpssec_refute grep -q guest_telemetry <<<"$(_field cloud.agents_found desc)"
}

@test "agents: the Azure agent under RHEL's unit is found" {
    _procs python3 bash
    _active_unit waagent

    cloud_audit >/dev/null
    [ "$(_field cloud.agents_found desc)" = "waagent (Azure): Linux VM Agent" ]
}

# ---- the metadata service ----------------------------------------------

# A host on cloud $1 (tier $2, tier2 by default). The firewall step, which runs
# only outside a container, reads empty rulesets.
_vendor() {
    VPSSEC_CLOUD_PROVIDER="$1"
    VPSSEC_CLOUD_TIER="${2:-tier2}"
    _vpssec_stub iptables-save 0
    _vpssec_stub ip6tables-save 0
    _vpssec_stub nft 0
    : > "$BATS_TEST_TMPDIR/routes"
    _metadata_service
}

_droplet() {
    _vendor digitalocean
}

# The metadata service answers what _route lists, the first route matching
# wins, and a URL no route matches gets no answer at all (curl exit 7). It
# answers as curl reports: -w appends the status, -f turns >= 400 into exit 22.
_metadata_service() {
    {
        printf 'routes=%q\n' "$BATS_TEST_TMPDIR/routes"
        cat <<'SH'
method=GET fail=0 w=0 url="" hdrs=""
while (( $# )); do
    case "$1" in
        -X) method="$2"; shift ;;
        -H) hdrs+="$2"$'\n'; shift ;;
        -w) w=1; shift ;;
        -o|--max-time|--connect-timeout|-m|--local-port|--noproxy) shift ;;
        --*|-q) ;;
        -*) [[ "$1" == *f* ]] && fail=1 ;;
        *) url="$1" ;;
    esac
    shift
done
while IFS='|' read -r m sub st body need; do
    [[ "$m" == "$method" && "$url" == *"$sub"* ]] || continue
    [[ -z "$need" || "$hdrs" == *"$need"* ]] || continue
    if (( fail && st >= 400 )); then exit 22; fi
    [[ -n "$body" ]] && cat "$body"
    (( w )) && printf '%s' "$st"
    exit 0
done < "$routes"
(( w )) && printf 000
exit 7
SH
    } | _vpssec_stub_script curl
}

# A route: method $1, a URL containing $2 answers status $3 with the bytes of
# file $4 (none when empty), and only to a request carrying header $5.
_route() {
    printf '%s|%s|%s|%s|%s\n' "$1" "$2" "$3" "${4:-}" "${5:-}" >> "$BATS_TEST_TMPDIR/routes"
}

# The metadata service answers user-data with the bytes of file $1, or 404
# when $1 is empty.
_user_data() {
    if [[ -n "$1" ]]; then
        _route GET metadata/v1/user-data 200 "$1"
    else
        printf '<html><head><title>404 Not Found</title></head></html>\n' > "$BATS_TEST_TMPDIR/404"
        _route GET metadata/v1/user-data 404 "$BATS_TEST_TMPDIR/404"
    fi
}

_github_token() {
    printf 'ghp_%s' "$(printf 'a%.0s' {1..36})"
}

# User-data that leaks a token, in file $BATS_TEST_TMPDIR/ud; base64 too in ud.b64.
_leaky_user_data() {
    printf '#!/bin/sh\nexport GITHUB_TOKEN=%s\n' "$(_github_token)" > "$BATS_TEST_TMPDIR/ud"
    base64 -w0 < "$BATS_TEST_TMPDIR/ud" > "$BATS_TEST_TMPDIR/ud.b64"
}

# A file holding $1.
_file() {
    printf '%b' "$1" > "$BATS_TEST_TMPDIR/$2"
    printf '%s' "$BATS_TEST_TMPDIR/$2"
}

# One user-data verdict: leaked, none (no user-data check at all), or
# unasked (not scanned, because the service did not hand it over).
_verdict() {
    _cloud_audit_imds >/dev/null
    local got
    got=$(_emitted | grep 'cloud.user_data' || true)
    case "$1" in
        leaked) [ "$got" = 'cloud.user_data_leaked_secrets failed' ] ;;
        none)   [ -z "$got" ] ;;
        unasked)
            [ "$got" = 'cloud.user_data_not_scanned failed' ]
            [ "$(_field cloud.user_data_not_scanned desc)" = "$(i18n cloud.user_data_not_fetched_desc)" ] ;;
    esac
}

@test "user-data: plain text without credentials is scanned clean" {
    printf '#cloud-config\npackages: [nginx]\n' > "$BATS_TEST_TMPDIR/ud"
    _droplet
    _user_data "$BATS_TEST_TMPDIR/ud"

    _cloud_audit_imds >/dev/null
    _emitted | grep -qx 'cloud.user_data_clean passed'
}

@test "user-data: an error page is not user-data, so nothing is said about it" {
    _droplet
    _user_data ""

    _cloud_audit_imds >/dev/null
    _vpssec_refute grep -q 'cloud.user_data' <<<"$(_emitted)"
}

@test "user-data: a gzip body is decompressed before the scan" {
    printf '#!/bin/sh\nexport GITHUB_TOKEN=%s\n' "$(_github_token)" \
        | gzip -c > "$BATS_TEST_TMPDIR/ud"
    _droplet
    _user_data "$BATS_TEST_TMPDIR/ud"

    _cloud_audit_imds >/dev/null 2>"$BATS_TEST_TMPDIR/err"
    _emitted | grep -qx 'cloud.user_data_leaked_secrets failed'
    [[ "$(_field cloud.user_data_leaked_secrets desc)" == *"github_token(x1)"* ]]
    [ ! -s "$BATS_TEST_TMPDIR/err" ]
}

@test "user-data: a gzip body that does not decompress is not called clean" {
    printf '\037\213\010garbage' > "$BATS_TEST_TMPDIR/ud"
    _droplet
    _user_data "$BATS_TEST_TMPDIR/ud"

    _cloud_audit_imds >/dev/null
    _emitted | grep -qx 'cloud.user_data_not_scanned failed'
    _vpssec_refute grep -q 'cloud.user_data_clean' <<<"$(_emitted)"
}

@test "user-data: a binary body is not called clean" {
    # An ELF header: no compression format gzip knows, NUL bytes inside.
    printf '\177ELF\002\001\001\000\000\000binary' > "$BATS_TEST_TMPDIR/ud"
    _droplet
    _user_data "$BATS_TEST_TMPDIR/ud"

    _cloud_audit_imds >/dev/null 2>"$BATS_TEST_TMPDIR/err"
    _emitted | grep -qx 'cloud.user_data_not_scanned failed'
    _vpssec_refute grep -q 'cloud.user_data_clean' <<<"$(_emitted)"
    [ "$(_field cloud.user_data_not_scanned desc)" = "$(i18n cloud.user_data_not_scanned_desc)" ]
    [ ! -s "$BATS_TEST_TMPDIR/err" ]
}

@test "user-data: base64 a vendor garbled is not called clean, and says nothing on stderr" {
    _vendor oracle tier1
    _route GET opc/v2/instance/metadata/user_data 200 "$(_file 'not*base64!' garbled)" 'Authorization: Bearer Oracle'
    _cloud_audit_imds >/dev/null 2>"$BATS_TEST_TMPDIR/err"
    _emitted | grep -qx 'cloud.user_data_not_scanned failed'
    [ "$(_field cloud.user_data_not_scanned desc)" = "$(i18n cloud.user_data_not_scanned_desc)" ]
    [ ! -s "$BATS_TEST_TMPDIR/err" ]
}

# ---- user-data, vendor by vendor ---------------------------------------
# Each vendor three ways: user-data that leaks a token, none set, and a
# service that would not hand it over. Only the last is "not scanned".

@test "user-data azure: userData, base64 behind the Metadata header, is scanned" {
    _vendor azure tier1
    _leaky_user_data
    _route GET 'compute/userData?api-version=' 200 "$BATS_TEST_TMPDIR/ud.b64" 'Metadata: true'
    _route GET 'compute/userData?api-version=' 400
    _verdict leaked
}

@test "user-data azure: an empty userData is none" {
    _vendor azure tier1
    _route GET 'compute/userData?api-version=' 200 '' 'Metadata: true'
    _verdict none
}

@test "user-data azure: no answer is not scanned" {
    _vendor azure tier1
    _verdict unasked
}

# Linode answers only with a token from PUT /v1/token, and 401 without one.
_linode_token() {
    _route PUT 169.254.169.254/v1/token 200 "$(_file tok tok)" 'Metadata-Token-Expiry-Seconds: '
}

@test "user-data linode: the token is fetched and the base64 body decoded" {
    _vendor linode
    _leaky_user_data
    _linode_token
    _route GET 169.254.169.254/v1/user-data 200 "$BATS_TEST_TMPDIR/ud.b64" 'Metadata-Token: tok'
    _route GET 169.254.169.254/v1/user-data 401
    _verdict leaked
}

@test "user-data linode: an empty answer is none" {
    _vendor linode
    _linode_token
    _route GET 169.254.169.254/v1/user-data 200 '' 'Metadata-Token: tok'
    _verdict none
}

@test "user-data linode: no token is not scanned" {
    _vendor linode
    _route PUT 169.254.169.254/v1/token 403
    _route GET 169.254.169.254/v1/user-data 401
    _verdict unasked
}

# Scaleway's /user_data lists the keys; cloud-init's content is a path of its own.
@test "user-data scaleway: cloud-init's key is scanned, not the key list" {
    _vendor scaleway
    _leaky_user_data
    _route GET 169.254.42.42/user_data/cloud-init 200 "$BATS_TEST_TMPDIR/ud"
    _route GET 169.254.42.42/user_data 200 "$(_file 'USER_DATA=1\nUSER_DATA_0=cloud-init\n' keys)"
    _verdict leaked
}

@test "user-data scaleway: no cloud-init key is none, not a clean scan of the list" {
    _vendor scaleway
    _route GET 169.254.42.42/user_data/cloud-init 404
    _route GET 169.254.42.42/user_data 200 "$(_file 'USER_DATA=0\n' keys)"
    _verdict none
}

@test "user-data scaleway: a refusal is not scanned" {
    _vendor scaleway
    _route GET 169.254.42.42/user_data 403
    _verdict unasked
}

# Hardened mode refuses a request without a token with 403.
@test "user-data alibaba: hardened mode is asked with a token" {
    _vendor alibaba tier1
    _leaky_user_data
    _route PUT 100.100.100.200/latest/api/token 200 "$(_file tok tok)" 'X-aliyun-ecs-metadata-token-ttl-seconds: '
    _route GET 100.100.100.200/latest/user-data 200 "$BATS_TEST_TMPDIR/ud" 'X-aliyun-ecs-metadata-token: tok'
    _route GET 100.100.100.200/latest/user-data 403
    _verdict leaked
}

@test "user-data alibaba: a 404 is none" {
    _vendor alibaba tier1
    _route PUT 100.100.100.200/latest/api/token 200 "$(_file tok tok)"
    _route GET 100.100.100.200/latest/user-data 404
    _verdict none
}

@test "user-data alibaba: a 403 without a token is not scanned" {
    _vendor alibaba tier1
    _route GET 100.100.100.200/latest/user-data 403
    _verdict unasked
}

# Vultr answers /v1/user-data with 403 when there is none; its user-data is the
# "user-data" key of /v1.json, which cloud-init asks with this header.
@test "user-data vultr: the user-data key of /v1.json is scanned" {
    _vendor vultr
    jq -n --arg ud "$(printf '#!/bin/sh\nexport GITHUB_TOKEN=%s' "$(_github_token)")" \
        '{hostname: "vultr-guest", "user-data": $ud}' > "$BATS_TEST_TMPDIR/v1.json"
    _route GET 169.254.169.254/v1.json 200 "$BATS_TEST_TMPDIR/v1.json" 'Metadata-Token: cloudinit'
    _route GET 169.254.169.254/v1/user-data 403
    _verdict leaked
}

@test "user-data vultr: /v1.json without the key is none" {
    _vendor vultr
    _route GET 169.254.169.254/v1.json 200 "$(_file '{"hostname":"vultr-guest","region":{}}' v1.json)"
    _route GET 169.254.169.254/v1/user-data 403
    _verdict none
}

@test "user-data vultr: /v1.json unavailable is not scanned" {
    _vendor vultr
    _route GET 169.254.169.254/v1.json 503
    _route GET 169.254.169.254/v1/user-data 403
    _verdict unasked
}

# EC2 with IMDSv2 required: a GET without the session token gets 401.
@test "user-data aws: a 404 under a token is none, and not asked again without it" {
    _vendor aws tier1
    _route PUT 169.254.169.254/latest/api/token 200 "$(_file tok tok)"
    _route GET 169.254.169.254/latest/user-data 404 '' 'X-aws-ec2-metadata-token: tok'
    _route GET 169.254.169.254/latest/user-data 401
    _verdict none
}

@test "user-data aws: no token where IMDSv2 is required is not scanned" {
    _vendor aws tier1
    _route GET 169.254.169.254/latest/user-data 401
    _verdict unasked
}

# ---- no proxy between this host and its metadata service ----------------

# Every curl a metadata request runs: -q first, so ~/.curlrc is skipped, and
# --noproxy '*', so no proxy variable sends it to another host.
_all_imds_calls_bypass_proxies() {
    local calls
    calls=$(_vpssec_stub_calls | grep '^curl ' || true)
    [ "$(grep -c . <<<"$calls")" -ge "$1" ]
    _vpssec_refute grep -v '^curl -q --noproxy \* ' <<<"$calls"
}

@test "imds: every metadata request skips ~/.curlrc and every proxy" {
    local p
    _vendor aws tier1
    # Tokens issued, then refused: both the token and the token-free paths run.
    for p in aws alibaba azure gcp digitalocean hetzner vultr linode tencent huawei oracle scaleway; do
        VPSSEC_CLOUD_PROVIDER=$p
        : > "$BATS_TEST_TMPDIR/routes"
        _route PUT / 200 "$(_file tok tok)"
        _cloud_audit_imds >/dev/null
        : > "$BATS_TEST_TMPDIR/routes"
        _cloud_audit_imds >/dev/null
    done
    _all_imds_calls_bypass_proxies 30
}

# ---- the host firewall's view of the metadata service ------------------

# iptables-save prints a ruleset of ~1.5 MB; $1 is a rule placed near its top.
_big_ruleset() {
    {
        printf '*filter\n:INPUT ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n'
        [[ -n "$1" ]] && printf '%s\n' "$1"
        awk 'BEGIN { for (i = 0; i < 30000; i++)
            printf "-A INPUT -s 10.0.%d.%d/32 -p tcp -m tcp --dport 443 -j ACCEPT\n", int(i / 256) % 256, i % 256 }'
        printf 'COMMIT\n'
    } > "$BATS_TEST_TMPDIR/rules"
    _vpssec_stub_script iptables-save <<SH
cat "$BATS_TEST_TMPDIR/rules"
SH
    _vpssec_stub ip6tables-save 0
    _vpssec_stub nft 0
}

@test "imds firewall: a rule near the top of a large ruleset is seen" {
    # Large enough that a reader stopping at the first match leaves the
    # writer blocked on a full pipe.
    _big_ruleset '-A OUTPUT -d 169.254.169.254/32 -m owner ! --uid-owner 0 -j DROP'

    run _cloud_imds_firewall_restricted
    [ "$status" -eq 0 ]
}

@test "imds firewall: an nft rule on Alibaba's metadata address counts" {
    _vpssec_absent_command iptables-save
    _vpssec_absent_command ip6tables-save
    _vpssec_stub_script nft <<'SH'
printf 'table inet filter {\n\tchain output {\n\t\tip daddr 100.100.100.200 meta skuid != 0 drop\n\t}\n}\n'
SH

    run _cloud_imds_firewall_restricted
    [ "$status" -eq 0 ]
}

@test "imds firewall: a large ruleset without the address is not a restriction" {
    _big_ruleset ''

    run _cloud_imds_firewall_restricted
    [ "$status" -eq 1 ]
}
