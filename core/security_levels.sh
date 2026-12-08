#!/usr/bin/env bash
# vpssec - VPS Security Check & Hardening Tool
# Fix safety classification and score categories
# Copyright (c) 2024

# --- Fix safety: SAFE = auto-applied, CONFIRM = warned, RISKY = explicit
# confirmation with safeguards, ALERT_ONLY = never auto-fixed. A SAFE fix may
# neither restart a service nor prompt; one that might is CONFIRM at least. ---

# Safe fixes - can be auto-applied in guide mode
declare -gA FIX_SAFE=(
    # configure_ssh_jail / enable_ssh_jail stay CONFIRM: the drop-in still
    # overrides an operator's own bantime/maxretry/ignoreip.
    ["fail2ban.install"]="true"
    ["fail2ban.enable_service"]="true"

    # install/enable_unattended stay CONFIRM: they turn on unattended
    # package installation.

    # enable_apparmor / disable_unused stay CONFIRM: both can break a
    # running service.

    # Logging - logging configuration
    ["logging.enable_persistent_journal"]="true"
    ["logging.enable_auditd"]="true"
    ["logging.setup_audit_rules"]="true"

    # harden_ipv6 stays CONFIRM: disabling accept_ra drops the SLAAC route on
    # an RA-configured host. harden_kernel stays CONFIRM: it disables
    # unprivileged user namespaces, breaking rootless containers and sandboxes.
    ["kernel.enable_aslr"]="true"
    ["kernel.disable_core_dump"]="true"

    # Filesystem - permission fixes
    ["filesystem.fix_sensitive_perms"]="true"

    # SSH - safe settings that don't affect access
    ["ssh.enable_pubkey"]="true"
    ["ssh.disable_empty_password"]="true"
    ["ssh.set_login_grace_time"]="true"
    ["ssh.disable_x11_forwarding"]="true"

    # UFW - adding rules only
    ["ufw.install"]="true"
    ["ufw.allow_ssh"]="true"

    # Template generation only
    ["docker.generate_proxy_template"]="true"
    ["cloudflared.generate_config"]="true"
    ["backup.generate_templates"]="true"
    # alerts.setup_config is CONFIRM: it asks for a webhook and an email on a
    # tty. No alerts.generate_templates: no check emits it as a fix_id.

    ["timezone.enable_ntp"]="true"
    # No timezone.sync_time: no check emits it. The actionable case is
    # covered by timezone.enable_ntp.

    # Webapp - safe header configurations
    ["webapp.nginx_server_tokens"]="true"
    ["webapp.nginx_security_headers"]="true"
)

# Fixes requiring confirmation - medium risk
declare -gA FIX_CONFIRM=(
    # Network params may conflict with Docker/containers. On SLAAC hosts the
    # IPv6 RA params (accept_ra/autoconf/...) are skipped automatically to
    # preserve connectivity, but warn anyway.
    ["kernel.harden_network"]="May affect container networking (Docker/LXC); IPv6 RA settings are skipped on SLAAC hosts to preserve connectivity; a weaker value in ufw's sysctl file, which every ufw reload re-applies, is overridden there too"

    # Disables unprivileged user namespaces (breaks Docker rootless / podman /
    # snap / Chrome sandbox) and restricts SysRq — review before applying.
    ["kernel.harden_kernel"]="Disables unprivileged user namespaces (breaks Docker rootless / podman / Chrome sandbox) and restricts SysRq"

    # IPv6 RA hardening can drop the IPv6 default route/address on hosts that
    # configure IPv6 via Router Advertisements (SLAAC) — the fix detects RA
    # and skips those params, but warn anyway.
    ["kernel.harden_ipv6"]="May drop IPv6 connectivity on hosts that obtain their address/route via Router Advertisements (SLAAC)"

    # SELinux - can cause service issues if policies not configured
    ["baseline.selinux_set_enforcing"]="May cause service denials if SELinux policies not configured properly"

    # AppArmor enforce loads all packaged profiles -> can confine a running service
    ["baseline.enable_apparmor"]="Enforces all installed AppArmor profiles immediately; may cause denials against a running service"

    # Stopping "unused" services can disrupt ones the operator relies on
    ["baseline.disable_unused"]="Stops/disables services flagged as unused (e.g. avahi/cups); review before applying"

    # Overrides the operator's sshd-jail settings via a drop-in, without
    # replacing their files (enable_ssh_jail is the same writer)
    ["fail2ban.configure_ssh_jail"]="Writes /etc/fail2ban/jail.d/99-vpssec-sshd.local; existing files are kept, but it overrides the bantime/findtime/maxretry and log backend you set for the sshd jail in jail.local or jail.d/*.conf (its ignoreip is kept, with loopback and your SSH address added), and sets banaction for every jail to the firewall tool this host has"
    ["fail2ban.enable_ssh_jail"]="Writes /etc/fail2ban/jail.d/99-vpssec-sshd.local; existing files are kept, but it overrides the bantime/findtime/maxretry and log backend you set for the sshd jail in jail.local or jail.d/*.conf (its ignoreip is kept, with loopback and your SSH address added), and sets banaction for every jail to the firewall tool this host has"

    # Enables unattended, automatic installation of (security) updates
    ["update.install_unattended"]="Installs and enables automatic unattended security updates; the package's default origins stay in effect too (on Debian, point releases)"
    ["update.enable_unattended"]="Enables automatic unattended installation of security updates; origins already listed in 50unattended-upgrades (point releases, sources you added) are installed automatically too"

    # Changes what other accounts can read, for a finding that does not score
    ["filesystem.fix_umask"]="Sets UMASK 027 in /etc/login.defs: in sessions that apply it through pam_umask (SSH, su, cron), files root creates from then on are 640 and directories 750, so www-data and other users cannot read what root deploys; a rollback restores login.defs, not the modes of files created meanwhile"
    # Adds a daemon the host did not have
    ["logging.install_auditd"]="Installs auditd and audispd-plugins, starts the auditd daemon and loads vpssec's audit rules; auditd keeps its own rotated logs under /var/log/audit"
    # Adds a daily job that deletes old logs, for a finding that does not score
    ["logging.setup_logrotate"]="Installs logrotate, whose daily run then compresses the logs under /var/log and deletes the oldest, as each package's entry in /etc/logrotate.d says"

    # Requires service restart
    ["docker.enable_no_new_privileges"]="Restarts the Docker daemon, which stops every running container unless live-restore is on; applies only to containers created afterwards"

    # Interactive: asks for a webhook URL and an email.
    ["alerts.setup_config"]="Asks for a webhook URL and an email address, then writes the alert config and monitor scripts"

    # Modifies web server config
    ["nginx.add_catchall"]="Adds a default server that closes requests for unknown hostnames and bare-IP requests on each address and port (80, 443) nginx already serves outside loopback"

    # Could break old SSH clients
    ["ssh.harden_algorithms"]="Removes SHA-1/MD5 MACs and SHA-1 key exchange from the defaults: clients offering nothing newer can no longer connect"
    # Every key a client offers counts as an attempt
    ["ssh.set_max_auth_tries"]="Lowers MaxAuthTries to 4: every key a client offers counts as an attempt, so one whose agent offers four or more other keys first is disconnected; set IdentitiesOnly yes with the right IdentityFile on such clients"

    # Webapp - SSL changes may affect connectivity
    ["webapp.nginx_ssl_protocols"]="May break old browser/client connections"
    ["webapp.nginx_ssl_ciphers"]="May break old browser/client connections"
    ["webapp.nginx_hsts"]="Once enabled, browsers will refuse HTTP"
)

# Risky fixes - requires safeguards
declare -gA FIX_RISKY=(
    # Can lock user out of SSH
    ["ssh.disable_password_auth"]="Can lock you out if SSH key not configured properly"
    ["ssh.disable_root_login"]="Can lock you out if no admin user exists"

    # Can lock user out of server
    ["ufw.enable"]="Can lock you out if SSH not allowed"

    # RISKY, not CONFIRM: honouring --yes on a deny-all flip is unsafe.
    ["ufw.set_default_deny"]="Flips the firewall to deny-all inbound; can drop running services not explicitly allowed, and can lock you out if the SSH rule is wrong"

    # Can break system packages
    ["update.apply_security"]="May break system packages or services"
)

# Alert-only - no auto-fix available
declare -gA FIX_ALERT_ONLY=(
    # Require manual review and decision
    ["docker.privileged_containers"]="Container configuration requires manual review"
    ["docker.host_control_containers"]="Mounts and namespaces are fixed when a container is created; vpssec will not recreate running containers"
    ["docker.exposed_ports"]="Port exposure is an architecture decision"
    ["docker.all_root_containers"]="Container user requires Dockerfile changes"
    ["docker.some_root_containers"]="Container user requires Dockerfile changes"
    ["docker.containers_with_caps"]="Container capabilities require manual review"
    ["docker.sock_perms_loose"]="Changing socket perms can break running tooling; review users in the docker group first"
    ["docker.seccomp_unconfined"]="Reverting seccomp=unconfined requires understanding why it was set"
    ["docker.userns_not_enabled"]="Enabling userns-remap changes storage paths and breaks some tooling"
    ["docker.host_network_used"]="Each container with --network=host needs case-by-case review; removing it may break the container's intended function"
    ["docker.secrets_in_env"]="Moving credentials into secret files changes how the container is deployed; vpssec cannot mutate running container environments safely"
    ["docker.unlimited_memory"]="Memory limits must be set at container start time; vpssec will not restart running containers"
    ["docker.default_bridge_icc_enabled"]="Changing daemon ICC setting restarts dockerd and disconnects containers"

    # Filesystem - require manual review
    ["filesystem.suspicious_suid"]="Review and remove SUID bit if not needed"
    ["filesystem.suspicious_sgid"]="Review and remove SGID bit if not needed"
    ["filesystem.world_writable"]="Review and fix permissions manually"
    ["filesystem.no_owner"]="Review and assign ownership manually"
    ["filesystem.tmp_not_separate"]="Requires partition changes"
    ["filesystem.tmp_mount_missing_opts"]="Requires fstab modification"

    # SSH - no auto-fix defined
    ["ssh.no_admin_user"]="Create admin user manually before disabling root"
    ["ssh.admin_no_key"]="Add SSH key manually"
    ["ssh.authkeys_permissions"]="Fix permissions manually"

    # Update - APT lock
    ["update.apt_locked"]="Wait for the other package operation to finish; never delete the lock files"

    # Logging - info only
    ["logging.ssh_many_failures"]="Turn off SSH password login, or ban repeat sources with fail2ban"
    ["logging.ssh_some_failures"]="Turn off SSH password login, or ban repeat sources with fail2ban"
    ["logging.logrotate_missing"]="Add logrotate configuration manually"

    # Cloudflared
    ["cloudflared.service_inactive"]="Start the service only if this host should serve a tunnel"
    ["cloudflared.config_issues"]="Review configuration manually"

    # Cloud - all require manual review
    ["cloud.agents_found"]="Review if monitoring agents are needed"
    ["cloud.suspicious_agents"]="Investigate unknown agent processes"

    # SELinux - requires reboot
    ["baseline.selinux_disabled"]="Enabling SELinux requires system reboot and may cause service issues"

    # Users - ALL are alert-only, NEVER auto-modify users
    ["users.uid0_found"]="CRITICAL: Review UID 0 accounts - may be backdoors"
    ["users.empty_password"]="CRITICAL: Set passwords or lock accounts"
    ["users.system_with_shell"]="Review if shell access is needed"
    ["users.recent_users"]="Verify recently created users"
    ["users.suspicious_names"]="Review suspicious usernames"
    ["users.unusual_home"]="Review unusual home directories"

    # Malware - ALL are alert-only, NEVER auto-remove malware
    ["malware.hidden_processes"]="CRITICAL: System may be compromised by rootkit"
    ["malware.hidden_ports"]="CRITICAL: Investigate hidden network ports"
    ["malware.ld_preload"]="CRITICAL: LD_PRELOAD hijacking detected"
    ["malware.ld_so_preload"]="CRITICAL: Library injection detected"
    ["malware.suspicious_lkm"]="CRITICAL: Kernel module anomaly detected"
    ["malware.crypto_miner"]="Kill mining processes and investigate"
    ["malware.mining_pool_connection"]="Block mining pool and remove malware"
    ["malware.cpu_anomaly"]="Investigate high CPU processes"
    ["malware.webshell"]="Remove webshell and investigate access logs"
    ["malware.deleted_binary"]="CRITICAL: Investigate deleted binary process"
    ["malware.memfd_execution"]="CRITICAL: Fileless malware detected"
    ["malware.suspicious_path"]="Investigate processes from /tmp or /dev/shm"
    ["malware.reverse_shell"]="CRITICAL: Reverse shell detected"
    ["malware.c2_connection"]="Block suspicious outbound connections"
    ["malware.unusual_outbound"]="Review unusual connection patterns"

    # Webapp - some require manual configuration
    ["webapp.nginx_directory_listing"]="Disable autoindex in Nginx config"
    ["webapp.apache_server_signature"]="Configure Apache security settings"
    ["webapp.apache_server_tokens"]="Configure Apache security settings"
    ["webapp.apache_trace_enabled"]="Disable TRACE method in Apache"
    ["webapp.apache_directory_index"]="Disable directory indexing in Apache"
    ["webapp.apache_dangerous_modules"]="Review and disable unnecessary modules"
    ["webapp.php_security_issues"]="Update php.ini security settings"
    ["webapp.php_dangerous_functions"]="Add dangerous functions to disable_functions"
    ["webapp.php_session_security"]="Update PHP session security settings"
    ["webapp.php_open_basedir"]="Configure open_basedir restriction"
    ["webapp.ssl_cert_expiry"]="Renew SSL certificates"
    ["webapp.sensitive_files"]="Remove or protect sensitive files"
    ["webapp.backup_files"]="Remove backup files from web root"

    # === Review-only findings: their handlers print guidance and return 1
    # without mutating anything, so they are shown but never auto-fixed. ===
    ["ssh.no_access_control"]="Restrict access with AllowUsers/AllowGroups manually (wrong values can lock you out)"
    ["filesystem.dangerous_caps"]="Review file capabilities; remove if not needed"
    ["ufw.permissive_rules"]="Review and tighten overly-permissive firewall rules manually"
    ["ufw.rules_to_review"]="Which ports this host should offer to anyone is the operator's call; vpssec closes none of them"
    ["users.nopasswd_sudo"]="Review NOPASSWD sudoers entries manually (do not auto-modify sudoers)"
)

# Fixes that run confirm_critical themselves, at a more precise point than the
# engine can. execute_fix skips its central gate for these to avoid a double
# prompt. Removing a module's confirm_critical means removing it here too.
declare -gA FIX_SELF_CONFIRMED=(
    ["ssh.disable_password_auth"]="true"        # confirm_critical after SSH-key precondition (modules/ssh.sh)
    ["ssh.disable_root_login"]="true"           # confirm_critical after admin-user precondition (modules/ssh.sh)
    ["ufw.enable"]="true"                        # confirm_critical after showing current rules (modules/ufw.sh)
    ["ufw.set_default_deny"]="true"              # confirm_critical after naming what deny-all cuts off (modules/ufw.sh)
    ["docker.enable_no_new_privileges"]="true"  # confirm_critical after its preconditions, before daemon.json is written (modules/docker.sh)
)

# Fixes that can NEVER resolve the finding they hang off, on any host. They
# return 0; execute_fix skips the completion record and prints the value as the
# manual step. A fix that only sometimes leaves a step returns 1 on that branch.
declare -gA FIX_TEMPLATE_ONLY=(
    ["docker.generate_proxy_template"]="A reverse-proxy template was written for you to review and deploy; the ports stay exposed until you do"
    ["cloudflared.generate_config"]="A tunnel config template was written; copy it to /etc/cloudflared and create the tunnel to finish"
    ["backup.generate_templates"]="Backup script templates were written; no backup tool is installed and nothing is scheduled yet"
    ["alerts.setup_config"]="The alert config and monitor scripts were written; install the monitors as their README shows (PAM hook, cron) to start receiving alerts, and add a webhook or email to the config if you skipped it"
    ["webapp.nginx_ssl_protocols"]="A hardened SSL snippet was written to nginx snippets/; it does nothing until you include it in each server the finding names. A value the finding says is set in the http block is fixed in nginx.conf's http block instead"
    ["webapp.nginx_ssl_ciphers"]="A hardened SSL snippet was written to nginx snippets/; it does nothing until you include it in each server the finding names. A value the finding says is set in the http block is fixed in nginx.conf's http block instead"
    ["webapp.nginx_hsts"]="An HSTS template was written with the header commented out; uncomment it in your HTTPS server blocks once you are sure every site is HTTPS-only"
)

# Postcondition predicates: fix_id -> the audit-side function execute_fix
# runs after the fix succeeds, so the fix reports what the next audit will
# see, not merely that its file write worked. Undeclared fixes are untouched.
declare -gA FIX_VERIFY=(
    # Asks the running daemon when it can answer (Engine 24 on), so a setting
    # written but not loaded fails the fix unless each container sets it itself.
    ["docker.enable_no_new_privileges"]="_docker_nnp_in_effect"

    # Every fix outside FIX_TEMPLATE_ONLY is here. The predicate is the pass
    # condition of the audit function that offers the fix, never a copy of it.
    ["fail2ban.install"]="_f2b_installed"
    ["fail2ban.enable_service"]="_f2b_service_ready"
    ["logging.enable_persistent_journal"]="_logging_journald_persistent"
    ["logging.setup_logrotate"]="_logging_check_logrotate"
    ["logging.install_auditd"]="_logging_check_audit_installed"
    ["logging.enable_auditd"]="_logging_auditd_active"
    ["logging.setup_audit_rules"]="_logging_check_audit_rules"
    ["kernel.enable_aslr"]="_kernel_aslr_full"
    ["kernel.disable_core_dump"]="_kernel_core_dump_restricted"
    ["filesystem.fix_sensitive_perms"]="_fs_sensitive_perms_ok"
    ["filesystem.fix_umask"]="_fs_umask_ok"
    ["ssh.enable_pubkey"]="_ssh_pubkey_enabled"
    ["ssh.disable_empty_password"]="_ssh_empty_password_denied"
    ["ssh.set_max_auth_tries"]="_ssh_max_auth_tries_ok"
    ["ssh.set_login_grace_time"]="_ssh_login_grace_time_ok"
    ["ssh.disable_x11_forwarding"]="_ssh_x11_forwarding_disabled"
    ["ufw.install"]="_ufw_installed"
    ["ufw.allow_ssh"]="_ufw_ssh_allowed"
    # Enabled, not synced: sync takes minutes, a re-check runs at once.
    ["timezone.enable_ntp"]="_timezone_ntp_enabled"
    ["webapp.nginx_server_tokens"]="_webapp_nginx_server_tokens_ok"
    # Reach: the drop-in sits in http{}, which a server with add_header of its
    # own never inherits, so those sites stay reported, with no fix offered.
    ["webapp.nginx_security_headers"]="_webapp_nginx_security_headers_ok"

    ["update.install_unattended"]="_update_unattended_enabled"
    ["update.enable_unattended"]="_update_unattended_enabled"
    # Reach, not the check: it applies security updates only, so the other
    # pending ones keep update.updates_available open by design.
    ["update.apply_security"]="_update_no_security_pending"
    ["baseline.selinux_set_enforcing"]="_baseline_selinux_enforcing"
    ["baseline.enable_apparmor"]="_baseline_apparmor_enabled"
    ["baseline.disable_unused"]="_baseline_no_unused_services"
    ["kernel.harden_network"]="_kernel_network_params_ok"
    ["kernel.harden_kernel"]="_kernel_kernel_params_ok"
    ["kernel.harden_ipv6"]="_kernel_ipv6_secure"
    ["nginx.add_catchall"]="_nginx_has_catchall"
    ["ssh.harden_algorithms"]="_ssh_algorithms_ok"
    ["ssh.disable_password_auth"]="_ssh_password_auth_disabled"
    ["ssh.disable_root_login"]="_ssh_root_login_disabled"
    ["fail2ban.enable_ssh_jail"]="_f2b_ssh_jail_working"
    ["fail2ban.configure_ssh_jail"]="_f2b_ssh_jail_configured"
    ["ufw.enable"]="_ufw_enabled"
    ["ufw.set_default_deny"]="_ufw_default_deny"
)

# Same ${MAP[$key]:-} discipline as get_fix_safety below: under set -u a
# missing key aborts the function, and callers capture with 2>/dev/null.
get_fix_verify() {
    local fix_id="$1"
    echo "${FIX_VERIFY[$fix_id]:-}"
}

# --- Score categories. A finding scores only if it is security posture the operator can
# clear on this host and it stays until they do: heuristic IOCs, inventories, states that
# pass on their own, routine upkeep, prerequisites and preferences are info. Unlisted = info ---

declare -gA CHECK_SCORE_CATEGORY=(
    # === SSH Module - required (core security) ===
    ["ssh.not_installed"]="info"
    ["ssh.config_unreadable"]="info"          # not measured: no score either way
    ["ssh.password_auth_enabled"]="required"
    ["ssh.password_auth_disabled"]="required"
    ["ssh.root_login_enabled"]="required"
    ["ssh.root_login_disabled"]="required"
    ["ssh.pubkey_enabled"]="required"
    ["ssh.pubkey_disabled"]="required"
    # Context for disable_root_login, not posture: shown, never scored.
    ["ssh.admin_user_exists"]="info"
    ["ssh.no_admin_user"]="info"
    ["ssh.empty_password_allowed"]="required"
    ["ssh.empty_password_denied"]="required"
    ["ssh.admin_no_key"]="info"                 # under key-only SSH, a keyless admin cannot log in
    ["ssh.authkeys_permissions"]="recommended"
    ["ssh.max_auth_tries_ok"]="info"
    ["ssh.max_auth_tries_high"]="info"
    ["ssh.login_grace_time_ok"]="info"
    ["ssh.login_grace_time_long"]="info"
    ["ssh.x11_forwarding_disabled"]="info"
    ["ssh.x11_forwarding_enabled"]="info"
    # Where the verdicts above stop applying; not a verdict itself.
    ["ssh.match_overrides"]="info"
    ["ssh.weak_algorithms"]="optional"
    ["ssh.algorithms_ok"]="optional"
    # SSH-7408 additional hardening (Lynis cross-check) - info only
    ["ssh.client_alive_ok"]="info"
    ["ssh.client_alive_high"]="info"
    ["ssh.client_alive_disabled"]="info"
    ["ssh.max_sessions_ok"]="info"
    ["ssh.max_sessions_high"]="info"
    # SSH-7408 defaults-flipping options (Lynis source cross-check)
    ["ssh.ignore_rhosts_ok"]="info"
    ["ssh.ignore_rhosts_disabled"]="info"
    # Off, any key path another user can write becomes a way in: scored.
    ["ssh.strict_modes_ok"]="recommended"
    ["ssh.strict_modes_disabled"]="recommended"
    ["ssh.permit_user_env_disabled"]="info"
    ["ssh.permit_user_env_enabled"]="info"
    ["ssh.permit_tunnel_disabled"]="info"
    ["ssh.permit_tunnel_enabled"]="info"
    ["ssh.gateway_ports_disabled"]="info"
    ["ssh.gateway_ports_enabled"]="info"

    # === UFW Module - required (core firewall) ===
    ["ufw.not_installed"]="required"
    ["ufw.disabled"]="required"
    ["ufw.firewall_active"]="required"
    ["ufw.no_firewall"]="required"
    ["ufw.firewall_unknown"]="info"            # not measured: no score either way
    ["ufw.default_deny"]="recommended"
    ["ufw.default_accept"]="recommended"
    ["ufw.ssh_allowed"]="recommended"
    ["ufw.no_ssh_rule"]="recommended"
    ["ufw.permissive_rules"]="recommended"
    ["ufw.rules_ok"]="recommended"
    # Open to anywhere, no sensitive port among them: often what the host exists to serve.
    ["ufw.rules_to_review"]="info"

    # === Fail2ban Module - recommended ===
    ["fail2ban.not_installed"]="recommended"
    # No fail2ban.installed: the module never emits that id. Absence is
    # reported as fail2ban.not_installed.
    ["fail2ban.service_active"]="recommended"
    ["fail2ban.service_inactive"]="recommended"
    ["fail2ban.service_not_enabled"]="recommended"
    ["fail2ban.ssh_jail_enabled"]="recommended"
    ["fail2ban.ssh_jail_disabled"]="recommended"
    ["fail2ban.ssh_jail_not_banning"]="recommended"
    ["fail2ban.maxretry_high"]="optional"
    # Lynis TOOL-5104 cross-check. Penalised when failing, unscored when
    # passing, on purpose: the fix restores the score without adding to it.
    ["fail2ban.jails_active"]="info"
    ["fail2ban.no_jails_active"]="recommended"
    # Emitted when SSH takes no password; while it is in checks.json no
    # fail2ban.* check scores (state.sh scored()), whatever its category here.
    ["fail2ban.ssh_key_only"]="info"

    # === Update Module ===
    # The lock is a moment's state, held for minutes by a nightly unattended-upgrade
    # and no obstacle to the query it guards: none of its three states scores.
    ["update.apt_available"]="info"
    ["update.apt_locked"]="info"
    ["update.lock_state_unknown"]="info"
    # Query failure is a non-observation: it must move no score in either
    # direction, or a host nobody looked at earns a free pass.
    ["update.check_failed"]="info"
    ["update.index_stale"]="info"
    ["update.no_security_source"]="info"   # a fact about the sources beside the count, not scored
    ["update.no_updates"]="required"
    ["update.updates_available"]="required"
    # Pending updates none of which is a security fix: they come and go with no change
    # to the host's configuration, and Ubuntu's default unattended-upgrades leaves them.
    ["update.routine_updates_available"]="info"
    # The release's support phase: a date on a calendar, not a configuration.
    ["update.release_supported"]="info"
    ["update.release_eol"]="info"
    ["update.unattended_enabled"]="recommended"
    ["update.unattended_disabled"]="recommended"
    ["update.unattended_not_installed"]="recommended"
    ["update.unattended_state_unknown"]="info" # not measured: no score either way
    ["update.unattended_origins_uncovered"]="info" # a gap in coverage beside the pass, not a second verdict

    # === Docker Module - conditional (only if Docker installed) ===
    ["docker.not_installed"]="info"
    # A runtime is there but unreachable. info, not scored: the audit did
    # not measure anything, so it must not move the score in either
    # direction — the old behaviour handed such a host a free pass.
    ["docker.daemon_unreachable"]="info"
    ["docker.podman_daemon_not_checked"]="info"   # not measured: no score either way
    ["docker.exposed_ports"]="conditional"
    ["docker.no_exposed_ports"]="conditional"
    ["docker.privileged_containers"]="conditional"
    ["docker.no_privileged"]="conditional"
    # What running containers hold of the host: listed, never scored.
    ["docker.host_control_containers"]="info"
    ["docker.no_host_control"]="info"
    ["docker.containers_with_caps"]="conditional"
    ["docker.no_extra_caps"]="conditional"
    ["docker.sock_perms_loose"]="conditional"
    ["docker.sock_perms_ok"]="conditional"
    ["docker.seccomp_unconfined"]="conditional"
    ["docker.no_seccomp_unconfined"]="conditional"
    ["docker.userns_enabled"]="info"
    ["docker.userns_not_enabled"]="info"
    # Context, not a fault: what stock images and compose deployments do on almost
    # every host (root images, env credentials, host-network proxies, the defaults).
    ["docker.all_root_containers"]="info"
    ["docker.some_root_containers"]="info"
    ["docker.no_root_containers"]="info"
    ["docker.no_new_privileges_disabled"]="info"
    ["docker.daemon_secure"]="info"
    ["docker.host_network_used"]="info"
    ["docker.no_host_network"]="info"
    ["docker.default_bridge_icc_enabled"]="info"
    ["docker.default_bridge_icc_disabled"]="info"
    ["docker.default_bridge_icc_unused"]="info"
    ["docker.secrets_in_env"]="info"
    ["docker.no_env_secrets"]="info"
    ["docker.unlimited_memory"]="info"
    ["docker.memory_limits_set"]="info"

    # === Nginx Module - conditional (only if Nginx installed) ===
    ["nginx.not_installed"]="info"
    ["nginx.not_on_path"]="info"
    ["nginx.listen_not_loaded"]="info"   # says what the audit read is not what runs
    ["nginx.catchall_exists"]="conditional"
    ["nginx.no_catchall"]="conditional"
    # CIS NGINX 5.2.1 only, and gRPC or streamed uploads need them long: --strict alone
    ["nginx.client_header_timeout_high"]="optional"
    ["nginx.client_body_timeout_high"]="optional"
    # Tuning left at nginx's defaults on almost every host: listed, not scored
    ["nginx.dos_hardening_defaults"]="info"
    ["nginx.dos_hardening_ok"]="info"

    # === Baseline Module - recommended (MAC: SELinux/AppArmor) ===
    ["baseline.apparmor_enabled"]="recommended"
    ["baseline.apparmor_disabled"]="recommended"
    ["baseline.apparmor_many_complain"]="info"
    # Disabling a profile is an operator decision, same class as leaving
    # profiles in complain mode above. Visibility is the point; scoring it
    # would move the baseline of every host that ever disabled one.
    ["baseline.apparmor_profiles_disabled"]="info"
    ["baseline.selinux_enforcing"]="recommended"
    ["baseline.selinux_permissive"]="recommended"
    ["baseline.selinux_disabled"]="recommended"
    ["baseline.selinux_many_denials"]="info"
    ["baseline.no_mac_system"]="recommended"
    # In a container, passed or failed: the host kernel's policy, which nothing
    # there can change, so it scores in neither direction.
    ["baseline.mac_host_managed"]="info"
    ["baseline.unused_services"]="recommended"
    ["baseline.no_unused_services"]="recommended"
    ["baseline.integrity_installed"]="info"
    ["baseline.integrity_missing"]="info"
    ["baseline.insecure_services_active"]="required"
    ["baseline.insecure_services_clean"]="required"

    # === Logging Module ===
    ["logging.journald_persistent"]="recommended"
    ["logging.journald_volatile"]="recommended"
    # Disk hygiene, not posture: journald caps its own logs.
    ["logging.logrotate_ok"]="info"
    ["logging.logrotate_missing"]="info"
    ["logging.logrotate_not_configured"]="info"
    ["logging.auditd_configured"]="info"
    ["logging.auditd_no_rules"]="info"
    ["logging.auditd_inactive"]="info"
    ["logging.auditd_not_installed"]="info"
    ["logging.ssh_logs_ok"]="info"
    # journalctl itself failed — a non-observation, not a finding.
    ["logging.journal_unreadable"]="info"
    ["logging.ssh_many_failures"]="info"
    ["logging.ssh_some_failures"]="info"

    # === Cloudflared Module - conditional (only if installed) ===
    ["cloudflared.not_installed"]="info"
    # Whether a tunnel runs, or has a local config, is availability, not posture.
    ["cloudflared.service_active"]="info"
    ["cloudflared.service_inactive"]="info"
    ["cloudflared.tunnel_running"]="info"
    ["cloudflared.config_ok"]="conditional"
    ["cloudflared.config_issues"]="conditional"
    ["cloudflared.config_remote"]="info"         # ingress in the dashboard: not measured here
    ["cloudflared.no_config"]="info"

    # === Backup Module - optional ===
    ["backup.no_tools"]="info"
    ["backup.tools_installed"]="info"
    ["backup.no_schedule"]="info"
    ["backup.scheduled"]="info"
    ["backup.schedule_failing"]="info"

    # === Networking Module - required (Lynis NETW-* cross-check) ===
    ["networking.exposed_dangerous_ports"]="required"
    # An inventory of ports to confirm (a proxy's or game server's is why the host exists),
    # and a flag a VPS needs for no sniffing of its own traffic: shown, not scored.
    ["networking.public_listeners_present"]="info"
    ["networking.listeners_ok"]="info"
    ["networking.promiscuous_interface"]="info"
    ["networking.no_promisc"]="info"
    ["networking.listeners_unknown"]="info"      # not measured: no score either way
    ["networking.udp_ephemeral_sockets"]="info"  # likely outbound, so never scored
    ["networking.promisc_unknown"]="info"        # not measured: no score either way

    # === Scheduling Module - recommended (Lynis SCHD-* cross-check) ===
    ["scheduling.at_jobs_present"]="info"
    ["scheduling.no_at_jobs"]="info"

    # === Alerts Module - optional ===
    ["alerts.configured"]="info"
    ["alerts.not_configured"]="info"
    ["alerts.no_config"]="info"
    ["alerts.config_invalid"]="info"

    # === Kernel Module - required/recommended ===
    ["kernel.aslr_full"]="required"
    ["kernel.aslr_partial"]="required"
    ["kernel.aslr_disabled"]="required"
    # ASLR unreadable — a non-observation, not a finding.
    ["kernel.aslr_unknown"]="info"
    # In a container, passed or failed: the host kernel's value, scored neither way.
    ["kernel.aslr_host_managed"]="info"
    ["kernel.network_params_high"]="recommended"
    ["kernel.network_params_medium"]="recommended"
    ["kernel.network_params_ok"]="recommended"
    # Zero readable sysctls — a non-observation, not a finding.
    ["kernel.network_params_unreadable"]="info"
    ["kernel.kernel_params_ok"]="recommended"
    ["kernel.kernel_params_weak"]="recommended"
    # In a container, passed or failed: the host kernel's values, scored neither way.
    ["kernel.kernel_params_host_managed"]="info"
    ["kernel.core_dump_ok"]="recommended"
    ["kernel.core_dump_enabled"]="recommended"
    ["kernel.unused_protocols_blocked"]="info"
    ["kernel.unused_protocols_unblocked"]="info"
    # IPv6 checks - recommended
    ["kernel.ipv6_disabled"]="info"
    ["kernel.ipv6_secure"]="recommended"
    ["kernel.ipv6_insecure"]="recommended"
    ["kernel.ipv6_unused_insecure"]="recommended"
    ["kernel.ipv6_enabled_unused"]="info"
    ["kernel.ipv6_firewall_missing"]="required"
    ["kernel.ipv6_firewall_ok"]="recommended"
    ["kernel.ipv6_firewall_unreadable"]="info"   # not measured: no score either way
    ["kernel.ipv6_networkd_managed"]="info"      # networkd's settings, not sysctl's: said, not judged
    # Whether runtime hardening survives a reboot: advice, never scored.
    ["kernel.boot_params_ok"]="info"
    ["kernel.boot_params_revert"]="info"
    ["kernel.boot_params_unreadable"]="info"

    # === Filesystem Module ===
    ["filesystem.suspicious_suid"]="recommended"
    ["filesystem.suid_ok"]="recommended"
    ["filesystem.suspicious_sgid"]="optional"
    ["filesystem.sgid_ok"]="optional"
    ["filesystem.world_writable"]="recommended"
    ["filesystem.no_world_writable"]="recommended"
    # Mostly root-unpacked tarballs and stopped containers' data: shown, not scored.
    ["filesystem.no_owner"]="info"
    ["filesystem.owner_ok"]="info"
    ["filesystem.no_owner_container_data"]="info"   # a container user's files, unknown to the host
    ["filesystem.sensitive_perms_wrong"]="required"
    ["filesystem.sensitive_perms_wrong_minor"]="required"
    ["filesystem.sensitive_perms_ok"]="required"
    ["filesystem.tmp_mount_ok"]="info"
    ["filesystem.tmp_not_separate"]="info"
    ["filesystem.tmp_mount_missing_opts"]="info"
    ["filesystem.umask_ok"]="info"
    ["filesystem.umask_default"]="info"
    ["filesystem.umask_weak"]="recommended"

    # === Cloud Module - info only ===
    ["cloud.provider_detected"]="info"
    ["cloud.provider_unknown"]="info"
    ["cloud.agents_found"]="info"
    ["cloud.no_known_agents"]="info"
    ["cloud.suspicious_agents"]="info"
    # IMDS posture (tier1 / tier2 cloud-only checks). The passes are unscored on
    # purpose, so that a cloud host and a non-cloud one remain comparable; only
    # the failures cost points.
    ["cloud.imds_v1_enabled"]="required"
    ["cloud.imds_v2_only"]="info"
    ["cloud.imds_alibaba_normal_mode"]="required"
    ["cloud.imds_alibaba_hardened"]="info"
    ["cloud.user_data_leaked_secrets"]="required"
    ["cloud.user_data_clean"]="info"
    ["cloud.user_data_not_scanned"]="info"   # not measured: no score either way

    # === Users Module ===
    ["users.uid0_found"]="required"
    ["users.uid0_ok"]="required"
    ["users.uid0_unknown"]="info"             # not measured: no score either way
    ["users.empty_password"]="required"
    ["users.no_empty_password"]="required"
    ["users.empty_password_unknown"]="info"   # not measured: no score either way
    ["users.nopasswd_sudo"]="required"
    ["users.system_with_shell"]="recommended"
    ["users.sudo_users"]="info"
    ["users.recent_users"]="info"
    ["users.ssh_keys_unread"]="info"
    ["users.ssh_keys_info"]="info"
    # Heuristic name match: shown for review, but these names are frequently
    # legitimate and a likely false positive must not lower the score.
    ["users.suspicious_names"]="info"
    ["users.unusual_home"]="info"               # a heuristic: /opt/app or /srv/git homes are normal
    # Lynis AUTH-* cross-check additions
    ["users.duplicate_uids"]="required"
    ["users.weak_hash_method"]="required"
    ["users.sudoers_syntax_invalid"]="required"

    # === Timezone Module ===
    ["timezone.configured"]="info"
    ["timezone.ntp_synced"]="recommended"
    ["timezone.ntp_not_synced"]="info"         # normal minutes after boot, or in a container
    ["timezone.ntp_disabled"]="recommended"
    ["timezone.ntp_state_unknown"]="info"       # not measured: no score either way

    # === Malware Module - info: signs of compromise, not configuration ===
    # The intrusion indicators among them (INTRUSION_CHECKS) lead every report instead.
    ["malware.hidden_processes"]="info"
    ["malware.hidden_ports"]="info"
    ["malware.ld_preload"]="info"
    ["malware.ld_so_preload"]="info"
    ["malware.suspicious_lkm"]="info"
    ["malware.crypto_miner"]="info"
    ["malware.mining_pool_connection"]="info"
    ["malware.cpu_anomaly"]="info"
    ["malware.webshell"]="info"
    ["malware.webshell_phar"]="info"           # often a tool archive: shown, not scored
    ["malware.deleted_binary"]="info"
    ["malware.memfd_execution"]="info"
    ["malware.suspicious_path"]="info"
    ["malware.reverse_shell"]="info"
    ["malware.c2_connection"]="info"
    ["malware.unusual_outbound"]="info"
    ["malware.clean"]="info"
    # A preload of a library whose package verifies it: shown, not scored.
    ["malware.ld_preload_packaged"]="info"
    ["malware.ld_so_preload_packaged"]="info"
    ["malware.procps_missing"]="info"           # not measured: no score either way
    ["malware.systemd_env_unreadable"]="info"   # likewise

    # === Webapp Module - conditional (only if webserver installed) ===
    # Settings stock installs leave as they are (version banners, TRACE, mod_status, PHP's
    # session, open_basedir and disable_functions) are shown here, not scored.
    ["webapp.nginx_server_tokens"]="info"
    ["webapp.nginx_server_tokens_ok"]="info"
    ["webapp.nginx_security_headers"]="conditional"
    ["webapp.nginx_security_headers_ok"]="conditional"
    ["webapp.nginx_security_headers_not_checked"]="info"   # not measured: no score either way
    ["webapp.php2shell"]="info"   # a lead, not a verdict: distributions backport under the old number
    ["webapp.nginx2root"]="info"  # likewise
    ["webapp.nginx_hsts_missing"]="conditional"
    ["webapp.nginx_hsts_weak"]="conditional"
    ["webapp.nginx_directory_listing"]="conditional"
    ["webapp.nginx_weak_ssl"]="required"
    ["webapp.nginx_weak_ciphers"]="required"
    ["webapp.apache_server_signature"]="info"
    ["webapp.apache_server_tokens"]="info"
    ["webapp.apache_trace_enabled"]="info"
    ["webapp.apache_directory_index"]="conditional"
    ["webapp.apache_dangerous_modules"]="info"
    ["webapp.php_security_issues"]="conditional"
    ["webapp.php_dangerous_functions"]="info"
    ["webapp.php_session_security"]="info"
    ["webapp.php_open_basedir"]="info"
    ["webapp.php_config_unreadable"]="info"   # not measured: no score either way
    ["webapp.ssl_cert_expiry"]="required"
    ["webapp.sensitive_files"]="required"
    ["webapp.sensitive_files_ok"]="required"
    ["webapp.backup_files"]="recommended"
    ["webapp.no_webserver"]="info"
    # Mirrors no_webserver: the web checks did not run. Reporting it is
    # honest, scoring it would penalise a host for vpssec's own gap.
    ["webapp.other_webserver"]="info"
    ["webapp.nginx_not_on_path"]="info"

    # === Heuristic IOC / advisory: shown, never scored. ===
    ["filesystem.suspicious_cron"]="info"
    ["filesystem.cron_ok"]="info"
    ["filesystem.non_standard_caps"]="info"
    ["filesystem.pam_umask_disabled"]="info"
    ["filesystem.caps_unavailable"]="info"
    ["kernel.container_detected"]="info"
    # Tool prerequisites and vpssec's own diagnostics: preflight audits vpssec,
    # not the host, and malformed_check is a vpssec bug. Never scored.
    ["_internal.malformed_check"]="info"
    # Visible in the report but scored in neither direction: the honest signal
    # is meta.complete=false and the exit code.
    ["_internal.module_failed"]="info"
    ["filesystem.scan_incomplete"]="info"
    ["webapp.scan_incomplete"]="info"
    ["malware.scan_incomplete"]="info"
    ["nginx.config_unreadable"]="info"
    ["docker.query_incomplete"]="info"
    ["webapp.nginx_config_unreadable"]="info"
    ["preflight.os_supported"]="info"
    ["preflight.os_unsupported"]="info"
    ["preflight.network_ok"]="info"
    ["preflight.network_fail"]="info"
    ["preflight.optional_missing"]="info"
    # Operator preference / non-posture
    ["ssh.no_access_control"]="info"
    ["ssh.access_control_configured"]="info"
    ["ssh.default_port"]="info"
    ["ssh.custom_port"]="info"
    ["ufw.ipv6_no_traffic"]="info"
    ["ufw.ipv6_dropped"]="info"               # connectivity, not exposure: IPv6 is dropped
    # Dedup — counted by the authoritative sibling check
    ["kernel.kernel_params_high"]="info"      # ASLR-off already counted by kernel.aslr_disabled
    ["update.unattended_unsupported"]="info"  # Arch passed-context state
    # Genuine posture gaps → count
    ["filesystem.dangerous_caps"]="recommended"
    ["filesystem.caps_ok"]="recommended"
    ["nginx.catchall_partial_80"]="conditional"
    ["nginx.catchall_partial_443"]="conditional"
    ["ufw.ipv6_bypass"]="recommended"
    ["ufw.ipv6_managed"]="recommended"
    ["update.reboot_required"]="recommended"
    ["update.no_reboot"]="recommended"
    ["update.reboot_state_unknown"]="info"    # not measured: no score either way
)

# Intrusion indicators: findings saying this host may already be compromised. Reports list
# them ahead of everything; the malware scan's own states (*_packaged, *_unreadable,
# procps_missing, scan_incomplete) are not among them. Category decides scoring, not this.
declare -ga INTRUSION_CHECKS=(
    malware.hidden_processes malware.hidden_ports malware.ld_preload
    malware.ld_so_preload malware.suspicious_lkm malware.crypto_miner
    malware.mining_pool_connection malware.cpu_anomaly malware.webshell
    malware.webshell_phar malware.deleted_binary malware.memfd_execution
    malware.suspicious_path malware.reverse_shell malware.c2_connection
    malware.unusual_outbound
    users.uid0_found
)

# INTRUSION_CHECKS as a JSON array for the reporting layer: once per document,
# like fix_template_only_ids_json below, never once per check.
intrusion_ids_json() {
    printf '%s\n' "${INTRUSION_CHECKS[@]}" | jq -Rs 'split("\n") | map(select(. != ""))'
}

# --- Fix Safety Helper Functions ---

# Get fix safety classification. Every map read here MUST use ${MAP[$key]:-}:
# under set -u a missing key aborts the function, and a caller's 2>/dev/null
# then silently turns every non-SAFE fix into "unknown".
get_fix_safety() {
    local fix_id="$1"

    if [[ -n "${FIX_SAFE[$fix_id]:-}" ]]; then
        echo "safe"
    elif [[ -n "${FIX_CONFIRM[$fix_id]:-}" ]]; then
        echo "confirm"
    elif [[ -n "${FIX_RISKY[$fix_id]:-}" ]]; then
        echo "risky"
    elif [[ -n "${FIX_ALERT_ONLY[$fix_id]:-}" ]]; then
        echo "alert_only"
    else
        echo "unknown"
    fi
}

# Get fix warning; same ${MAP[$key]:-} discipline as get_fix_safety. A
# `fixwarn.<fix_id>` translation wins, but the English stays in the map so a
# missing key degrades to a readable warning rather than a key name.
get_fix_warning() {
    local fix_id="$1"
    local fallback=""

    if [[ -n "${FIX_CONFIRM[$fix_id]:-}" ]]; then
        fallback="${FIX_CONFIRM[$fix_id]}"
    elif [[ -n "${FIX_RISKY[$fix_id]:-}" ]]; then
        fallback="${FIX_RISKY[$fix_id]}"
    elif [[ -n "${FIX_ALERT_ONLY[$fix_id]:-}" ]]; then
        fallback="${FIX_ALERT_ONLY[$fix_id]}"
    else
        return 0
    fi

    local key="fixwarn.${fix_id}"
    local translated="${VPSSEC_I18N[$key]:-}"
    if [[ -n "$translated" ]]; then
        echo "$translated"
    else
        echo "$fallback"
    fi
}

# Check if fix can be applied (not alert-only)
can_fix() {
    local fix_id="$1"
    local safety
    safety=$(get_fix_safety "$fix_id")

    [[ "$safety" != "alert_only" && "$safety" != "unknown" ]]
}

# Check if fix requires confirmation
fix_requires_confirmation() {
    local fix_id="$1"
    local safety
    safety=$(get_fix_safety "$fix_id")

    [[ "$safety" == "confirm" || "$safety" == "risky" ]]
}

# Check if fix is risky (needs extra safeguards)
fix_is_risky() {
    local fix_id="$1"
    local safety
    safety=$(get_fix_safety "$fix_id")

    [[ "$safety" == "risky" ]]
}

# True when execute_fix itself must prompt: confirm- or risky-class AND not
# self-confirming. This is the single predicate execute_fix branches on.
fix_needs_engine_confirmation() {
    local fix_id="$1"
    fix_requires_confirmation "$fix_id" || return 1
    [[ -z "${FIX_SELF_CONFIRMED[$fix_id]:-}" ]]
}

# True when this fix cannot resolve the finding it hangs off, however well it
# runs. See FIX_TEMPLATE_ONLY. `${MAP[$key]:-}` for the same set -u reason as
# get_fix_safety.
fix_is_template_only() {
    local fix_id="$1"
    [[ -n "${FIX_TEMPLATE_ONLY[$fix_id]:-}" ]]
}

# FIX_TEMPLATE_ONLY keys as a JSON array for the reporting layer. Call once
# per document, never per check: consumers pass it as --argjson and test
# membership inside their existing jq program.
fix_template_only_ids_json() {
    printf '%s\n' "${!FIX_TEMPLATE_ONLY[@]}" | jq -Rs 'split("\n") | map(select(. != ""))'
}

# The manual step remaining after a template-only fix succeeds. Prefers a
# `fixtmpl.<fix_id>` translation, falling back to the English in the map.
get_fix_manual_step() {
    local fix_id="$1"
    local fallback="${FIX_TEMPLATE_ONLY[$fix_id]:-}"
    [[ -n "$fallback" ]] || return 0

    local translated="${VPSSEC_I18N[fixtmpl.${fix_id}]:-}"
    if [[ -n "$translated" ]]; then
        echo "$translated"
    else
        echo "$fallback"
    fi
}
