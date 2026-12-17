"""
ServerShield mainline modules:
  1. Inspectable remediation playbooks (remediate.sh) with backups & SSH lockout guards
  2. Snapshot / server-to-server configuration & finding diffs
  3. Compliance benchmark mapping (CIS Linux, SOC 2, PCI-DSS) & auditor evidence packs
  4. Multi-channel alert formatting (Slack, Discord, Teams, Telegram, SMTP), routing & snooze
  5. Curated Linux CVE & CISA KEV package vulnerability matching
  6. Domain DNS / email security (SPF, DMARC, DKIM, CAA) & CT subdomain discovery
  7. CI/CD workflow templates (GitHub Actions / GitLab CI) for deploy gates
"""

import json
import re
import smtplib
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage
from urllib.parse import urlsplit

import outside
import rules


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Never follow HTTP redirects on outbound security/DNS/webhook calls."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirects disabled", headers, fp)


_HTTP_OPENER = urllib.request.build_opener(_NoRedirects)


# ---------------------------------------------------------------- 1. Remediation playbooks

def _ssh_port(facts):
    ports = rules.get(facts, "ssh", "effective", "port", default=["22"])
    if isinstance(ports, list) and ports:
        try:
            p = int(ports[0])
            if 1 <= p <= 65535:
                return p
        except (TypeError, ValueError):
            pass
    return 22


# Only these fix lines are ever run by remediate.sh. Each pattern is matched against the whole command (comment
# removed); the second item is the exact command to run, as root and without prompts. Anything else a finding
# suggests (editing a file, deleting something, killing a process, restarting your app, a step with a placeholder)
# is listed in the script as a step to do by hand, and is never run.
_AUTO_FIXES = [
    (r"printf '([A-Za-z0-9 \\n]+)' \| sudo tee (/etc/ssh/sshd_config\.d/0\d-servershield[a-z-]*\.conf)",
     lambda m: f"printf '{m.group(1)}' > {m.group(2)}", "ssh"),
    (r"printf '([a-z0-9_. =\\n]+)' \| sudo tee (/etc/sysctl\.d/99-[a-z-]+\.conf)",
     lambda m: f"printf '{m.group(1)}' > {m.group(2)} && sysctl --system >/dev/null", "sysctl"),
    (r"echo '(kernel\.randomize_va_space = 2)' \| sudo tee (/etc/sysctl\.d/99-aslr\.conf)",
     lambda m: f"echo '{m.group(1)}' > {m.group(2)} && sysctl --system >/dev/null", "sysctl"),
    (r"sudo sysctl -w kernel\.randomize_va_space=2", lambda m: "sysctl -w kernel.randomize_va_space=2 >/dev/null", "sysctl"),
    (r"sudo sysctl --system", lambda m: "sysctl --system >/dev/null", "sysctl"),
    (r"sudo apt install(?: -y)? fail2ban", lambda m: "install_pkg fail2ban", "apt"),
    (r"sudo systemctl enable --now fail2ban", lambda m: "systemctl enable --now fail2ban", "apt"),
    (r"sudo apt install(?: -y)? auditd && sudo systemctl enable --now auditd",
     lambda m: "install_pkg auditd && systemctl enable --now auditd", "apt"),
    (r"sudo apt install(?: -y)? unattended-upgrades", lambda m: "install_pkg unattended-upgrades", "apt"),
    (r"sudo dpkg-reconfigure -plow unattended-upgrades",
     lambda m: "printf 'APT::Periodic::Update-Package-Lists \"1\";\\nAPT::Periodic::Unattended-Upgrade \"1\";\\n' > /etc/apt/apt.conf.d/20auto-upgrades",
     "apt"),
    (r"sudo apt update && sudo apt upgrade",
     lambda m: "apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get -y -q -o Dpkg::Options::=--force-confold upgrade",
     "apt"),
    (r"sudo apt autoremove && sudo apt clean", lambda m: "apt-get -y -q autoremove && apt-get clean", "apt"),
    (r"sudo timedatectl set-ntp true", lambda m: "timedatectl set-ntp true", "time"),
    (r"sudo journalctl --vacuum-size=200M", lambda m: "journalctl --vacuum-size=200M", "logs"),
    (r"sudo chmod 600 /etc/ssh/sshd_config && sudo chmod 440 /etc/sudoers",
     lambda m: "chmod 600 /etc/ssh/sshd_config && chmod 440 /etc/sudoers", "perms"),
    (r"sudo chmod 640 /etc/shadow && sudo chown root:shadow /etc/shadow",
     lambda m: "chmod 640 /etc/shadow && chown root:shadow /etc/shadow", "perms"),
    (r"sudo ufw enable", lambda m: "ufw --force enable", "ufw"),
]
# Run after the step that needs them, and never shown as fixes of their own.
_IMPLIED = {"sudo sshd -t", "sudo systemctl reload ssh", "sudo ufw allow OpenSSH", "sudo ufw allow 80,443/tcp"}

# Files and folders the script may change, saved before anything runs so --rollback can put them back exactly.
_BACKUP_PATHS = ["/etc/ssh/sshd_config.d", "/etc/sysctl.d", "/etc/apt/apt.conf.d/20auto-upgrades", "/etc/ufw"]
_PERM_PATHS = ["/etc/ssh/sshd_config", "/etc/sudoers", "/etc/shadow"]


def _sh_quote(text):
    return "'" + str(text).replace("'", "'\\''") + "'"


def _public_web_ports(facts):
    ports = set()
    for p in rules.get(facts or {}, "ports", "listening", default=[]) or []:
        if p.get("reach") == "all" and p.get("proto", "tcp") == "tcp" and p.get("port") in (80, 443):
            ports.add(p["port"])
    return sorted(ports)


def playbook_plan(facts, findings, ignored=()):
    """Split each open finding's fix into steps remediate.sh runs by itself and steps to do by hand."""
    ignored_set = set(ignored or ())
    auto, manual = [], []
    for f in findings:
        if f.get("id") in ignored_set or not f.get("fix"):
            continue
        commands, by_hand = [], []
        for raw in f["fix"]:
            cmd = re.split(r"\s+#", str(raw), maxsplit=1)[0].strip()
            if not cmd or cmd.startswith("#"):
                continue
            if cmd in _IMPLIED:
                continue
            for pattern, build, kind in _AUTO_FIXES:
                m = re.fullmatch(pattern, cmd)
                if m:
                    commands.append((build(m), kind))
                    break
            else:
                by_hand.append(str(raw).strip())
        if commands:
            auto.append({"id": f["id"], "title": f["title"], "severity": f.get("severity"), "commands": commands})
        if by_hand:
            manual.append({"id": f["id"], "title": f["title"], "severity": f.get("severity"), "steps": by_hand})
    return {"auto": auto, "manual": manual, "ssh_port": _ssh_port(facts or {}), "web_ports": _public_web_ports(facts)}


def build_playbook(server_name, facts, findings, ignored=(), dry_run=False):
    """A bash script that applies only safe, well-known fixes, checks everything before changing anything, stops at
    the first failure, and can undo every change with --rollback."""
    plan = playbook_plan(facts, findings, ignored)
    safe_name = re.sub(r"[^a-zA-Z0-9._-]+", "-", server_name or "server").strip("-") or "server"
    kinds = {kind for step in plan["auto"] for _, kind in step["commands"]}
    ssh_port = plan["ssh_port"]
    touches_ssh_auth = any(step["id"] in ("ssh-password-login", "ssh-root-login") for step in plan["auto"])
    blocks_root = any(step["id"] == "ssh-root-login" for step in plan["auto"])

    L = [
        "#!/usr/bin/env bash",
        f"# ServerShield fix script for: {safe_name}",
        f"# Made: {datetime.now(timezone.utc).isoformat(timespec='seconds')}",
        "#",
        "#   sudo bash remediate.sh --dry-run     shows what it would do, changes nothing (no sudo needed)",
        "#   sudo bash remediate.sh               applies the fixes listed below",
        "#   sudo bash remediate.sh --rollback /var/backups/servershield-YYYYmmdd-HHMMSS   undoes them",
        "#",
        "# It only runs a short list of well-known, safe fixes. Everything else is listed at the end as",
        "# steps to do yourself. Before changing anything it checks that the tools it needs exist and that you",
        "# won't be locked out of SSH. It saves every file it may change, stops at the first error, and",
        "# --rollback puts all of it back. Read it before you run it.",
        "set -uo pipefail",
        "umask 077",
        "export DEBIAN_FRONTEND=noninteractive",
        f"DRY_RUN={'1' if dry_run else '0'}",
        "MODE=apply",
        "case \"${1:-}\" in",
        "  --dry-run) DRY_RUN=1 ;;",
        "  --rollback) MODE=rollback ;;",
        "  --help|-h) sed -n '2,12p' \"$0\"; exit 0 ;;",
        "  '') ;;",
        "  *) echo \"Unknown option: $1 (use --dry-run, --rollback DIR or --help)\" >&2; exit 2 ;;",
        "esac",
        "",
        f"BACKUP_PATHS=({' '.join(_BACKUP_PATHS)})",
        f"PERM_PATHS=({' '.join(_PERM_PATHS)})",
        "",
        "say() { printf '%s\\n' \"$*\"; }",
        "restore_path() {  # restore_path SAVED_COPY TARGET: put TARGET back exactly as saved (or remove it if it didn't exist)",
        "  local saved=\"$1\" target=\"$2\"",
        "  if [ -d \"$saved\" ]; then",
        "    [ -e \"$target\" ] && [ ! -d \"$target\" ] && rm -f \"$target\"",
        "    mkdir -p \"$target\" && find \"$target\" -mindepth 1 -delete && cp -a \"$saved/.\" \"$target/\"",
        "  elif [ -e \"$saved\" ]; then",
        "    rm -rf \"$target\" && cp -a \"$saved\" \"$target\"",
        "  elif [ -d \"$target\" ]; then",
        "    find \"$target\" -mindepth 1 -delete; rmdir \"$target\" 2>/dev/null || true",
        "  else",
        "    rm -f \"$target\"",
        "  fi",
        "}",
        "die() { printf 'STOPPED: %s\\n' \"$*\" >&2; exit 1; }",
        "",
        "reload_ssh() { systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true; }",
        "",
        "rollback() {",
        "  local dir=\"$1\"",
        "  [ -n \"$dir\" ] && [ -f \"$dir/servershield-backup\" ] || die \"Usage: sudo bash $0 --rollback /var/backups/servershield-... (a folder this script made)\"",
        "  [ \"$(id -u)\" -eq 0 ] || die 'Run the rollback with sudo.'",
        "  local p",
        "  for p in \"${BACKUP_PATHS[@]}\"; do restore_path \"$dir/files$p\" \"$p\"; done",
        "  if [ -f \"$dir/perms.list\" ]; then",
        "    while read -r mode owner path; do [ -e \"$path\" ] && chmod \"$mode\" \"$path\" && chown \"$owner\" \"$path\"; done < \"$dir/perms.list\"",
        "  fi",
        "  if [ -f \"$dir/installed.list\" ] && [ -s \"$dir/installed.list\" ]; then",
        "    say \"Removing packages this script installed: $(tr '\\n' ' ' < \"$dir/installed.list\")\"",
        "    xargs -r apt-get -y -q remove < \"$dir/installed.list\" || say 'Could not remove them; do it by hand.'",
        "  fi",
        "  if [ \"$(cat \"$dir/ufw-was\" 2>/dev/null)\" = inactive ] && command -v ufw >/dev/null 2>&1; then ufw --force disable >/dev/null; fi",
        "  command -v sysctl >/dev/null 2>&1 && sysctl --system >/dev/null 2>&1",
        "  if command -v sshd >/dev/null 2>&1 && sshd -t; then reload_ssh; else say 'WARNING: sshd -t reports a problem; SSH was not reloaded.'; fi",
        "  say \"Rolled back everything saved in $dir.\"",
        "  say 'Then run the ServerShield agent again (or wait for its next report).'",
        "}",
        "",
        "if [ \"$MODE\" = rollback ]; then rollback \"${2:-}\"; exit 0; fi",
        "",
        "if [ \"$DRY_RUN\" -eq 0 ] && [ \"$(id -u)\" -ne 0 ]; then die 'Run it with sudo, or add --dry-run to just look.'; fi",
        "",
        "install_pkg() {",
        "  if dpkg -s \"$1\" >/dev/null 2>&1 && dpkg -s \"$1\" | grep -q '^Status: install ok installed'; then return 0; fi",
        "  apt-get install -y -q \"$1\" && echo \"$1\" >> \"$BACKUP_DIR/installed.list\"",
        "}",
        "",
    ]

    n = 0
    for item in plan["auto"]:
        cmds = []
        for cmd, kind in item["commands"]:
            if kind == "ufw" and cmd == "ufw --force enable":
                allow = [f"ufw allow {ssh_port}/tcp >/dev/null"] + [f"ufw allow {p}/tcp >/dev/null" for p in plan["web_ports"]]
                cmds.extend(allow + [cmd])
            else:
                cmds.append(cmd)
        expected = []
        for cmd, kind in item["commands"]:
            if kind == "ssh":
                body = re.match(r"printf '([^']*)'", cmd)
                expected += [line.strip().lower() for line in (body.group(1) if body else "").split("\\n") if line.strip()]
        if expected:
            cmds.insert(0, "mkdir -p /etc/ssh/sshd_config.d")
            cmds.append("check_ssh " + " ".join(_sh_quote(e) for e in expected))
        n += 1
        L.append(f"step_{n}() {{")
        for c in cmds:
            L.append(f"  {c} || return 1")
        L.append("}")
        L.append(f"STEP_{n}_TITLE={_sh_quote(item['title'] + ' (' + str(item['severity']) + ')')}")
        L.append(f"STEP_{n}_SHOW={_sh_quote('; '.join(c for c in cmds if not c.startswith('check_ssh')))}")
        L.append("")
    L.append(f"STEPS={n}")
    L.append("")
    L += [
        "undo_ssh_files() { restore_path \"$BACKUP_DIR/files/etc/ssh/sshd_config.d\" /etc/ssh/sshd_config.d; }",
        "check_ssh() {",
        "  # A broken or ignored SSH change is never left in place: undo the SSH files at once and stop.",
        "  if ! sshd -t; then",
        "    undo_ssh_files; say 'sshd -t found a problem in the new SSH settings, so they were removed again. SSH was not reloaded.'",
        "    return 1",
        "  fi",
        "  local want effective; effective=$(sshd -T 2>/dev/null | tr 'A-Z' 'a-z')",
        "  for want in \"$@\"; do",
        "    if ! printf '%s\\n' \"$effective\" | grep -qx \"$want\"; then",
        "      undo_ssh_files",
        "      say \"SSH did not pick up '$want' (does /etc/ssh/sshd_config have 'Include /etc/ssh/sshd_config.d/*.conf' near the top?).\"",
        "      say 'The new SSH files were removed again. SSH was not reloaded.'",
        "      return 1",
        "    fi",
        "  done",
        "  reload_ssh",
        "}",
        "",
        "# ---- 1. Check everything before changing anything",
        "say \"ServerShield fix script for " + safe_name + ": $STEPS step(s) to run.\"",
        "problems=0",
        "need() { command -v \"$1\" >/dev/null 2>&1 || { say \"  missing: $1 ($2)\"; problems=$((problems + 1)); }; }",
    ]
    if "ssh" in kinds:
        L.append("need sshd 'to check the new SSH settings'")
        L.append("need systemctl 'to reload SSH'")
    if "apt" in kinds:
        L.append("need apt-get 'to install packages (this script supports Debian and Ubuntu)'")
    if "sysctl" in kinds:
        L.append("need sysctl 'to apply kernel settings'")
    if "ufw" in kinds:
        L.append("command -v ufw >/dev/null 2>&1 || command -v apt-get >/dev/null 2>&1 || need ufw 'the firewall'")
    if touches_ssh_auth:
        L += [
            "# Turning off password or root logins locks you out unless an SSH key works for the account you use.",
            "admin_user=\"${SUDO_USER:-root}\"",
            "admin_home=$(getent passwd \"$admin_user\" | cut -d: -f6)",
            "if ! grep -qsE '^(ssh-|ecdsa-|sk-)' \"$admin_home/.ssh/authorized_keys\"; then",
            "  say \"  no SSH key found in $admin_home/.ssh/authorized_keys for $admin_user: turning off password logins would lock you out.\"",
            "  say '  Add your key first (ssh-copy-id from your computer), log in with it, then run this again.'",
            "  problems=$((problems + 1))",
            "fi",
        ]
        if blocks_root:
            L += [
                "if [ \"$admin_user\" = root ]; then",
                "  say '  you are logged in as root: turning off root logins would lock you out.'",
                "  say '  Make a normal user with sudo and an SSH key (adduser NAME; usermod -aG sudo NAME), log in as it, then run this again.'",
                "  problems=$((problems + 1))",
                "fi",
            ]
    if "ufw" in kinds:
        L.append("command -v ufw >/dev/null 2>&1 || NEED_UFW=1")
    L += [
        "if [ \"$problems\" -gt 0 ]; then",
        "  if [ \"$DRY_RUN\" -eq 1 ]; then say \"(A real run would stop here: $problems problem(s) above.)\"; else die \"$problems problem(s) above. Nothing was changed.\"; fi",
        "fi",
        "",
        "if [ \"$DRY_RUN\" -eq 1 ]; then",
        "  i=1; while [ \"$i\" -le \"$STEPS\" ]; do",
        "    t=\"STEP_${i}_TITLE\"; c=\"STEP_${i}_SHOW\"",
        "    say \"[dry-run] $i/$STEPS ${!t}\"; say \"          would run: ${!c}\"",
        "    i=$((i + 1))",
        "  done",
        "  say 'Dry run: nothing was changed.'",
        "else",
        "  # ---- 2. Save everything this script may change",
        "  BACKUP_DIR=\"/var/backups/servershield-$(date +%Y%m%d-%H%M%S)\"",
        "  mkdir -p \"$BACKUP_DIR/files\" || die \"Could not create $BACKUP_DIR\"",
        "  touch \"$BACKUP_DIR/servershield-backup\" \"$BACKUP_DIR/installed.list\"",
        "  for p in \"${BACKUP_PATHS[@]}\"; do",
        "    if [ -e \"$p\" ]; then mkdir -p \"$BACKUP_DIR/files$(dirname \"$p\")\" && cp -a \"$p\" \"$BACKUP_DIR/files$p\" || die \"Could not back up $p\"; fi",
        "  done",
        "  for p in \"${PERM_PATHS[@]}\"; do [ -e \"$p\" ] && stat -c '%a %U:%G %n' \"$p\" >> \"$BACKUP_DIR/perms.list\"; done",
        "  if command -v ufw >/dev/null 2>&1 && ufw status | grep -q 'Status: active'; then echo active > \"$BACKUP_DIR/ufw-was\"; else echo inactive > \"$BACKUP_DIR/ufw-was\"; fi",
        "  say \"Backup saved in $BACKUP_DIR\"",
    ]
    if "ufw" in kinds:
        L.append("  if [ \"${NEED_UFW:-0}\" = 1 ]; then install_pkg ufw || die 'Could not install ufw. Nothing else was changed.'; fi")
    if "apt" in kinds:
        L.append("  apt-get update -q >/dev/null || say 'apt-get update had problems; continuing with the package lists you have.'")
    L += [
        "  # ---- 3. Apply, one step at a time; stop at the first failure",
        "  i=1; while [ \"$i\" -le \"$STEPS\" ]; do",
        "    t=\"STEP_${i}_TITLE\"; say \"==> $i/$STEPS ${!t}\"",
        "    if ! \"step_$i\"; then",
        "      if [ \"$i\" -gt 1 ]; then say \"STOPPED at step $i. Steps 1 to $((i - 1)) were applied; nothing after this was run.\"; else say 'STOPPED at step 1. Nothing else was run.'; fi",
        "      say \"To undo everything: sudo bash $0 --rollback $BACKUP_DIR\"",
        "      exit 1",
        "    fi",
        "    i=$((i + 1))",
        "  done",
        "  say \"Done: $STEPS step(s) applied. To undo them: sudo bash $0 --rollback $BACKUP_DIR\"",
        "  say 'Now run the ServerShield agent again (or wait for its next report) to see the new grade.'",
        "fi",
        "",
    ]
    if plan["manual"]:
        L.append("# ---- 4. Do these yourself: they depend on your setup, so this script never runs them")
        L.append("cat <<'SERVERSHIELD_MANUAL'")
        L.append("")
        L.append("Also fix these by hand (this script did not touch them):")
        for item in plan["manual"]:
            L.append(f"- {item['title']} ({item['severity']})")
            for step in item["steps"]:
                L.append(f"    {step}")
        L.append("SERVERSHIELD_MANUAL")
    elif not plan["auto"]:
        L.append("say 'Nothing to fix right now.'")
    return "\n".join(L) + "\n"


# ---------------------------------------------------------------- 2. Snapshot & cross-server diff

def _open_port_set(facts):
    rows = rules.get(facts or {}, "ports", "listening", default=[])
    return {
        (p.get("proto", "tcp"), p.get("port"), p.get("reach", "unknown"))
        for p in rows
        if isinstance(p, dict) and p.get("port")
    }


def compute_diff(left_report, right_report, left_label="Earlier", right_label="Current"):
    """Compare two report rows (snapshots or different servers) and return drift metrics."""
    l_facts = json.loads(left_report["facts_json"]) if left_report else {}
    r_facts = json.loads(right_report["facts_json"]) if right_report else {}
    l_find = json.loads(left_report["findings_json"]) if left_report else []
    r_find = json.loads(right_report["findings_json"]) if right_report else []

    l_by_id = {f["id"]: f for f in l_find}
    r_by_id = {f["id"]: f for f in r_find}

    added = [r_by_id[fid] for fid in sorted(set(r_by_id) - set(l_by_id))]
    resolved = [l_by_id[fid] for fid in sorted(set(l_by_id) - set(r_by_id))]
    persisting = [r_by_id[fid] for fid in sorted(set(l_by_id) & set(r_by_id))]

    l_ports = _open_port_set(l_facts)
    r_ports = _open_port_set(r_facts)
    ports_added = sorted(r_ports - l_ports, key=lambda x: (x[1], x[0]))
    ports_removed = sorted(l_ports - r_ports, key=lambda x: (x[1], x[0]))

    l_score = left_report["score"] if left_report else 0
    r_score = right_report["score"] if right_report else 0

    return {
        "left_label": left_label,
        "right_label": right_label,
        "left_score": l_score,
        "right_score": r_score,
        "left_grade": left_report["grade"] if left_report else "?",
        "right_grade": right_report["grade"] if right_report else "?",
        "score_delta": r_score - l_score,
        "added": added,
        "resolved": resolved,
        "persisting": persisting,
        "ports_added": [{"proto": p[0], "port": p[1], "reach": p[2]} for p in ports_added],
        "ports_removed": [{"proto": p[0], "port": p[1], "reach": p[2]} for p in ports_removed],
    }


# ---------------------------------------------------------------- 3. Compliance frameworks

COMPLIANCE_CONTROLS = [
    {"id": "CIS-5.2", "framework": "CIS Linux L1", "title": "SSH Access Hardening",
     "match": ("ssh-password-login", "ssh-root-login", "ssh-empty-passwords", "ssh-weak-options", "ssh-weak-keys", "excessive-ssh-keys", "ssh-unknown", "new-ssh-keys")},
    {"id": "CIS-3.5", "framework": "CIS Linux L1", "title": "Host Firewall & Exposed Services",
     "match": ("no-firewall", "ipv6-firewall-open", "egress-unrestricted", "admin-ports-not-vpn-bound",
               "firewall-unknown", "database-exposed", "database-listens-everywhere",
               "redis-no-password", "other-open-ports", "risky-port-", "docker-user-bypass")},
    {"id": "CIS-1.5", "framework": "CIS Linux L1", "title": "Kernel ASLR, Sysctls & File Permissions",
     "match": ("kernel-aslr-disabled", "kernel-sysctl-weak", "sensitive-file-permissions", "web-world-writable", "sudo-nopasswd",
               "systemd-service-exposed", "config-files-changed")},
    {"id": "SOC2-CC6.1", "framework": "SOC 2", "title": "Logical Access Controls & Least Privilege",
     "match": ("ssh-password-login", "ssh-root-login", "extra-root-accounts", "empty-passwords",
               "new-login-accounts", "sudo-nopasswd", "cloud-imdsv1-enabled")},
    {"id": "SOC2-CC6.6", "framework": "SOC 2", "title": "Network Boundary & Container Isolation",
     "match": ("no-firewall", "docker-database-exposed", "docker-api-exposed", "docker-bypasses-ufw",
               "docker-privileged-container", "docker-unconfined-container", "docker-env-secrets", "database-exposed")},
    {"id": "SOC2-CC7.1", "framework": "SOC 2", "title": "Vulnerability Patching & Intrusion Monitoring",
     "match": ("security-updates-pending", "reboot-required", "livepatch-inactive", "no-auto-updates",
               "no-bruteforce-protection", "scheduled-jobs-changed", "suspicious-process-running",
               "no-audit-logging", "sudo-anomaly-spike", "unexpected-suid-binaries",
               "no-backups-detected", "stale-backups", "raid-degraded", "readonly-mount-detected", "disk-inodes-full")},
    {"id": "PCI-2.2", "framework": "PCI-DSS v4", "title": "System Hardening & Unnecessary Ports",
     "match": ("ssh-password-login", "ssh-root-login", "no-firewall", "risky-port-", "docker-api-exposed",
               "directory-listing", "debugger-console-exposed", "swagger-exposed", "graphql-exposed")},
    {"id": "PCI-4.2", "framework": "PCI-DSS v4", "title": "Strong Cryptography in Transit (TLS/HTTPS)",
     "match": ("no-https", "tls-certificate-invalid", "tls-certificate-expiring", "http-not-redirected",
               "tls-deprecated-protocol", "tls-weak-cipher")},
    {"id": "PCI-6.3", "framework": "PCI-DSS v4", "title": "Security Patches & Exposed Secrets",
     "match": ("security-updates-pending", "env-file-exposed", "git-folder-exposed", "compose-file-exposed",
               "cors-misconfigured", "wp-config-exposed", "metrics-exposed", "actuator-exposed", "os-end-of-life")},
]


def _matches_control(fid, prefixes):
    return any(fid == p or (p.endswith("-") and fid.startswith(p)) for p in prefixes)


def evaluate_compliance(servers_rows):
    """Build per-framework and per-control pass metrics across the owner's servers."""
    controls = []
    by_framework = {}
    server_summaries = []

    for srv in servers_rows:
        open_ids = {f["id"] for f in srv["findings"] if f.get("severity") in ("critical", "warning")}
        ignored_ids = set(srv["ignored"])
        failed_ctrl = 0
        for ctrl in COMPLIANCE_CONTROLS:
            hits = [fid for fid in open_ids if _matches_control(fid, ctrl["match"])]
            if hits:
                failed_ctrl += 1
        passed_ctrl = len(COMPLIANCE_CONTROLS) - failed_ctrl
        pct = round(passed_ctrl / len(COMPLIANCE_CONTROLS) * 100)
        server_summaries.append({
            "id": srv["id"], "name": srv["name"], "tags": srv["tags"],
            "passed": passed_ctrl, "total": len(COMPLIANCE_CONTROLS),
            "pct": pct, "accepted_risks": len(ignored_ids),
        })

    for ctrl in COMPLIANCE_CONTROLS:
        failing_servers = []
        accepted_servers = []
        for srv in servers_rows:
            open_hits = [f for f in srv["findings"]
                         if f.get("severity") in ("critical", "warning") and _matches_control(f["id"], ctrl["match"])]
            ignored_hits = [fid for fid in srv["ignored"] if _matches_control(fid, ctrl["match"])]
            if open_hits:
                failing_servers.append({"id": srv["id"], "name": srv["name"], "count": len(open_hits)})
            elif ignored_hits:
                accepted_servers.append({"id": srv["id"], "name": srv["name"], "count": len(ignored_hits)})
        total_servers = len(servers_rows)
        passing = total_servers - len(failing_servers)
        pct = round(passing / total_servers * 100) if total_servers else 100
        entry = {
            **ctrl,
            "passing": passing,
            "total": total_servers,
            "pct": pct,
            "status": "pass" if not failing_servers else "fail",
            "failing_servers": failing_servers,
            "accepted_servers": accepted_servers,
        }
        controls.append(entry)
        fw = by_framework.setdefault(ctrl["framework"], {"name": ctrl["framework"], "controls": [], "pass": 0, "total": 0})
        fw["controls"].append(entry)
        fw["total"] += 1
        if entry["status"] == "pass":
            fw["pass"] += 1

    for fw in by_framework.values():
        fw["pct"] = round(fw["pass"] / fw["total"] * 100) if fw["total"] else 100

    return {
        "frameworks": list(by_framework.values()),
        "controls": controls,
        "servers": server_summaries,
    }


# ---------------------------------------------------------------- 4. Alerts, routing, SMTP & snooze

TELEGRAM_HOST = "api.telegram.org"


def validate_webhook(url, allow_custom=False):
    """Validate alert webhook URL while preventing SSRF against internal networks."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return False
    if parts.scheme != "https" or port not in (None, 443) or parts.username or parts.password:
        return False
    host = (parts.hostname or "").lower()
    if not host:
        return False
    known_hosts = {"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com", "hooks.slack.com",
                   TELEGRAM_HOST}
    if host == "hooks.slack.com":
        return parts.path.startswith("/services/")
    if host in {"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"}:
        return parts.path.startswith("/api/webhooks/")
    if host == TELEGRAM_HOST:
        return telegram_chat_id(url) is not None
    if ".webhook.office.com" in host or host.endswith(".logic.azure.com"):
        return bool(parts.path and len(parts.path) > 4)
    if not allow_custom:
        return False
    return public_host(host)


def public_host(host):
    """True only if every address the host name resolves to is a public internet address, so a custom webhook can
    never be pointed at this server, its cloud metadata service (169.254.169.254) or the private network."""
    import ipaddress
    import socket
    host = (host or "").strip().lower().rstrip(".")
    if not host or host in ("localhost",) or host.endswith((".local", ".internal", ".localhost")):
        return False
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return False
    addrs = {info[4][0] for info in infos}
    for raw in addrs:
        addr = ipaddress.ip_address(raw.split("%")[0])
        if addr.version == 6 and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        if not addr.is_global:
            return False
    return bool(addrs)


TELEGRAM_HELP = "https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID>"


def telegram_chat_id(url):
    """The chat a Telegram alert goes to. Telegram needs it with every message, so the address must be
    https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID> (a number, or @channelname)."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if (parts.hostname or "").lower() != TELEGRAM_HOST:
        return None
    if not re.fullmatch(r"/bot\d{5,15}:[A-Za-z0-9_-]{30,60}/sendMessage", parts.path or ""):
        return None
    chat = urllib.parse.parse_qs(parts.query).get("chat_id", [""])[0].strip()
    return chat if re.fullmatch(r"-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31}", chat) else None


def webhook_post_url(url):
    """Where to POST: Telegram gets the chat in the body, so its address is sent without the query string."""
    if telegram_chat_id(url) is not None:
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.netloc}{parts.path}"
    return url


def detect_channel_format(url, preferred="auto"):
    if preferred in ("slack", "discord", "teams", "telegram", "webhook"):
        return preferred
    host = (urlsplit(url).hostname or "").lower()
    if host == "hooks.slack.com":
        return "slack"
    if host in {"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"}:
        return "discord"
    if ".webhook.office.com" in host or host.endswith(".logic.azure.com"):
        return "teams"
    if host == TELEGRAM_HOST:
        return "telegram"
    return "webhook"


def format_alert_payload(url, text, preferred="auto", severity="critical"):
    fmt = detect_channel_format(url, preferred)
    if fmt == "slack":
        safe_txt = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        return {"text": safe_txt}
    if fmt == "discord":
        color = 0xC62828 if severity == "critical" else 0xD97706 if severity == "warning" else 0x15803D
        lines = text.splitlines()
        return {
            "username": "ServerShield",
            "allowed_mentions": {"parse": []},
            "embeds": [{"title": lines[0][:250] if lines else "ServerShield Alert",
                        "description": "\n".join(lines[1:])[:1900], "color": color}],
        }
    if fmt == "teams":
        lines = text.splitlines()
        return {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "summary": lines[0][:200] if lines else "ServerShield Alert",
            "themeColor": "C62828" if severity == "critical" else "1B4F9C",
            "title": lines[0][:200] if lines else "ServerShield Alert",
            "text": "\n\n".join(lines[1:])[:1900] or text[:1900],
        }
    if fmt == "telegram":
        return {"chat_id": telegram_chat_id(url), "text": text[:3900], "disable_web_page_preview": True}
    return {"service": "ServerShield", "severity": severity, "message": text[:3900]}


def is_snoozed(snooze_until, now=None):
    if not snooze_until:
        return False
    try:
        until = datetime.fromisoformat(snooze_until)
        if until.tzinfo is None:
            until = until.replace(tzinfo=timezone.utc)
        ref = now or datetime.now(timezone.utc)
        return ref < until
    except ValueError:
        return False


def send_smtp_alert(cfg, subject, body):
    host = (cfg.get("smtp_host") or "").strip()
    to_addr = (cfg.get("smtp_to") or "").strip()
    from_addr = (cfg.get("smtp_from") or to_addr).strip()
    if not host or not to_addr:
        raise ValueError("SMTP host and recipient address are required.")
    port = int(cfg.get("smtp_port") or 587)
    msg = EmailMessage()
    msg["Subject"] = subject[:200]
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg.set_content(body)
    if not public_host(host):
        raise ValueError("SMTP host is not a public address.")
    tls = ssl.create_default_context()
    smtp_class = smtplib.SMTP_SSL if port == 465 else smtplib.SMTP     # 465 is TLS from the start, not STARTTLS
    kwargs = {"context": tls} if port == 465 else {}
    with smtp_class(host, port, timeout=10, **kwargs) as client:
        if port != 465 and (port == 587 or cfg.get("smtp_tls", True)):
            client.starttls(context=tls)
        user = (cfg.get("smtp_user") or "").strip()
        pw = cfg.get("smtp_pass") or ""
        if user and pw:
            client.login(user, pw)
        client.send_message(msg)


# ---------------------------------------------------------------- 5. CVE & CISA KEV matching

# Each advisory lists the binary packages the agent reports, the distribution source package (the name OSV and the
# distributions use), and the first FIXED version for each release, taken from OSV.dev's Ubuntu and Debian records
# (December 2026). Distributions patch old versions without changing the main version number (Ubuntu 24.04's
# OpenSSH 9.6p1-3ubuntu13.3 is safe from CVE-2024-6387 although 9.6 < 9.8), so on a release listed here only the
# distribution's own fixed version counts. A release that has no entry for an advisory was never affected.
# On any other release we fall back to the upstream version and say that the match may be a false alarm.
# "kev" marks CVEs that CISA lists as exploited in the wild; a live KEV sync adds any others.
CVE_RELEASES = ("ubuntu:22.04", "ubuntu:24.04", "debian:12")

CVE_ADVISORIES = [
    {"cve": "CVE-2024-6387", "pkgs": ["openssh-server"], "source": "openssh", "cvss": 8.1, "kev": False,
     "upstream": {"introduced": "8.5", "fixed": "9.8"},
     "distro": {"ubuntu:22.04": "1:8.9p1-3ubuntu0.10", "ubuntu:24.04": "1:9.6p1-3ubuntu13.3", "debian:12": "1:9.2p1-2+deb12u3"},
     "title": "regreSSHion: unauthenticated remote code execution in OpenSSH's sshd",
     "remediation": "sudo apt update && sudo apt install --only-upgrade openssh-server"},
    {"cve": "CVE-2023-38408", "pkgs": ["openssh-server"], "source": "openssh", "cvss": 9.8, "kev": False,
     "upstream": {"fixed": "9.3p2"},
     "distro": {"ubuntu:22.04": "1:8.9p1-3ubuntu0.3", "debian:12": "1:9.2p1-2+deb12u1"},
     "title": "OpenSSH ssh-agent remote code execution through agent forwarding",
     "remediation": "sudo apt update && sudo apt install --only-upgrade openssh-server openssh-client; avoid ssh -A to untrusted hosts"},
    {"cve": "CVE-2024-3094", "pkgs": ["xz-utils", "liblzma5"], "source": "xz-utils", "cvss": 10.0, "kev": False,
     "upstream": {"introduced": "5.6.0", "fixed": "5.6.2"}, "only_upstream": ["5.6.0", "5.6.1"],
     "title": "XZ Utils backdoor (liblzma 5.6.0 and 5.6.1 only)",
     "remediation": "Downgrade/upgrade xz-utils and liblzma5 to your distribution's current release, then rebuild trust in the host"},
    {"cve": "CVE-2024-5535", "pkgs": ["openssl", "libssl3"], "source": "openssl", "cvss": 9.1, "kev": False,
     "upstream": {"fixed": "3.0.15"},
     "distro": {"ubuntu:22.04": "3.0.2-0ubuntu1.17", "ubuntu:24.04": "3.0.13-0ubuntu3.2", "debian:12": "3.0.15-1~deb12u1"},
     "title": "OpenSSL SSL_select_next_proto buffer over-read",
     "remediation": "sudo apt update && sudo apt install --only-upgrade openssl libssl3, then restart TLS services"},
    {"cve": "CVE-2023-44487", "pkgs": ["nginx"], "source": "nginx", "cvss": 7.5, "kev": True,
     "upstream": {"fixed": "1.25.3"},
     "distro": {"debian:12": "1.22.1-9+deb12u11"},
     "title": "HTTP/2 Rapid Reset denial of service",
     "remediation": "sudo apt update && sudo apt install --only-upgrade nginx, and keep HTTP/2 request limits"},
    {"cve": "CVE-2023-29491", "pkgs": ["libncurses6", "libtinfo6", "ncurses-bin"], "source": "ncurses", "cvss": 7.8, "kev": False,
     "upstream": {"fixed": "6.4+20230408"},
     "distro": {"ubuntu:22.04": "6.3-2ubuntu0.1", "debian:12": "6.4-3"},
     "title": "ncurses memory corruption through a malicious terminfo file (local privilege escalation via setuid programs)",
     "remediation": "sudo apt update && sudo apt install --only-upgrade libncurses6 libtinfo6 ncurses-bin"},
    {"cve": "CVE-2024-1086", "pkgs": ["linux-image"], "source": "linux", "cvss": 7.8, "kev": True,
     "upstream": {"fixed": "6.8"},
     "distro": {"ubuntu:22.04": "5.15.0-101.111", "debian:12": "6.1.76-1"},
     "title": "Linux kernel nf_tables use-after-free (local privilege escalation)",
     "remediation": "sudo apt update && sudo apt full-upgrade, then reboot into the new kernel"},
    {"cve": "CVE-2024-21626", "pkgs": ["containerd.io"], "source": None, "cvss": 8.6, "kev": False,
     "upstream": {"fixed": "1.6.28"}, "third_party": True,
     "title": "runc container breakout through a leaked file descriptor (Leaky Vessels)",
     "remediation": "sudo apt update && sudo apt install --only-upgrade containerd.io docker-ce, then restart containers"},
    {"cve": "CVE-2024-21626", "pkgs": ["runc"], "source": "runc", "cvss": 8.6, "kev": False,
     "upstream": {"fixed": "1.1.12"},
     "distro": {"ubuntu:22.04": "1.1.7-0ubuntu1~22.04.2", "debian:12": "1.1.5+ds1-1+deb12u1"},
     "title": "runc container breakout through a leaked file descriptor (Leaky Vessels)",
     "remediation": "sudo apt update && sudo apt install --only-upgrade runc, then restart containers"},
    {"cve": "CVE-2023-4911", "pkgs": ["libc6"], "source": "glibc", "cvss": 7.8, "kev": True,
     "upstream": {"introduced": "2.34", "fixed": "2.39"},
     "distro": {"ubuntu:22.04": "2.35-0ubuntu3.4", "ubuntu:24.04": "2.38-1ubuntu6", "debian:12": "2.36-9+deb12u3"},
     "title": "Looney Tunables: glibc ld.so buffer overflow (local privilege escalation)",
     "remediation": "sudo apt update && sudo apt install --only-upgrade libc6, then reboot or restart services"},
    {"cve": "CVE-2023-41053", "pkgs": ["redis-server"], "source": "redis", "cvss": 3.3, "kev": False,
     "upstream": {"fixed": "7.0.13"},
     "distro": {"ubuntu:24.04": "5:7.0.14-1", "debian:12": "5:7.0.15-1~deb12u1"},
     "title": "Redis SORT_RO ignores ACL key permissions",
     "remediation": "sudo apt update && sudo apt install --only-upgrade redis-server"},
]

# Binary package (as the agent reports it) -> distribution source package (as OSV and the distributions name it).
SOURCE_PACKAGE = {
    "openssh-server": "openssh", "openssh-client": "openssh", "openssl": "openssl", "libssl3": "openssl",
    "libssl3t64": "openssl", "libc6": "glibc", "xz-utils": "xz-utils", "liblzma5": "xz-utils", "sudo": "sudo",
    "nginx": "nginx", "apache2": "apache2", "redis-server": "redis", "postgresql": "postgresql-common",
    "mariadb-server": "mariadb", "mysql-server": "mysql-8.0", "curl": "curl", "python3": "python3-defaults",
    "systemd": "systemd", "polkitd": "policykit-1", "git": "git", "gnupg": "gnupg2", "fail2ban": "fail2ban",
    "ufw": "ufw", "sqlite3": "sqlite3", "libncurses6": "ncurses", "libtinfo6": "ncurses", "ncurses-bin": "ncurses",
    "runc": "runc",
}
THIRD_PARTY_PACKAGES = {"docker-ce", "containerd.io", "caddy"}   # not built by the distribution: OSV has no record


def _dpkg_order(ch):
    if ch == "~":
        return -1
    if ch.isdigit():
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _dpkg_part(a, b):
    """Compare two upstream or revision strings the way dpkg does."""
    i = j = 0
    while i < len(a) or j < len(b):
        diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _dpkg_order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            bc = _dpkg_order(b[j]) if j < len(b) and not b[j].isdigit() else 0
            if ac != bc:
                return -1 if ac < bc else 1
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not diff:
                diff = (a[i] > b[j]) - (a[i] < b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if diff:
            return diff
    return 0


def _dpkg_split(version):
    text = str(version or "").strip()
    epoch, _, rest = text.partition(":") if ":" in text and text.split(":", 1)[0].isdigit() else ("0", "", text)
    upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
    return int(epoch or 0), upstream, revision


def dpkg_compare(a, b):
    """-1, 0 or 1, exactly like `dpkg --compare-versions a lt/eq/gt b`."""
    ea, ua, ra = _dpkg_split(a)
    eb, ub, rb = _dpkg_split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _dpkg_part(ua, ub) or _dpkg_part(ra, rb)


def _upstream(version):
    """The upstream part of a package version ("1:9.6p1-3ubuntu13" -> "9.6p1"). Debian's "+really" convention
    ("5.6.1+really5.4.5": a downgrade that keeps a higher number) means the real code is the part after it."""
    up = _dpkg_split(version)[1]
    return up.split("+really", 1)[1] if "+really" in up else up


def version_lt(installed, fixed):
    """True if installed is older than fixed, compared as Debian versions."""
    if not installed or not fixed:
        return False
    return dpkg_compare(installed, fixed) < 0


def release_key(facts):
    os_info = rules.get(facts or {}, "os", default={}) or {}
    distro = str(os_info.get("id") or "").lower()
    version = str(os_info.get("version_id") or "")
    return f"{distro}:{version}" if distro and version else None


def _kernel_version(kernel):
    """`uname -r` (6.8.0-49-generic) -> the package version it comes from (6.8.0-49)."""
    m = re.match(r"(\d+\.\d+\.\d+)-(\d+)", str(kernel or ""))
    if m:
        return f"{m.group(1)}-{m.group(2)}"
    m = re.match(r"(\d+\.\d+\.\d+)", str(kernel or ""))
    return m.group(1) if m else None


def match_cves(facts):
    """Known CVEs that apply to the reported package versions. Each hit says how sure the match is:
    "distro" (the distribution's own fixed version) or "upstream" (only the main version number; the distribution
    may already have patched it)."""
    pkgs = dict(rules.get(facts or {}, "packages", default={}) or {})
    kernel = _kernel_version(rules.get(facts or {}, "os", "kernel"))
    if kernel and "linux-image" not in pkgs:
        pkgs["linux-image"] = kernel
    release = release_key(facts)
    known_release = release in CVE_RELEASES
    hits, seen = [], set()
    for adv in CVE_ADVISORIES:
        for pkg in adv["pkgs"]:
            installed = pkgs.get(pkg)
            if not installed or (adv["cve"], pkg) in seen:
                continue
            up = adv.get("upstream") or {}
            if adv.get("only_upstream"):                 # xz: only two poisoned releases were ever affected
                affected = _upstream(installed).split("-")[0].split("+")[0] in adv["only_upstream"]
                confidence, fixed = "upstream", up.get("fixed")
            elif adv.get("third_party") or not adv.get("source"):
                affected = version_lt(_upstream(installed), up.get("fixed"))
                confidence, fixed = "upstream", up.get("fixed")
            elif known_release:
                fixed = (adv.get("distro") or {}).get(release)
                affected = bool(fixed) and version_lt(installed, fixed)
                confidence = "distro"
            else:
                fixed = up.get("fixed")
                lower = up.get("introduced")
                affected = version_lt(_upstream(installed), fixed) and not (lower and version_lt(_upstream(installed), lower))
                confidence = "upstream"
            if not affected:
                continue
            seen.add((adv["cve"], pkg))
            hit = {k: v for k, v in adv.items() if k not in ("pkgs", "upstream", "distro", "only_upstream", "third_party")}
            hit.update(pkg=pkg, installed=installed, fixed=fixed, confidence=confidence, release=release)
            if confidence == "upstream" and not adv.get("only_upstream") and not adv.get("third_party"):
                hit["note"] = ("Matched on the main version number only. Your distribution may already have patched "
                               "this: check with `apt changelog " + pkg + "`.")
            hits.append(hit)
    hits.sort(key=lambda x: (not x["kev"], -(x.get("cvss") or 0), x["cve"]))
    return hits


def osv_ecosystem(facts):
    """OSV's ecosystem name for this server's release, e.g. "Ubuntu:24.04:LTS" or "Debian:12", or None."""
    os_info = rules.get(facts or {}, "os", default={}) or {}
    distro = str(os_info.get("id") or "").lower()
    version = str(os_info.get("version_id") or "")
    if distro == "ubuntu" and re.fullmatch(r"\d{2}\.\d{2}", version):
        year, month = version.split(".")
        lts = month == "04" and int(year) % 2 == 0
        return f"Ubuntu:{version}:LTS" if lts else f"Ubuntu:{version}"
    if distro == "debian" and re.fullmatch(r"\d+(\.\d+)?", version):
        return f"Debian:{version.split('.')[0]}"
    return None


def osv_queries(facts):
    """[(source package, version, binary package)] to ask OSV about, using the names OSV knows."""
    out, seen = [], set()
    for pkg, ver in sorted((rules.get(facts or {}, "packages", default={}) or {}).items()):
        if pkg in THIRD_PARTY_PACKAGES:
            continue
        src = SOURCE_PACKAGE.get(pkg, pkg)
        if (src, ver) in seen:
            continue
        seen.add((src, ver))
        out.append((src, ver, pkg))
    return out


# ---------------------------------------------------------------- 6. Domain DNS, Email Security & CT Subdomains

_DOH_HOST = "cloudflare-dns.com"


def _query_txt_doh(qname):
    """Query DNS TXT records over HTTPS (Cloudflare DoH). Returns list of TXT strings."""
    url = f"https://{_DOH_HOST}/dns-query?name={urllib.parse.quote(qname)}&type=TXT"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "ServerShield/5.1"})
    try:
        with _HTTP_OPENER.open(req, timeout=4) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001
        return []
    answers = data.get("Answer") or []
    return [_txt_value(a.get("data", "")) for a in answers if a.get("type") == 16]


def _txt_value(data):
    """DNS splits long TXT records into quoted chunks ("v=spf1 ... " "include:..."): join them back."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', data or "")
    return "".join(parts) if parts else (data or "").strip('"')


def analyze_spf(txt_records):
    """How well SPF stops others sending mail as this domain."""
    spf = [t for t in txt_records if t.strip().lower().startswith("v=spf1")]
    if not spf:
        return {"ok": False, "level": "missing", "record": None,
                "note": "No SPF record: anyone can send mail that claims to be from this domain. "
                        "Add one, e.g. v=spf1 include:your-mail-provider -all (or v=spf1 -all if the domain sends no mail)."}
    if len(spf) > 1:
        return {"ok": False, "level": "bad", "record": " | ".join(spf),
                "note": f"{len(spf)} SPF records: mail servers then treat SPF as broken. Merge them into one."}
    record = spf[0]
    terms = record.lower().split()[1:]
    all_term = next((t for t in terms if re.fullmatch(r"[+\-~?]?all", t)), None)
    if all_term in ("all", "+all"):
        return {"ok": False, "level": "bad", "record": record,
                "note": "Ends in +all, which allows ANY server in the world to send as this domain. Change it to -all or ~all."}
    if all_term in ("-all", "~all"):
        return {"ok": True, "level": "good", "record": record,
                "note": None if all_term == "-all" else "~all (soft fail) is fine together with a DMARC policy."}
    if any(t.startswith("redirect=") for t in terms):
        return {"ok": True, "level": "good", "record": record, "note": "Uses redirect= to another domain's SPF policy."}
    return {"ok": False, "level": "weak", "record": record,
            "note": "Doesn't end in -all or ~all, so it doesn't reject anyone. Add -all (or ~all) at the end."}


def analyze_dmarc(txt_records):
    """Whether receivers are told to reject or quarantine mail that fails SPF/DKIM."""
    dmarc = [t for t in txt_records if t.strip().lower().startswith("v=dmarc1")]
    if not dmarc:
        return {"ok": False, "level": "missing", "record": None,
                "note": "No DMARC record: receivers aren't told what to do with spoofed mail. "
                        "Add a TXT record at _dmarc with v=DMARC1; p=quarantine (then p=reject)."}
    if len(dmarc) > 1:
        return {"ok": False, "level": "bad", "record": " | ".join(dmarc),
                "note": "More than one DMARC record: receivers ignore DMARC completely. Keep one."}
    record = dmarc[0]
    tags = dict((k.strip().lower(), v.strip().lower()) for k, _, v in
                (part.partition("=") for part in record.split(";") if "=" in part))
    policy = tags.get("p")
    pct = tags.get("pct", "100")
    if policy in ("reject", "quarantine"):
        note = None if pct in ("", "100") else f"Only applied to {pct}% of failing mail (pct={pct}). Raise it to 100."
        return {"ok": pct in ("", "100"), "level": "good" if pct in ("", "100") else "weak", "record": record,
                "policy": policy, "note": note}
    if policy == "none":
        return {"ok": False, "level": "weak", "record": record, "policy": "none",
                "note": "p=none only collects reports: spoofed mail is still delivered. Move to p=quarantine, then p=reject."}
    return {"ok": False, "level": "bad", "record": record, "policy": policy,
            "note": "The record has no valid p= policy, so receivers ignore it."}


# Most mail providers use one of these DKIM selector names. A domain with its own selector name may still have DKIM.
DKIM_SELECTORS = ["default", "dkim", "mail", "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2",
                  "smtp", "mx", "fm1", "fm2", "fm3", "protonmail", "protonmail2", "protonmail3", "zoho", "zmail",
                  "mandrill", "mailjet", "sendgrid", "smtpapi", "everlytickey1", "mxvault", "key1", "sig1", "dkim1",
                  "resend", "brevo", "scph0122"]


def check_dkim(domain, selectors=None):
    """Look for DKIM public keys at the common selector names (in parallel)."""
    from concurrent.futures import ThreadPoolExecutor
    names = list(dict.fromkeys(list(selectors or []) + DKIM_SELECTORS))[:40]
    with ThreadPoolExecutor(max_workers=8) as pool:
        answers = list(pool.map(lambda sel: (sel, _query_txt_doh(f"{sel}._domainkey.{domain}")), names))
    found, revoked = [], []
    for sel, records in answers:
        for rec in records:
            low = rec.replace(" ", "").lower()
            if "p=" in low and ("v=dkim1" in low or "k=rsa" in low or "k=ed25519" in low or low.startswith("p=")):
                (revoked if re.search(r"(^|;)p=($|;)", low) else found).append(sel)
                break
    if found:
        return {"ok": True, "level": "good", "selectors": found, "checked": len(names),
                "note": None}
    return {"ok": False, "level": "unknown", "selectors": [], "checked": len(names), "revoked": revoked,
            "note": f"No DKIM key at the {len(names)} common selector names. If your mail provider uses its own "
                    "selector name, DKIM may still be set up: check its DNS instructions."}


def _query_record_doh(qname, rtype):
    url = f"https://{_DOH_HOST}/dns-query?name={urllib.parse.quote(qname)}&type={rtype}"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "ServerShield/5.1"})
    try:
        with _HTTP_OPENER.open(req, timeout=4) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001
        return []
    return [a.get("data", "") for a in (data.get("Answer") or [])]


def _query_ct_subdomains(domain, limit=25):
    """Passive Certificate Transparency lookup via crt.sh."""
    url = f"https://crt.sh/?q=%25.{urllib.parse.quote(domain)}&output=json"
    req = urllib.request.Request(url, headers={"User-Agent": "ServerShield/5.1"})
    try:
        with _HTTP_OPENER.open(req, timeout=5) as resp:
            rows = json.loads(resp.read(250_000).decode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001
        return []
    found = set()
    suffix = "." + domain.lower()
    for row in rows[:200]:
        for name in str(row.get("name_value", "")).splitlines():
            clean = name.strip().lower().lstrip("*.")
            if clean == domain.lower() or clean.endswith(suffix):
                found.add(clean)
            if len(found) >= limit:
                return sorted(found)
    return sorted(found)


def _check_security_txt(domain):
    for path in ("/.well-known/security.txt", "/security.txt"):
        req = urllib.request.Request(f"https://{domain}{path}", headers={"User-Agent": "ServerShield/5.1"})
        try:
            with _HTTP_OPENER.open(req, timeout=4) as resp:
                if resp.status == 200:
                    body = resp.read(4096).decode("utf-8", errors="replace")
                    if "contact:" in body.lower():
                        return {"present": True, "path": path}
        except Exception:  # noqa: BLE001
            continue
    return {"present": False, "path": None}


def _check_origin_leak(domain, last_ip, resolved_a):
    """Detect if a domain points to a CDN/proxy while the raw origin server IP still serves the site directly."""
    if not last_ip or not resolved_a or last_ip in resolved_a:
        return {"checked": False, "leaked": False, "detail": None}
    for scheme, port in (("https", 443), ("http", 80)):
        try:
            res = outside.fetch(last_ip, port, scheme == "https", domain, "/", host_header=domain)
            if res and 200 <= res.get("status", 0) < 400:
                return {"checked": True, "leaked": True,
                        "detail": f"Origin IP {last_ip} answers {scheme.upper()} directly for {domain} (CDN bypass risk)"}
        except Exception:  # noqa: BLE001
            continue
    return {"checked": True, "leaked": False, "detail": "Origin IP did not leak site directly"}


def audit_domain_surface(domain, demo=False, server_ip=None):
    """Check SPF, DMARC, CAA, DNSSEC, MTA-STS, BIMI, MX, security.txt, CT subdomains & CDN origin leak."""
    clean = re.sub(r"^https?://", "", (domain or "").strip().lower()).rstrip("/")
    if not clean or len(clean) > 253:
        return {"error": "Invalid domain name."}
    if demo:
        return {
            "domain": clean,
            "spf": {"ok": True, "level": "good", "record": "v=spf1 include:_spf.example.net -all", "note": None},
            "dmarc": {"ok": False, "level": "weak", "record": "v=DMARC1; p=none", "policy": "none",
                      "note": "p=none only collects reports: spoofed mail is still delivered. Move to p=quarantine, then p=reject."},
            "dkim": {"ok": True, "level": "good", "selectors": ["google"], "checked": len(DKIM_SELECTORS), "note": None},
            "caa": {"ok": True, "records": ['0 issue "letsencrypt.org"']},
            "dnssec": {"ok": True, "records": ["12345 13 2 A1B2C3..."]},
            "mta_sts": {"ok": False, "record": None},
            "bimi": {"ok": False, "record": None},
            "origin_leak": {"checked": True, "leaked": False, "detail": "Origin IP protected"},
            "mx": ["10 mail." + clean],
            "security_txt": {"present": False, "path": None},
            "subdomains": [f"api.{clean}", f"staging.{clean}", f"admin.{clean}"],
            "score": 58,
        }

    root_txt = _query_txt_doh(clean)
    dmarc_txt = _query_txt_doh(f"_dmarc.{clean}")
    mta_txt = _query_txt_doh(f"_mta-sts.{clean}")
    bimi_txt = _query_txt_doh(f"default._bimi.{clean}")
    caa = _query_record_doh(clean, "CAA")
    ds_recs = _query_record_doh(clean, "DS")
    a_recs = _query_record_doh(clean, "A")
    mx = _query_record_doh(clean, "MX")
    spf = analyze_spf(root_txt)
    dmarc = analyze_dmarc(dmarc_txt)
    dkim = check_dkim(clean)
    mta_rec = next((t for t in mta_txt if "v=stsv1" in t.lower()), None)
    bimi_rec = next((t for t in bimi_txt if "v=bimi1" in t.lower()), None)
    sec_txt = _check_security_txt(clean)
    subdomains = _query_ct_subdomains(clean)
    origin_leak = _check_origin_leak(clean, server_ip, a_recs)

    # Out of 100: email spoofing protection counts most (SPF 20, DMARC 25, DKIM 10), then DNSSEC 15,
    # security.txt 15, CAA 10 and MTA-STS 5. A weak SPF or DMARC earns part of its points.
    score = {"good": 20, "weak": 8}.get(spf["level"], 0) + {"good": 25, "weak": 8}.get(dmarc["level"], 0)
    if dkim["ok"]:
        score += 10
    if caa:
        score += 10
    if ds_recs:
        score += 15
    if mta_rec:
        score += 5
    if sec_txt["present"]:
        score += 15
    if origin_leak.get("leaked"):
        score = max(0, score - 20)

    return {
        "domain": clean,
        "spf": spf,
        "dmarc": dmarc,
        "dkim": dkim,
        "caa": {"ok": bool(caa), "records": caa[:10]},
        "dnssec": {"ok": bool(ds_recs), "records": ds_recs[:5]},
        "mta_sts": {"ok": bool(mta_rec), "record": mta_rec},
        "bimi": {"ok": bool(bimi_rec), "record": bimi_rec},
        "origin_leak": origin_leak,
        "mx": mx[:10],
        "security_txt": sec_txt,
        "subdomains": subdomains,
        "score": score,
    }


# ---------------------------------------------------------------- 7. MITRE ATT&CK, SARIF 2.1.0 & Prometheus metrics

MITRE_MAP = {
    "ssh-password-login": ("T1110 / T1078", "Credential Access / Valid Accounts"),
    "ssh-root-login": ("T1078.003", "Valid Accounts: Local Root"),
    "ssh-empty-passwords": ("T1078", "Valid Accounts (Empty Password)"),
    "new-ssh-key": ("T1098.004", "Account Manipulation: SSH Authorized Keys"),
    "new-scheduled-job": ("T1053.003 / T1053.006", "Scheduled Task/Job: Cron & Systemd Timers"),
    "docker-": ("T1611", "Escape to Host"),
    "systemd-service-exposed": ("T1543.002", "Create or Modify System Process: Systemd Service"),
    "sudo-nopasswd": ("T1548.003", "Abuse Elevation Control: Sudo"),
    "sensitive-file-permissions": ("T1552.001", "Unsecured Credentials in Files"),
    "env-file-exposed": ("T1190 / T1552", "Exploit Public App & Credential Exposure"),
    "git-folder-exposed": ("T1190 / T1213", "Exposed Source Repository"),
    "no-firewall": ("T1133 / T1046", "External Remote Services & Port Discovery"),
    "ipv6-firewall-open": ("T1133", "Unfiltered IPv6 External Surface"),
    "cloud-imdsv1-enabled": ("T1552.005", "Unsecured Credentials: Cloud Instance Metadata API"),
    "suspicious-process-running": ("T1059 / T1036", "Execution / Masquerading Deleted Binary"),
    "cors-misconfigured": ("T1190", "Cross-Origin Credential Exposure"),
    "compose-file-exposed": ("T1552.001", "Exposed Deployment Manifest Secrets"),
    "tls-weak-cipher": ("T1040 / T1557", "Weak Transport Cipher Negotiation"),
    "ssh-weak-options": ("T1563.001", "SSH Hijacking / Agent Forwarding Risk"),
    "ssh-weak-keys": ("T1098.004", "Deprecated SSH Keys Authorized"),
    "excessive-ssh-keys": ("T1078.004", "Excessive Authorized SSH Keys"),
    "docker-env-secrets": ("T1552.007", "Container Environment Secrets"),
    "web-world-writable": ("T1505.003", "Writable Web Root / Web Shell Risk"),
    "egress-unrestricted": ("T1041 / T1071", "Exfiltration / C2 Over Unrestricted Egress"),
    "admin-ports-not-vpn-bound": ("T1133", "Publicly Exposed Admin Ports"),
    "postgres-trust-auth": ("T1078", "Passwordless Database Trust Rule"),
    "database-no-tls": ("T1040", "Unencrypted Database Connections"),
    "no-audit-logging": ("T1562.001", "Impair Defenses: Missing Audit Logging"),
    "sudo-anomaly-spike": ("T1548.003", "Repeated Sudo Elevation Failures"),
    "no-backups-detected": ("T1490", "Inhibit System Recovery (No Backups)"),
    "stale-backups": ("T1490", "Stale Backup Snapshots"),
    "cert-renewal-unhealthy": ("T1556 / T1562", "Failed TLS / Maintenance Timer"),
    "no-swap-configured": ("T1499", "Resource Exhaustion / OOM Instability"),
    "livepatch-inactive": ("T1068", "Pending Kernel Livepatch Exposure"),
    "unexpected-suid-binaries": ("T1548.001", "Setuid and Setgid Privilege Escalation"),
    "proxy-insecure-upstream": ("T1040", "Plaintext Reverse Proxy Upstream Traffic"),
    "proxy-no-rate-limit": ("T1110 / T1498", "Unthrottled Proxy / Brute-Force Exposure"),
    "disk-inodes-full": ("T1499", "Filesystem Inode Exhaustion"),
    "readonly-mount-detected": ("T1485 / T1499", "Read-Only Remounted Storage"),
    "raid-degraded": ("T1485", "Degraded RAID Array Risk"),
    "kernel-sysctl-weak": ("T1068", "Relaxed Kernel Hardening Controls"),
    "successful-login-during-attack": ("T1110 / T1078", "Brute Force Compromise Indicators"),
}


def mitre_for_finding(fid):
    if fid in MITRE_MAP:
        tid, name = MITRE_MAP[fid]
        return {"id": tid, "name": name}
    for prefix, (tid, name) in MITRE_MAP.items():
        if prefix.endswith("-") and str(fid).startswith(prefix):
            return {"id": tid, "name": name}
    return {"id": "T1190", "name": "General Exposure / Hardening"}


def compute_fleet_drift(baseline_report, target_report):
    """Compare a server report against the Golden Baseline report (extra open ports & drifted findings)."""
    if not baseline_report or not target_report:
        return None
    b_facts = json.loads(baseline_report["facts_json"])
    t_facts = json.loads(target_report["facts_json"])
    b_find = {f["id"] for f in json.loads(baseline_report["findings_json"]) if f.get("severity") in ("critical", "warning") and not f.get("ignored")}
    t_find = [f for f in json.loads(target_report["findings_json"]) if f.get("severity") in ("critical", "warning") and not f.get("ignored")]
    extra_findings = [f for f in t_find if f["id"] not in b_find]
    b_ports = _open_port_set(b_facts)
    t_ports = _open_port_set(t_facts)
    extra_ports = sorted(t_ports - b_ports, key=lambda x: (x[1], x[0]))
    drifted = bool(extra_findings or extra_ports)
    return {
        "drifted": drifted,
        "extra_findings": len(extra_findings),
        "extra_ports": len(extra_ports),
        "summary": f"+{len(extra_findings)} findings, +{len(extra_ports)} ports" if drifted else "Matches baseline",
    }


def build_sarif(server_name, findings):
    """Export findings as standard SARIF 2.1.0 JSON for GitHub Code Scanning & DefectDojo."""
    sev_map = {"critical": "error", "warning": "warning", "info": "note"}
    rules_by_id = {}
    results = []
    for f in findings:
        if f.get("ignored"):
            continue
        fid = f["id"]
        mitre = mitre_for_finding(fid)
        if fid not in rules_by_id:
            rules_by_id[fid] = {
                "id": fid,
                "name": fid,
                "shortDescription": {"text": f.get("title", fid)},
                "fullDescription": {"text": (f.get("why") or f.get("title", fid))[:500]},
                "properties": {"tags": ["security", mitre["id"]], "mitre": mitre},
            }
        results.append({
            "ruleId": fid,
            "level": sev_map.get(f.get("severity"), "warning"),
            "message": {"text": f.get("why") or f.get("title", fid)},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f"host://{server_name}"}}}],
            "properties": {"mitre": mitre},
        })
    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "ServerShield", "version": "5.2.0", "rules": list(rules_by_id.values())}},
            "results": results,
        }],
    }


def prometheus_metrics(servers_rows, kev_count=0):
    """Emit Prometheus text exposition format for all owned servers."""
    lines = [
        "# HELP servershield_server_score Latest ServerShield security score (0-100)",
        "# TYPE servershield_server_score gauge",
    ]
    for s in servers_rows:
        if s["score"] is None:
            continue
        safe_name = str(s["name"]).replace('"', '\\"')
        grade = str(s["grade"] or "")
        lines.append(f'servershield_server_score{{server="{safe_name}",grade="{grade}"}} {int(s["score"])}')
    lines += [
        "# HELP servershield_server_findings_total Active unignored findings by severity",
        "# TYPE servershield_server_findings_total gauge",
    ]
    for s in servers_rows:
        safe_name = str(s["name"]).replace('"', '\\"')
        counts = {"critical": 0, "warning": 0, "info": 0}
        for f in s["findings"]:
            if not f.get("ignored") and f.get("severity") in counts:
                counts[f["severity"]] += 1
        for sev, val in counts.items():
            lines.append(f'servershield_server_findings_total{{server="{safe_name}",severity="{sev}"}} {val}')
    lines += [
        "# HELP servershield_cve_kev_hits Active CISA KEV vulnerability matches across fleet",
        "# TYPE servershield_cve_kev_hits gauge",
        f"servershield_cve_kev_hits {int(kev_count)}",
    ]
    return "\n".join(lines) + "\n"


def build_incident_brief(server_name, report_row, facts, findings, outside_res=None, sim_summary=None):
    """Generate a portable Markdown Security Assessment & Incident Triage Brief."""
    grade = report_row["grade"] if report_row else "?"
    score = report_row["score"] if report_row else 0
    checked = report_row["received_at"] if report_row else "never"
    os_name = (facts.get("os") or {}).get("pretty_name") or "Linux"
    kernel = (facts.get("os") or {}).get("kernel") or "unknown"
    active = [f for f in findings if not f.get("ignored")]
    lines = [
        f"# ServerShield Security & Triage Brief: {server_name}",
        "",
        f"- **Grade:** `{grade}` ({score}/100)",
        f"- **Checked:** `{checked}`",
        f"- **Host:** {os_name} (kernel `{kernel}`)",
        "",
    ]
    if outside_res and outside_res.get("open_ports"):
        ports = ", ".join(str(p) for p in outside_res["open_ports"])
        lines += [f"- **External Ports Verified Open:** `{ports}`", ""]

    if sim_summary:
        serious_pct = round(float(sim_summary.get("p_serious", 0.0)) * 100, 1)
        control_pct = round(float(sim_summary.get("p_control", 0.0)) * 100, 1)
        lines += [
            "## Attack Simulation Summary (Monte Carlo)",
            f"- **Estimated break-in likelihood ({sim_summary.get('horizon_label', '7 days')}):** **{serious_pct}%**",
            f"- **Likelihood of full server control:** **{control_pct}%**",
            "",
        ]
        plan = sim_summary.get("plan") or {}
        if plan.get("steps"):
            lines.append("### Highest-Leverage Remediation Order")
            for idx, st in enumerate(plan["steps"][:5], 1):
                after_pct = round(float(st.get("p_serious", 0.0)) * 100, 1)
                lines.append(f"{idx}. **{st.get('name', st.get('id'))}** (drops compromise risk to {after_pct}%)")
            lines.append("")

    lines.append("## Prioritized Security Findings")
    if not active:
        lines.append("All active checks passed with no unignored findings.")
    else:
        for idx, f in enumerate(active, 1):
            mt = mitre_for_finding(f["id"])
            lines += [
                "",
                f"### {idx}. [{f['severity'].upper()}] {f['title']}",
                f"- **Rule:** `{f['id']}` · **MITRE ATT&CK:** `{mt['id']}` ({mt['name']})",
                f"- **What we found:** {f.get('why', '')}",
            ]
            if f.get("warning"):
                lines.append(f"- **Lockout / Safety Note:** {f['warning']}")
            if f.get("fix"):
                lines.append("```bash")
                lines.extend(f["fix"])
                lines.append("```")
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------- 8. CI/CD Deploy Gate templates

def ci_snippets(base_url, slug="YOUR_SHARE_SLUG", min_score=80):
    base = (base_url or "https://your-servershield.example").rstrip("/")
    gh = (
        "name: ServerShield Deploy Gate\n"
        "on: [deployment_status, workflow_dispatch]\n"
        "jobs:\n"
        "  security-gate:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Check ServerShield grade\n"
        "        run: |\n"
        f"          curl -fsSL -H \"X-API-Key: ${{{{ secrets.SERVERSHIELD_API_KEY }}}}\" \\\n"
        f"            \"{base}/api/gate/{slug}?min_score={min_score}\" | tee gate.json\n"
    )
    gl = (
        "servershield_gate:\n"
        "  stage: verify\n"
        "  script:\n"
        f"    - 'curl -fsSL -H \"X-API-Key: $SERVERSHIELD_API_KEY\" \"{base}/api/gate/{slug}?min_score={min_score}\"'\n"
    )
    return {"github_actions": gh, "gitlab_ci": gl}


# ---------------------------------------------------------------- 9. Complete Platform Feature Directory

PLATFORM_FEATURES = [
    # Fleet & Server Overview (7)
    {"slug": "multi-server-grading", "category": "Fleet & Servers", "title": "Multi-Server Grading & Score Sparklines", "endpoint": "servers",
     "desc": "Grades every Linux server A-F (0-100) with danger/warning/notice tiles and score history trends.",
     "rules": ["report-incomplete", "agent-not-root"],
     "how": "Each agent submission and outside scan runs through rules.evaluate() to deduct -20 per critical danger, -8 per warning, and -2 per info notice, storing historical scores for sparklines."},
    {"slug": "push-agent", "category": "Fleet & Servers", "title": "Read-Only Push Agent (Single Python File)", "endpoint": "servers",
     "desc": "Zero-dependency read-only collector reading OS, SSH, ports, Docker, systemd, backups, DBs and mounts.",
     "rules": ["agent-not-root", "report-incomplete"],
     "how": "Runs via systemd/cron as a single standalone Python script using only standard library calls, pushing sanitized JSON facts over HTTPS Bearer tokens."},
    {"slug": "golden-baseline-drift", "category": "Fleet & Servers", "title": "Golden Baseline & Automatic Fleet Drift Detection", "endpoint": "servers",
     "desc": "Designate an A+ server as Golden Baseline and automatically flag drifted findings or new ports fleet-wide.",
     "rules": [],
     "how": "Compare every server's active open ports and critical/warning findings against your designated Golden Baseline server automatically on /servers and /diff."},
    {"slug": "environment-tagging", "category": "Fleet & Servers", "title": "Environment Tagging & Tag Filters", "endpoint": "servers",
     "desc": "Organize servers by tags (#prod, #web, #db) with instant fleet filtering.",
     "rules": [],
     "how": "Attach normalized comma-separated tags to any server to filter /servers views, compliance tables, and fleet bulk risk actions."},
    {"slug": "safe-server-removal", "category": "Fleet & Servers", "title": "Safe Server Removal with Confirmation Guard", "endpoint": "servers",
     "desc": "Removes a server and its reports only after typing explicit confirmation.",
     "rules": [],
     "how": "Requires typing 'confirm' in the deletion form before cascading removal across reports, outside scans, domain audits, and audit trail logging."},
    {"slug": "public-reports-badges", "category": "Fleet & Servers", "title": "Public Shareable Reports & Live SVG Badges", "endpoint": "servers",
     "desc": "Share redacted read-only report pages and embeddable live SVG security badges.",
     "rules": [],
     "how": "Generates an unguessable share slug under /r/<slug> that strips private IPs, shell commands, and raw usernames while keeping live /r/<slug>/badge.svg status."},
    {"slug": "dead-mans-switch-heartbeat", "category": "Fleet & Servers", "title": "Dead-Man's-Switch Heartbeat & Silent Agent Alerts", "endpoint": "scans_hub",
     "desc": "Tracks expected agent heartbeat intervals and triggers silent-agent alerts on missed check-ins.",
     "rules": [],
     "how": "Compares each server's last_seen_at against your stale_minutes preference, surfacing silent alerts in /scans, /api/v1/fleet/summary, webhooks, and email."},

    # Host, Kernel, Container & Infra Checks (11)
    {"slug": "ssh-hardening-keys", "category": "Host & Infrastructure", "title": "SSH Config, Weak Keys & Key Bloat Audit", "endpoint": "learn",
     "desc": "Audits sshd -T settings, cloud-init overrides, deprecated ssh-rsa/ssh-dss keys, and 10+ key bloat.",
     "rules": ["ssh-password-login", "ssh-root-login", "ssh-empty-passwords", "ssh-weak-options", "ssh-weak-keys", "excessive-ssh-keys"],
     "how": "Parses effective sshd -T configuration plus SHA-256 fingerprints and key types across user authorized_keys files without reading private keys."},
    {"slug": "firewall-egress-audit", "category": "Host & Infrastructure", "title": "Firewall, IPv6 & Outbound Egress Audit", "endpoint": "learn",
     "desc": "Inspects UFW, firewalld, iptables, ip6tables, nftables, and default-allow outbound egress policy.",
     "rules": ["no-firewall", "ipv6-firewall-open", "egress-unrestricted", "no-bruteforce-protection"],
     "how": "Cross-checks active host firewalls (IPv4 and IPv6) plus default OUTPUT policies and fail2ban/crowdsec brute-force bans."},
    {"slug": "mesh-vpn-posture", "category": "Host & Infrastructure", "title": "Mesh VPN Posture (WireGuard / Tailscale)", "endpoint": "learn",
     "desc": "Detects active wg/tailscale interfaces when SSH or databases still listen on public 0.0.0.0 ports.",
     "rules": ["admin-ports-not-vpn-bound"],
     "how": "Detects live wg*, tailscale*, and tun* interfaces alongside listening admin/database sockets bound to 0.0.0.0 instead of private VPN IPs."},
    {"slug": "docker-container-security", "category": "Host & Infrastructure", "title": "Deep Docker & Container Security", "endpoint": "learn",
     "desc": "Checks privileged containers, docker.sock mounts, DOCKER-USER bypass, unconfined seccomp, limits, secret env names, and :latest tags.",
     "rules": ["docker-database-exposed", "docker-database-listens", "docker-bypasses-ufw", "docker-api-exposed", "docker-privileged-container", "docker-user-bypass", "docker-unconfined-container", "docker-no-resource-limits", "docker-env-secrets", "docker-latest-tag"],
     "how": "Inspects docker ps, HostConfig/Config metadata, DOCKER-USER iptables filtering, and Env variable names (never values)."},
    {"slug": "database-tls-trust", "category": "Host & Infrastructure", "title": "Database TLS & pg_hba Trust Auth Checks", "endpoint": "learn",
     "desc": "Audits PostgreSQL pg_hba.conf for passwordless trust rules and PostgreSQL/MySQL configs for disabled TLS.",
     "rules": ["postgres-trust-auth", "database-no-tls", "database-exposed", "database-listens-everywhere"],
     "how": "Scans PostgreSQL and MySQL/MariaDB server configuration files for trust authentication rules and ssl = off / skip_ssl directives."},
    {"slug": "reverse-proxy-hardening", "category": "Host & Infrastructure", "title": "Nginx & Caddy Reverse Proxy Hardening", "endpoint": "learn",
     "desc": "Flags remote plaintext http:// proxy upstreams and missing limit_req / rate_limit flood guards.",
     "rules": ["proxy-insecure-upstream", "proxy-no-rate-limit"],
     "how": "Reads /etc/nginx and /etc/caddy configs read-only to catch non-local http:// proxy_pass targets and unthrottled proxy routes."},
    {"slug": "kernel-aslr-livepatch", "category": "Host & Infrastructure", "title": "Kernel ASLR, Sysctls & Livepatch Audit", "endpoint": "learn",
     "desc": "Checks ASLR, kptr_restrict, tcp_syncookies, rp_filter, suid_dumpable, and Canonical Livepatch status.",
     "rules": ["kernel-aslr-disabled", "kernel-sysctl-weak", "livepatch-inactive", "reboot-required"],
     "how": "Reads /proc/sys kernel security parameters alongside unattended-upgrades, reboot flags, and canonical-livepatch status."},
    {"slug": "privileges-suid-permissions", "category": "Host & Infrastructure", "title": "Privilege & Permission Checks (Sudoers, SUID, Web Root)", "endpoint": "learn",
     "desc": "Flags passwordless sudo, unsafe shadow/sudoers modes, /usr/local SUID binaries, and world-writable web paths.",
     "rules": ["sudo-nopasswd", "sensitive-file-permissions", "unexpected-suid-binaries", "web-world-writable", "extra-root-accounts", "empty-passwords", "app-runs-as-root"],
     "how": "Audits file permissions on /etc/shadow, /etc/sudoers, sshd_config, /var/www, /srv, and /usr/local setuid/setgid executables."},
    {"slug": "systemd-ssl-timers", "category": "Host & Infrastructure", "title": "Systemd Sandboxing & Failed SSL Renewal Timers", "endpoint": "learn",
     "desc": "Runs systemd-analyze security on exposed units and flags failed certbot/ACME timers.",
     "rules": ["systemd-service-exposed", "cert-renewal-unhealthy", "failed-services"],
     "how": "Evaluates systemd-analyze exposure scores >= 7.0 alongside failed units and failed renewal timers."},
    {"slug": "disk-inodes-swap-raid", "category": "Host & Infrastructure", "title": "Disk Space, Inodes, Swap, RAID & Read-Only Mounts", "endpoint": "learn",
     "desc": "Monitors disk/inode exhaustion, missing swap on <=4 GB RAM hosts, mdadm RAID degradation, and read-only mounts.",
     "rules": ["disk-almost-full", "disk-inodes-full", "memory-pressure", "no-swap-configured", "high-cpu-load", "readonly-mount-detected", "raid-degraded", "time-not-synced"],
     "how": "Inspects disk/inode usage, /proc/meminfo swap ratios, /proc/mounts read-only flags, and /proc/mdstat RAID arrays."},
    {"slug": "backup-recency-audit", "category": "Host & Infrastructure", "title": "Backup Tooling & Snapshot Recency Audit", "endpoint": "learn",
     "desc": "Detects restic/borg/duplicity/rclone/rsnapshot backup configs and alerts when snapshots exceed 7 days.",
     "rules": ["no-backups-detected", "stale-backups"],
     "how": "Checks installed backup CLI tools, backup cron files, and newest archive timestamps inside backup directories."},

    # External Surface, Threat Detection & Break-in Signs (8)
    {"slug": "outside-in-port-prober", "category": "External & Runtime", "title": "Outside-In Port & Service Probe Engine", "endpoint": "scans_hub",
     "desc": "Correlates inside config against live external TCP port scans and open Redis/DB/Docker banners.",
     "rules": ["redis-no-password", "other-open-ports", "risky-port-21", "risky-port-23", "risky-port-445", "risky-port-3389", "risky-port-5601", "risky-port-5672", "risky-port-8888"],
     "how": "Connects safely from the dashboard to public ports observed in ss -tlnp and correlates firewall rules against actual internet reachability."},
    {"slug": "exposed-secrets-probes", "category": "External & Runtime", "title": "31 Exposed Secret, File & Debug Probes", "endpoint": "scans_hub",
     "desc": "Probes for .env, .git, docker-compose.yml, SQL backups, sftp.json, Actuator, Swagger, GraphQL, Flask/Django debug.",
     "rules": ["env-file-exposed", "git-folder-exposed", "compose-file-exposed", "sql-dump-exposed", "sftp-settings-exposed", "actuator-exposed", "wp-config-exposed", "swagger-exposed", "graphql-exposed", "metrics-exposed", "debugger-console-exposed", "django-debug-on", "dev-server-exposed", "phpinfo-exposed", "directory-listing", "ds-store-exposed", "server-status-exposed", "db-admin-exposed"],
     "how": "Performs targeted read-only HTTP GET checks for common secret leaks, repository directories, backup dumps, and open debug consoles."},
    {"slug": "tls-cipher-expiry", "category": "External & Runtime", "title": "TLS Cipher, Protocol & Certificate Expiry Grading", "endpoint": "scans_hub",
     "desc": "Detects expired/untrusted certs, TLS 1.0/1.1, weak ciphers, HSTS gaps, and insecure HTTP redirects.",
     "rules": ["no-https", "http-not-redirected", "tls-certificate-invalid", "tls-certificate-expiring", "tls-deprecated-protocol", "tls-weak-cipher", "no-hsts"],
     "how": "Handshakes with TLS endpoints to verify certificate trust, days to expiry, deprecated protocol rejection, and cipher strength."},
    {"slug": "observatory-headers-cors", "category": "External & Runtime", "title": "Observatory Security Headers & CORS Reflection", "endpoint": "surface_hub",
     "desc": "Audits CSP, cookies, clickjacking headers, and credentialed arbitrary-Origin CORS reflection.",
     "rules": ["missing-security-headers", "weak-security-headers", "cors-misconfigured", "server-version-shown"],
     "how": "Evaluates HTTP response headers for CSP directives, HSTS max-age, HttpOnly/Secure flags, and arbitrary Origin reflection."},
    {"slug": "dns-ct-origin-leak", "category": "External & Runtime", "title": "DNS Auth, CT Subdomains & CDN Origin Leak Check", "endpoint": "surface_hub",
     "desc": "Audits SPF, DMARC, DKIM, CAA, DNSSEC, MTA-STS, BIMI, security.txt, crt.sh subdomains, and origin bypass.",
     "rules": [],
     "how": "Queries DNS records via DoH, enumerates Certificate Transparency logs on crt.sh, and checks if raw server IPs answer behind CDNs."},
    {"slug": "runtime-auditd-sudo", "category": "External & Runtime", "title": "Runtime Process & Auditd / Sudo Spike Detection", "endpoint": "learn",
     "desc": "Detects /tmp or unlinked deleted executables in /proc, inactive auditd, and 24h sudo brute-force spikes.",
     "rules": ["suspicious-process-running", "no-audit-logging", "sudo-anomaly-spike"],
     "how": "Inspects /proc/*/exe symlinks for deleted or temp-folder execution alongside auditd service state and journalctl sudo failure bursts."},
    {"slug": "cloud-imdsv1-ssrf", "category": "External & Runtime", "title": "Cloud IMDSv1 SSRF Protection Audit", "endpoint": "learn",
     "desc": "Tests cloud VM metadata endpoints to verify unauthenticated IMDSv1 access is disabled.",
     "rules": ["cloud-imdsv1-enabled"],
     "how": "Detects cloud vendor DMI strings and checks whether http://169.254.169.254 responds without an IMDSv2 session token."},
    {"slug": "tofu-breakin-baseline", "category": "External & Runtime", "title": "TOFU Break-In Baseline Drift (Keys, Accounts, Ports, Cron, Files)", "endpoint": "servers",
     "desc": "Tracks changes to SSH keys, UIDs, listening sockets, cron timers, and critical system file hashes.",
     "rules": ["new-ssh-keys", "new-login-accounts", "new-open-ports", "scheduled-jobs-changed", "config-files-changed"],
     "how": "Records Trust-On-First-Use cryptographic hashes and fingerprints on initial check-in and highlights any unconfirmed additions."},

    # Remediation, Simulation, Intelligence & Governance (12)
    {"slug": "monte-carlo-simulator", "category": "Defend & Simulate", "title": "Monte Carlo Attack Simulator (73 Techniques, 6 Modifiers)", "endpoint": "lab",
     "desc": "Simulates 200-5,000 attack campaigns across 24h/7d/30d horizons using exact live server findings.",
     "rules": [],
     "how": "Runs Common Random Numbers simulations over live or custom findings to estimate serious breach probability, full control odds, and median breach time."},
    {"slug": "kill-chain-attack-graph", "category": "Defend & Simulate", "title": "Kill-Chain Attack Path Graph & Choke Points", "endpoint": "lab",
     "desc": "4-stage SVG attack flow diagram identifying single fixes that cut the largest share of breach paths.",
     "rules": [],
     "how": "Maps simulated entry vectors, lateral amplifiers, and breach outcomes into an SVG graph highlighting highest-leverage choke-point fixes."},
    {"slug": "greedy-fix-plan-scenarios", "category": "Defend & Simulate", "title": "Greedy Prioritized Fix Plan & Scenario Builder", "endpoint": "lab",
     "desc": "Step-by-step fix ordering ranked by risk drop, plus 6 presets and 24 custom scenario switches.",
     "rules": [],
     "how": "Iteratively evaluates candidate fixes against the exact same CRN campaign draws to order remediation steps from highest to lowest risk drop."},
    {"slug": "remediation-playbooks", "category": "Defend & Simulate", "title": "Downloadable remediate.sh Playbooks with Rollback", "endpoint": "playbooks_hub",
     "desc": "Auditable shell scripts with --dry-run preview, timestamped config backups, --rollback, and SSH lockout guards.",
     "rules": [],
     "how": "Compiles all open findings on a server into a standalone bash playbook that backs up sshd_config/sysctl/sudoers and protects active SSH ports."},
    {"slug": "verified-fix-loop", "category": "Defend & Simulate", "title": "Verified Fix Loop (Before/After Score Delta)", "endpoint": "servers",
     "desc": "One-click re-scan & re-grade workflow displaying verified grade improvements and resolved counts.",
     "rules": [],
     "how": "Triggers an immediate outside re-probe and compares consecutive snapshots to highlight exact score delta and fixed findings."},
    {"slug": "what-if-grade-simulator", "category": "Defend & Simulate", "title": "Interactive What-If Grade Simulator", "endpoint": "servers",
     "desc": "Toggle prospective fixes on any server report to preview the resulting score and grade live.",
     "rules": [],
     "how": "Sends checked candidate fix IDs to POST /servers/<id>/whatif without altering stored server state, returning instant score and compliance previews."},
    {"slug": "finding-snooze-bulk-ignore", "category": "Defend & Simulate", "title": "Per-Finding 7-Day Snooze & Bulk Risk Acceptance", "endpoint": "diff_view",
     "desc": "Temporarily snooze findings with automatic expiry or permanently accept risks across filtered fleets.",
     "rules": [],
     "how": "Supports timed snooze_until windows per finding (auto-expiring after 7 days) alongside fleet-wide bulk acceptance on /diff."},
    {"slug": "config-snapshot-diff", "category": "Defend & Simulate", "title": "Snapshot-to-Snapshot & Cross-Server Config Diff", "endpoint": "diff_view",
     "desc": "Side-by-side comparison of resolved issues, regressions, and newly exposed ports.",
     "rules": [],
     "how": "Diffs any two historical snapshots of a server or any two servers (including Golden Baseline mode) to isolate configuration changes."},
    {"slug": "cve-radar-kev", "category": "Defend & Simulate", "title": "CVE Radar & CISA KEV Package Matching", "endpoint": "cve_radar",
     "desc": "Matches watched Linux package versions against CISA Known Exploited Vulnerabilities and P1-P3 tiers.",
     "rules": ["security-updates-pending", "os-end-of-life"],
     "how": "Correlates installed watched Debian/Ubuntu packages reported by the agent against cached CVE/CISA KEV feeds and ranks remediation priority."},
    {"slug": "compliance-cis-soc2-pci", "category": "Defend & Simulate", "title": "Compliance Mapping (CIS L1, SOC 2, PCI-DSS v4)", "endpoint": "compliance_hub",
     "desc": "Maps server findings onto 9 auditor controls and exports HTML/JSON compliance evidence packs.",
     "rules": [],
     "how": "Aggregates open and accepted findings across 9 framework controls on /compliance with downloadable HTML/JSON audit packs."},
    {"slug": "mitre-attack-attribution", "category": "Defend & Simulate", "title": "MITRE ATT&CK Finding Attribution", "endpoint": "servers",
     "desc": "Tags every security finding and SARIF item with its MITRE ATT&CK technique ID.",
     "rules": [],
     "how": "Maps finding rule IDs via mainline.MITRE_MAP to official technique IDs in reports, Markdown briefs, and SARIF 2.1.0 exports."},
    {"slug": "learn-check-encyclopedia", "category": "Defend & Simulate", "title": "Learn Security Encyclopedia (103 Explained Checks)", "endpoint": "learn",
     "desc": "Plain-English guide explaining what each issue is, why it matters, and copyable remediation commands.",
     "rules": [],
     "how": "Documents every check across 9 categories in /learn/<fid> with plain-English risk analysis, harm scenarios, and estimated fix time."},

    # Automation, APIs, Search & Security UX (8)
    {"slug": "scheduled-auto-scans", "category": "Automate & Platform", "title": "Scheduled Auto-Scan Sweeps", "endpoint": "scans_hub",
     "desc": "Configurable automatic external sweep intervals and one-click fleet scan triggering.",
     "rules": [],
     "how": "Runs background sweeps at configurable hourly cadences in /scans with manual sweep override and rate limiting."},
    {"slug": "multi-channel-alerts", "category": "Automate & Platform", "title": "Multi-Channel Alerts & Routing (Slack, Discord, Teams, Telegram, Email)", "endpoint": "alerts_hub",
     "desc": "Formatted alert payloads, SMTP email support, per-server maintenance snooze, and critical-only routing.",
     "rules": [],
     "how": "Validates HTTPS webhooks against SSRF, formats native Slack/Discord/Teams/Telegram payloads, and honors critical-only routing and maintenance snoozes."},
    {"slug": "cicd-deploy-gates", "category": "Automate & Platform", "title": "CI/CD Deploy Gates (GitHub Actions / GitLab CI) & Scoped API Keys", "endpoint": "gates_hub",
     "desc": "Fails deployment pipelines via /api/gate/<slug> if a server falls below grade or exposes secrets.",
     "rules": [],
     "how": "Issues SHA-256 hashed X-API-Key tokens scoped to gate/read and provides copyable GitHub Actions and GitLab CI YAML blocks."},
    {"slug": "exports-sarif-prometheus", "category": "Automate & Platform", "title": "Exports & Integrations (JSON, SARIF 2.1.0, Markdown, Prometheus, API v1)", "endpoint": "servers",
     "desc": "Standard SARIF code-scanning export, /metrics Prometheus endpoint, and read-scoped REST API.",
     "rules": [],
     "how": "Exposes OpenMetrics gauges at /metrics, DefectDojo/GitHub-compatible SARIF 2.1.0, executive briefs, and /api/v1/* JSON endpoints."},
    {"slug": "global-search-palette", "category": "Automate & Platform", "title": "Global Search Hub (/search) & Ctrl+K Command Palette", "endpoint": "search_hub",
     "desc": "Unified instant search across servers, open fleet findings, 103 checks, compliance controls, and features.",
     "rules": [],
     "how": "Indexes all platform features, security checks, servers, active findings, and compliance controls via /search and /api/palette."},
    {"slug": "ai-security-assistant", "category": "Automate & Platform", "title": "AI Security Assistant (Anthropic, OpenAI, Ollama)", "endpoint": "assistant",
     "desc": "Context-aware remediation assistant preloaded with your server's active findings.",
     "rules": [],
     "how": "Streams your server's structured findings to your configured provider (Anthropic, OpenAI, or local Ollama) with per-user rate limiting."},
    {"slug": "passkeys-2fa-audit", "category": "Automate & Platform", "title": "Passkeys (WebAuthn), TOTP 2FA & Account Audit Log", "endpoint": "account",
     "desc": "Hardware/platform passkeys, authenticator app 2FA, Argon2/scrypt passwords, and JSON audit history.",
     "rules": [],
     "how": "Supports WebAuthn registration/assertion challenges, TOTP RFC 6238 2FA, and downloadable /account/audit.json logs."},
    {"slug": "ios-glass-themes-hex", "category": "Automate & Platform", "title": "iOS Glass Light/Dark Themes & Interactive Hex Canvas", "endpoint": "settings",
     "desc": "One-click dark mode, 4 hexagonal gradient cursor modes, strict CSP, and customizable monitoring thresholds.",
     "rules": [],
     "how": "Combines frosted Liquid Glass surfaces with an interactive HTML5 canvas hexagonal gradient scanner under strict default-src 'none' CSP."},
]


def feature_by_slug(slug):
    for idx, feat in enumerate(PLATFORM_FEATURES):
        if feat["slug"] == slug:
            return idx, feat
    return None, None
