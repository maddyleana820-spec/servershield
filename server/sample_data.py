"""
Clearly labelled SAMPLE servers, used by the laptop demo (demo.py) and the public judge demo (PUBLIC_DEMO=1).

The servers are made up, but their grades are not typed in by hand: each sample report goes through the same
rules as a real one. IP addresses come from ranges reserved for documentation (203.0.113.x, 198.51.100.x,
192.0.2.x), so they belong to nobody, and the dashboard never scans them.
"""

import base64
import hashlib
import json
import secrets
from datetime import datetime, timedelta, timezone

import mainline
import rules

NOW = datetime.now(timezone.utc)


def ago(**delta):
    return (NOW - timedelta(**delta)).isoformat(timespec="seconds")


def port(number, process, user="root", reach="all", proto="tcp"):
    return {"proto": proto, "host": "0.0.0.0" if reach == "all" else "127.0.0.1", "port": number,  # nosec B104: sample data, not binding
            "reach": reach, "processes": [process], "user": user}


def attacks(hourly, unique_ips, usernames, logins, first_attack_s=None):
    return {"source": "systemd journal, last 24 hours", "failed_attempts": sum(hourly), "unique_ips": unique_ips,
            "first_attack": {"seconds_after_boot": first_attack_s} if first_attack_s is not None else None,
            "hourly": hourly, "top_usernames": usernames,
            "top_ips": [["198.51.100.23", round(sum(hourly) * .21)], ["203.0.113.140", round(sum(hourly) * .12)],
                        ["192.0.2.77", round(sum(hourly) * .07)]],
            "successful_logins": logins}


def fingerprint(seed):
    """A made-up SSH key fingerprint that looks like the real thing."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(seed.encode()).digest()).decode().rstrip("=")


CRON = {"/etc/crontab": "5c1f0e9a2b7d4c13", "/etc/cron.d/e2scrub_all": "9e04b7c2d1a85f36",
        "/etc/cron.d/sysstat": "47aa21c90d3e6b18"}
TIMERS = ["apt-daily-upgrade.timer", "apt-daily.timer", "dpkg-db-backup.timer", "fstrim.timer", "logrotate.timer",
          "man-db.timer"]


def base_facts(**overrides):
    facts = {
        "agent_version": "0.5.3", "hostname": "sample", "running_as_root": True,
        "os": {"id": "ubuntu", "version_id": "24.04", "pretty_name": "Ubuntu 24.04.1 LTS", "kernel": "6.8.0-49-generic"},
        "ssh": {"installed": True, "source": "sshd -T (effective settings)",
                "effective": {"passwordauthentication": "no", "permitrootlogin": "prohibit-password",
                              "permitemptypasswords": "no", "port": ["22"]}, "password_auth_set_in": []},
        "firewall": {"ufw": {"status": "active", "default_incoming": "deny",
                             "rules": [{"to": "22/tcp", "action": "ALLOW"}]}},
        "updates": {"manager": "apt", "pending": 0, "security": 0, "unattended_installed": True,
                    "unattended_enabled": True, "reboot_required": False, "lists_age_hours": 5},
        "accounts": {"uid0_users": ["root"], "login_users": ["root", "ubuntu"], "empty_password_users": []},
        "protection": {"fail2ban": True, "crowdsec": False},
        "docker": {"installed": False, "published": [], "tcp_api": []},
        "system": {"disk_used_percent": 31.0, "failed_units": [], "time_synced": True},
        "compliance": {"aslr": 2, "tcp_syncookies": 1, "sudo_nopasswd_files": [],
                       "file_modes": {"/etc/shadow": "0o640", "/etc/ssh/sshd_config": "0o600", "/etc/sudoers": "0o440"}},
        "packages": {"openssh-server": "1:9.8p1-1", "openssl": "3.0.15-1", "sudo": "1.9.15p5-3", "libc6": "2.39-0ubuntu8"},
        "ssh_keys": {"by_user": {"ubuntu": [{"type": "ssh-ed25519", "fingerprint": fingerprint("owner laptop")}]}},
        "scheduled_jobs": {"cron_files": dict(CRON), "timers": list(TIMERS)},
    }
    facts.update(overrides)
    return facts


def closed(*open_ports):
    """Outside-check port rows: the given ports open, the usual others closed."""
    return [{"port": p, "service": None, "state": "open" if p in open_ports else "closed"}
            for p in sorted({21, 22, 23, 25, 80, 443, 445, 3000, 3306, 5000, 5432, 6379, 8000, 8080, 27017} | set(open_ports))]


def add_server(conn, name, reports, outside=None, share=False, domain=None, tags=None, owner_id=None):
    """reports: list of (facts, hours_ago). The outside check counts for the newest report."""
    slug = secrets.token_urlsafe(12) if share else None
    cur = conn.execute("""INSERT INTO servers (name, token_hash, created_at, share_slug, domain, tags, owner_id)
                          VALUES (?, ?, ?, ?, ?, ?, ?)""",
                       (name, hashlib.sha256(secrets.token_urlsafe(32).encode()).hexdigest(), ago(days=3), slug,
                        domain, tags, owner_id))
    server_id = cur.lastrowid
    ip = "203.0.113.%d" % (10 + server_id % 240)
    scan_id = None
    if outside is not None:
        outside = {**outside, "target": ip, "domain": domain}
        scan_id = conn.execute("""INSERT INTO scans (server_id, target_ip, started_at, finished_at, status, result_json)
                                  VALUES (?, ?, ?, ?, 'done', ?)""",
                               (server_id, ip, ago(minutes=12), ago(minutes=11), json.dumps(outside))).lastrowid
    baseline = rules.watched(reports[0][0]) if reports else {}     # what the first report saw is "normal"
    conn.execute("UPDATE servers SET baseline_json = ? WHERE id = ?", (json.dumps(baseline), server_id))
    for facts, hours in reports:
        findings = rules.evaluate(facts, outside, baseline)  # each report saw the same outside check
        score, grade = rules.score(findings)
        received = ago(hours=hours)
        conn.execute("""INSERT INTO reports (server_id, received_at, source_ip, score, grade, facts_json, findings_json,
                                             scan_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                     (server_id, received, ip, score, grade, json.dumps(facts), json.dumps(findings), scan_id))
        conn.execute("UPDATE servers SET last_seen_at = ?, last_ip = ? WHERE id = ?", (received, ip, server_id))
    return server_id


def seed(conn, owner_id=None):
    """Add the sample servers to an open database connection, owned by owner_id (None: the first account
    takes them over, as in the laptop demo). The caller commits."""
    global NOW
    NOW = datetime.now(timezone.utc)
    add_server(conn, "sample-new-vps", [], owner_id=owner_id)

    # A tidy server: SSH keys only, firewall, fail2ban, automatic updates, HTTPS. Grade A.
    website = base_facts(
        ports={"source": "ss", "listening": [port(22, "sshd"), port(80, "caddy", "caddy"), port(443, "caddy", "caddy"),
                                             port(8000, "gunicorn", "www-data", reach="local")]},
        firewall={"ufw": {"status": "active", "default_incoming": "deny",
                          "rules": [{"to": "22/tcp", "action": "ALLOW"}, {"to": "80,443/tcp", "action": "ALLOW"}]}},
        ssh_activity=attacks([12, 9, 14, 22, 17, 11, 8, 19, 25, 31, 16, 12, 20, 27, 18, 13, 9, 15, 21, 24, 17, 12, 10, 14],
                             64, [["root", 211], ["admin", 64], ["ubuntu", 41], ["test", 22]],
                             [{"user": "deploy", "ip": "203.0.113.200", "method": "publickey", "count": 3}]))
    early = json.loads(json.dumps(website))
    early["updates"].update(unattended_installed=False, unattended_enabled=False, security=4)
    early["protection"]["fail2ban"] = False
    team_id = add_server(conn, "sample-team-website",
               [(early, 70), (early, 52), (early, 30), (website, 0.2)],
               outside={"ports": closed(22, 80, 443), "open_ports": [22, 80, 443], "redis": None,
                        "web": {"sites": [{"port": 443, "tls": True, "status": 200, "env": None, "git": None,
                                           "listing": False, "django_debug": False, "debugger": None, "dev_server": None, "leaks": {}},
                                          {"port": 80, "tls": False, "status": 308, "env": None, "git": None,
                                           "listing": False, "django_debug": False, "debugger": None, "dev_server": None, "leaks": {}}],
                                "https": {"valid": True, "error": None, "days_left": 71,
                                          "expires": (NOW + timedelta(days=71)).strftime("%d %b %Y")},
                                "redirects_to_https": True, "missing_headers": ["Content-Security-Policy"],
                                "hsts": True, "server_header": None},
                        "duration_s": 6.2},
               domain="sample-team.example.com", tags="prod, web", owner_id=owner_id)
    conn.execute("INSERT INTO domain_audits (server_id, domain, checked_at, status, result_json) VALUES (?, ?, ?, 'done', ?)",
                 (team_id, "sample-team.example.com", ago(minutes=10),
                  json.dumps(mainline.audit_domain_surface("sample-team.example.com", demo=True))))

    # A student project started the laptop way, app.run(host="0.0.0.0", debug=True): Flask's dev server with
    # its debugger console open to the internet, no firewall.
    project = base_facts(
        packages={"openssh-server": "1:8.9p1-3ubuntu0.6", "openssl": "3.0.2-0ubuntu1", "sudo": "1.9.9-1ubuntu2"},
        ports={"source": "ss", "listening": [port(22, "sshd"), port(5000, "python3")]},
        firewall={"ufw": {"status": "inactive", "default_incoming": None, "rules": []},
                  "firewalld": None, "iptables_input_policy": "ACCEPT", "nft_input_policy_drop": False},
        updates={"manager": "apt", "pending": 3, "security": 0, "unattended_installed": True,
                 "unattended_enabled": False, "reboot_required": False, "lists_age_hours": 20},
        protection={"fail2ban": False, "crowdsec": False},
        ssh_activity=attacks([31, 28, 40, 36, 52, 47, 39, 44, 61, 58, 49, 37, 42, 55, 63, 48, 41, 39, 46, 57, 52, 44, 38, 35],
                             141, [["root", 640], ["admin", 155], ["pi", 61], ["ubuntu", 58], ["oracle", 22]],
                             [{"user": "student", "ip": "203.0.113.201", "method": "publickey", "count": 2}]))
    # ...and then someone used that console: a listener on port 4444 and a new cron job appeared.
    broken_into = json.loads(json.dumps(project))
    broken_into["ports"]["listening"].append(port(4444, "nc", "www-data"))
    broken_into["scheduled_jobs"]["cron_files"]["/etc/cron.d/sys-update"] = "e81f3c07b25d9a44"
    add_server(conn, "sample-college-project", [(project, 26), (project, 2), (broken_into, 0.15)],
               outside={"ports": closed(22, 5000), "open_ports": [22, 5000], "redis": None,
                        "web": {"sites": [{"port": 5000, "tls": False, "status": 200, "env": None, "git": None,
                                           "listing": False, "django_debug": False, "debugger": {"pin_off": False},
                                           "dev_server": "Flask's development server", "leaks": {}}],
                                "https": None, "redirects_to_https": None, "missing_headers": None,
                                "hsts": None, "server_header": None},
                        "duration_s": 5.4}, owner_id=owner_id)

    # The demo server from deploy/DEMO-SERVER.md: password logins, Redis in Docker, a leaky website.
    demo = base_facts(
        agent_version="0.4.0",          # an older agent, so the demo shows the "update your agent" notice
        packages={"openssh-server": "1:9.6p1-3ubuntu13", "nginx": "1.24.0-2ubuntu7", "docker-ce": "24.0.7-1", "redis-server": "5:7.0.15-1build2"},
        ssh={"installed": True, "source": "sshd -T (effective settings)",
             "effective": {"passwordauthentication": "yes", "permitrootlogin": "prohibit-password",
                           "permitemptypasswords": "no", "port": ["22"]},
             "password_auth_set_in": [{"file": "/etc/ssh/sshd_config.d/10-demo.conf", "value": "yes"}]},
        ports={"source": "ss", "listening": [port(22, "sshd"), port(80, "nginx"), port(6379, "docker-proxy"),
                                             port(53, "systemd-resolve", "systemd-resolve", reach="local")]},
        firewall={"ufw": {"status": "active", "default_incoming": "deny",
                          "rules": [{"to": "22/tcp", "action": "ALLOW"}, {"to": "80/tcp", "action": "ALLOW"}]}},
        docker={"installed": True, "tcp_api": [],
                "unlimited_containers": ["demo-redis"],
                "published": [{"container": "demo-redis", "host_ip": "0.0.0.0", "host_port": 6379,  # nosec B104: sample data, not binding
                               "target": "6379/tcp", "reach": "all"}]},
        systemd={"exposed": [{"unit": "nginx.service", "exposure": 7.4, "level": "EXPOSED"}], "total_checked": 24},
        protection={"fail2ban": False, "crowdsec": False},
        ssh_activity=attacks([88, 102, 95, 131, 117, 160, 142, 125, 98, 87, 110, 134, 176, 241, 213, 150, 121, 108,
                              97, 129, 158, 137, 119, 126],
                             213, [["root", 1489], ["admin", 344], ["ubuntu", 201], ["test", 118], ["user", 96],
                                   ["oracle", 54]],
                             [{"user": "ubuntu", "ip": "203.0.113.202", "method": "publickey", "count": 4}],
                             first_attack_s=412))
    worse = json.loads(json.dumps(demo))
    worse["updates"].update(security=6, reboot_required=True, reboot_packages=["linux-image-6.8.0-51-generic"])
    worse["ssh"]["effective"]["permitrootlogin"] = "yes"
    add_server(conn, "sample-demo-vps", [(worse, 40), (worse, 26), (worse, 9), (demo, 0.25)],
               outside={"ports": closed(22, 80, 6379), "open_ports": [22, 80, 6379],
                        "redis": {"port": 6379, "auth": "required"},
                        "web": {"sites": [{"port": 80, "tls": False, "status": 200,
                                           "env": {"exposed": True, "count": 3,
                                                   "names": ["DATABASE_URL", "OPENAI_API_KEY", "SECRET_KEY"]},
                                           "git": None, "listing": False, "django_debug": False, "debugger": None, "dev_server": None, "leaks": {}}],
                                "https": None, "redirects_to_https": None,
                                "missing_headers": ["Content-Security-Policy", "X-Content-Type-Options",
                                                    "Referrer-Policy", "X-Frame-Options"],
                                "hsts": None, "server_header": "nginx/1.24.0 (Ubuntu)"},
                        "duration_s": 7.9},
               share=True, tags="staging, docker", owner_id=owner_id)
