"""
Servers for the Simulation Lab. A well-run Ubuntu server is the starting point, and each switch breaks one
thing, the way it happens in real life. The real rules engine grades the result exactly as it grades an
agent's report, so a simulated server gets the same findings, explanations and fixes as a real one.
"""

import copy

KEY = "SHA256:Lk3nW8m0yQ0pXv2a7cRr1eT9uJ5bF6hD4sGqZ1oY2iA"   # a made-up fingerprint for the owner's laptop key


def listening(port, process, user="root", reach="all"):
    return {"proto": "tcp", "host": "0.0.0.0" if reach == "all" else "127.0.0.1", "port": port, "reach": reach,  # nosec B104: simulated server data, not binding
            "processes": [process], "user": user}


def clean_site(port, tls):
    return {"port": port, "tls": tls, "status": 200 if tls else 308, "env": None, "git": None, "listing": False,
            "django_debug": False, "debugger": None, "dev_server": None, "leaks": {}}


BASE_FACTS = {
    "agent_version": "0.2.0", "hostname": "simulated", "running_as_root": True,
    "os": {"id": "ubuntu", "version_id": "24.04", "pretty_name": "Ubuntu 24.04.1 LTS", "kernel": "6.8.0-49-generic"},
    "ssh": {"installed": True, "source": "sshd -T (effective settings)", "password_auth_set_in": [],
            "effective": {"passwordauthentication": "no", "permitrootlogin": "prohibit-password",
                          "permitemptypasswords": "no", "port": ["22"]}},
    "ports": {"source": "ss", "listening": [listening(22, "sshd"), listening(80, "caddy", "caddy"),
                                            listening(443, "caddy", "caddy"),
                                            listening(8000, "gunicorn", "www-data", reach="local")]},
    "firewall": {"ufw": {"status": "active", "default_incoming": "deny",
                         "rules": [{"to": "22/tcp", "action": "ALLOW"}, {"to": "80,443/tcp", "action": "ALLOW"}]}},
    "updates": {"manager": "apt", "pending": 0, "security": 0, "unattended_installed": True,
                "unattended_enabled": True, "reboot_required": False, "lists_age_hours": 6},
    "accounts": {"uid0_users": ["root"], "login_users": ["root", "ubuntu"], "empty_password_users": []},
    "protection": {"fail2ban": True, "crowdsec": False},
    "docker": {"installed": False, "published": [], "tcp_api": []},
    "system": {"disk_used_percent": 38.0, "failed_units": [], "time_synced": True},
    "ssh_keys": {"by_user": {"ubuntu": [{"type": "ssh-ed25519", "fingerprint": KEY}]}},
    "scheduled_jobs": {"cron_files": {"/etc/crontab": "5c1f0e9a2b7d4c13", "/etc/cron.d/e2scrub_all": "9e04b7c2d1a85f36"},
                       "timers": ["apt-daily-upgrade.timer", "apt-daily.timer", "logrotate.timer"]},
}
COMMON = (21, 22, 23, 25, 80, 443, 445, 2375, 3000, 3306, 3389, 5000, 5432, 6379, 8000, 8080, 8888, 9200,
          11211, 27017)
BASE_OUTSIDE = {
    "target": "198.51.100.10", "domain": "my-project.example.com", "open_ports": [22, 80, 443], "redis": None,
    "services": {},
    "web": {"sites": [clean_site(443, True), clean_site(80, False)],
            "https": {"valid": True, "error": None, "days_left": 63, "expires": "in 63 days"},
            "redirects_to_https": True, "missing_headers": ["Content-Security-Policy"], "hsts": True,
            "server_header": None},
    "duration_s": 6.1,
}


def open_port(outside, port):
    if port not in outside["open_ports"]:
        outside["open_ports"].append(port)
        outside["open_ports"].sort()


def add_listener(facts, port, process, user="root"):
    facts["ports"]["listening"] = [p for p in facts["ports"]["listening"] if p["port"] != port]
    facts["ports"]["listening"].append(listening(port, process, user))


def main_site(outside):
    return outside["web"]["sites"][0]


# ---------------------------------------------------------------- switches: each breaks one thing

def ssh_passwords(f, o):
    f["ssh"]["effective"]["passwordauthentication"] = "yes"


def ssh_root_password(f, o):
    f["ssh"]["effective"]["passwordauthentication"] = "yes"
    f["ssh"]["effective"]["permitrootlogin"] = "yes"


def no_fail2ban(f, o):
    f["protection"] = {"fail2ban": False, "crowdsec": False}


def empty_password(f, o):
    f["accounts"]["empty_password_users"] = ["guest"]
    f["accounts"]["login_users"] = f["accounts"]["login_users"] + ["guest"]
    f["ssh"]["effective"]["permitemptypasswords"] = "yes"


def no_firewall(f, o):
    f["firewall"] = {"ufw": {"status": "inactive", "default_incoming": None, "rules": []}, "firewalld": None,
                     "iptables_input_policy": "ACCEPT", "nft_input_policy_drop": False}


def open_postgres(f, o):
    add_listener(f, 5432, "postgres", "postgres")
    open_port(o, 5432)


def redis_open(f, o):
    add_listener(f, 6379, "redis-server", "redis")
    open_port(o, 6379)
    o["redis"] = {"port": 6379, "auth": "none"}


def docker_redis(f, o):
    f["docker"] = {"installed": True, "tcp_api": [], "published": [
        {"container": "cache", "host_ip": "0.0.0.0", "host_port": 6379, "target": "6379/tcp", "reach": "all"}]}  # nosec B104: simulated server data, not binding
    add_listener(f, 6379, "docker-proxy")
    open_port(o, 6379)
    o["redis"] = {"port": 6379, "auth": "none"}


def docker_api(f, o):
    f["docker"] = {**f["docker"], "installed": True, "tcp_api": ["tcp://0.0.0.0:2375"]}
    add_listener(f, 2375, "dockerd")
    open_port(o, 2375)
    o["services"]["docker"] = {"port": 2375, "auth": "none", "version": "27.3.1"}


def telnet(f, o):
    add_listener(f, 23, "inetd")
    open_port(o, 23)


def env_file(f, o):
    main_site(o)["env"] = {"exposed": True, "count": 4, "names": ["APP_SECRET", "DATABASE_URL", "MAIL_PASSWORD",
                                                                    "STRIPE_KEY"]}


def git_folder(f, o):
    main_site(o)["git"] = {"exposed": True}


def sql_backup(f, o):
    main_site(o)["leaks"]["sql_dump"] = {"path": "/backup.sql"}


def sftp_password(f, o):
    main_site(o)["leaks"]["sftp_settings"] = {"path": "/.vscode/sftp.json", "password": True}


def phpinfo(f, o):
    main_site(o)["leaks"]["phpinfo"] = {"path": "/info.php"}


def phpmyadmin(f, o):
    main_site(o)["leaks"]["db_admin"] = {"path": "/phpmyadmin/", "name": "phpMyAdmin"}


def listing(f, o):
    main_site(o)["listing"] = True


def flask_debug(f, o):
    add_listener(f, 5000, "python3", "student")
    open_port(o, 5000)
    site = clean_site(5000, False)
    site.update(status=200, debugger={"pin_off": False}, dev_server="Flask's development server")
    o["web"]["sites"].append(site)


def django_debug(f, o):
    main_site(o)["django_debug"] = True


def no_https(f, o):
    f["ports"]["listening"] = [p for p in f["ports"]["listening"] if p["port"] != 443]
    o["open_ports"] = [p for p in o["open_ports"] if p != 443]
    site = clean_site(80, False)
    site.update(status=200, leaks=dict(main_site(o)["leaks"]), env=main_site(o)["env"], git=main_site(o)["git"],
                listing=main_site(o)["listing"], django_debug=main_site(o)["django_debug"])
    o["web"].update(sites=[site] + o["web"]["sites"][2:], https=None, redirects_to_https=None, hsts=None)


def updates_pending(f, o):
    f["updates"].update(pending=14, security=6)


def no_auto_updates(f, o):
    f["updates"].update(unattended_installed=False, unattended_enabled=False)


def old_os(f, o):
    f["os"] = {"id": "ubuntu", "version_id": "20.04", "pretty_name": "Ubuntu 20.04.6 LTS", "kernel": "5.4.0-200-generic"}


def app_as_root(f, o):
    add_listener(f, 8000, "python3", "root")
    open_port(o, 8000)


SWITCHES = [   # (key, group, label, function, finding ids it should cause)
    ("ssh_passwords", "Logins", "SSH accepts passwords", ssh_passwords, ["ssh-password-login"]),
    ("ssh_root_password", "Logins", "Root can log in with a password", ssh_root_password, ["ssh-root-login"]),
    ("no_fail2ban", "Logins", "Nothing blocks password guessing", no_fail2ban, ["no-bruteforce-protection"]),
    ("empty_password", "Logins", "An account with no password", empty_password,
     ["empty-passwords", "ssh-empty-passwords"]),
    ("no_firewall", "Network", "No firewall", no_firewall, ["no-firewall"]),
    ("open_postgres", "Network", "PostgreSQL open to the internet", open_postgres, ["database-exposed"]),
    ("redis_open", "Network", "Redis open, no password", redis_open, ["redis-no-password", "database-exposed"]),
    ("docker_redis", "Network", "Redis in Docker (UFW can't block it)", docker_redis,
     ["docker-database-exposed", "redis-no-password"]),
    ("docker_api", "Network", "Docker's remote API open", docker_api, ["docker-api-exposed"]),
    ("telnet", "Network", "Telnet switched on", telnet, ["risky-port-23"]),
    ("env_file", "Website", ".env file in the website folder", env_file, ["env-file-exposed"]),
    ("git_folder", "Website", ".git folder in the website folder", git_folder, ["git-folder-exposed"]),
    ("sql_backup", "Website", "Database backup in the website folder", sql_backup, ["sql-dump-exposed"]),
    ("sftp_password", "Website", "VS Code sftp.json uploaded, with password", sftp_password, ["sftp-settings-exposed"]),
    ("phpinfo", "Website", "PHP info page left online", phpinfo, ["phpinfo-exposed"]),
    ("phpmyadmin", "Website", "phpMyAdmin open to the internet", phpmyadmin, ["db-admin-exposed"]),
    ("listing", "Website", "Website lists its files", listing, ["directory-listing"]),
    ("no_https", "Website", "No HTTPS", no_https, ["no-https"]),
    ("flask_debug", "Apps", "Flask app run with debug=True", flask_debug,
     ["debugger-console-exposed", "dev-server-exposed"]),
    ("django_debug", "Apps", "Django with DEBUG = True", django_debug, ["django-debug-on"]),
    ("app_as_root", "Apps", "App runs as root on port 8000", app_as_root, ["app-runs-as-root"]),
    ("updates_pending", "Updates", "Security updates waiting", updates_pending, ["security-updates-pending"]),
    ("no_auto_updates", "Updates", "Automatic updates off", no_auto_updates, ["no-auto-updates"]),
    ("old_os", "Updates", "Ubuntu 20.04 (no longer supported)", old_os, ["os-end-of-life"]),
]
SWITCH = {key: (group, label, fn, expected) for key, group, label, fn, expected in SWITCHES}

PRESETS = [   # (key, name, who it's about, switches)
    ("fresh-vps", "A brand-new cloud server",
     "Created with a password, nothing changed since. The most common starting point.",
     ["ssh_passwords", "no_fail2ban", "no_firewall"]),
    ("student-flask", "A student's Flask project",
     "Started with app.run(debug=True) and left running for the demo.",
     ["flask_debug", "no_firewall", "ssh_passwords", "no_fail2ban", "env_file", "no_auto_updates"]),
    ("docker-redis", "Docker and Redis behind UFW",
     "UFW is on, so it feels safe, but Docker publishes Redis around it.",
     ["docker_redis", "ssh_passwords"]),
    ("php-site", "A PHP site with leftovers",
     "Backups, an info page and phpMyAdmin left in the website folder.",
     ["sql_backup", "phpinfo", "phpmyadmin", "git_folder", "listing", "no_https", "updates_pending"]),
    ("neglected", "A forgotten server",
     "Nobody has logged in for a year: old Ubuntu, updates waiting, Telnet still on.",
     ["old_os", "updates_pending", "no_auto_updates", "ssh_root_password", "no_fail2ban", "telnet",
      "empty_password"]),
    ("hardened", "A well-run server",
     "SSH keys only, firewall, fail2ban, automatic updates and HTTPS.",
     []),
]
PRESET = {key: (name, about, switches) for key, name, about, switches in PRESETS}


def build(switches):
    """(facts, outside) for a well-run server with these switches applied, in a fixed order."""
    facts, outside = copy.deepcopy(BASE_FACTS), copy.deepcopy(BASE_OUTSIDE)
    chosen = [key for key, *_ in SWITCHES if key in set(switches)]
    for key in chosen:
        SWITCH[key][2](facts, outside)
    outside["ports"] = [{"port": p, "service": None, "state": "open" if p in outside["open_ports"] else "closed"}
                        for p in sorted(set(COMMON) | set(outside["open_ports"]))]
    return facts, outside, chosen


def defenses(facts, outside, finding_ids):
    """Attacks that this server turns away, for the story of a simulated week: (typical hours, text)."""
    out = []
    ssh = facts.get("ssh") or {}
    if ssh.get("installed") and "ssh-password-login" not in finding_ids:
        out.append((0.3, "Bots try SSH passwords: refused, this server only accepts keys"))
    sites = (outside or {}).get("web", {}).get("sites") or []
    if sites and "env-file-exposed" not in finding_ids:
        out.append((8, "A bot asks for /.env: not found"))
    if sites and "git-folder-exposed" not in finding_ids:
        out.append((24, "A scanner asks for /.git/HEAD: not found"))
    if not finding_ids & {"database-exposed", "docker-database-exposed", "redis-no-password"}:
        out.append((4, "A scanner knocks on database ports: no answer"))
    if (facts.get("protection") or {}).get("fail2ban") and ssh.get("installed"):
        out.append((1, "fail2ban blocks an address after too many wrong passwords"))
    return out
