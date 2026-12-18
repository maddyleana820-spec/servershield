"""
ServerShield rules: turn the agent's facts into findings, a score and a grade.

The rules live on the dashboard, not in the agent, so we can improve them
without touching anyone's server. Each rule is a small function that returns
a list of findings. Add a rule = write one function and list it in RULES.
"""

import re

SEVERITY_ORDER = ["critical", "warning", "info"]
SEVERITY_POINTS = {"critical": 20, "warning": 8, "info": 2}

DATABASE_PORTS = {
    3306: "MySQL/MariaDB", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB",
    9200: "Elasticsearch", 11211: "Memcached", 5984: "CouchDB", 9042: "Cassandra", 1433: "SQL Server",
}
DATABASE_FIX = {
    6379: "Redis: in /etc/redis/redis.conf set  bind 127.0.0.1 -::1  and  protected-mode yes,  then: sudo systemctl restart redis-server",
    27017: "MongoDB: in /etc/mongod.conf set  net: bindIp: 127.0.0.1,  then: sudo systemctl restart mongod",
    5432: "PostgreSQL: in /etc/postgresql/<version>/main/postgresql.conf set  listen_addresses = 'localhost',  then: sudo systemctl restart postgresql",
    3306: "MySQL/MariaDB: in /etc/mysql/mysql.conf.d/mysqld.cnf (MariaDB: /etc/mysql/mariadb.conf.d/50-server.cnf) set  bind-address = 127.0.0.1,  then: sudo systemctl restart mysql",
    9200: "Elasticsearch: in /etc/elasticsearch/elasticsearch.yml set  network.host: 127.0.0.1,  then: sudo systemctl restart elasticsearch",
    11211: "Memcached: in /etc/memcached.conf set  -l 127.0.0.1,  then: sudo systemctl restart memcached",
}
APP_PROCESS_PREFIXES = ("python", "node", "gunicorn", "uvicorn", "java", "php", "ruby", "deno", "bun", "dotnet")

# Releases with no free security updates any more, as of December 2026.
# (Ubuntu Pro / ESM can extend some Ubuntu LTS releases.)
END_OF_LIFE = {
    "ubuntu": {"14.04", "16.04", "18.04", "20.04", "21.04", "21.10", "22.10", "23.04", "23.10", "24.10", "25.04", "25.10"},
    "debian": {"8", "9", "10", "11"},
    "centos": {"7", "8"},
    "rocky": {"8"},
    "almalinux": {"8"},
    "alpine": {"3.15", "3.16", "3.17", "3.18", "3.19"},
    "fedora": {"38", "39", "40", "41"},
}

RELOAD_SSH = "sudo systemctl reload ssh      # on Fedora/RHEL: reload sshd"
LOCKOUT_WARNING = ("Before changing SSH settings, open a NEW terminal and check that you can log in with your SSH key. "
                   "Keep your current session open until that works, or keep your provider's web console ready as a backup.")


def finding(fid, severity, title, why, fix=None, warning=None, evidence=None, category="security", scored=True):
    return {"id": fid, "severity": severity, "title": title, "why": why, "fix": fix or [],
            "warning": warning, "evidence": evidence, "category": category, "scored": scored}


def get(data, *path, default=None):
    """Safe nested lookup: get(facts, "ssh", "effective", "port")."""
    for key in path:
        if not isinstance(data, dict) or key not in data:
            return default
        data = data[key]
    return data


def reachable(entry):
    return entry.get("reach") in ("all", "public")


PORT_SPEC_RE = re.compile(r"^([\d,:]+)")
REMOTE_DOCKER_API_RE = re.compile(r"tcp://(127\.0\.0\.1|localhost)[:/]")


def firewall_blocks(facts, port):
    """True only when we're fairly sure the host firewall (UFW) blocks this port from outside."""
    ufw = get(facts, "firewall", "ufw") or {}
    if ufw.get("status") != "active" or ufw.get("default_incoming") not in ("deny", "reject"):
        return False
    for rule in ufw.get("rules", []):
        if rule.get("action") not in ("ALLOW", "LIMIT"):
            continue
        target = rule.get("to", "")
        if target.startswith("Anywhere"):
            return False                       # "allow from <ip>" opens every port to that IP
        spec = PORT_SPEC_RE.match(target)
        if spec:
            for part in spec.group(1).split(","):
                low, _, high = part.partition(":")
                if low.isdigit() and int(low) <= port <= int(high or low):
                    return False
    return True


# ---------------------------------------------------------------- rules

def check_agent(facts):
    if facts.get("running_as_root"):
        return []
    # Scored: a report that skipped checks must not grade better than a full one.
    return [finding("agent-not-root", "warning", "The agent did not run as root, so some checks were skipped",
                    "Reading the real SSH settings, the firewall, /etc/shadow, SSH keys and cron jobs needs root. "
                    "Without them the grade could look better than the server really is. "
                    "The agent stays read-only either way.",
                    fix=["sudo python3 /opt/servershield/servershield_agent.py"], category="agent")]


# The parts of a report a grade can't do without. If one is missing or broke, the report is incomplete.
CORE_SECTIONS = {"ssh": "SSH settings", "ports": "open ports", "firewall": "firewall", "accounts": "accounts"}
INCOMPLETE_CAP = 74          # an incomplete report can't grade better than C


def missing_sections(facts):
    """Names of core sections that are absent, empty or that failed on the server."""
    missing = []
    for key, label in CORE_SECTIONS.items():
        section = facts.get(key)
        if not isinstance(section, dict) or not section or "error" in section:
            missing.append(label)
    return missing


def check_completeness(facts, broken_rules=()):
    missing = missing_sections(facts) + [f"rule {name}" for name in broken_rules]
    if not missing:
        return []
    return [finding(
        "report-incomplete", "warning", "This report is incomplete: " + ", ".join(missing),
        "Part of the report is missing or couldn't be read, so problems there can't be seen. A grade built "
        "from missing data can look far better than the server really is, so it can't be better than C "
        "until a complete report arrives.",
        fix=["sudo python3 /opt/servershield/servershield_agent.py --dry-run | less      # look for \"error\"",
             "Update the agent: download it again from your dashboard (/agent/servershield_agent.py)"],
        evidence={"missing": missing}, category="agent")]


# ---------------------------------------------------------------- cleaning what the agent sent
# Reports come from the network. Before anything reads them, make every field the type the rules and pages
# expect, so a broken or hostile report can never crash a page. Unknown fields are kept as they are.

REPORT_SECTIONS = ("os", "ssh", "ports", "firewall", "updates", "accounts", "protection", "ssh_activity",
                   "docker", "system", "compliance", "integrity", "ssh_keys", "scheduled_jobs", "network")


def _int(value, low=None, high=None):
    if isinstance(value, bool):
        return None
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value.strip())
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if not isinstance(value, int):
        return None
    if (low is not None and value < low) or (high is not None and value > high):
        return None
    return value


def _num(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _text(value, limit=200):
    return value[:limit] if isinstance(value, str) else None


def _texts(value, limit=200, most=500):
    return [v[:limit] for v in value if isinstance(v, str)][:most] if isinstance(value, list) else []


def _dicts(value, most=2000):
    return [v for v in value if isinstance(v, dict)][:most] if isinstance(value, list) else []


def _pairs(value, most=50):
    """[[name, count], ...] as the agent sends Counter.most_common()."""
    out = []
    for item in value if isinstance(value, list) else []:
        if isinstance(item, (list, tuple)) and len(item) == 2 and isinstance(item[0], str):
            count = _int(item[1], 0)
            if count is not None:
                out.append([item[0][:100], count])
    return out[:most]


def clean_facts(facts):
    """A copy of the report with every field the dashboard reads set to the expected type."""
    if not isinstance(facts, dict):
        return {}
    out = dict(facts)
    for key in REPORT_SECTIONS:
        if key in out and not isinstance(out[key], dict):
            out[key] = {"error": "This part of the report wasn't in the expected format."}
    if "running_as_root" in out:
        out["running_as_root"] = out["running_as_root"] is True
    for key in ("hostname", "agent_version", "collected_at"):
        if key in out:
            out[key] = _text(out[key])

    if "os" in out and "error" not in out["os"]:
        os_ = out["os"]
        out["os"] = {**os_, **{k: _text(os_.get(k)) for k in ("id", "version_id", "pretty_name", "kernel", "arch")},
                     "uptime_hours": _num(os_.get("uptime_hours"))}

    ssh = out.get("ssh")
    if isinstance(ssh, dict) and "error" not in ssh:
        effective = ssh.get("effective") if isinstance(ssh.get("effective"), dict) else {}
        eff = {}
        for k, v in effective.items():
            if k == "port":
                eff["port"] = _texts(v, 10, 20) if isinstance(v, list) else ([str(v)[:10]] if v is not None else [])
            elif isinstance(v, str):
                eff[str(k)[:60]] = v[:100]
        out["ssh"] = {**ssh, "installed": ssh.get("installed") is True, "effective": eff,
                      "source": _text(ssh.get("source")),
                      "password_auth_set_in": [{"file": str(x.get("file", ""))[:200], "value": str(x.get("value", ""))[:20]}
                                               for x in _dicts(ssh.get("password_auth_set_in"), 50)]}

    ports = out.get("ports")
    if isinstance(ports, dict) and "error" not in ports:
        listening = []
        for p in _dicts(ports.get("listening")):
            number = _int(p.get("port"), 0, 65535)
            if number is None:
                continue
            listening.append({**p, "port": number, "proto": _text(p.get("proto"), 10) or "tcp",
                              "host": _text(p.get("host"), 60) or "", "reach": _text(p.get("reach"), 20) or "unknown",
                              "processes": _texts(p.get("processes"), 60, 20), "user": _text(p.get("user"), 60)})
        out["ports"] = {**ports, "listening": listening}

    fw = out.get("firewall")
    if isinstance(fw, dict) and "error" not in fw:
        ufw = fw.get("ufw")
        if isinstance(ufw, dict):
            fw = {**fw, "ufw": {**ufw, "status": _text(ufw.get("status"), 20),
                                "default_incoming": _text(ufw.get("default_incoming"), 20),
                                "default_outgoing": _text(ufw.get("default_outgoing"), 20),
                                "rules": [{"to": str(r.get("to", ""))[:100], "action": str(r.get("action", ""))[:10]}
                                          for r in _dicts(ufw.get("rules"), 500)]}}
        elif ufw is not None:
            fw = {**fw, "ufw": None}
        fw["ip6tables_input_policy"] = _text(fw.get("ip6tables_input_policy"), 20)
        fw["iptables_output_policy"] = _text(fw.get("iptables_output_policy"), 20)
        due = fw.get("docker_user_enforced")
        fw["docker_user_enforced"] = due if isinstance(due, bool) else None
        fw["vpn_interfaces"] = _texts(fw.get("vpn_interfaces"), 30, 10)
        out["firewall"] = fw

    acc = out.get("accounts")
    if isinstance(acc, dict) and "error" not in acc:
        out["accounts"] = {**acc, "uid0_users": _texts(acc.get("uid0_users"), 64),
                           "login_users": _texts(acc.get("login_users"), 64),
                           "empty_password_users": (_texts(acc.get("empty_password_users"), 64)
                                                    if acc.get("empty_password_users") is not None else None)}

    act = out.get("ssh_activity")
    if isinstance(act, dict) and "error" not in act:
        hourly = act.get("hourly")
        hourly = [_int(h, 0) or 0 for h in hourly] if isinstance(hourly, list) and len(hourly) == 24 else None
        first = act.get("first_attack")
        if isinstance(first, dict):
            first = {"seconds_after_boot": _int(first.get("seconds_after_boot"), 0), "at": _text(first.get("at"), 40)}
        else:
            first = None
        out["ssh_activity"] = {**act, "source": _text(act.get("source")),
                               "failed_attempts": _int(act.get("failed_attempts"), 0) or 0,
                               "unique_ips": _int(act.get("unique_ips"), 0) or 0, "hourly": hourly,
                               "first_attack": first, "top_ips": _pairs(act.get("top_ips"), 10),
                               "top_usernames": _pairs(act.get("top_usernames"), 20),
                               "successful_logins": [{"user": str(s.get("user", ""))[:64], "ip": str(s.get("ip", ""))[:64],
                                                      "method": str(s.get("method", ""))[:40],
                                                      "count": _int(s.get("count"), 0) or 0}
                                                     for s in _dicts(act.get("successful_logins"), 20)]}

    docker = out.get("docker")
    if isinstance(docker, dict) and "error" not in docker:
        published = []
        for p in _dicts(docker.get("published"), 500):
            number = _int(p.get("host_port"), 0, 65535)
            if number is None:
                continue
            published.append({**p, "host_port": number, "container": _text(p.get("container"), 100) or "unnamed",
                              "host_ip": _text(p.get("host_ip"), 60) or "0.0.0.0",  # nosec B104: a default label for reports, not binding
                              "target": _text(p.get("target"), 20) or "", "reach": _text(p.get("reach"), 20) or "unknown"})
        rootless = docker.get("rootless")
        out["docker"] = {**docker, "installed": docker.get("installed") is True, "published": published,
                         "tcp_api": _texts(docker.get("tcp_api"), 200, 20),
                         "privileged_containers": _texts(docker.get("privileged_containers"), 100, 50),
                         "sock_mounts": _texts(docker.get("sock_mounts"), 100, 50),
                         "rootless": rootless if isinstance(rootless, bool) else None,
                         "unconfined_containers": _texts(docker.get("unconfined_containers"), 100, 50),
                         "unlimited_containers": _texts(docker.get("unlimited_containers"), 100, 50),
                         "root_containers": _texts(docker.get("root_containers"), 100, 50),
                         "writable_containers": _texts(docker.get("writable_containers"), 100, 50),
                         "env_secret_containers": [
                             {"container": _text(item.get("container"), 100) or "unnamed",
                              "vars": _texts(item.get("vars"), 40, 10)}
                             for item in _dicts(docker.get("env_secret_containers"), 50)
                             if isinstance(item.get("vars"), list)
                         ],
                         "latest_tag_containers": _texts(docker.get("latest_tag_containers"), 100, 50)}

    system = out.get("system")
    if isinstance(system, dict) and "error" not in system:
        failed = system.get("failed_units")
        out["system"] = {**system, "disk_used_percent": _num(system.get("disk_used_percent")),
                         "inode_used_percent": _num(system.get("inode_used_percent")),
                         "memory_used_percent": _num(system.get("memory_used_percent")),
                         "mem_total_mb": _int(system.get("mem_total_mb"), 1),
                         "swap_total_mb": _int(system.get("swap_total_mb"), 0),
                         "load_1m": _num(system.get("load_1m")),
                         "cpu_count": _int(system.get("cpu_count"), 1, 1024),
                         "uptime_seconds": _int(system.get("uptime_seconds"), 0),
                         "failed_units": _texts(failed, 100, 20) if failed is not None else None,
                         "failed_timers": _texts(system.get("failed_timers"), 100, 20),
                         "livepatch_enabled": system.get("livepatch_enabled") if isinstance(system.get("livepatch_enabled"), bool) else None,
                         "readonly_mounts": _texts(system.get("readonly_mounts"), 40, 10),
                         "degraded_raid": _texts(system.get("degraded_raid"), 80, 10)}

    comp = out.get("compliance")
    if isinstance(comp, dict) and "error" not in comp:
        modes = comp.get("file_modes") if isinstance(comp.get("file_modes"), dict) else {}
        out["compliance"] = {
            **comp,
            "file_modes": {str(k)[:100]: str(v)[:10] for k, v in list(modes.items())[:20] if isinstance(v, str)},
            "aslr": _int(comp.get("aslr"), 0, 2),
            "tcp_syncookies": _int(comp.get("tcp_syncookies"), 0, 2),
            "kptr_restrict": _int(comp.get("kptr_restrict"), 0, 2),
            "rp_filter": _int(comp.get("rp_filter"), 0, 2),
            "suid_dumpable": _int(comp.get("suid_dumpable"), 0, 2),
            "sudo_nopasswd_files": _texts(comp.get("sudo_nopasswd_files"), 200, 50),
            "world_writable_web": _texts(comp.get("world_writable_web"), 120, 20),
            "local_suid_bins": _texts(comp.get("local_suid_bins"), 120, 20),
            "auditd_active": comp.get("auditd_active") if isinstance(comp.get("auditd_active"), bool) else None,
            "sudo_failures_24h": _int(comp.get("sudo_failures_24h"), 0, 100000) or 0,
        }

    integ = out.get("integrity")
    if isinstance(integ, dict) and "error" not in integ:
        hashes = integ.get("config_hashes")
        out["integrity"] = {
            **integ,
            "config_hashes": ({str(k)[:200]: str(v)[:64] for k, v in list(hashes.items())[:50] if isinstance(v, str)}
                              if isinstance(hashes, dict) else {}),
        }

    keys = out.get("ssh_keys")
    if isinstance(keys, dict) and "error" not in keys:
        by_user = keys.get("by_user") if isinstance(keys.get("by_user"), dict) else {}
        out["ssh_keys"] = {**keys, "by_user": {
            str(user)[:64]: [{"type": str(k.get("type", ""))[:60], "fingerprint": str(k.get("fingerprint", ""))[:120]}
                             for k in _dicts(items, 200)]
            for user, items in list(by_user.items())[:500]}}

    jobs = out.get("scheduled_jobs")
    if isinstance(jobs, dict) and "error" not in jobs:
        cron = jobs.get("cron_files")
        timers = jobs.get("timers")
        out["scheduled_jobs"] = {
            **jobs,
            "cron_files": ({str(k)[:300]: (v[:64] if isinstance(v, str) else None) for k, v in list(cron.items())[:1000]}
                           if isinstance(cron, dict) else None),
            "timers": _texts(timers, 200, 1000) if isinstance(timers, list) else None}

    network = out.get("network")
    if isinstance(network, dict) and "error" not in network:
        has_public = network.get("has_public")
        out["network"] = {**network, "addresses": _texts(network.get("addresses"), 60, 20),
                          "has_public": has_public if isinstance(has_public, bool) else None}

    pkgs = out.get("packages")
    if isinstance(pkgs, dict) and "error" not in pkgs:
        out["packages"] = {str(k)[:60]: str(v)[:80] for k, v in list(pkgs.items())[:100]
                           if isinstance(k, str) and isinstance(v, str)}

    sysd = out.get("systemd")
    if isinstance(sysd, dict) and "error" not in sysd:
        exposed = []
        for item in _dicts(sysd.get("exposed"), 50):
            unit = _text(item.get("unit"), 80)
            exp = _num(item.get("exposure"))
            if unit and exp is not None:
                exposed.append({"unit": unit, "exposure": round(float(exp), 1),
                                "level": _text(item.get("level"), 20) or "EXPOSED"})
        out["systemd"] = {"exposed": exposed, "total_checked": _int(sysd.get("total_checked"), 0, 5000) or 0}

    cloud = out.get("cloud")
    if isinstance(cloud, dict) and "error" not in cloud:
        imds = cloud.get("imdsv1_enabled")
        out["cloud"] = {"vendor": _text(cloud.get("vendor"), 40),
                        "imdsv1_enabled": imds if isinstance(imds, bool) else None}

    procs = out.get("processes")
    if isinstance(procs, dict) and "error" not in procs:
        susp = []
        for item in _dicts(procs.get("suspicious"), 20):
            exe = _text(item.get("exe"), 160)
            comm = _text(item.get("comm"), 60)
            pid = _int(item.get("pid"), 1)
            if exe:
                susp.append({"pid": pid, "comm": comm or "unknown", "exe": exe,
                             "reason": _text(item.get("reason"), 30) or "suspicious"})
        out["processes"] = {"suspicious": susp, "checked": _int(procs.get("checked"), 0, 50000) or 0}

    backups = out.get("backups")
    if isinstance(backups, dict) and "error" not in backups:
        cfg = backups.get("configured")
        enc = backups.get("encrypted")
        out["backups"] = {
            "configured": cfg if isinstance(cfg, bool) else None,
            "tools": _texts(backups.get("tools"), 30, 10),
            "jobs": _texts(backups.get("jobs"), 120, 15),
            "latest_age_hours": _num(backups.get("latest_age_hours")),
            "encrypted": enc if isinstance(enc, bool) else None,
        }

    databases = out.get("databases")
    if isinstance(databases, dict) and "error" not in databases:
        out["databases"] = {
            "postgres_trust": _texts(databases.get("postgres_trust"), 160, 10),
            "tls_disabled": _texts(databases.get("tls_disabled"), 160, 10),
        }

    proxy = out.get("proxy")
    if isinstance(proxy, dict) and "error" not in proxy:
        out["proxy"] = {
            "detected": proxy.get("detected") is True,
            "insecure_upstreams": _texts(proxy.get("insecure_upstreams"), 100, 10),
            "missing_rate_limit": proxy.get("missing_rate_limit") is True,
        }
    return out


def display_facts(facts):
    """clean_facts, with every section present (possibly empty), for pages to read without checks."""
    cleaned = clean_facts(facts)
    return {**{key: {} for key in REPORT_SECTIONS}, **cleaned}


def check_ssh(facts):
    ssh = facts.get("ssh") or {}
    if not ssh.get("installed"):
        return []
    eff = ssh.get("effective") or {}
    out = []
    password_on = eff.get("passwordauthentication") == "yes"

    if password_on:
        why = ("Anyone on the internet can keep guessing passwords for your accounts, and bots do this all day. "
               "SSH keys can't be guessed like that.")
        files = [x["file"] for x in ssh.get("password_auth_set_in", []) if x.get("value") == "yes"]
        if files:
            why += f" It is switched on in: {', '.join(files)}."
        if any("cloud-init" in f for f in files):
            why += (" That cloud-init file is read BEFORE sshd_config, and in SSH settings the first value wins, "
                    "so editing sshd_config alone changes nothing. The fix below uses a file that is read even earlier.")
        warning = LOCKOUT_WARNING
        ssh_keys = facts.get("ssh_keys")
        if isinstance(ssh_keys, dict) and "error" not in ssh_keys and isinstance(ssh_keys.get("by_user"), dict):
            key_count = sum(len(v) for v in ssh_keys["by_user"].values() if isinstance(v, list))
            if key_count == 0:
                warning = ("No SSH keys were found in authorized_keys yet: add your public key BEFORE turning off "
                           "password logins, or you will lock yourself out. ") + warning
        out.append(finding("ssh-password-login", "critical", "SSH allows password logins", why, fix=[
            r"printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\n' | sudo tee /etc/ssh/sshd_config.d/00-servershield.conf",
            "sudo sshd -t                     # checks the config: no output means OK",
            RELOAD_SSH,
        ], warning=warning, evidence={"read_from": ssh.get("source")}))

    if eff.get("permitrootlogin") == "yes":
        out.append(finding(
            "ssh-root-login", "critical" if password_on else "warning",
            "Root can log in over SSH with a password" if password_on else "Root can log in over SSH",
            "Root is the one username every attacker already knows, and root can do anything. "
            "Log in as a normal user and use sudo instead.",
            fix=[r"printf 'PermitRootLogin no\n' | sudo tee /etc/ssh/sshd_config.d/01-servershield-root.conf",
                 "sudo sshd -t", RELOAD_SSH],
            warning="First create a normal user with sudo rights and copy your SSH key to it "
                    "(sudo adduser yourname && sudo usermod -aG sudo yourname). " + LOCKOUT_WARNING))

    if eff.get("permitemptypasswords") == "yes":
        out.append(finding("ssh-empty-passwords", "critical", "SSH accepts accounts that have no password",
                           "Any account without a password can be logged into by anyone.",
                           fix=[r"printf 'PermitEmptyPasswords no\n' | sudo tee /etc/ssh/sshd_config.d/02-servershield-empty.conf",
                                "sudo sshd -t", RELOAD_SSH]))
    weak_ssh = []
    max_tries = _int(eff.get("maxauthtries"), 1, 1000)
    if max_tries is not None and max_tries > 6:
        weak_ssh.append(f"MaxAuthTries {max_tries}")
    if eff.get("x11forwarding") == "yes":
        weak_ssh.append("X11Forwarding yes")
    if eff.get("allowagentforwarding") == "yes":
        weak_ssh.append("AllowAgentForwarding yes")
    if weak_ssh:
        out.append(finding(
            "ssh-weak-options", "info",
            "SSH allows permissive forwarding or high auth retries (" + ", ".join(weak_ssh) + ")",
            "Permissive SSH defaults widen the blast radius after key/agent compromise or slow down lockout defences.",
            fix=[r"printf 'MaxAuthTries 4\nX11Forwarding no\nAllowAgentForwarding no\n' | sudo tee /etc/ssh/sshd_config.d/03-servershield-hardening.conf",
                 "sudo sshd -t", RELOAD_SSH],
            evidence={"options": weak_ssh}))

    ssh_keys = facts.get("ssh_keys")
    if isinstance(ssh_keys, dict) and isinstance(ssh_keys.get("by_user"), dict):
        weak_key_users, large_key_users = [], []
        for uname, keys in ssh_keys["by_user"].items():
            if not isinstance(keys, list):
                continue
            if len(keys) >= 10:
                large_key_users.append(f"{uname} ({len(keys)})")
            bad = sorted({k.get("type") for k in keys if isinstance(k, dict) and k.get("type") in ("ssh-rsa", "ssh-dss")})
            if bad:
                weak_key_users.append(f"{uname} ({', '.join(bad)})")
        if weak_key_users:
            out.append(finding(
                "ssh-weak-keys", "warning",
                "Legacy SSH key types authorized: " + "; ".join(weak_key_users[:5]),
                "ssh-dss and SHA-1 ssh-rsa signatures are deprecated and easier to forge or reject on hardened clients.",
                fix=["ssh-keygen -t ed25519 -C 'your-email@example.com'   # rotate to modern Ed25519 keys"],
                evidence={"users": weak_key_users}))
        if large_key_users:
            out.append(finding(
                "excessive-ssh-keys", "info",
                "Accounts with 10+ authorized SSH keys: " + ", ".join(large_key_users[:5]),
                "Large authorized_keys files frequently leave departed teammates or old laptops with shell access.",
                fix=["sudo nano ~/.ssh/authorized_keys   # remove unrecognized or stale public keys"],
                evidence={"users": large_key_users}))
    return out


def outside_scan(facts):
    """The latest finished outside check, attached by evaluate(); never stored inside the facts."""
    scan = facts.get("outside")
    return scan if isinstance(scan, dict) and scan.get("ports") else None


def outside_state(facts, port):
    """'open', 'closed' or 'filtered' as seen from the internet, or None if we haven't checked."""
    for row in (outside_scan(facts) or {}).get("ports", []):
        if row.get("port") == port:
            return row.get("state")
    return None


CONFIRMED = " We reached it from outside your server, so this is confirmed."
SERVICE_NOTES = {   # services the outside check greeted, and what their answer means
    "memcached": (11211, " Memcached answered a harmless 'version' command from the internet, so anyone can read "
                         "and change what it stores."),
    "elasticsearch": (9200, " Elasticsearch showed us its details without asking for a password, so anyone can "
                            "read, change or delete your data."),
}


def service_notes(facts, ports):
    """Extra sentences for open database ports whose service answered the outside check without a password."""
    services = (outside_scan(facts) or {}).get("services") or {}
    return "".join(note for name, (port, note) in SERVICE_NOTES.items()
                   if port in ports and (services.get(name) or {}).get("auth") == "none")


def seen_from_outside(f):
    """Was this problem found (or confirmed) by the outside check?"""
    return f["id"] in OUTSIDE_IDS or f["id"].startswith("risky-port-") or CONFIRMED.strip() in f.get("why", "")


def check_ports(facts):
    listening = get(facts, "ports", "listening", default=[]) or []
    docker_ports = {p.get("host_port") for p in get(facts, "docker", "published", default=[]) or [] if reachable(p)}
    open_dbs, shielded_dbs, root_apps, docker_api = {}, {}, set(), set()
    confirmed, blocked_outside = set(), set()

    for p in listening:
        if not reachable(p) or not str(p.get("proto", "tcp")).startswith("tcp"):
            continue
        port, names = p.get("port"), p.get("processes") or []
        if port in DATABASE_PORTS and port not in docker_ports:      # Docker-published ones are handled in check_docker
            state = outside_state(facts, port)
            if state == "open":
                open_dbs[port] = DATABASE_PORTS[port]
                confirmed.add(port)
            elif state in ("closed", "filtered"):
                shielded_dbs[port] = DATABASE_PORTS[port]
                blocked_outside.add(port)
            elif firewall_blocks(facts, port):
                shielded_dbs[port] = DATABASE_PORTS[port]
            else:
                open_dbs[port] = DATABASE_PORTS[port]
        if port == 2375 or "dockerd" in names:
            docker_api.add(port)
        if p.get("user") == "root" and any(n.startswith(APP_PROCESS_PREFIXES) for n in names):
            root_apps.add(f"{', '.join(names)} on port {port}")

    # Ports that answer from the internet even if the agent didn't see them (no root, another machine behind NAT...)
    for port in (outside_scan(facts) or {}).get("open_ports", []):
        if port in DATABASE_PORTS and port not in docker_ports:
            open_dbs.setdefault(port, DATABASE_PORTS[port])
            shielded_dbs.pop(port, None)
            confirmed.add(port)
        if port in (2375, 2376):
            docker_api.add(port)

    out = []
    if open_dbs:
        listed = ", ".join(f"{name} (port {port})" for port, name in sorted(open_dbs.items()))
        if confirmed:
            title, why = (f"Database reachable from the internet: {listed}",
                          CONFIRMED.strip() + service_notes(facts, confirmed) + " Bots scan the whole internet for "
                          "open database ports, then steal, wipe or ransom the data.")
        else:
            title, why = (f"Database open to the network: {listed}",
                          "Databases should only listen on 127.0.0.1 (this server) or a private network. Bots scan the "
                          "whole internet for open database ports, then steal, wipe or ransom the data.")
        out.append(finding(
            "database-exposed", "critical", title, why,
            fix=[DATABASE_FIX.get(port, f"Make it listen on 127.0.0.1 only, or block it: sudo ufw deny {port}/tcp")
                 for port in sorted(open_dbs)],
            evidence={"ports": sorted(open_dbs), "confirmed_from_outside": sorted(confirmed)}))
    if shielded_dbs:
        listed = ", ".join(f"{name} (port {port})" for port, name in sorted(shielded_dbs.items()))
        if blocked_outside:
            why = ("We checked from the internet and couldn't reach it, so a firewall (on the server or at your cloud "
                   "provider) blocks it today. But it listens on all networks, so one firewall change would expose it. "
                   "Make it listen on 127.0.0.1 so it's safe even without the firewall.")
        else:
            why = ("Your UFW firewall seems to block it today, but one wrong firewall change would expose it. "
                   "Make it listen on 127.0.0.1 so it's safe even without the firewall.")
        out.append(finding(
            "database-listens-everywhere", "warning", f"Database listens on all networks: {listed}", why,
            fix=[DATABASE_FIX.get(port, "Make it listen on 127.0.0.1 only") for port in sorted(shielded_dbs)]))
    if docker_api:
        confirmed_api = any(outside_state(facts, p) == "open" for p in docker_api)
        answered = ((outside_scan(facts) or {}).get("services") or {}).get("docker") or {}
        if answered.get("auth") == "none":
            title = "Anyone on the internet can control Docker on this server"
            extra = (" We asked it for its version from the internet and it answered"
                     + (f" (Docker {answered['version']})" if answered.get("version") else "")
                     + " without asking who we are.")
        else:
            title = ("Docker's remote control port is reachable from the internet" if confirmed_api
                     else "Docker's remote control port is open to the network")
            extra = CONFIRMED if confirmed_api else ""
        out.append(finding(
            "docker-api-exposed", "critical", title,
            "Anyone who can reach the Docker API can start a container with your whole disk mounted, "
            "which means full root control of this server." + extra,
            fix=["Remove the tcp:// entry from /etc/docker/daemon.json (and any -H tcp:// in the docker service)",
                 "sudo systemctl restart docker",
                 "Need remote Docker? Use SSH instead:  docker -H ssh://user@your-server ps"],
            evidence={"ports": sorted(docker_api)}))
    if root_apps:
        out.append(finding(
            "app-runs-as-root", "warning", "Your app runs as root and is reachable from the network",
            "If someone finds a bug in your app, they get full control of the server instead of just your app.",
            fix=["sudo adduser --system --group appuser",
                 "In your app's systemd service file add the line:  User=appuser",
                 "sudo systemctl daemon-reload && sudo systemctl restart <your-app>",
                 "Need port 80/443? Keep the app on a high port (e.g. 8000) and put nginx or Caddy in front."],
            evidence={"processes": sorted(root_apps)}))
    return out


def docker_database(published):
    """Name of the database behind a Docker port, checking both sides (e.g. 6380->6379 is still Redis)."""
    target = str(published.get("target", "")).split("/")[0]
    for port in (published.get("host_port"), int(target) if target.isdigit() else None):
        if port in DATABASE_PORTS:
            return DATABASE_PORTS[port]
    return None


def check_docker(facts):
    docker = facts.get("docker") or {}
    if not docker.get("installed"):
        return []
    out = []
    ufw_on = get(facts, "firewall", "ufw", "status") == "active"
    published = [p for p in docker.get("published", []) if reachable(p)]
    seen, unique = set(), []
    for p in published:                                   # IPv4 and IPv6 show the same port twice
        if (p["container"], p["host_port"]) not in seen:
            seen.add((p["container"], p["host_port"]))
            unique.append(p)
    db_ports = [p for p in unique if docker_database(p)]
    other = [p for p in unique if not docker_database(p)]

    docker_fix = [
        "docker run: publish to this server only, e.g.  -p 127.0.0.1:6379:6379",
        'docker-compose.yml: use  ports: ["127.0.0.1:6379:6379"]  or remove ports: if only other containers use it',
        "Then recreate the container:  docker compose up -d",
    ]
    blocked = [p for p in db_ports if outside_state(facts, p["host_port"]) in ("closed", "filtered")]
    risky = [p for p in db_ports if p not in blocked]
    if risky:
        listed = ", ".join(f"{docker_database(p)} in container '{p['container']}' (port {p['host_port']})" for p in risky)
        why = "Docker publishes this database on every network interface, so the internet can reach it."
        if ufw_on:
            why += (" Your UFW firewall does NOT protect it: Docker routes published ports before UFW's rules "
                    "are checked, so 'ufw deny' has no effect here.")
        if any(outside_state(facts, p["host_port"]) == "open" for p in risky):
            why += CONFIRMED + service_notes(facts, {p["host_port"] for p in risky})
        out.append(finding("docker-database-exposed", "critical", f"Docker exposes a database: {listed}", why,
                           fix=docker_fix))
    if blocked:
        listed = ", ".join(f"{docker_database(p)} in container '{p['container']}' (port {p['host_port']})" for p in blocked)
        out.append(finding(
            "docker-database-listens", "warning", f"Docker publishes a database on all networks: {listed}",
            "We couldn't reach it from the internet, so something outside the server (probably your cloud provider's "
            "firewall) blocks it today. UFW would not: Docker skips UFW's rules. Publish it on 127.0.0.1.",
            fix=docker_fix))
    if other and ufw_on:
        listed = ", ".join(f"{p['host_port']} ({p['container']})" for p in other)
        reached = [p for p in other if outside_state(facts, p["host_port"]) == "open"]
        out.append(finding(
            "docker-bypasses-ufw", "warning", f"These Docker ports skip your firewall: {listed}",
            "UFW is on, but Docker-published ports are routed before UFW's rules are checked. That's fine if you "
            "meant them to be public; otherwise publish them on 127.0.0.1 or filter them in the DOCKER-USER chain."
            + (CONFIRMED if reached else ""),
            fix=["Publish only to this server, e.g.  -p 127.0.0.1:8080:80,  and put nginx/Caddy in front"]))
    remote_api = [h for h in docker.get("tcp_api", []) if not REMOTE_DOCKER_API_RE.match(h)]
    if remote_api:
        out.append(finding(
            "docker-api-exposed", "critical", "Docker's remote control API is switched on",
            "daemon.json makes Docker listen on " + ", ".join(remote_api) + ". Anyone who reaches it controls this server as root.",
            fix=["Remove the tcp:// entry from /etc/docker/daemon.json", "sudo systemctl restart docker"]))
    priv = sorted(set(docker.get("privileged_containers") or []))
    socks = sorted(set(docker.get("sock_mounts") or []))
    if priv or socks:
        parts = []
        if priv:
            parts.append("privileged: " + ", ".join(priv[:5]))
        if socks:
            parts.append("mounts docker.sock: " + ", ".join(socks[:5]))
        out.append(finding(
            "docker-privileged-container", "critical",
            "A Docker container has host-root powers",
            "Container(s) run with dangerous host access (" + "; ".join(parts) + "). "
            "If an app inside the container is hacked, it can escape to root on the host server.",
            fix=["Remove  --privileged  (or privileged: true) and  /var/run/docker.sock  mounts from docker-compose.yml",
                 "Recreate the container:  docker compose up -d"],
            evidence={"privileged": priv, "sock_mounts": socks}))
    unconfined = sorted(set(docker.get("unconfined_containers") or []))
    if unconfined:
        out.append(finding(
            "docker-unconfined-container", "warning",
            "Docker container(s) run without seccomp or AppArmor confinement",
            "These containers disabled kernel syscall or AppArmor confinement: " + ", ".join(unconfined[:5])
            + ". Container breakouts become much easier if an app inside is compromised.",
            fix=["Remove  seccomp:unconfined  and  apparmor:unconfined  from security_opt in docker-compose.yml",
                 "Recreate the containers:  docker compose up -d"],
            evidence={"containers": unconfined}))
    unlimited = sorted(set(docker.get("unlimited_containers") or []))
    if unlimited:
        out.append(finding(
            "docker-no-resource-limits", "info",
            f"{len(unlimited)} container(s) have no CPU or memory limits",
            "Containers without resource caps (" + ", ".join(unlimited[:5]) + ") can exhaust host RAM or CPU "
            "and take down the entire server if overloaded or abused.",
            fix=["Set memory and CPU limits in docker-compose.yml under deploy.resources.limits",
                 "Or pass  --memory=512m --cpus=1.0  to docker run"],
            evidence={"containers": unlimited}))
    public_published = [p for p in docker.get("published") or [] if p.get("reach") in ("all", "public", "unknown")]
    if public_published and get(facts, "firewall", "docker_user_enforced") is False:
        out.append(finding(
            "docker-user-bypass", "warning",
            "Docker's DOCKER-USER firewall chain has no blocking rules",
            "Public container ports are routed through DOCKER-USER, which currently allows all traffic without DROP or REJECT rules.",
            fix=["Add filtering rules in DOCKER-USER (after ufw-after-forward / ufw-docker), or bind containers to 127.0.0.1"],
            evidence={"ports": [p["host_port"] for p in public_published[:10]]}))
    env_secrets = [x for x in (docker.get("env_secret_containers") or []) if x.get("vars")]
    if env_secrets:
        summary = ", ".join(f"{x['container']} ({', '.join(x['vars'][:3])})" for x in env_secrets[:4])
        out.append(finding(
            "docker-env-secrets", "warning",
            f"Plain-text secret env vars in {len(env_secrets)} container(s)",
            f"Containers pass credential variables directly in Config.Env: {summary}.",
            fix=["Move secrets into Docker secrets or read-only mounted files with 0600 permissions"],
            evidence={"containers": [x["container"] for x in env_secrets]}))
    latest_tags = sorted(set(docker.get("latest_tag_containers") or []))
    if latest_tags:
        out.append(finding(
            "docker-latest-tag", "info",
            f"{len(latest_tags)} container(s) use floating :latest image tag",
            "Mutable image tags (" + ", ".join(latest_tags[:5]) + ") can pull unpinned builds unpredictably.",
            fix=["Pin images to an immutable version tag or @sha256: digest in docker-compose.yml"],
            evidence={"containers": latest_tags}))
    return out


def check_firewall(facts):
    fw = facts.get("firewall") or {}
    if "error" in fw:
        return []
    out = []
    has_fw = (
        get(fw, "ufw", "status") == "active"
        or fw.get("firewalld") == "running"
        or fw.get("iptables_input_policy") in ("DROP", "REJECT")
        or fw.get("nft_input_policy_drop")
    )
    if has_fw:
        if (fw.get("iptables_input_policy") in ("DROP", "REJECT")
                and fw.get("ip6tables_input_policy") == "ACCEPT"
                and get(fw, "ufw", "status") != "active"
                and fw.get("firewalld") != "running"
                and not fw.get("nft_input_policy_drop")):
            out.append(finding(
                "ipv6-firewall-open", "warning",
                "IPv4 firewall is active, but IPv6 INPUT policy is ACCEPT",
                "Your ip6tables INPUT chain accepts all traffic by default, leaving IPv6 ports open even though IPv4 is firewalled.",
                fix=["sudo ip6tables -P INPUT DROP      # after allowing SSHv6 / established traffic",
                     "Or migrate both IPv4 and IPv6 to UFW (IPV6=yes) or nftables inet tables"]))
        out_allow = (get(fw, "ufw", "status") == "active" and get(fw, "ufw", "default_outgoing") == "allow") or (
            fw.get("iptables_input_policy") in ("DROP", "REJECT") and fw.get("iptables_output_policy") == "ACCEPT"
        )
        if out_allow:
            out.append(finding(
                "egress-unrestricted", "info",
                "Outbound firewall traffic is unrestricted (default allow)",
                "Your firewall restricts inbound traffic, while allowing all outbound connections from any compromised app.",
                fix=["sudo ufw default deny outgoing   # then explicitly allow DNS (53), HTTP/HTTPS (80,443), and NTP (123)"]))
        vpns = fw.get("vpn_interfaces") or []
        if vpns:
            sensitive = (22, 2375, 3306, 5432, 6379, 9200, 27017)
            public_admin = sorted({
                p["port"] for p in get(facts, "ports", "listening", default=[]) or []
                if reachable(p) and p.get("port") in sensitive
            })
            if public_admin:
                sev = "warning" if any(p != 22 for p in public_admin) else "info"
                out.append(finding(
                    "admin-ports-not-vpn-bound", sev,
                    f"Admin/DB ports ({', '.join(str(p) for p in public_admin)}) listen publicly despite active VPN ({', '.join(vpns[:2])})",
                    "With a mesh VPN active, binding SSH or internal databases exclusively to the VPN IP hides them from internet scanners.",
                    fix=[f"sudo ufw allow in on {vpns[0]} to any port {public_admin[0]} && sudo ufw delete allow {public_admin[0]}/tcp"]))
        return out
    if fw.get("ufw") is None and fw.get("firewalld") is None and fw.get("iptables_input_policy") is None:
        return [finding("firewall-unknown", "info", "Couldn't check the firewall",
                        "No firewall tool answered (UFW, firewalld or iptables). Run the agent with sudo.",
                        category="agent", scored=False)]
    return [finding(
        "no-firewall", "warning", "No firewall is switched on",
        "Every program that listens on the network is reachable from the internet. "
        "A firewall makes 'only SSH and the website' the rule, so one mistake doesn't expose everything.",
        fix=["sudo ufw allow OpenSSH        # FIRST, so you don't lock yourself out",
             "sudo ufw allow 80,443/tcp     # only if this server hosts a website",
             "sudo ufw enable",
             "sudo ufw status verbose"],
        warning="If SSH runs on a port other than 22, allow that port instead of OpenSSH before enabling UFW. "
                "UFW does not filter Docker-published ports.")]


def check_accounts(facts):
    acc = facts.get("accounts") or {}
    out = []
    extra = [u for u in acc.get("uid0_users", []) if u != "root"]
    if extra:
        out.append(finding(
            "extra-root-accounts", "critical", f"Extra accounts with full root power: {', '.join(extra)}",
            "Only 'root' should have user ID 0. Another one is a classic backdoor left by attackers, or a risky mistake.",
            fix=["See them: awk -F: '$3 == 0' /etc/passwd",
                 "If nobody on your team created it, treat the server as hacked: back up your data and rebuild the server."]))
    empty = acc.get("empty_password_users") or []
    if empty:
        out.append(finding("empty-passwords", "critical", f"Accounts with no password: {', '.join(empty)}",
                           "An account with an empty password can be used without knowing any secret.",
                           fix=[f"sudo passwd -l {user}     # locks this account's password" for user in empty]))
    return out


def check_updates(facts):
    upd = facts.get("updates") or {}
    if upd.get("manager") != "apt":
        return []
    out = []
    if not (upd.get("unattended_installed") and upd.get("unattended_enabled")):
        out.append(finding(
            "no-auto-updates", "warning", "Security updates are not installed automatically",
            "Attackers start using a published bug within days. Automatic security updates close the hole "
            "even when you're busy or asleep.",
            fix=["sudo apt install unattended-upgrades",
                 "sudo dpkg-reconfigure -plow unattended-upgrades     # choose Yes"]))
    if upd.get("security"):
        out.append(finding(
            "security-updates-pending", "warning", f"{upd['security']} security update(s) waiting",
            "These fix publicly known security bugs that attackers can look up.",
            fix=["sudo apt update && sudo apt upgrade"]))
    if upd.get("reboot_required"):
        out.append(finding(
            "reboot-required", "warning", "Installed updates need a reboot to take effect",
            "Until you reboot, the old (vulnerable) version, often the kernel, is still running.",
            fix=["sudo reboot      # pick a quiet moment: the server is down for about a minute"],
            evidence={"packages": upd.get("reboot_packages")}))
    if (upd.get("lists_age_hours") or 0) > 72:
        out.append(finding(
            "apt-lists-stale", "info", "The list of available updates is over 3 days old",
            "ServerShield reads the server's cached update list, so the update count above may be too low.",
            fix=["sudo apt update"]))
    return out


def check_protection(facts):
    prot = facts.get("protection") or {}
    if prot.get("fail2ban") or prot.get("crowdsec"):
        return []
    password_on = get(facts, "ssh", "effective", "passwordauthentication") == "yes"
    attempts = get(facts, "ssh_activity", "failed_attempts", default=0) or 0
    return [finding(
        "no-bruteforce-protection", "warning" if password_on else "info",
        "Nothing blocks password-guessing bots",
        f"This server logged {attempts} failed SSH login attempt(s) recently. "
        "fail2ban watches the logs and bans an IP address after a few failures.",
        fix=["sudo apt install fail2ban      # the SSH protection is on by default on Debian/Ubuntu",
             "sudo systemctl enable --now fail2ban",
             "sudo fail2ban-client status sshd"],
        warning="On Debian 12, if fail2ban won't start, add  backend = systemd  under [sshd] in /etc/fail2ban/jail.local.")]


def check_os(facts):
    os_info = facts.get("os") or {}
    if os_info.get("version_id") in END_OF_LIFE.get(os_info.get("id"), set()):
        return [finding(
            "os-end-of-life", "warning", f"{os_info.get('pretty_name')} no longer gets free security updates",
            "New security holes in this version are not being fixed any more.",
            fix=["Move to a supported release (e.g. Ubuntu 24.04 LTS or Debian 12), ideally on a fresh server",
                 "Ubuntu LTS only: Ubuntu Pro (free for personal use) extends security updates: sudo pro attach <token>"])]
    return []


def check_health(facts):
    info = facts.get("system") or {}
    prefs = facts.get("_prefs") or {}
    disk_warn = prefs.get("disk_warn_percent", 85)
    out = []
    disk = info.get("disk_used_percent")
    if disk is not None and disk >= disk_warn:
        out.append(finding(
            "disk-almost-full", "critical" if disk >= max(95, disk_warn) else "warning", f"The disk is {disk}% full",
            "When the disk fills up, databases and apps crash and logs stop being written.",
            fix=["sudo du -xh / --max-depth=2 2>/dev/null | sort -h | tail -20     # find what's big",
                 "sudo journalctl --vacuum-size=200M                            # shrink old system logs",
                 "sudo apt autoremove && sudo apt clean"], category="health"))
    failed = info.get("failed_units") or []
    if failed:
        out.append(finding(
            "failed-services", "info", f"{len(failed)} service(s) have crashed: {', '.join(failed[:5])}",
            "A crashed service may be your website or database being down.",
            fix=[f"sudo systemctl status {failed[0]}", f"sudo journalctl -u {failed[0]} -n 50"], category="health"))
    if info.get("time_synced") is False:
        out.append(finding(
            "time-not-synced", "info", "The server clock is not synced",
            "A wrong clock breaks HTTPS certificates and 2FA codes, and makes logs hard to read.",
            fix=["sudo timedatectl set-ntp true"], category="health"))
    mem = info.get("memory_used_percent")
    if mem is not None and mem >= 90:
        out.append(finding(
            "memory-pressure", "warning", f"Memory is {mem}% full",
            "When RAM fills up, Linux kills databases or web workers (OOM killer) and services become unstable.",
            fix=["ps aux --sort=-%mem | head -15      # see what uses most memory",
                 "Consider adding swap or limiting worker concurrency"], category="health"))
    load = info.get("load_1m")
    cpus = info.get("cpu_count") or 1
    if load is not None and load >= max(4.0, cpus * 2.5):
        out.append(finding(
            "high-cpu-load", "info", f"High CPU load ({load} across {cpus} CPU(s))",
            "Sustained CPU saturation slows responses and can hide runaway jobs or crypto miners.",
            fix=["top -bn1 | head -20      # check top CPU processes"], category="health"))
    inodes = info.get("inode_used_percent")
    if inodes is not None and inodes >= 85:
        out.append(finding(
            "disk-inodes-full", "critical" if inodes >= 95 else "warning",
            f"Filesystem inode table is {inodes}% full",
            "Even with free bytes left, running out of inodes stops apps and logs from creating files.",
            fix=["df -i", "sudo find / -xdev -printf '%h\\n' | sort | uniq -c | sort -rn | head -10"], category="health"))
    ro_mounts = info.get("readonly_mounts") or []
    if ro_mounts:
        out.append(finding(
            "readonly-mount-detected", "critical",
            "Filesystem mounted read-only: " + ", ".join(ro_mounts[:4]),
            "Core Linux filesystem remounted read-only; check dmesg and disk health immediately.",
            fix=["sudo dmesg -T | tail -30", "sudo mount | grep ' ro,'"], category="health"))
    degraded_raid = info.get("degraded_raid") or []
    if degraded_raid:
        out.append(finding(
            "raid-degraded", "critical",
            f"Software RAID array is degraded ({len(degraded_raid)} line(s))",
            "/proc/mdstat indicates a failed or missing drive member: " + degraded_raid[0],
            fix=["cat /proc/mdstat", "sudo mdadm --detail --scan"], category="health"))
    failed_timers = info.get("failed_timers") or []
    if failed_timers:
        out.append(finding(
            "cert-renewal-unhealthy", "warning",
            "Failed systemd timer(s): " + ", ".join(failed_timers[:4]),
            "A scheduled timer such as SSL renewal failed, risking silent expiry or missed maintenance.",
            fix=[f"sudo systemctl status {failed_timers[0]}", "sudo systemctl list-timers --all"], category="health"))
    swap_mb = info.get("swap_total_mb")
    mem_mb = info.get("mem_total_mb")
    if swap_mb == 0 and mem_mb is not None and mem_mb <= 4096:
        out.append(finding(
            "no-swap-configured", "info",
            f"No swap space configured ({mem_mb} MB RAM host)",
            "Without swap on a <=4 GB VPS, transient memory bursts cause immediate OOM kills.",
            fix=["sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile"],
            category="health"))
    if info.get("livepatch_enabled") is False:
        out.append(finding(
            "livepatch-inactive", "info",
            "Canonical Livepatch is installed but inactive",
            "Enabling Livepatch applies urgent kernel vulnerability fixes without requiring an immediate reboot.",
            fix=["sudo pro status", "sudo canonical-livepatch enable <token>"], category="health"))
    return out


def check_compliance(facts):
    comp = facts.get("compliance") or {}
    if not comp or "error" in comp:
        return []
    out = []
    if comp.get("aslr") == 0:
        out.append(finding(
            "kernel-aslr-disabled", "warning", "Kernel memory randomization (ASLR) is off",
            "randomize_va_space is 0. ASLR makes memory-corruption bugs far harder to exploit.",
            fix=["sudo sysctl -w kernel.randomize_va_space=2",
                 "echo 'kernel.randomize_va_space = 2' | sudo tee /etc/sysctl.d/99-aslr.conf"]))
    nopass = comp.get("sudo_nopasswd_files") or []
    if nopass:
        out.append(finding(
            "sudo-nopasswd", "warning", "Passwordless sudo (NOPASSWD) is enabled",
            f"Found NOPASSWD rules in: {', '.join(nopass[:5])}. Any process or stolen session on that account "
            "can become root without a password.",
            fix=[f"sudo visudo -f {nopass[0]}      # remove NOPASSWD: where it isn't strictly required"]))
    bad_perms = []
    for path, mode_str in (comp.get("file_modes") or {}).items():
        try:
            mode = int(mode_str, 8)
        except ValueError:
            continue
        if path == "/etc/shadow" and (mode & 0o007) != 0:
            bad_perms.append(f"{path} ({mode_str})")
        elif path in ("/etc/ssh/sshd_config", "/etc/sudoers") and (mode & 0o002) != 0:
            bad_perms.append(f"{path} ({mode_str})")
    if bad_perms:
        out.append(finding(
            "sensitive-file-permissions", "critical",
            "Sensitive system files have unsafe permissions: " + ", ".join(bad_perms),
            "Local users or compromised apps can read password hashes or alter SSH/sudo rules.",
            fix=["sudo chmod 640 /etc/shadow && sudo chown root:shadow /etc/shadow",
                 "sudo chmod 600 /etc/ssh/sshd_config && sudo chmod 440 /etc/sudoers"]))
    sysctls = []
    if comp.get("tcp_syncookies") == 0:
        sysctls.append("net.ipv4.tcp_syncookies=0")
    if comp.get("kptr_restrict") == 0:
        sysctls.append("kernel.kptr_restrict=0")
    if comp.get("rp_filter") == 0:
        sysctls.append("net.ipv4.conf.all.rp_filter=0")
    if comp.get("suid_dumpable") not in (None, 0):
        sysctls.append(f"fs.suid_dumpable={comp.get('suid_dumpable')}")
    if sysctls:
        out.append(finding(
            "kernel-sysctl-weak", "info",
            "Kernel hardening sysctl settings are relaxed (" + ", ".join(sysctls) + ")",
            "Relaxed kernel parameters expose kernel symbol addresses, allow core dumps from setuid binaries, or weaken SYN flood / spoofing defences.",
            fix=["printf 'kernel.kptr_restrict = 2\\nfs.suid_dumpable = 0\\nnet.ipv4.tcp_syncookies = 1\\nnet.ipv4.conf.all.rp_filter = 1\\n' | sudo tee /etc/sysctl.d/99-servershield.conf",
                 "sudo sysctl --system"],
            evidence={"sysctls": sysctls}))
    ww_web = comp.get("world_writable_web") or []
    if ww_web:
        out.append(finding(
            "web-world-writable", "warning",
            f"{len(ww_web)} world-writable path(s) in web directories",
            "Paths writable by any local user (" + ", ".join(ww_web[:5]) + ") let a low-privilege exploit tamper with public code.",
            fix=["sudo chmod o-w " + " ".join(ww_web[:5])],
            evidence={"paths": ww_web}))
    if comp.get("auditd_active") is False:
        out.append(finding(
            "no-audit-logging", "info",
            "Linux kernel audit daemon (auditd) is not running",
            "Without auditd, sudo commands, account edits, and sensitive file modifications are not tracked at kernel level.",
            fix=["sudo apt install -y auditd && sudo systemctl enable --now auditd"]))
    sudo_fails = comp.get("sudo_failures_24h") or 0
    if sudo_fails >= 15:
        out.append(finding(
            "sudo-anomaly-spike", "warning",
            f"{sudo_fails} failed sudo elevation attempts in the last 24 hours",
            "Repeated local sudo failures may indicate a compromised app user attempting privilege escalation.",
            fix=["sudo journalctl -t sudo --since '24 hours ago'   # inspect failing user accounts and commands"],
            evidence={"failures_24h": sudo_fails}))
    suid_bins = comp.get("local_suid_bins") or []
    if suid_bins:
        out.append(finding(
            "unexpected-suid-binaries", "critical",
            f"Unexpected SUID/SGID binaries in /usr/local: {', '.join(suid_bins[:4])}",
            "Custom setuid/setgid executables under local bin paths are a classic local privilege escalation risk.",
            fix=[f"ls -l {suid_bins[0]} && sudo chmod u-s,g-s {suid_bins[0]}"],
            evidence={"binaries": suid_bins}))
    return out


def check_backups_and_databases(facts):
    """Audit automated backup recency/encryption and database authentication/TLS posture."""
    out = []
    bk = facts.get("backups") or {}
    if bk and "error" not in bk:
        if bk.get("configured") is False:
            out.append(finding(
                "no-backups-detected", "warning",
                "No automated backup tools or schedules detected",
                "No restic, borg, duplicity, backup cron jobs, or recent archives were found on this host.",
                fix=["Set up automated encrypted off-site backups with restic or borgbackup on a daily timer"]))
        elif bk.get("latest_age_hours") is not None and bk["latest_age_hours"] > 168:
            days = round(bk["latest_age_hours"] / 24, 1)
            out.append(finding(
                "stale-backups", "warning",
                f"Latest backup archive is {days} days old",
                "Backup snapshots in /var/backups or /backups have not updated in over 7 days.",
                fix=["Check systemd timers and backup cron logs for failed or stalled backup runs"]))
    dbs = facts.get("databases") or {}
    if dbs and "error" not in dbs:
        trust = dbs.get("postgres_trust") or []
        if trust:
            out.append(finding(
                "postgres-trust-auth", "critical",
                "PostgreSQL pg_hba.conf allows unauthenticated trust logins",
                "Found passwordless trust rule(s): " + ", ".join(trust[:3]) + ".",
                fix=["Edit pg_hba.conf and replace  trust  with  scram-sha-256  then reload PostgreSQL"],
                evidence={"rules": trust}))
        no_tls = dbs.get("tls_disabled") or []
        if no_tls:
            out.append(finding(
                "database-no-tls", "warning",
                "Database TLS encryption is explicitly disabled",
                "TLS/SSL is disabled in: " + ", ".join(no_tls[:3]) + ".",
                fix=["Enable  ssl = on  with a valid certificate in PostgreSQL/MySQL and reload the service"],
                evidence={"configs": no_tls}))
    proxy = facts.get("proxy") or {}
    if proxy and "error" not in proxy and proxy.get("detected"):
        bad_ups = proxy.get("insecure_upstreams") or []
        if bad_ups:
            out.append(finding(
                "proxy-insecure-upstream", "warning",
                f"Reverse proxy uses {len(bad_ups)} plaintext remote upstream(s)",
                "Detected unencrypted http:// upstream forwarding outside localhost: " + ", ".join(bad_ups[:3]),
                fix=["Switch non-local proxy_pass / reverse_proxy upstreams to https:// with certificate verification"],
                evidence={"upstreams": bad_ups}))
        if proxy.get("missing_rate_limit"):
            out.append(finding(
                "proxy-no-rate-limit", "info",
                "Reverse proxy has no request rate limiting configured",
                "No limit_req_zone or rate_limit directive was found alongside reverse proxy routes.",
                fix=["nginx: add limit_req_zone $binary_remote_addr zone=api:10m rate=10r/s; in http { }"]))
    return out


def check_platform(facts):
    """Check systemd unit sandboxing exposure and cloud VM metadata hardening."""
    out = []
    exposed_units = get(facts, "systemd", "exposed", default=[]) or []
    if exposed_units:
        top = ", ".join(f"{u['unit']} ({u['exposure']})" for u in exposed_units[:4])
        worst = max((u.get("exposure", 0) for u in exposed_units), default=0)
        sev = "warning" if worst >= 9.0 else "info"
        out.append(finding(
            "systemd-service-exposed", sev,
            f"{len(exposed_units)} systemd service(s) lack sandboxing",
            f"systemd-analyze security rated these services as highly exposed: {top}. "
            "Without unit sandboxing, a flaw in a service lets it read or modify arbitrary host files.",
            fix=[f"systemd-analyze security {exposed_units[0]['unit']}      # inspect missing hardening directives",
                 "Add ProtectSystem=strict, PrivateTmp=yes, and NoNewPrivileges=yes via: sudo systemctl edit <service>"],
            evidence={"units": exposed_units[:10]}))
    if get(facts, "cloud", "imdsv1_enabled") is True:
        vendor = get(facts, "cloud", "vendor") or "cloud"
        out.append(finding(
            "cloud-imdsv1-enabled", "critical",
            f"Unauthenticated cloud metadata service (IMDSv1) is reachable ({vendor})",
            "http://169.254.169.254/latest/meta-data/ answered without a session token. Any SSRF flaw in an app "
            "can steal IAM credentials and cloud metadata.",
            fix=["AWS: aws ec2 modify-instance-metadata-options --instance-id <id> --http-tokens required --http-endpoint enabled",
                 "Require IMDSv2 session tokens across your VM metadata settings"]))
    susp_procs = get(facts, "processes", "suspicious", default=[]) or []
    if susp_procs:
        labels = ", ".join(f"{p['comm']}[{p['pid']}] -> {p['exe']}" for p in susp_procs[:3])
        out.append(finding(
            "suspicious-process-running", "critical",
            f"Suspicious process running from temp folder or deleted binary ({len(susp_procs)} detected)",
            f"Active processes executing out of writable temp directories or unlinked executables: {labels}. "
            "This is a strong runtime indicator of cryptominers, reverse shells, or fileless malware.",
            fix=[f"sudo kill -STOP {susp_procs[0]['pid']} && ls -l /proc/{susp_procs[0]['pid']}/fd      # freeze and inspect before killing",
                 "Audit cron jobs, systemd units, and SSH keys immediately if this binary is unexpected"],
            evidence={"processes": susp_procs[:10]}))
    return out


# ---------------------------------------------------------------- what the internet sees (outside check)

RISKY_PORTS = {
    23: ("critical", "Telnet", "Telnet sends passwords as plain text and is a favourite target of botnets."),
    445: ("critical", "Windows file sharing (SMB)", "SMB open to the internet is how worms like WannaCry spread."),
    21: ("warning", "FTP", "FTP sends passwords as plain text. Use SFTP instead: it comes with SSH."),
    3389: ("warning", "Remote Desktop", "Remote Desktop is attacked with password guessing all day long."),
    8888: ("warning", "Jupyter", "A Jupyter notebook lets whoever reaches it run code on your server."),
    5601: ("warning", "Kibana", "Kibana shows your logs and data to whoever reaches it."),
    5672: ("warning", "RabbitMQ", "A message queue should only be reachable by your own apps."),
}
DEV_PORTS = {3000, 5000, 8000}
EXPECTED_PORTS = {22, 80, 443}
HIDE_DOTFILES = [
    r"nginx: inside your server { } block add:  location ~ /\.(?!well-known) { deny all; }",
    "then: sudo nginx -t && sudo systemctl reload nginx",
    "Caddy: in your site block add  @hidden path /.*  and  respond @hidden 404,  then: sudo systemctl reload caddy",
]


OUTSIDE_IDS = {"redis-no-password", "env-file-exposed", "git-folder-exposed", "compose-file-exposed",
               "no-https", "http-not-redirected", "tls-certificate-invalid", "tls-certificate-expiring",
               "tls-deprecated-protocol", "tls-weak-cipher", "no-hsts", "server-version-shown",
               "missing-security-headers", "weak-security-headers", "cors-misconfigured",
               "dev-server-exposed", "other-open-ports", "debugger-console-exposed", "django-debug-on",
               "directory-listing", "sql-dump-exposed", "sftp-settings-exposed", "phpinfo-exposed",
               "ds-store-exposed", "server-status-exposed", "db-admin-exposed", "metrics-exposed",
               "actuator-exposed", "wp-config-exposed", "swagger-exposed", "graphql-exposed"}


def check_outside(facts):
    scan = outside_scan(facts)
    if not scan:
        return []
    out = []
    open_ports = set(scan.get("open_ports", []))
    web = scan.get("web") or {}
    sites = web.get("sites") or []

    if (scan.get("redis") or {}).get("auth") == "none":
        out.append(finding(
            "redis-no-password", "critical", "Redis answers anyone on the internet, with no password",
            "We sent Redis a harmless PING from the internet and it replied. Anyone can read or delete your data, "
            "and an open Redis is a well-known way to take over the whole server.",
            fix=["In /etc/redis/redis.conf set:  requirepass <a long random password>",
                 "and:  bind 127.0.0.1 -::1",
                 "sudo systemctl restart redis-server"]))

    env_sites = [s for s in sites if (s.get("env") or {}).get("exposed")]
    if env_sites:
        env = env_sites[0]["env"]
        out.append(finding(
            "env-file-exposed", "critical", "Anyone can download your .env file",
            f"We downloaded /.env from your website and it holds {env.get('count', 'several')} settings, usually "
            "database passwords and API keys. Bots look for this file on every website. Treat every secret in it "
            "as stolen: block the file AND change each password and key.",
            fix=HIDE_DOTFILES + ["Move .env out of the folder your website serves, then change every secret in it"],
            evidence={"ports": [s["port"] for s in env_sites], "names": env.get("names", [])}))

    git_sites = [s for s in sites if (s.get("git") or {}).get("exposed")]
    if git_sites:
        out.append(finding(
            "git-folder-exposed", "critical", "Your .git folder can be downloaded",
            "We could read /.git/HEAD from your website. With the .git folder, anyone can rebuild your source code "
            "and its full history, including any password that was ever committed.",
            fix=HIDE_DOTFILES + ["Deploy without the .git folder (for example with  git archive),  "
                                 "and change any secret that was ever committed"],
            evidence={"ports": [s["port"] for s in git_sites]}))

    leaks = {}                                               # kind -> [(port, what we found)]
    for site in sites:
        for kind, hit in (site.get("leaks") or {}).items():
            leaks.setdefault(kind, []).append((site["port"], hit))

    def leak(kind):
        return [hit["path"] for _, hit in leaks[kind]][0], sorted({port for port, _ in leaks[kind]})

    if "sql_dump" in leaks:
        path, ports = leak("sql_dump")
        out.append(finding(
            "sql-dump-exposed", "critical", "Anyone can download a database backup from your website",
            f"We downloaded the start of {path}, and it's a database backup. Backups usually hold every user's "
            "email address and password hash. Bots ask every website for files with names like this.",
            fix=[f"sudo rm /var/www/html{path}      # nginx's and Apache's default folder: use your site's folder",
                 "Keep backups outside the website, for example in /var/backups, readable only by root",
                 "If it held user accounts, treat them as leaked and ask users to change their passwords"],
            evidence={"path": path, "ports": ports}))
    if "sftp_settings" in leaks:
        path, ports = leak("sftp_settings")
        has_password = any(hit.get("password") for _, hit in leaks["sftp_settings"])
        out.append(finding(
            "sftp-settings-exposed", "critical" if has_password else "warning",
            "Anyone can download your VS Code SFTP settings" + (", with your password" if has_password else ""),
            "We downloaded /.vscode/sftp.json, which the VS Code SFTP extension uses to upload your site. It holds "
            "your server's address and login name" + (" and your password, so treat that password as stolen."
                                                      if has_password else "."),
            fix=["Delete the .vscode folder from your website's folder on the server",
                 'In sftp.json keep  "ignore": [".vscode", ".git", ".DS_Store"]  so it isn\'t uploaded again',
                 "Change that password, and log in with an SSH key instead" if has_password
                 else "Log in with an SSH key rather than a password"] + HIDE_DOTFILES[:2],
            evidence={"path": path, "ports": ports, "password": has_password}))
    if "phpinfo" in leaks:
        path, ports = leak("phpinfo")
        out.append(finding(
            "phpinfo-exposed", "warning", "Your website shows its PHP settings to everyone",
            f"{path} runs phpinfo(). It shows your PHP version, file paths, settings and environment variables, "
            "which sometimes include passwords, and it tells attackers exactly which bugs to try.",
            fix=[f"sudo rm /var/www/html{path}      # or wherever your site's files are"],
            evidence={"path": path, "ports": ports}))
    if "server_status" in leaks:
        _, ports = leak("server_status")
        out.append(finding(
            "server-status-exposed", "warning", "Apache's live status page is public",
            "/server-status shows the address of every visitor and the page they are opening, as it happens.",
            fix=["In /etc/apache2/mods-enabled/status.conf keep  Require local  inside <Location /server-status>",
                 "Not using it?  sudo a2dismod status",
                 "sudo systemctl reload apache2"],
            evidence={"ports": ports}))
    if "db_admin" in leaks:
        path, ports = leak("db_admin")
        name = leaks["db_admin"][0][1].get("name", "A database admin page")
        out.append(finding(
            "db-admin-exposed", "warning", f"Your database admin page is open to the internet: {name}",
            f"We found {name} at {path}. Bots try passwords on these pages all day, and old versions have serious "
            "security holes. Only you need it, so only you should be able to reach it.",
            fix=["nginx: in its location block allow only your own address:  allow <your IP>; deny all;",
                 "Apache: in its <Directory> block:  Require ip <your IP>",
                 f"Or allow only 127.0.0.1 and use an SSH tunnel:  ssh -L 8080:localhost:80 you@server,  "
                 f"then open http://localhost:8080{path}"],
            evidence={"path": path, "ports": ports, "name": name}))
    if "ds_store" in leaks:
        _, ports = leak("ds_store")
        out.append(finding(
            "ds-store-exposed", "info", "A Mac .DS_Store file lists your website's file names",
            "Finder on a Mac writes .DS_Store files, and one was uploaded with your site. It lists the names of the "
            "files in that folder, including ones you thought nobody could find.",
            fix=["sudo find /var/www -name .DS_Store -delete"] + HIDE_DOTFILES[:2],
            evidence={"ports": ports}))
    if "metrics" in leaks:
        path, ports = leak("metrics")
        out.append(finding(
            "metrics-exposed", "warning", "Your metrics endpoint is open to the internet",
            f"We read {path} from your website and got Prometheus metrics. Metrics can expose internal routes, "
            "versions, hostnames and traffic spikes.",
            fix=[f"nginx: block {path} from the internet:  location = {path} {{ allow 127.0.0.1; deny all; }}",
                 "then: sudo nginx -t && sudo systemctl reload nginx"],
            evidence={"path": path, "ports": ports}))
    if "actuator" in leaks:
        path, ports = leak("actuator")
        out.append(finding(
            "actuator-exposed", "critical", "Spring Boot Actuator endpoints are open to the internet",
            f"We reached {path} from the internet. Exposed Actuator endpoints can reveal environment variables, "
            "database settings, heap dumps and internal routes.",
            fix=["In application.properties keep only health public:  management.endpoints.web.exposure.include=health",
                 "Or block /actuator at your reverse proxy (nginx / Caddy) to localhost only"],
            evidence={"path": path, "ports": ports}))
    if "wp_config" in leaks:
        path, ports = leak("wp_config")
        out.append(finding(
            "wp-config-exposed", "critical", "A WordPress config backup can be downloaded",
            f"We downloaded {path}, which holds your database password and secret salts.",
            fix=[f"sudo rm /var/www/html{path}",
                 "Change your database password and WordPress salts in wp-config.php"],
            evidence={"path": path, "ports": ports}))
    if "swagger" in leaks:
        path, ports = leak("swagger")
        out.append(finding(
            "swagger-exposed", "info", "Your API documentation (Swagger / OpenAPI) is public",
            f"We reached {path}, which lists every API endpoint and parameter your server accepts.",
            fix=["Disable Swagger/OpenAPI in production or restrict it behind authentication"],
            evidence={"path": path, "ports": ports}))
    if "graphql" in leaks:
        path, ports = leak("graphql")
        out.append(finding(
            "graphql-exposed", "info", "GraphQL Playground / GraphiQL is public",
            f"We reached {path}, which lets strangers inspect your GraphQL schema and run queries.",
            fix=["Disable GraphiQL / Playground in production settings"],
            evidence={"path": path, "ports": ports}))
    if "compose_file" in leaks:
        path, ports = leak("compose_file")
        out.append(finding(
            "compose-file-exposed", "critical", "Your Docker Compose file can be downloaded",
            f"We downloaded {path} from your website. Compose files reveal internal services, container images, ports, and often database passwords.",
            fix=[f"sudo rm /var/www/html{path}      # remove compose definitions from your public web root",
                 "Move deployment manifests outside the served directory and rotate any credentials inside"],
            evidence={"path": path, "ports": ports}))
    cors_sites = [s for s in sites if s.get("cors_misconfigured")]
    if cors_sites:
        out.append(finding(
            "cors-misconfigured", "warning", "Permissive CORS policy reflects untrusted origins with credentials",
            "Your web server replied with Access-Control-Allow-Origin echoing an untrusted Origin alongside Access-Control-Allow-Credentials: true. Any malicious site can read authenticated responses.",
            fix=["Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted domains instead of reflecting arbitrary Origin headers"],
            evidence={"ports": [s["port"] for s in cors_sites]}))

    console_sites = [s for s in sites if s.get("debugger")]
    if console_sites:
        pin_off = any(s["debugger"].get("pin_off") for s in console_sites)
        out.append(finding(
            "debugger-console-exposed", "critical", "Anyone can open your app's debugger console",
            "Your Flask app runs in debug mode, and its /console page answers strangers on the internet. "
            "That console runs any Python code on your server. "
            + ("Its PIN is switched off, so anyone can do that right now. " if pin_off else
               "Only a PIN stands in the way, and attackers have known ways to work it out. ")
            + CONFIRMED.strip(),
            fix=[f"sudo ss -tlnp 'sport = :{console_sites[0]['port']}'      # note the number after pid=",
                 "sudo kill <pid>      # stops the debug server now",
                 "pip install gunicorn && gunicorn -b 127.0.0.1:8000 app:app      # runs it without debug mode",
                 "Then put nginx or Caddy in front, and never use  debug=True  or  flask run --debug  on a server",
                 "If it was open for days, look for users, SSH keys and cron jobs (crontab -l) you don't recognise"],
            evidence={"ports": [s["port"] for s in console_sites], "pin_off": pin_off}))

    django_sites = [s for s in sites if s.get("django_debug")]
    if django_sites:
        out.append(finding(
            "django-debug-on", "critical", "Your Django site runs with DEBUG = True",
            "We asked your site for a page that doesn't exist, and Django answered with its debug page. In debug "
            "mode Django shows strangers every URL your app has and, when something breaks, your code, your "
            "settings and the request data. Django's own deployment checklist says never to do this.",
            fix=["In settings.py set:  DEBUG = False",
                 'and list your real address:  ALLOWED_HOSTS = ["yourdomain.com"]',
                 "then restart the app, for example: sudo systemctl restart gunicorn"],
            evidence={"ports": [s["port"] for s in django_sites]}))

    listing_sites = [s for s in sites if s.get("listing")]
    if listing_sites:
        out.append(finding(
            "directory-listing", "warning", "Your website shows a list of all its files",
            "Opening your website shows the files in its folder instead of a page. Anyone can browse them and "
            "download backups, configuration files and code you never meant to publish.",
            fix=["nginx: remove  autoindex on;  then: sudo systemctl reload nginx",
                 "Apache: set  Options -Indexes  for the site, then: sudo systemctl reload apache2",
                 "Caddy: remove  browse  from  file_server,  then: sudo systemctl reload caddy",
                 "python -m http.server is only for quick tests: serve the site with nginx or Caddy instead"],
            evidence={"ports": [s["port"] for s in listing_sites]}))

    https = web.get("https") or {}
    plain_site = any(not s["tls"] and s["port"] == 80 for s in sites)
    if plain_site and 443 not in open_ports:
        out.append(finding(
            "no-https", "warning", "Your website has no HTTPS",
            "Without HTTPS, passwords, cookies and form data travel as plain text that anyone on the same "
            "network can read. Free certificates take a few minutes to set up.",
            fix=["Easiest: put Caddy in front of your app. It gets and renews a free certificate automatically.",
                 "With nginx: sudo apt install certbot python3-certbot-nginx && sudo certbot --nginx -d yourdomain.com"]))
    elif plain_site and web.get("redirects_to_https") is False:
        out.append(finding(
            "http-not-redirected", "info", "Your website also works without HTTPS",
            "Visitors who type your address without https:// stay on the unencrypted version.",
            fix=["certbot --nginx offers to add the redirect for you. Caddy redirects automatically."]))
    if https.get("valid") is False:
        expired = "expired" in (https.get("error") or "")
        out.append(finding(
            "tls-certificate-invalid", "critical" if expired else "warning",
            "Your HTTPS certificate has expired" if expired else "Browsers don't trust your HTTPS certificate",
            f"Checking your certificate failed: {https.get('error')}. Visitors see a security warning, and many leave.",
            fix=["sudo certbot renew      # if you use Let's Encrypt with certbot",
                 "Check that the certificate covers this exact domain name"]))
    elif https.get("valid") and https.get("days_left") is not None and https["days_left"] <= 30:
        out.append(finding(
            "tls-certificate-expiring", "warning" if https["days_left"] <= 14 else "info",
            f"Your HTTPS certificate expires in {https['days_left']} days",
            f"It runs out on {https.get('expires')}. Automatic renewal may not be working.",
            fix=["sudo certbot renew --dry-run      # tests automatic renewal"]))
    if https.get("deprecated_tls"):
        vers = ", ".join(https["deprecated_tls"])
        out.append(finding(
            "tls-deprecated-protocol", "warning", f"HTTPS still accepts outdated {vers}",
            f"Your server accepted a connection over {vers}, which browsers and security standards deprecated years ago.",
            fix=["nginx: set  ssl_protocols TLSv1.2 TLSv1.3;  then: sudo nginx -t && sudo systemctl reload nginx",
                 "Caddy enables TLS 1.2 and 1.3 only by default"]))
    if https.get("weak_cipher"):
        out.append(finding(
            "tls-weak-cipher", "warning", f"HTTPS negotiated a weak cipher suite ({https['weak_cipher']})",
            "The negotiated cipher uses short key length or legacy algorithms vulnerable to traffic decryption.",
            fix=["Restrict TLS ciphers to AEAD suites (AES-GCM / CHACHA20-POLY1305) in nginx or Apache"],
            evidence={"cipher": https["weak_cipher"]}))
    if web.get("hsts") is False:
        out.append(finding(
            "no-hsts", "info", "Browsers aren't told to always use HTTPS",
            "The Strict-Transport-Security header makes browsers refuse the unencrypted version of your site.",
            fix=['nginx: add_header Strict-Transport-Security "max-age=31536000" always;']))
    if web.get("server_header"):
        out.append(finding(
            "server-version-shown", "info", f"Your web server shows its version: {web['server_header']}",
            "Version numbers tell attackers exactly which known bugs to try.",
            fix=["nginx: add  server_tokens off;  inside http { }, then: sudo systemctl reload nginx",
                 "Apache: set  ServerTokens Prod  and  ServerSignature Off"]))
    missing = web.get("missing_headers") or []
    if len(missing) >= 2:
        out.append(finding(
            "missing-security-headers", "info", f"Your website is missing {len(missing)} security headers",
            "Missing: " + ", ".join(missing) + ". These headers tell browsers to block common attacks such as "
            "clickjacking and injected scripts.",
            fix=['nginx example:  add_header X-Content-Type-Options "nosniff" always;']))
    obs = web.get("observatory") or []
    if obs:
        out.append(finding(
            "weak-security-headers", "info",
            "Security headers or cookies have Observatory weaknesses",
            "; ".join(obs[:3]) + ".",
            fix=["Tighten Content-Security-Policy (avoid 'unsafe-inline', 'unsafe-eval', and '*')",
                 'Use  Strict-Transport-Security "max-age=31536000; includeSubDomains"  and mark cookies Secure; HttpOnly'],
            evidence={"issues": obs}))

    for port in sorted(open_ports & set(RISKY_PORTS)):
        severity, name, why = RISKY_PORTS[port]
        out.append(finding(
            f"risky-port-{port}", severity, f"{name} is reachable from the internet (port {port})", why + CONFIRMED,
            fix=[f"Block it: sudo ufw deny {port}/tcp      # for Docker, publish on 127.0.0.1 instead",
                 "Not using it? Stop and disable the service: sudo systemctl disable --now <service>"]))
    named = {s["port"]: s["dev_server"] for s in sites if s.get("dev_server")}
    dev = sorted((open_ports & DEV_PORTS) | set(named))
    if dev:
        why = ("Ports like 3000, 5000 and 8000 usually belong to development servers (flask run, npm start), which "
               "aren't built to face the internet and can show error pages full of code.")
        if named:
            why = ("Its replies show that " + " and ".join(f"port {p} runs {named[p]}" for p in sorted(named))
                   + ". Development servers aren't built to face the internet: they handle few visitors, can "
                   "crash, and can show error pages full of code.")
        out.append(finding(
            "dev-server-exposed", "warning", "A development server is reachable from the internet: port "
            + ", ".join(str(p) for p in dev),
            why + CONFIRMED,
            fix=["Run the app with gunicorn on 127.0.0.1 and put nginx or Caddy in front of it",
                 "Block the port: sudo ufw deny <port>/tcp"]))
    docker_ports = {p.get("host_port") for p in get(facts, "docker", "published", default=[]) or []}
    known = (EXPECTED_PORTS | set(RISKY_PORTS) | DEV_PORTS | set(DATABASE_PORTS) | {2375, 2376} | docker_ports
             | set(named))                                # a named development server is already explained above
    other = sorted(open_ports - known)                    # Docker ports are already covered by check_docker
    if other:
        out.append(finding(
            "other-open-ports", "info", "Also reachable from the internet: port " + ", ".join(str(p) for p in other),
            "Make sure you meant each of these to be public.",
            fix=["Block one you don't need: sudo ufw deny <port>/tcp"]))
    return out


# ---------------------------------------------------------------- signs of a break-in
# The dashboard keeps a "baseline": the SSH keys, accounts, open ports and scheduled jobs it saw first (or that
# the owner confirmed). Anything new is reported until the owner says "these changes were mine".

USER_CRONTABS = ("/etc/crontab", "/etc/anacrontab", "/var/spool/cron/")   # edits here matter; package files change


def watched(facts):
    """{kind: {item: value}} for the kinds this report can tell us about. A kind the report can't see (an older
    agent, or not running as root) is left out, so it is never compared and never raises a false alarm."""
    items = {}
    as_root = facts.get("running_as_root") is True
    by_user = get(facts, "ssh_keys", "by_user")
    if as_root and isinstance(by_user, dict):
        items["ssh_keys"] = {f"{user} {k.get('fingerprint')}": k.get("type") for user, keys in by_user.items()
                             if isinstance(keys, list) for k in keys if isinstance(k, dict)}
    users = get(facts, "accounts", "login_users")
    if isinstance(users, list):
        items["accounts"] = {str(u): None for u in users}
    listening = get(facts, "ports", "listening")
    if isinstance(listening, list):
        items["ports"] = {f"tcp/{p.get('port')}": ", ".join(p.get("processes") or []) or None for p in listening
                          if isinstance(p, dict) and reachable(p) and str(p.get("proto", "tcp")).startswith("tcp")}
    cron = get(facts, "scheduled_jobs", "cron_files")
    if as_root and isinstance(cron, dict):
        items["cron_files"] = dict(cron)
    timers = get(facts, "scheduled_jobs", "timers")
    if isinstance(timers, list):
        items["timers"] = {str(t): None for t in timers}
    cfg = get(facts, "integrity", "config_hashes")
    if as_root and isinstance(cfg, dict) and cfg:
        items["config_files"] = dict(cfg)
    return items


def changes_from_baseline(facts):
    """{kind: [new items]} plus edited user crontabs under "cron_edited"."""
    baseline, now = facts.get("baseline"), watched(facts)
    if not isinstance(baseline, dict):
        return {}
    found = {}
    for kind, current in now.items():
        known = baseline.get(kind)
        if not isinstance(known, dict):
            continue                                   # the dashboard adds a new kind to the baseline first
        added = sorted(i for i in current if i not in known)
        if added:
            found[kind] = added
        if kind == "cron_files":
            edited = sorted(i for i in current if i in known and known[i] and current[i] and known[i] != current[i]
                            and i.startswith(USER_CRONTABS))
            if edited:
                found["cron_edited"] = edited
        elif kind == "config_files":
            edited = sorted(i for i in current if i in known and known[i] and current[i] and known[i] != current[i])
            if edited:
                found["config_edited"] = edited
    return found


def check_changes(facts):
    changes = changes_from_baseline(facts)
    if not changes:
        return []
    now, out = watched(facts), []
    keys = changes.get("ssh_keys", [])
    if keys:
        users = sorted({k.split(" ", 1)[0] for k in keys})
        root = "root" in users
        listed = "; ".join(f"{k.split(' ', 1)[0]}: {now['ssh_keys'][k]} {k.split(' ', 1)[1]}" for k in keys)
        out.append(finding(
            "new-ssh-keys", "critical" if root else "warning",
            ("A new SSH key can log in as root" if len(keys) == 1 else "New SSH keys can log in as root") if root
            else f"New SSH key{'s' if len(keys) > 1 else ''} can log in as: {', '.join(users)}",
            f"Since you last confirmed this server's SSH keys, {'a new key' if len(keys) == 1 else f'{len(keys)} new keys'} "
            f"appeared in authorized_keys ({listed}). If you or a teammate didn't add {'it' if len(keys) == 1 else 'them'}, "
            "treat this as a break-in: attackers add their own key so they can come back whenever they like.",
            fix=[f"sudo ssh-keygen -lf ~{u}/.ssh/authorized_keys      # compare these fingerprints" for u in users[:3]]
                + ["Remove any line you don't recognise:  sudo nano ~USER/.ssh/authorized_keys",
                   "Then change this server's passwords and look for other changes (accounts, cron jobs)"],
            evidence={"confirm": "ssh_keys", "items": keys}))
    accounts = changes.get("accounts", [])
    if accounts:
        out.append(finding(
            "new-login-accounts", "warning",
            f"New account{'s' if len(accounts) > 1 else ''} that can log in: {', '.join(accounts)}",
            "Since you last confirmed this server's accounts, a new account with a login shell appeared. If you "
            "didn't create it, an attacker may have, to keep a way in.",
            fix=[f"id {accounts[0]}      # its groups: 'sudo' means it has full power",
                 f"sudo userdel -r {accounts[0]}      # only if it isn't yours"],
            evidence={"confirm": "accounts", "items": accounts}))
    ports = changes.get("ports", [])
    if ports:
        labels = [f"{p.split('/')[1]}" + (f" ({now['ports'][p]})" if now["ports"].get(p) else "") for p in ports]
        out.append(finding(
            "new-open-ports", "warning", f"New open port{'s' if len(ports) > 1 else ''} since you last confirmed: "
            + ", ".join(labels),
            "A program started listening on the network. That's normal after you deploy something new. If you "
            "didn't, it may be a backdoor waiting for an attacker to connect.",
            fix=[f"sudo ss -tlnp 'sport = :{p.split('/')[1]}'      # which program it is" for p in ports[:3]]
                + ["Not yours? Stop it, then find out how it started (cron jobs, systemd services)"],
            evidence={"confirm": "ports", "items": ports}))
    jobs = changes.get("cron_files", []) + changes.get("timers", [])
    edited = changes.get("cron_edited", [])
    if jobs or edited:
        out.append(finding(
            "scheduled-jobs-changed", "warning",
            "Scheduled jobs changed: " + ", ".join([f"{j} (new)" for j in jobs] + [f"{j} (edited)" for j in edited]),
            "Since you last confirmed them, scheduled jobs were added or edited. Attackers often add one so their "
            "program (a crypto miner, for example) starts again after you stop it. Package updates can add them too.",
            fix=["sudo crontab -l -u root      # root's own jobs",
                 "ls -la /etc/cron.d      # system jobs",
                 "systemctl list-timers --all      # systemd timers",
                 "Remove any job you don't recognise, and the program it starts"],
            evidence={"confirm": "jobs", "items": jobs + edited}))
    cfg_changed = changes.get("config_files", []) + changes.get("config_edited", [])
    if cfg_changed:
        out.append(finding(
            "config-files-changed", "warning",
            "Critical config files changed: " + ", ".join(sorted(set(cfg_changed))),
            "A core authentication or privilege file (/etc/passwd, /etc/sudoers, sshd_config) changed since you "
            "last confirmed it.",
            fix=["Check recent edits or confirm below if this change was planned"],
            evidence={"confirm": "config_files", "items": sorted(set(cfg_changed))}))
    return out


CONFIRM_KINDS = {"ssh_keys": ("ssh_keys",), "accounts": ("accounts",), "ports": ("ports",),
                 "jobs": ("cron_files", "timers"), "config_files": ("config_files",)}

RULES = [check_agent, check_ssh, check_ports, check_docker, check_firewall,
         check_accounts, check_updates, check_protection, check_os, check_health,
         check_compliance, check_backups_and_databases, check_platform, check_outside, check_changes]


COMPLIANCE_DOMAINS = [
    ("SSH Hardening", {"ssh-password-login", "ssh-root-login", "ssh-empty-passwords", "ssh-weak-options", "ssh-weak-keys", "excessive-ssh-keys", "new-ssh-keys"}),
    ("Network & Firewall", {"no-firewall", "ipv6-firewall-open", "egress-unrestricted", "admin-ports-not-vpn-bound",
                            "database-exposed", "docker-database-exposed", "docker-bypasses-ufw", "docker-user-bypass", "redis-no-password"}),
    ("Least Privilege & Containers", {"extra-root-accounts", "empty-passwords", "app-runs-as-root", "docker-api-exposed",
                                      "docker-privileged-container", "docker-unconfined-container", "docker-no-resource-limits",
                                      "docker-env-secrets", "postgres-trust-auth", "database-no-tls", "no-audit-logging",
                                      "sudo-anomaly-spike", "unexpected-suid-binaries",
                                      "systemd-service-exposed", "cloud-imdsv1-enabled", "suspicious-process-running",
                                      "sudo-nopasswd", "sensitive-file-permissions", "kernel-aslr-disabled", "kernel-sysctl-weak"}),
    ("Patch & System Health", {"no-auto-updates", "security-updates-pending", "reboot-required", "livepatch-inactive",
                               "os-end-of-life", "disk-almost-full", "disk-inodes-full", "readonly-mount-detected",
                               "raid-degraded", "cert-renewal-unhealthy", "no-swap-configured", "memory-pressure",
                               "no-backups-detected", "stale-backups"}),
    ("Web & TLS Hygiene", {"no-https", "tls-certificate-invalid", "tls-deprecated-protocol", "tls-weak-cipher",
                           "weak-security-headers", "cors-misconfigured", "compose-file-exposed",
                           "proxy-insecure-upstream", "proxy-no-rate-limit",
                           "env-file-exposed", "git-folder-exposed", "debugger-console-exposed", "django-debug-on",
                           "actuator-exposed", "wp-config-exposed"}),
]


def compliance_summary(findings):
    """Map findings onto 5 baseline security domains (CIS / OWASP style)."""
    active = {f["id"] for f in findings if f.get("scored", True)}
    return [{"domain": name, "passed": not bool(active & controls), "failed_controls": sorted(active & controls)}
            for name, controls in COMPLIANCE_DOMAINS]


def evaluate(facts, outside=None, baseline=None, ignored=None, prefs=None):
    """outside: the latest finished outside check for this server (or None).
    baseline: what the break-in checks remember for this server (or None).
    ignored: finding ids the owner accepted risk on (kept visible, not scored).
    prefs: per-owner preferences dict (e.g. disk_warn_percent)."""
    facts = {**clean_facts(facts), "outside": outside, "baseline": baseline, "_prefs": prefs or {}}
    ignored_ids = set(ignored or ())
    findings, seen, broken = [], set(), []
    for rule in RULES + [lambda f: check_completeness(f, broken)]:
        try:
            results = rule(facts)
        except Exception as exc:  # noqa: BLE001 - a strange report must never crash the dashboard
            broken.append(rule.__name__)
            results = [finding(f"rule-error-{rule.__name__}", "info", f"Rule {rule.__name__} could not run",
                               f"The report was missing data this rule needs ({type(exc).__name__}).",
                               category="agent", scored=False)]
        for f in results:
            if f["id"] not in seen:                       # each problem appears (and costs points) once
                seen.add(f["id"])
                if f["id"] in ignored_ids:
                    f = {**f, "ignored": True, "scored": False}
                findings.append(f)
    findings.sort(key=lambda f: SEVERITY_ORDER.index(f["severity"]))
    return findings


def score(findings):
    """Start at 100. Critical -20, warning -8, info -2. Each problem counts once.
    An incomplete report can't score better than C."""
    points = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings if f.get("scored", True)))
    if any(f.get("id") == "report-incomplete" for f in findings):
        points = min(points, INCOMPLETE_CAP)
    grade = "A" if points >= 90 else "B" if points >= 75 else "C" if points >= 60 else "D" if points >= 40 else "F"
    return points, grade


# ---------------------------------------------------------------- what passed (so a good report isn't empty)

PASSED_LABELS = {
    "ssh-password-login": "SSH only accepts keys, not passwords",
    "ssh-root-login": "Root can't log in over SSH with a password",
    "ssh-empty-passwords": "SSH refuses accounts without a password",
    "extra-root-accounts": "Only root has full root power",
    "empty-passwords": "No accounts without a password",
    "database-exposed": "No database is open to the network",
    "app-runs-as-root": "Apps reachable from the network don't run as root",
    "no-firewall": "A firewall is switched on",
    "no-auto-updates": "Security updates install automatically",
    "security-updates-pending": "No security updates waiting",
    "reboot-required": "No reboot waiting",
    "no-bruteforce-protection": "Password-guessing bots get banned",
    "os-end-of-life": "The operating system still gets security updates",
    "disk-almost-full": "Plenty of free disk space",
    "docker-database-exposed": "Docker doesn't expose a database",
    "docker-api-exposed": "Docker's remote control API is off",
    "env-file-exposed": "Your .env file can't be downloaded",
    "git-folder-exposed": "Your .git folder can't be downloaded",
    "redis-no-password": "Redis asks for a password",
    "tls-certificate-invalid": "Your HTTPS certificate is valid",
    "no-https": "Your website uses HTTPS",
    "dev-server-exposed": "No development server is open to the internet",
    "directory-listing": "Your website doesn't list its files",
    "debug-pages": "No debug pages or debugger console open to strangers",
    "leaky-files": "No backups, settings files or status pages can be downloaded",
    "db-admin-exposed": "No database admin page is open to the internet",
}
# A passed line that stands for several checks: it shows only when all of them passed.
PASSED_GROUPS = {"debug-pages": {"debugger-console-exposed", "django-debug-on"},
                 "leaky-files": {"sql-dump-exposed", "sftp-settings-exposed", "phpinfo-exposed",
                                 "server-status-exposed", "ds-store-exposed", "metrics-exposed",
                                 "actuator-exposed", "wp-config-exposed"}}


def passed_checks(facts, outside, findings):
    """Plain-language list of the checks this server passed."""
    failed = {f["id"] for f in findings}
    ids = ["ssh-password-login", "ssh-root-login", "extra-root-accounts", "empty-passwords", "database-exposed",
           "app-runs-as-root", "no-firewall", "no-auto-updates", "security-updates-pending", "reboot-required",
           "no-bruteforce-protection", "os-end-of-life", "disk-almost-full"]
    if not (facts.get("ssh") or {}).get("installed"):
        ids = [i for i in ids if not i.startswith("ssh-")]
    if (facts.get("updates") or {}).get("manager") != "apt":
        ids = [i for i in ids if i not in ("no-auto-updates", "security-updates-pending", "reboot-required")]
    if (facts.get("docker") or {}).get("installed"):
        ids += ["docker-database-exposed", "docker-api-exposed"]
    scan = outside if isinstance(outside, dict) and outside.get("ports") else None
    if scan:
        web = scan.get("web") or {}
        if web.get("sites"):
            ids += ["env-file-exposed", "git-folder-exposed", "no-https"]
            if all("listing" in s for s in web["sites"]):          # checks added in v1.0: older scans lack them
                ids += ["directory-listing", "debug-pages"]
            if all("leaks" in s for s in web["sites"]):            # added in v1.1
                ids += ["leaky-files", "db-admin-exposed"]
        if (web.get("https") or {}).get("valid") is not None:
            ids.append("tls-certificate-invalid")
        if scan.get("redis"):
            ids.append("redis-no-password")
        ids.append("dev-server-exposed")
    return [PASSED_LABELS[i] for i in ids if not ({i} | PASSED_GROUPS.get(i, set())) & failed]
