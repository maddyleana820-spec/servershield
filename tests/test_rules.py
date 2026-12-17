"""Grading rules, including how the outside check confirms or downgrades what the agent sees."""
import copy

import rules


def ids(findings):
    return {f["id"] for f in findings}


def secure_facts():
    return {
        "running_as_root": True,
        "os": {"id": "ubuntu", "version_id": "24.04", "pretty_name": "Ubuntu 24.04.1 LTS"},
        "ssh": {"installed": True, "effective": {"passwordauthentication": "no", "permitrootlogin": "prohibit-password"}},
        "ports": {"listening": [{"proto": "tcp", "port": 22, "reach": "all", "processes": ["sshd"], "user": "root"}]},
        "firewall": {"ufw": {"status": "active", "default_incoming": "deny", "rules": [{"to": "22/tcp", "action": "ALLOW"}]}},
        "updates": {"manager": "apt", "security": 0, "unattended_installed": True, "unattended_enabled": True,
                    "lists_age_hours": 3},
        "accounts": {"uid0_users": ["root"], "empty_password_users": []},
        "protection": {"fail2ban": True},
        "docker": {"installed": False},
        "system": {"disk_used_percent": 40, "failed_units": [], "time_synced": True},
    }


def outside_scan(open_ports, closed_ports=(), web=None, redis=None):
    rows = [{"port": p, "state": "open"} for p in open_ports] + [{"port": p, "state": "closed"} for p in closed_ports]
    return {"ports": rows, "open_ports": sorted(open_ports), "web": web or {}, "redis": redis}


def test_secure_server_gets_a_perfect_score():
    findings = rules.evaluate(secure_facts())
    assert findings == []
    assert rules.score(findings) == (100, "A")


def test_score_and_grades():
    def fake(sev):
        return {"id": sev + str(id(object())), "severity": sev, "scored": True}
    assert rules.score([fake("critical")]) == (80, "B")
    assert rules.score([fake("critical"), fake("warning")]) == (72, "C")
    assert rules.score([fake("critical")] * 6) == (0, "F")
    assert rules.score([{"id": "x", "severity": "info", "scored": False}]) == (100, "A")


def test_insecure_server(insecure_facts):
    found = ids(rules.evaluate(insecure_facts))
    assert {"ssh-password-login", "ssh-root-login", "docker-database-exposed", "extra-root-accounts",
            "empty-passwords", "database-listens-everywhere", "app-runs-as-root", "no-auto-updates",
            "os-end-of-life", "disk-almost-full"} <= found
    assert rules.score(rules.evaluate(insecure_facts)) == (0, "F")


def test_cloud_init_override_is_explained(insecure_facts):
    finding = next(f for f in rules.evaluate(insecure_facts) if f["id"] == "ssh-password-login")
    assert "cloud-init" in finding["why"] and "first value wins" in finding["why"]


def test_firewall_says_blocked_but_internet_says_open():
    facts = secure_facts()
    facts["ports"]["listening"].append({"proto": "tcp", "port": 6379, "reach": "all", "processes": ["redis-server"]})
    inside_only = {f["id"]: f for f in rules.evaluate(facts)}
    assert inside_only["database-listens-everywhere"]["severity"] == "warning"     # UFW seems to block it

    confirmed = {f["id"]: f for f in rules.evaluate(facts, outside_scan([22, 6379]))}
    assert "database-listens-everywhere" not in confirmed
    assert confirmed["database-exposed"]["severity"] == "critical"
    assert "confirmed" in confirmed["database-exposed"]["why"]


def test_outside_check_can_downgrade_to_a_warning():
    facts = secure_facts()
    facts["firewall"] = {"ufw": {"status": "inactive", "default_incoming": None, "rules": []}}
    facts["ports"]["listening"].append({"proto": "tcp", "port": 5432, "reach": "all", "processes": ["postgres"]})
    assert "database-exposed" in ids(rules.evaluate(facts))
    blocked = {f["id"]: f for f in rules.evaluate(facts, outside_scan([22], closed_ports=[5432]))}
    assert "database-exposed" not in blocked
    assert "couldn't reach it" in blocked["database-listens-everywhere"]["why"]


def test_docker_database_blocked_from_outside_is_only_a_warning():
    facts = secure_facts()
    facts["docker"] = {"installed": True, "tcp_api": [], "published": [
        {"container": "redis", "host_ip": "0.0.0.0", "host_port": 6379, "target": "6379/tcp", "reach": "all"}]}
    assert "docker-database-exposed" in ids(rules.evaluate(facts))
    blocked = ids(rules.evaluate(facts, outside_scan([22], closed_ports=[6379])))
    assert "docker-database-exposed" not in blocked and "docker-database-listens" in blocked


def test_website_problems_found_from_outside():
    web = {"sites": [{"port": 80, "tls": False, "status": 200,
                      "env": {"exposed": True, "count": 3, "names": ["SECRET_KEY"]}, "git": {"exposed": True}}],
           "https": None, "redirects_to_https": None, "missing_headers": ["A", "B"], "hsts": None,
           "server_header": "nginx/1.24.0"}
    found = {f["id"]: f for f in rules.evaluate(secure_facts(), outside_scan([22, 80, 5000], web=web,
                                                                             redis={"port": 6379, "auth": "none"}))}
    assert found["env-file-exposed"]["severity"] == "critical"
    assert found["env-file-exposed"]["evidence"]["names"] == ["SECRET_KEY"]
    assert {"git-folder-exposed", "no-https", "redis-no-password", "dev-server-exposed",
            "server-version-shown", "missing-security-headers"} <= set(found)


def test_expired_certificate_is_critical():
    web = {"sites": [{"port": 443, "tls": True, "status": 200, "env": None, "git": None}],
           "https": {"valid": False, "error": "certificate has expired"}}
    finding = next(f for f in rules.evaluate(secure_facts(), outside_scan([22, 443], web=web))
                   if f["id"] == "tls-certificate-invalid")
    assert finding["severity"] == "critical"


def test_passed_checks_list_what_is_fine():
    facts = secure_facts()
    passed = rules.passed_checks(facts, None, rules.evaluate(facts))
    assert "SSH only accepts keys, not passwords" in passed
    assert "A firewall is switched on" in passed
    insecure = copy.deepcopy(facts)
    insecure["ssh"]["effective"]["passwordauthentication"] = "yes"
    assert "SSH only accepts keys, not passwords" not in rules.passed_checks(insecure, None, rules.evaluate(insecure))


def test_a_strange_report_never_crashes_the_rules():
    findings = rules.evaluate({"ports": "not a dict", "ssh": None, "docker": {"installed": True, "published": "x"}})
    assert isinstance(findings, list)


def test_debug_mode_and_file_listing_found_from_outside():
    web = {"sites": [{"port": 5000, "tls": False, "status": 200, "env": None, "git": None, "listing": False,
                      "django_debug": False, "debugger": {"pin_off": True}, "dev_server": "Flask's development server"},
                     {"port": 80, "tls": False, "status": 200, "env": None, "git": None, "listing": True,
                      "django_debug": True, "debugger": None, "dev_server": None}]}
    found = {f["id"]: f for f in rules.evaluate(secure_facts(), outside_scan([22, 80, 5000], web=web))}
    assert found["debugger-console-exposed"]["severity"] == "critical"
    assert "PIN is switched off" in found["debugger-console-exposed"]["why"]
    assert found["django-debug-on"]["severity"] == "critical"
    assert found["directory-listing"]["severity"] == "warning"
    assert "port 5000 runs Flask's development server" in found["dev-server-exposed"]["why"]
    passed = rules.passed_checks(secure_facts(), outside_scan([22, 80, 5000], web=web), list(found.values()))
    assert not any("debug" in line for line in passed) and "Your website doesn't list its files" not in passed


def test_a_dev_server_on_port_80_is_named():
    web = {"sites": [{"port": 80, "tls": False, "status": 200, "env": None, "git": None, "listing": False,
                      "django_debug": False, "debugger": None, "dev_server": "python -m http.server"}]}
    found = {f["id"]: f for f in rules.evaluate(secure_facts(), outside_scan([22, 80], web=web))}
    assert found["dev-server-exposed"]["title"].endswith("port 80")


def test_new_passed_checks_only_show_when_the_scan_ran_them():
    clean = {"port": 443, "tls": True, "status": 200, "env": None, "git": None}
    new = {**clean, "listing": False, "django_debug": False, "debugger": None, "dev_server": None}
    facts = secure_facts()
    for site, expected in ((clean, False), (new, True)):
        scan = outside_scan([22, 443], web={"sites": [site], "https": {"valid": True, "days_left": 80}})
        passed = rules.passed_checks(facts, scan, rules.evaluate(facts, scan))
        assert ("No debug pages or debugger console open to strangers" in passed) is expected
        assert ("Your website doesn't list its files" in passed) is expected


def test_a_named_dev_server_is_not_listed_twice():
    web = {"sites": [{"port": 8080, "tls": False, "status": 200, "env": None, "git": None, "listing": True,
                      "django_debug": False, "debugger": None, "dev_server": "python -m http.server"}]}
    found = {f["id"]: f for f in rules.evaluate(secure_facts(), outside_scan([22, 8080], web=web))}
    assert found["dev-server-exposed"]["title"].endswith("port 8080")
    assert "other-open-ports" not in found


def site_with(**leaks):
    return {"port": 80, "tls": False, "status": 200, "env": None, "git": None, "listing": False,
            "django_debug": False, "debugger": None, "dev_server": None, "leaks": leaks}


def test_leaked_files_and_admin_pages_found_from_outside():
    web = {"sites": [site_with(sql_dump={"path": "/backup.sql"}, sftp_settings={"path": "/.vscode/sftp.json",
                                                                                 "password": True},
                               db_admin={"path": "/phpmyadmin/", "name": "phpMyAdmin"},
                               phpinfo={"path": "/info.php"}, ds_store={"path": "/.DS_Store"})]}
    found = {f["id"]: f for f in rules.evaluate(secure_facts(), outside_scan([22, 80], web=web))}
    assert found["sql-dump-exposed"]["severity"] == "critical"
    assert found["sftp-settings-exposed"]["severity"] == "critical"
    assert found["sftp-settings-exposed"]["title"].endswith("with your password")
    assert found["db-admin-exposed"]["title"].endswith("phpMyAdmin")
    assert "/info.php" in found["phpinfo-exposed"]["why"]
    assert found["ds-store-exposed"]["severity"] == "info"
    passed = rules.passed_checks(secure_facts(), outside_scan([22, 80], web=web), list(found.values()))
    assert "No backups, settings files or status pages can be downloaded" not in passed


def test_sftp_settings_without_a_password_are_only_a_warning():
    web = {"sites": [site_with(sftp_settings={"path": "/.vscode/sftp.json", "password": False})]}
    found = {f["id"]: f for f in rules.evaluate(secure_facts(), outside_scan([22, 80], web=web))}
    assert found["sftp-settings-exposed"]["severity"] == "warning"


def test_clean_site_passes_the_leak_checks():
    scan = outside_scan([22, 80], web={"sites": [site_with()]})
    facts = secure_facts()
    passed = rules.passed_checks(facts, scan, rules.evaluate(facts, scan))
    assert "No backups, settings files or status pages can be downloaded" in passed
    assert "No database admin page is open to the internet" in passed


def test_services_that_answer_strangers_are_explained():
    scan = outside_scan([22, 2375, 9200, 11211])
    scan["services"] = {"memcached": {"port": 11211, "auth": "none"},
                        "elasticsearch": {"port": 9200, "auth": "none", "version": "7.17.9"},
                        "docker": {"port": 2375, "auth": "none", "version": "27.3.1"}}
    found = {f["id"]: f for f in rules.evaluate(secure_facts(), scan)}
    assert "Memcached answered" in found["database-exposed"]["why"]
    assert "Elasticsearch showed us its details" in found["database-exposed"]["why"]
    assert found["docker-api-exposed"]["title"] == "Anyone on the internet can control Docker on this server"
    assert "Docker 27.3.1" in found["docker-api-exposed"]["why"]
    scan["services"]["elasticsearch"]["auth"] = "required"           # reachable, but asks for a password
    assert "Elasticsearch showed" not in {f["id"]: f for f in rules.evaluate(secure_facts(), scan)}[
        "database-exposed"]["why"]


# ---------------------------------------------------------------- v1.1: signs of a break-in

def watched_facts(keys=None, users=("root", "ubuntu"), ports=(22,), cron=None, timers=("apt-daily.timer",), root=True):
    facts = secure_facts()
    facts["running_as_root"] = root
    facts["ssh_keys"] = {"by_user": keys if keys is not None else {"ubuntu": [{"type": "ssh-ed25519",
                                                                               "fingerprint": "SHA256:owner"}]}}
    facts["accounts"]["login_users"] = list(users)
    facts["ports"]["listening"] = [{"proto": "tcp", "port": p, "reach": "all", "processes": ["prog"], "user": "root"}
                                   for p in ports]
    facts["scheduled_jobs"] = {"cron_files": cron if cron is not None else {"/etc/crontab": "aaa",
                                                                            "/etc/cron.d/e2scrub_all": "bbb"},
                               "timers": list(timers)}
    return facts


def test_nothing_is_reported_until_there_is_a_baseline():
    assert not [f for f in rules.evaluate(watched_facts()) if f["id"].startswith(("new-", "scheduled-"))]
    baseline = rules.watched(watched_facts())
    assert not [f for f in rules.evaluate(watched_facts(), baseline=baseline) if f["id"].startswith(("new-", "sched"))]


def test_a_new_root_key_is_a_danger_and_other_changes_are_warnings():
    baseline = rules.watched(watched_facts())
    later = watched_facts(keys={"ubuntu": [{"type": "ssh-ed25519", "fingerprint": "SHA256:owner"}],
                                "root": [{"type": "ssh-rsa", "fingerprint": "SHA256:attacker"}]},
                          users=("root", "ubuntu", "support"), ports=(22, 4444),
                          cron={"/etc/crontab": "CHANGED", "/etc/cron.d/e2scrub_all": "bbb", "/etc/cron.d/x": "ccc"},
                          timers=("apt-daily.timer", "miner.timer"))
    found = {f["id"]: f for f in rules.evaluate(later, baseline=baseline)}
    assert found["new-ssh-keys"]["severity"] == "critical"
    assert found["new-ssh-keys"]["title"] == "A new SSH key can log in as root"
    assert "SHA256:attacker" in found["new-ssh-keys"]["why"] and found["new-ssh-keys"]["evidence"]["confirm"] == "ssh_keys"
    assert found["new-login-accounts"]["title"] == "New account that can log in: support"
    assert found["new-open-ports"]["title"] == "New open port since you last confirmed: 4444 (prog)"
    jobs = found["scheduled-jobs-changed"]["title"]
    assert "/etc/cron.d/x (new)" in jobs and "miner.timer (new)" in jobs and "/etc/crontab (edited)" in jobs


def test_package_cron_files_may_change_without_an_alarm():
    baseline = rules.watched(watched_facts())
    updated = watched_facts(cron={"/etc/crontab": "aaa", "/etc/cron.d/e2scrub_all": "NEW-VERSION"})
    assert "scheduled-jobs-changed" not in {f["id"] for f in rules.evaluate(updated, baseline=baseline)}


def test_keys_and_cron_files_are_only_compared_when_the_agent_runs_as_root():
    assert "ssh_keys" not in rules.watched(watched_facts(root=False))
    assert "cron_files" not in rules.watched(watched_facts(root=False))
    assert {"accounts", "ports", "timers"} <= set(rules.watched(watched_facts(root=False)))


def test_ssh_lockout_warning_when_no_authorized_keys_exist():
    facts = secure_facts()
    facts["ssh"]["effective"]["passwordauthentication"] = "yes"
    facts["ssh_keys"] = {"by_user": {}}
    f = next(x for x in rules.evaluate(facts) if x["id"] == "ssh-password-login")
    assert "No SSH keys were found" in f["warning"]


def test_custom_disk_threshold_and_ignored_findings():
    facts = secure_facts()
    facts["system"]["disk_used_percent"] = 72
    assert "disk-almost-full" not in ids(rules.evaluate(facts))
    assert "disk-almost-full" in ids(rules.evaluate(facts, prefs={"disk_warn_percent": 70}))
    ignored = rules.evaluate(facts, ignored=["disk-almost-full"], prefs={"disk_warn_percent": 70})
    f = next(x for x in ignored if x["id"] == "disk-almost-full")
    assert f["ignored"] is True and f["scored"] is False
    assert rules.score(ignored) == (100, "A")


def test_metrics_and_actuator_findings_from_outside():
    facts = secure_facts()
    scan = outside_scan([22, 80], web={
        "sites": [{"port": 80, "tls": False, "status": 200, "env": None, "git": None,
                   "leaks": {"metrics": {"path": "/metrics"}, "actuator": {"path": "/actuator/env"}}}]
    })
    found = {f["id"]: f for f in rules.evaluate(facts, scan)}
    assert found["metrics-exposed"]["severity"] == "warning"
    assert found["actuator-exposed"]["severity"] == "critical"
