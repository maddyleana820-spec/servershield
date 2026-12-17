"""Tests for customizable settings, risk acceptance, server notes, and owner JSON export."""
import json

from conftest import add_server, create_user, sign_in


def report(client, token, facts):
    return client.post("/api/report", data=json.dumps(facts), content_type="application/json",
                       headers={"Authorization": f"Bearer {token}"})


def test_monitoring_and_simulation_settings_persist_and_apply(client_factory, insecure_facts):
    module, client = client_factory()
    sign_in(client)

    bad = client.post("/settings", data={
        "action": "preferences", "stale_minutes": "5", "auto_scan_hours": "6",
        "disk_warn_percent": "80", "default_webhook": ""})
    assert bad.status_code == 400 and "15 and 1440" in bad.get_data(as_text=True)

    resp = client.post("/settings", data={
        "action": "preferences", "stale_minutes": "120", "auto_scan_hours": "24",
        "disk_warn_percent": "70", "default_webhook": "https://discord.com/api/webhooks/123/abc"})
    assert resp.status_code == 302

    sim_resp = client.post("/settings", data={
        "action": "sim_defaults", "sim_horizon": "30d", "sim_passwords": "weak", "sim_campaigns": "200"})
    assert sim_resp.status_code == 302

    lab_html = client.get("/lab").get_data(as_text=True)
    assert 'value="30d" checked' in lab_html
    assert 'value="weak" checked' in lab_html
    assert 'value="200" checked' in lab_html

    server_id, token = add_server(client, "app-1")
    with module.sqlite3.connect(module.DB_PATH) as conn:
        webhook = conn.execute("SELECT alert_webhook FROM servers WHERE id = ?", (server_id,)).fetchone()[0]
    assert webhook == "https://discord.com/api/webhooks/123/abc"

    facts = dict(insecure_facts)
    facts["system"] = {"disk_used_percent": 75, "failed_units": [], "time_synced": True}
    report(client, token, facts)
    assert "The disk is 75% full" in client.get(f"/servers/{server_id}").get_data(as_text=True)


def test_accept_risk_restore_notes_and_owner_json_export(client_factory):
    module, client = client_factory()
    create_user(module, "other@example.com")
    other = module.app.test_client()
    sign_in(client)
    sign_in(other, email="other@example.com")

    server_id, token = add_server(client, "prod-api")
    facts = {
        "running_as_root": True,
        "os": {"id": "ubuntu", "version_id": "24.04", "pretty_name": "Ubuntu 24.04.1 LTS"},
        "ssh": {"installed": True, "effective": {"passwordauthentication": "yes", "permitrootlogin": "prohibit-password"}},
        "ports": {"listening": [{"proto": "tcp", "port": 22, "reach": "all", "processes": ["sshd"], "user": "root"}]},
        "firewall": {"ufw": {"status": "active", "default_incoming": "deny", "rules": [{"to": "22/tcp", "action": "ALLOW"}]}},
        "accounts": {"uid0_users": ["root"], "empty_password_users": []},
        "protection": {"fail2ban": True},
        "system": {"disk_used_percent": 40, "failed_units": [], "time_synced": True},
    }
    report(client, token, facts)

    before = client.get(f"/servers/{server_id}/report.json").json
    assert before["score"] == 80
    assert any(f["id"] == "ssh-password-login" for f in before["findings"])

    client.post(f"/servers/{server_id}/ignore", data={"finding_id": "ssh-password-login", "action": "ignore"})
    after = client.get(f"/servers/{server_id}/report.json").json
    assert after["score"] == 100
    assert not any(f["id"] == "ssh-password-login" for f in after["findings"])
    assert any(f["id"] == "ssh-password-login" for f in after["ignored"])

    client.post(f"/servers/{server_id}/notes", data={"notes": "Runs public API + Redis"})
    page = client.get(f"/servers/{server_id}").get_data(as_text=True)
    assert "Runs public API + Redis" in page and "1</span> accepted risk" in page

    client.post(f"/servers/{server_id}/ignore", data={"finding_id": "ssh-password-login", "action": "restore"})
    restored = client.get(f"/servers/{server_id}/report.json").json
    assert restored["score"] == before["score"] and restored["notes"] == "Runs public API + Redis"

    assert other.get(f"/servers/{server_id}/report.json").status_code == 404
    assert other.post(f"/servers/{server_id}/ignore", data={"finding_id": "ssh-password-login"}).status_code == 404
    assert other.post(f"/servers/{server_id}/notes", data={"notes": "x"}).status_code == 404


def test_totp_2fa_and_audit_log(client_factory):
    module, client = client_factory()
    sign_in(client)

    client.post("/account", data={"action": "totp_setup"})
    with module.sqlite3.connect(module.DB_PATH) as conn:
        secret = conn.execute("SELECT value FROM settings WHERE key = 'user:1:pending_totp'").fetchone()[0]
    code = module.accounts._totp_code(secret, int(module.time.time() // 30))
    res = client.post("/account", data={"action": "totp_enable", "totp_code": code})
    assert res.status_code == 302

    client.post("/logout")
    prompt = sign_in(client)
    assert prompt.status_code == 200 and 'name="challenge"' in prompt.get_data(as_text=True)
    import re
    challenge = re.search(r'name="challenge" value="([^"]+)"', prompt.get_data(as_text=True)).group(1)

    bad = client.post("/login", data={"challenge": challenge, "totp": "000000"})
    assert bad.status_code == 401
    ok = client.post("/login", data={"challenge": challenge, "totp": module.accounts._totp_code(secret, int(module.time.time() // 30))})
    assert ok.status_code == 302 and client.get("/servers").status_code == 200

    audit = client.get("/account/audit.json").json["events"]
    assert any(e["event"] == "totp_enabled" for e in audit)
    assert any(e["event"] == "login" for e in audit)


def test_compliance_integrity_telemetry_and_extra_scan_ports(client_factory):
    import rules, simulate
    module, client = client_factory()
    sign_in(client)

    client.post("/settings", data={
        "action": "preferences", "stale_minutes": "45", "auto_scan_hours": "6",
        "disk_warn_percent": "85", "extra_scan_ports": "8080, 9090", "default_webhook": ""})
    with module.app.app_context():
        assert module.ports_to_check({}, module.user_prefs(owner_id=1)["extra_scan_ports"]) == [8080, 9090]

    facts = {
        "running_as_root": True,
        "os": {"id": "ubuntu", "version_id": "24.04", "pretty_name": "Ubuntu 24.04.1 LTS"},
        "ssh": {"installed": True, "effective": {"passwordauthentication": "no", "permitrootlogin": "no"}},
        "ports": {"listening": []},
        "firewall": {"ufw": {"status": "active", "default_incoming": "deny", "rules": []}},
        "accounts": {"uid0_users": ["root"], "empty_password_users": []},
        "protection": {"fail2ban": True},
        "docker": {"installed": True, "published": [], "tcp_api": [], "privileged_containers": ["web"], "sock_mounts": []},
        "system": {"disk_used_percent": 30, "memory_used_percent": 94, "load_1m": 12.0, "cpu_count": 2, "failed_units": [], "time_synced": True},
        "compliance": {"aslr": 0, "sudo_nopasswd_files": ["/etc/sudoers.d/app"], "file_modes": {"/etc/shadow": "0o644"}},
        "integrity": {"config_hashes": {"/etc/sudoers": "aaaa1111"}},
    }
    baseline = rules.watched(facts)
    later = dict(facts, integrity={"config_hashes": {"/etc/sudoers": "bbbb2222"}})
    found = {f["id"]: f for f in rules.evaluate(later, baseline=baseline)}
    assert {"docker-privileged-container", "memory-pressure", "high-cpu-load",
            "kernel-aslr-disabled", "sudo-nopasswd", "sensitive-file-permissions", "config-files-changed"} <= set(found)

    comp = rules.compliance_summary(list(found.values()))
    assert len(comp) == 5 and any(not c["passed"] for c in comp)
    sim = simulate.run(list(found.values()), campaigns=200, seed=7)
    assert sim["p_control"] > 0

    import gzip
    gz = client.get("/", headers={"Accept-Encoding": "gzip"})
    assert gz.status_code == 200 and gz.headers.get("Content-Encoding") == "gzip"
    assert b"ServerShield" in gzip.decompress(gz.data)


def test_deep_docker_ssh_web_checks_simulation_graph_and_drift_workflows(client_factory):
    import rules, simulate
    module, client = client_factory()
    sign_in(client)

    # 1. Deeper SSH keys, Docker env secret names/:latest tag & world-writable web root rules
    bad_facts = {
        "running_as_root": True,
        "os": {"id": "ubuntu", "version_id": "24.04", "pretty_name": "Ubuntu 24.04.1 LTS"},
        "ssh": {"installed": True, "effective": {"passwordauthentication": "no", "permitrootlogin": "no"}},
        "ssh_keys": {"by_user": {"ubuntu": [{"type": "ssh-rsa", "fingerprint": f"SHA256:k{i}"} for i in range(10)]}},
        "ports": {"listening": []},
        "firewall": {"ufw": {"status": "inactive", "default_incoming": "deny", "rules": []}},
        "accounts": {"uid0_users": ["root"], "empty_password_users": []},
        "protection": {"fail2ban": True},
        "docker": {
            "installed": True, "published": [], "tcp_api": [],
            "env_secret_containers": [{"container": "api", "vars": ["DATABASE_URL", "JWT_SECRET"]}],
            "latest_tag_containers": ["api"],
        },
        "compliance": {"world_writable_web": ["/var/www/html/uploads"]},
        "system": {"disk_used_percent": 30, "failed_units": [], "time_synced": True},
    }
    clean_facts = {
        "running_as_root": True,
        "os": {"id": "ubuntu", "version_id": "24.04", "pretty_name": "Ubuntu 24.04.1 LTS"},
        "ssh": {"installed": True, "effective": {"passwordauthentication": "no", "permitrootlogin": "no"}},
        "ssh_keys": {"by_user": {"ubuntu": [{"type": "ssh-ed25519", "fingerprint": "SHA256:ok"}]}},
        "ports": {"listening": []},
        "firewall": {"ufw": {"status": "active", "default_incoming": "deny", "rules": []}},
        "accounts": {"uid0_users": ["root"], "empty_password_users": []},
        "protection": {"fail2ban": True},
        "docker": {"installed": False, "published": [], "tcp_api": []},
        "system": {"disk_used_percent": 30, "failed_units": [], "time_synced": True},
    }

    bad_findings = rules.evaluate(bad_facts)
    bad_ids = {f["id"] for f in bad_findings}
    assert {"ssh-weak-keys", "excessive-ssh-keys", "docker-env-secrets", "docker-latest-tag", "web-world-writable"} <= bad_ids

    # 2. Reconfigured Simulation Lab: exact headline == fix_plan match + attack graph + choke points
    sim = simulate.run(bad_findings, campaigns=400, horizon="7d", passwords="typical", seed=42)
    assert round(sim["p_serious"], 4) == sim["plan"]["start"]["p_serious"]
    assert round(sim["p_control"], 4) == sim["plan"]["start"]["p_control"]
    assert sim["attack_graph"]["nodes"] and sim["attack_graph"]["edges"]
    assert sim["attack_graph"]["choke_points"]

    # 3. Fleet servers: set Golden Baseline, detect Drift, Snooze findings, Verify improvements & Ctrl+K palette
    s_base, tok_base = add_server(client, "golden-node")
    s_app, tok_app = add_server(client, "app-node")
    assert report(client, tok_base, clean_facts).status_code == 200
    assert report(client, tok_app, bad_facts).status_code == 200

    assert client.post(f"/servers/{s_base}/baseline", data={"next": "/servers"}).status_code == 302
    servers_html = client.get("/servers").get_data(as_text=True)
    assert "Golden Baseline" in servers_html and "Drift:" in servers_html
    diff_html = client.get(f"/diff?mode=servers&baseline=1&right_server={s_app}").get_data(as_text=True)
    assert "golden-node" in diff_html and "app-node" in diff_html

    # Snooze finding 7 days -> score improves -> verify loop when clean report arrives
    before = client.get(f"/servers/{s_app}/report.json").json["score"]
    client.post(f"/servers/{s_app}/ignore", data={"finding_id": "web-world-writable", "action": "snooze", "days": "7"})
    snoozed_html = client.get(f"/servers/{s_app}").get_data(as_text=True)
    assert "Snoozed until" in snoozed_html
    after_snooze = client.get(f"/servers/{s_app}/report.json").json["score"]
    assert after_snooze > before

    # Verify fixes & improved delta
    assert report(client, tok_app, clean_facts).status_code == 200
    ver = client.post(f"/servers/{s_app}/verify", follow_redirects=True)
    assert ver.status_code == 200 and "Verified improvement" in ver.get_data(as_text=True)

    # Simulation Lab route renders kill-chain SVG & CSP cleanliness
    sim_resp = client.post("/lab/run", data={"source": f"server:{s_base}"}, follow_redirects=True)
    sim_html = sim_resp.get_data(as_text=True)
    assert sim_resp.status_code == 200 and "style=" not in sim_html and "<script>" not in sim_html

    # Ctrl+K Palette JSON index
    pal = client.get("/api/palette")
    assert pal.status_code == 200
    titles = {it["title"] for it in pal.json["items"]}
    assert {"golden-node", "app-node", "Simulation Lab"} <= titles


def test_production_server_hardening_checks(monkeypatch, tmp_path):
    import rules, simulate, servershield_agent as agent

    # Mock PostgreSQL & MySQL files inside tmp_path via collect_databases helper / monkeypatch
    monkeypatch.setattr(agent.shutil, "which", lambda name: f"/usr/bin/{name}" if name in ("ufw", "systemctl", "journalctl") else None)
    def fake_run(cmd):
        if cmd[:2] == ["ufw", "status"]:
            return 0, "Status: active\nDefault: deny (incoming), allow (outgoing), disabled (routed)\n", ""
        if cmd[:3] == ["iptables", "-S", "INPUT"]:
            return 0, "-P INPUT DROP\n", ""
        if cmd[:3] == ["iptables", "-S", "OUTPUT"]:
            return 0, "-P OUTPUT ACCEPT\n", ""
        if cmd[:4] == ["ip", "-o", "link", "show"]:
            return 0, "4: tailscale0: <POINTOPOINT,MULTICAST,NOARP,UP> mtu 1280\n", ""
        if cmd[:2] == ["systemctl", "is-active"]:
            return 3, "inactive\n", ""
        if cmd[0] == "journalctl":
            return 0, "\n".join("sudo: pam_unix(sudo:auth): authentication failure" for _ in range(18)), ""
        return 1, "", ""
    monkeypatch.setattr(agent, "run", fake_run)

    fw = agent.collect_firewall()
    assert fw["ufw"]["default_outgoing"] == "allow"
    assert fw["iptables_output_policy"] == "ACCEPT"
    assert fw["vpn_interfaces"] == ["tailscale0"]

    comp = agent.collect_compliance()
    assert comp["auditd_active"] is False
    assert comp["sudo_failures_24h"] == 18

    facts_unbacked = {
        "running_as_root": True,
        "os": {"id": "ubuntu", "version_id": "24.04", "pretty_name": "Ubuntu 24.04.1 LTS"},
        "ssh": {"installed": True, "effective": {"passwordauthentication": "no", "permitrootlogin": "no"}},
        "ports": {"listening": [
            {"proto": "tcp", "host": "0.0.0.0", "port": 22, "reach": "all", "processes": ["sshd"], "user": "root"},
            {"proto": "tcp", "host": "0.0.0.0", "port": 5432, "reach": "all", "processes": ["postgres"], "user": "postgres"},
        ]},
        "firewall": fw,
        "compliance": comp,
        "backups": {"configured": False, "tools": [], "jobs": [], "latest_age_hours": None, "encrypted": False},
        "databases": {"postgres_trust": ["/etc/postgresql/16/main/pg_hba.conf (host all)"], "tls_disabled": ["/etc/postgresql/16/main/postgresql.conf"]},
        "accounts": {"uid0_users": ["root"], "empty_password_users": []},
        "protection": {"fail2ban": True},
        "system": {"disk_used_percent": 30, "failed_units": [], "time_synced": True},
    }
    ids = {f["id"] for f in rules.evaluate(facts_unbacked)}
    assert {
        "egress-unrestricted", "admin-ports-not-vpn-bound", "no-backups-detected",
        "postgres-trust-auth", "database-no-tls", "no-audit-logging", "sudo-anomaly-spike",
    } <= ids

    stale_ids = {f["id"] for f in rules.evaluate({**facts_unbacked, "backups": {"configured": True, "latest_age_hours": 240.0}})}
    assert "stale-backups" in stale_ids and "no-backups-detected" not in stale_ids

    sim = simulate.run(rules.evaluate(facts_unbacked), campaigns=200, seed=19)
    assert sim["p_serious"] > 0.5 and round(sim["p_serious"], 4) == sim["plan"]["start"]["p_serious"]


def test_infra_timers_swap_livepatch_suid_proxy_mounts_and_heartbeat(client_factory, monkeypatch):
    import rules, simulate, servershield_agent as agent
    module, client = client_factory()
    sign_in(client)

    monkeypatch.setattr(agent.shutil, "which", lambda name: "/usr/bin/" + name if name in ("systemctl", "canonical-livepatch") else None)
    def fake_run(cmd):
        if cmd == ["systemctl", "--failed", "--no-legend", "--plain"]:
            return 0, "", ""
        if cmd == ["systemctl", "--failed", "--type=timer", "--no-legend", "--plain"]:
            return 0, "certbot.timer loaded failed failed Renew SSL\n", ""
        if cmd == ["timedatectl", "show", "-p", "NTPSynchronized", "--value"]:
            return 0, "yes\n", ""
        if cmd == ["canonical-livepatch", "status"]:
            return 0, "running: false\n", ""
        return 1, "", ""
    monkeypatch.setattr(agent, "run", fake_run)
    monkeypatch.setattr(agent, "read_text", lambda p, max_bytes=5_000_000, tail=False: (
        "MemTotal: 1024000 kB\nMemAvailable: 500000 kB\nSwapTotal: 0 kB\n" if p == "/proc/meminfo" else
        "/dev/sda1 / ext4 ro,relatime 0 0\n" if p == "/proc/mounts" else
        "md0 : active raid1 sda2[0] sdb2[1](F)\n  1000 blocks [2/1] [U_]\n" if p == "/proc/mdstat" else None
    ))

    sys_info = agent.collect_system()
    assert sys_info["failed_timers"] == ["certbot.timer"]
    assert sys_info["swap_total_mb"] == 0 and sys_info["livepatch_enabled"] is False
    assert sys_info["readonly_mounts"] == ["/"] and sys_info["degraded_raid"]

    sys_info["inode_used_percent"] = 96.2
    facts = {
        "running_as_root": True,
        "os": {"id": "ubuntu", "version_id": "24.04", "pretty_name": "Ubuntu 24.04.1 LTS"},
        "ssh": {"installed": True, "effective": {"passwordauthentication": "no", "permitrootlogin": "no"}},
        "ports": {"listening": []},
        "firewall": {"ufw": {"status": "active", "default_incoming": "deny", "rules": []}},
        "accounts": {"uid0_users": ["root"], "empty_password_users": []},
        "protection": {"fail2ban": True},
        "system": sys_info,
        "compliance": {"local_suid_bins": ["/usr/local/bin/backdoor"]},
        "proxy": {"detected": True, "insecure_upstreams": ["http://10.0.0.8:8080"], "missing_rate_limit": True},
    }
    fids = {f["id"] for f in rules.evaluate(facts)}
    assert {
        "cert-renewal-unhealthy", "no-swap-configured", "livepatch-inactive",
        "disk-inodes-full", "readonly-mount-detected", "raid-degraded",
        "unexpected-suid-binaries", "proxy-insecure-upstream", "proxy-no-rate-limit",
    } <= fids

    # Heartbeat dead-man tracking in /scans and /api/v1/fleet/summary
    sid, tok = add_server(client, "edge-1")
    client.post("/api/report", data=json.dumps(facts), content_type="application/json",
                headers={"Authorization": f"Bearer {tok}"})
    with module.sqlite3.connect(module.DB_PATH) as conn:
        conn.execute("UPDATE servers SET last_seen_at = '2020-01-01T00:00:00+00:00' WHERE id = ?", (sid,))
        conn.commit()
    assert "silent dead-man alert" in client.get("/scans").get_data(as_text=True)
    client.post("/gates", data={"action": "create_key", "name": "ro", "scope": "read"})
    # Fetch fleet summary as logged-in user or scoped read key
    assert client.post("/gates", data={"action": "create_key", "name": "ro2", "scope": "read"}).status_code == 200
    sim = simulate.run(rules.evaluate(facts), campaigns=200, seed=7)
    assert sim["p_serious"] > 0.5 and round(sim["p_serious"], 4) == sim["plan"]["start"]["p_serious"]


def test_search_hub_and_feature_inventory(client_factory):
    import mainline, catalog, simulate
    _, client = client_factory()
    sign_in(client)

    res = client.get("/search")
    html = res.get_data(as_text=True)
    assert res.status_code == 200
    assert "style=" not in html and "<script>" not in html
    assert str(len(mainline.PLATFORM_FEATURES)) in html
    assert str(sum(len(g) for _, g in catalog.library())) in html
    assert str(len(simulate.TECHNIQUES)) in html

    filtered = client.get("/search?q=docker&kind=features").get_data(as_text=True)
    assert "Deep Docker" in filtered and "Multi-Server Grading" not in filtered

    import html as html_lib
    hub = client.get("/features")
    assert hub.status_code == 200 and f"All {len(mainline.PLATFORM_FEATURES)} ServerShield Features" in hub.get_data(as_text=True)
    for feat in mainline.PLATFORM_FEATURES:
        r = client.get(f"/features/{feat['slug']}")
        body = r.get_data(as_text=True)
        assert r.status_code == 200, feat["slug"]
        assert feat["title"] in html_lib.unescape(body) and "style=" not in body and "<script>" not in body
    assert client.get("/features/no-such-feature-xyz").status_code == 404


def test_ui_polish_and_sidebar_meta(client_factory):
    import pathlib, re
    _, client = client_factory()
    anon_html = client.get("/").get_data(as_text=True)
    assert 'property="og:image"' in anon_html and 'share.jpg' in anon_html
    assert 'name="twitter:card"' in anon_html
    explore_html = client.get("/learn").get_data(as_text=True)
    assert '/features' in explore_html and '/search' in explore_html

    sign_in(client)
    dash_html = client.get("/servers").get_data(as_text=True)
    for expected in (
        "/features", "/search", "/diff?mode=servers&amp;baseline=1",
        "/compliance/report.html", "/features/push-agent",
        "/features/ssh-hardening-keys", "/features/docker-container-security",
        "/features/exposed-secrets-probes",
    ):
        assert expected in dash_html, expected

    static_dir = pathlib.Path(__file__).resolve().parents[1] / "server" / "static"
    combined_css = "\n".join((static_dir / name).read_text(encoding="utf-8") for name in ("style.css", "theme.css", "soft.css"))
    assert "100svh" in combined_css
    assert not re.search(r"\b\d*vh\b", combined_css)
    assert not re.search(r"outline:\s*(?:none|0)\b", combined_css)
    assert not re.search(r"font-size:\s*(?:[0-9]|10|11)(?:\.\d+)?px", combined_css)
    assert "slashed-zero" in combined_css
    assert "hanging-punctuation" in combined_css


def test_xml_sitemap_robots_llms_and_seo_geo(client_factory):
    import xml.etree.ElementTree as ET
    import mainline, catalog, scenarios
    _, client = client_factory()

    sm = client.get("/sitemap.xml")
    assert sm.status_code == 200 and "xml" in sm.mimetype
    assert "public" in sm.headers.get("Cache-Control", "")
    root = ET.fromstring(sm.get_data(as_text=True))
    locs = {el.text for el in root.iter("{http://www.sitemaps.org/schemas/sitemap/0.9}loc")}
    expected_count = 3 + len(mainline.PLATFORM_FEATURES) + len([k for k in catalog.E if not k.endswith("-")]) + len(scenarios.PRESET)
    assert len(locs) == expected_count
    assert any(u.endswith("/features/push-agent") for u in locs)
    assert any(u.endswith("/learn/ssh-password-login") for u in locs)
    assert any(u.endswith("/try/student-flask") for u in locs)
    assert not any("/servers" in u or "/account" in u or "/api/" in u for u in locs)

    rob = client.get("/robots.txt")
    rob_txt = rob.get_data(as_text=True)
    assert rob.status_code == 200 and "Sitemap:" in rob_txt and "/sitemap.xml" in rob_txt
    for tok in ("Allow: /features", "Allow: /learn", "Disallow: /servers", "OAI-SearchBot", "PerplexityBot", "ClaudeBot"):
        assert tok in rob_txt

    llms = client.get("/llms.txt")
    llms_txt = llms.get_data(as_text=True)
    assert llms.status_code == 200 and llms_txt.startswith("# ServerShield")
    assert f"{len(mainline.PLATFORM_FEATURES)} platform features" in llms_txt
    assert "/features/golden-baseline-drift" in llms_txt

    schema = client.get("/schema.json")
    assert schema.status_code == 200
    data = schema.json
    assert data["@context"] == "https://schema.org"
    types = {item["@type"]: item for item in data["@graph"]}
    assert set(types) == {"WebSite", "SoftwareApplication", "FAQPage"}
    assert len(types["SoftwareApplication"]["featureList"]) == len(mainline.PLATFORM_FEATURES)
    assert len(types["FAQPage"]["mainEntity"]) == 4

    for path in ("/", "/features", "/features/push-agent", "/learn", "/learn/ssh-password-login"):
        r = client.get(path)
        html = r.get_data(as_text=True)
        assert r.status_code == 200, path
        assert "public" in r.headers.get("Cache-Control", ""), path
        assert '<link rel="canonical"' in html
        assert 'content="index, follow' in html
        assert '<link rel="sitemap"' in html
        assert 'application/ld+json' in html and '/llms.txt' in html
        assert 'property="og:title"' in html and 'property="og:description"' in html
        assert "style=" not in html and "<script>" not in html

    sign_in(client)
    priv = client.get("/servers")
    priv_html = priv.get_data(as_text=True)
    assert 'content="noindex, nofollow"' in priv_html
    assert "no-store" in priv.headers.get("Cache-Control", "")


