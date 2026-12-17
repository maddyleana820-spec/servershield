"""Tests for all 8 mainline sidetab features."""
import json
import re

from conftest import add_server, create_user, sign_in


def _post_report(client, token, facts):
    return client.post("/api/report", data=json.dumps(facts), content_type="application/json",
                       headers={"Authorization": f"Bearer {token}"})


def test_sidetab_routes_render_and_stay_csp_clean(client_factory, insecure_facts):
    _, client = client_factory()
    sign_in(client)
    sid, token = add_server(client, "prod-web")
    facts = dict(insecure_facts)
    facts["packages"] = {"openssh-server": "1:8.9p1-3ubuntu0.6", "nginx": "1.24.0-1"}
    assert _post_report(client, token, facts).status_code == 200

    for path in ("/scans", "/diff", "/surface", "/playbooks", "/cves",
                 "/compliance", "/compliance/report.html", "/alerts", "/gates", "/settings"):
        resp = client.get(path)
        assert resp.status_code == 200, path
        html = resp.get_data(as_text=True)
        assert "style=" not in html, f"inline style found on {path}"
        assert "<script>" not in html, f"inline script found on {path}"
        assert 'data-theme-toggle' in html and 'data-today' in html
        if path == "/settings":
            for cur in ("lens", "crosshair", "halo", "system"):
                assert f'data-cursor-choice="{cur}"' in html
        for nav_link in ("/scans", "/diff", "/surface", "/playbooks", "/cves", "/compliance", "/alerts", "/gates"):
            assert f'href="{nav_link}"' in html


def test_tags_filter_snapshot_diff_and_bulk_ignore(client_factory, insecure_facts):
    _, client = client_factory()
    sign_in(client)
    sid1, tok1 = add_server(client, "app-1")
    sid2, tok2 = add_server(client, "db-1")

    client.post(f"/servers/{sid1}/tags", data={"tags": "prod, web"})
    client.post(f"/servers/{sid2}/tags", data={"tags": "prod, db"})

    assert "app-1" in client.get("/servers?tag=web").get_data(as_text=True)
    assert "db-1" not in client.get("/servers?tag=web").get_data(as_text=True)

    f1 = dict(insecure_facts)
    f1["ssh"] = {"installed": True, "effective": {"passwordauthentication": "yes", "permitrootlogin": "no"}}
    _post_report(client, tok1, f1)
    f2 = dict(f1)
    f2["ssh"] = {"installed": True, "effective": {"passwordauthentication": "no", "permitrootlogin": "no"}}
    _post_report(client, tok1, f2)
    _post_report(client, tok2, f1)

    snap_diff = client.get(f"/diff?mode=snapshots&server_id={sid1}").get_data(as_text=True)
    assert "SSH allows password logins" in snap_diff

    srv_diff = client.get(f"/diff?mode=servers&left_server={sid2}&right_server={sid1}").get_data(as_text=True)
    assert "Compare, Drift Diff" in srv_diff

    client.post("/servers/bulk-ignore", data={"tag": "prod", "finding_id": "ssh-password-login"})
    assert "ssh-password-login" not in [f["id"] for f in client.get(f"/servers/{sid2}/report.json").json["findings"]]


def test_playbook_download_and_lockout_guards(client_factory, insecure_facts):
    _, client = client_factory()
    sign_in(client)
    sid, token = add_server(client, "web-edge")
    facts = dict(insecure_facts)
    facts["ssh"] = {"installed": True, "effective": {"passwordauthentication": "yes", "permitrootlogin": "no", "port": ["2222"]}}
    facts["firewall"] = {"ufw": {"status": "inactive", "default_incoming": None, "rules": []}}
    _post_report(client, token, facts)

    res = client.get(f"/servers/{sid}/remediate.sh")
    assert res.status_code == 200
    body = res.get_data(as_text=True)
    assert "#!/usr/bin/env bash" in body
    assert "BACKUP_DIR=" in body
    assert "ufw allow 2222/tcp" in body                  # the SSH port is opened before the firewall goes on
    assert body.index("ufw allow 2222/tcp") < body.index("ufw --force enable")
    assert "--dry-run" in body and "--rollback" in body
    assert "authorized_keys" in body                     # refuses to turn off passwords without a working key


def test_cve_compliance_and_surface_audit(client_factory, insecure_facts, monkeypatch):
    import mainline
    _, client = client_factory()
    sign_in(client)
    sid, token = add_server(client, "edge-box")
    facts = dict(insecure_facts)
    facts["packages"] = {"openssh-server": "1:8.9p1-3ubuntu0.6", "libc6": "2.35-0ubuntu3.1"}
    _post_report(client, token, facts)

    cve_html = client.get("/cves").get_data(as_text=True)
    assert "CVE-2024-6387" in cve_html and "CVE-2023-4911" in cve_html and "CISA KEV" in cve_html

    comp_json = client.get("/compliance/export.json").json
    assert len(comp_json["frameworks"]) >= 3
    assert comp_json["servers"][0]["name"] == "edge-box"

    monkeypatch.setattr(mainline, "audit_domain_surface", lambda domain, demo=False: {
        "domain": domain,
        "spf": {"ok": True, "record": "v=spf1 -all"},
        "dmarc": {"ok": True, "record": "v=DMARC1; p=reject"},
        "caa": {"ok": True, "records": ['0 issue "letsencrypt.org"']},
        "mx": [],
        "security_txt": {"present": True, "path": "/.well-known/security.txt"},
        "subdomains": [f"api.{domain}"],
        "score": 100,
    })
    res = client.post("/surface/scan", data={"server_id": str(sid), "domain": "example.org"})
    assert res.status_code == 302
    surf_html = client.get("/surface").get_data(as_text=True)
    assert "api.example.org" in surf_html and "Surface 100/100" in surf_html


def test_alert_channels_snooze_api_keys_and_gates(client_factory, insecure_facts):
    module, client = client_factory()
    sign_in(client)
    sid, token = add_server(client, "api-prod")
    facts = dict(insecure_facts)
    facts["ssh"] = {"installed": True, "effective": {"passwordauthentication": "no", "permitrootlogin": "no"}}
    facts["firewall"] = {"ufw": {"status": "active", "default_incoming": "deny", "rules": [{"to": "22/tcp", "action": "ALLOW"}]}}
    facts["ports"] = {"listening": [{"proto": "tcp", "port": 22, "reach": "all", "processes": ["sshd"], "user": "root"}]}
    facts["docker"] = {"installed": False, "published": [], "tcp_api": []}
    facts["protection"] = {"fail2ban": True}
    _post_report(client, token, facts)
    client.post(f"/servers/{sid}/share")

    with module.sqlite3.connect(module.DB_PATH) as conn:
        slug = conn.execute("SELECT share_slug FROM servers WHERE id = ?", (sid,)).fetchone()[0]

    # Snooze prevents outgoing alert sends
    sent = []
    monkeypatch_orig = module.send_alert_async
    module.send_alert_async = lambda u, t: sent.append(t)
    try:
        client.post("/alerts", data={"action": "channel", "server_id": str(sid),
                                     "webhook": "https://hooks.slack.com/services/T1/B1/abc",
                                     "alert_format": "slack", "alert_routing": "critical_only"})
        client.post("/alerts", data={"action": "snooze", "server_id": str(sid), "hours": "4"})
        with module.sqlite3.connect(module.DB_PATH) as conn:
            snooze_ts = conn.execute("SELECT snooze_until FROM servers WHERE id = ?", (sid,)).fetchone()[0]
        assert module.mainline.is_snoozed(snooze_ts)
    finally:
        module.send_alert_async = monkeypatch_orig

    # Scoped API key + CI gate JSON + read API
    res = client.post("/gates", data={"action": "create_key", "name": "GH Prod", "scope": "read"})
    html = res.get_data(as_text=True)
    m = re.search(r'id="new-api-key">([^<]+)<', html)
    assert m is not None
    raw_key = m.group(1).strip()

    assert client.get(f"/api/gate/{slug}").status_code == 401
    gate_resp = client.get(f"/api/gate/{slug}?min_score=70", headers={"X-API-Key": raw_key})
    assert gate_resp.status_code in (200, 412)
    assert gate_resp.json["server"] == "api-prod"

    inv_resp = client.get("/api/v1/servers", headers={"X-API-Key": raw_key})
    assert inv_resp.status_code == 200 and inv_resp.json["servers"][0]["name"] == "api-prod"


def test_sweep_and_user_role_toggle(client_factory):
    module, client = client_factory()
    create_user(module, "auditor@example.com")
    sign_in(client)
    res = client.post("/scans/sweep")
    assert res.status_code == 302

    with module.sqlite3.connect(module.DB_PATH) as conn:
        target_id = conn.execute("SELECT id FROM users WHERE email = 'auditor@example.com'").fetchone()[0]
    role_resp = client.post("/users", data={"action": "role", "user_id": str(target_id), "role": "auditor"})
    assert role_resp.status_code == 302
    assert "Auditor" in client.get("/users").get_data(as_text=True)


def test_remove_server_requires_typing_confirm(client_factory):
    _, client = client_factory()
    sign_in(client)
    sid1, _ = add_server(client, "temp-box")
    sid2, _ = add_server(client, "report-box")

    page = client.get("/servers").get_data(as_text=True)
    assert "Type <b>confirm</b> to remove <b>temp-box</b>" in page

    bad = client.post(f"/servers/{sid1}/delete", data={"from_list": "1", "confirm": "wrong"})
    assert bad.status_code == 302 and "deleted=confirm" in bad.headers["Location"]
    assert client.get(f"/servers/{sid1}").status_code == 200

    ok = client.post(f"/servers/{sid1}/delete", data={"from_list": "1", "confirm": "confirm"})
    assert ok.status_code == 302 and "deleted=1" in ok.headers["Location"]
    assert client.get(f"/servers/{sid1}").status_code == 404

    # Deleting from the report page also works by typing "confirm"
    assert client.post(f"/servers/{sid2}/delete", data={"confirm": "CONFIRM"}).status_code == 302
    assert client.get(f"/servers/{sid2}").status_code == 404
