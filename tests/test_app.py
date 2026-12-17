"""The dashboard: sign-in, the agent API, privacy on public links, alerts and security headers."""
import json
import re

from conftest import add_server, sign_in


def report(client, token, facts, ip="127.0.0.1"):
    return client.post("/api/report", data=json.dumps(facts), content_type="application/json",
                       headers={"Authorization": f"Bearer {token}"}, environ_base={"REMOTE_ADDR": ip})


def test_health_and_security_headers(client_factory):
    _, client = client_factory()
    resp = client.get("/health")
    assert resp.json == {"status": "ok"}
    assert "default-src 'none'" in resp.headers["Content-Security-Policy"]
    assert resp.headers["X-Frame-Options"] == "DENY"


def test_dashboard_needs_an_account(client_factory):
    _, client = client_factory()
    assert client.get("/servers").status_code == 302
    assert sign_in(client, "wrong").status_code == 401
    assert sign_in(client).status_code == 302
    assert client.get("/servers").status_code == 200


def test_wrong_passwords_are_rate_limited(client_factory):
    _, client = client_factory()
    for _ in range(5):
        sign_in(client, "wrong")
    assert sign_in(client).status_code == 429          # even the right password waits now


def test_open_redirect_after_sign_in_is_blocked(client_factory):
    _, client = client_factory()
    resp = client.post("/login?next=//evil.example", data={"email": "owner@example.com", "password": "test-password"})
    assert resp.headers["Location"].endswith("/servers")


def test_cross_site_form_posts_are_refused(client_factory):
    _, client = client_factory()
    sign_in(client)
    resp = client.post("/servers", data={"name": "x"}, headers={"Origin": "https://evil.example"})
    assert resp.status_code == 403


def test_agent_report_flow(client_factory, insecure_facts):
    module, client = client_factory()
    sign_in(client)
    server_id, token = add_server(client)
    assert report(client, "wrong-token", insecure_facts).status_code == 401
    assert client.post("/api/report", data="not json", headers={"Authorization": f"Bearer {token}"}).status_code == 400
    resp = report(client, token, insecure_facts)
    assert resp.status_code == 200 and resp.json["grade"] == "F"
    page = client.get(f"/servers/{server_id}").get_data(as_text=True)
    assert "Fix these, in this order" in page
    assert "&lt;script&gt;" in page and "<script>alert" not in page      # attacker-chosen usernames are escaped
    assert client.get(f"/servers/{server_id}/status").json["grade"] == "F"
    # the token is only stored as a hash
    with module.sqlite3.connect(module.DB_PATH) as conn:
        stored = conn.execute("SELECT token_hash FROM servers").fetchone()[0]
    assert stored != token and len(stored) == 64


def test_outside_check_refuses_a_private_agent_address(client_factory, insecure_facts):
    module, client = client_factory()
    sign_in(client)
    server_id, token = add_server(client)
    report(client, token, insecure_facts, ip="10.1.2.3")
    with module.sqlite3.connect(module.DB_PATH) as conn:
        status, result = conn.execute("SELECT status, result_json FROM scans").fetchone()
    assert status == "refused" and "private address" in json.loads(result)["refused"]


def test_public_link_hides_private_details(client_factory, insecure_facts):
    module, client = client_factory()
    sign_in(client)
    server_id, token = add_server(client)
    report(client, token, insecure_facts, ip="10.9.8.7")
    client.post(f"/servers/{server_id}/share")
    slug = re.search(r"/r/([A-Za-z0-9_-]+)", client.get(f"/servers/{server_id}").get_data(as_text=True)).group(1)

    public = client.__class__(module.app).get(f"/r/{slug}").get_data(as_text=True)    # a visitor, not signed in
    assert "10.9.8.7" not in public                      # the server's address
    assert "203.0.113.200" not in public                 # the owner's own login address
    assert "Logins that worked" not in public
    assert "198.51.x.x" in public                        # attackers' addresses, partly hidden
    badge = client.get(f"/r/{slug}/badge.svg")
    assert badge.status_code == 200 and "F 0/100" in badge.get_data(as_text=True)
    assert client.get("/r/not-a-real-link-123").status_code == 404


def test_webhook_addresses_are_strictly_checked(make_app):
    module = make_app()
    good = ["https://discord.com/api/webhooks/123/abc", "https://hooks.slack.com/services/T0/B0/xyz"]
    bad = ["http://discord.com/api/webhooks/1/a", "https://discord.com.evil.example/api/webhooks/1/a",
           "https://127.0.0.1/api/webhooks/1/a", "https://user:pw@discord.com/api/webhooks/1/a",
           "https://discord.com/somewhere-else", "https://discord.com:8443/api/webhooks/1/a", "not a url"]
    assert all(module.valid_webhook(u) for u in good)
    assert not any(module.valid_webhook(u) for u in bad)


def test_alerts_fire_on_new_dangers_only(client_factory, insecure_facts, monkeypatch):
    module, client = client_factory()
    sent = []
    monkeypatch.setattr(module, "send_alert_async", lambda url, text: sent.append(text))
    sign_in(client)
    server_id, token = add_server(client)
    resp = client.post(f"/servers/{server_id}/alerts", data={"webhook": "https://example.com/hook"})
    assert "alerts=bad" in resp.headers["Location"]
    client.post(f"/servers/{server_id}/alerts", data={"webhook": "https://discord.com/api/webhooks/1/abc"})

    report(client, token, insecure_facts)
    assert len(sent) == 1 and "is connected" in sent[0]
    report(client, token, insecure_facts)                # nothing changed: no new alert
    assert len(sent) == 1

    worse = dict(insecure_facts)
    worse["accounts"] = {"uid0_users": ["root"], "empty_password_users": ["guest", "temp"]}
    worse["ssh"] = dict(insecure_facts["ssh"], effective=dict(insecure_facts["ssh"]["effective"], permitemptypasswords="yes"))
    report(client, token, worse)
    assert len(sent) == 2 and "SSH accepts accounts that have no password" in sent[1]
    page = client.get(f"/servers/{server_id}").get_data(as_text=True)
    assert "discord.com/api/webhooks/1/abc" not in page   # the saved webhook is never shown again


def test_demo_mode_never_scans(make_app):
    module = make_app(password=None, DEMO_DATA="1")
    client = module.app.test_client()
    assert "Sample data" in client.get("/").get_data(as_text=True)


def test_duration_filter(make_app):
    duration = make_app().duration
    assert duration(7) == "less than a minute"
    assert duration(420) == "7 minutes"
    assert duration(5400) == "1 hour 30 minutes"
    assert duration(3 * 86400) == "3 days"


def test_a_broken_alert_never_breaks_a_report(client_factory, insecure_facts, monkeypatch):
    module, client = client_factory()

    def explode(*args, **kwargs):
        raise RuntimeError("alert service down")

    monkeypatch.setattr(module, "_check_alerts", explode)
    sign_in(client)
    _, token = add_server(client)
    assert report(client, token, insecure_facts).status_code == 200


def test_report_shows_what_changed_since_the_previous_report(client_factory, insecure_facts):
    _, client = client_factory()
    sign_in(client)
    server_id, token = add_server(client)
    report(client, token, insecure_facts)
    fixed = dict(insecure_facts)
    fixed["accounts"] = {"uid0_users": ["root"], "empty_password_users": []}
    report(client, token, fixed)
    page = client.get(f"/servers/{server_id}").get_data(as_text=True)
    assert "Since the previous report" in page and "2 fixed" in page
    assert "Accounts with no password: guest" in page


def test_sign_ins_expire_after_12_hours(client_factory):
    import os
    module, client = client_factory()
    assert module.app.config.get("SECRET_KEY") is None
    assert not os.path.exists(os.path.join(os.path.dirname(module.DB_PATH), "servershield.secret"))
    sign_in(client)
    assert client.get("/servers").status_code == 200
    with module.sqlite3.connect(module.DB_PATH) as conn:
        conn.execute("UPDATE sessions SET expires_at = ?", (int(module.time.time()) - 60,))
        conn.commit()
    resp = client.get("/servers")
    assert resp.status_code == 302 and "/login" in resp.headers["Location"]
    with module.sqlite3.connect(module.DB_PATH) as conn:
        assert conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0] == 0
    client.set_cookie(module.SESSION_COOKIE, "forged-or-unknown-token")
    assert client.get("/servers").status_code == 302


def test_status_tells_the_report_page_when_results_change(client_factory, insecure_facts):
    _, client = client_factory()
    sign_in(client)
    server_id, token = add_server(client)
    report(client, token, insecure_facts)
    first = client.get(f"/servers/{server_id}/status").json
    page = client.get(f"/servers/{server_id}").get_data(as_text=True)
    assert f'data-signature="{first["signature"]}"' in page and f'data-report-id="{first["report_id"]}"' in page
    report(client, token, insecure_facts)                       # same problems again: nothing to announce
    again = client.get(f"/servers/{server_id}/status").json
    assert again["report_id"] != first["report_id"] and again["signature"] == first["signature"]
    fixed = dict(insecure_facts, accounts={"uid0_users": ["root"], "empty_password_users": []})
    report(client, token, fixed)
    assert client.get(f"/servers/{server_id}/status").json["signature"] != first["signature"]


def test_home_page_counts_real_impact(client_factory, insecure_facts):
    _, client = client_factory()
    assert "attacks today" not in client.get("/").get_data(as_text=True)       # nothing to count yet
    sign_in(client)
    _, token = add_server(client)
    report(client, token, insecure_facts)
    fixed = dict(insecure_facts, accounts={"uid0_users": ["root"], "empty_password_users": []})
    report(client, token, fixed)
    home = client.get("/").get_data(as_text=True)
    assert '<b data-count="1">1</b><span>server</span>' in home
    assert '<b data-count="2">2</b><span>fixed</span>' in home
    assert "attacks today" in home


def test_security_gate_for_ci_pipelines(client_factory, insecure_facts):
    module, client = client_factory()
    sign_in(client)
    server_id, token = add_server(client)
    client.post(f"/servers/{server_id}/share")
    with module.sqlite3.connect(module.DB_PATH) as conn:
        slug = conn.execute("SELECT share_slug FROM servers WHERE id = ?", (server_id,)).fetchone()[0]
    ci = client.__class__(module.app)                     # a CI runner: not signed in

    waiting = ci.get(f"/r/{slug}/gate")
    assert waiting.status_code == 412 and "hasn't sent a report yet" in waiting.get_data(as_text=True)
    report(client, token, insecure_facts, ip="10.9.8.7")      # grade F
    fail = ci.get(f"/r/{slug}/gate?min=D")
    assert fail.status_code == 412 and fail.mimetype == "text/plain"
    assert fail.get_data(as_text=True).startswith("FAIL: test-server: grade F (0/100) is below D")
    assert ci.get(f"/r/{slug}/gate?min=f").status_code == 200                # any grade passes min=F
    assert ci.get(f"/r/{slug}/gate?min=F&max_dangers=0").status_code == 412   # ...unless dangers are capped
    assert ci.get(f"/r/{slug}/gate?min=Z").status_code == 400
    assert ci.get("/r/not-a-real-link-123/gate").status_code == 404

    data = ci.get(f"/r/{slug}/report.json").json
    assert data["grade"] == "F" and data["score"] == 0 and data["counts"]["critical"] >= 1
    assert all(set(f) == {"id", "severity", "title"} for f in data["findings"])
    assert data["checked_at"].endswith("Z") and data["report_url"].endswith(f"/r/{slug}")
    assert "10.9.8.7" not in ci.get(f"/r/{slug}/report.json").get_data(as_text=True)
    page = client.get(f"/servers/{server_id}").get_data(as_text=True)
    assert f"/r/{slug}/gate?min=B&amp;max_dangers=0" in page                   # the copyable workflow step


def test_break_in_signs_and_confirming_them(client_factory, insecure_facts):
    module, client = client_factory()
    sign_in(client)
    server_id, token = add_server(client)
    facts = dict(insecure_facts, running_as_root=True,
                 ssh_keys={"by_user": {"ubuntu": [{"type": "ssh-ed25519", "fingerprint": "SHA256:owner"}]}})
    report(client, token, facts)                                  # the first report sets what is normal
    assert "new-ssh-keys" not in client.get(f"/servers/{server_id}").get_data(as_text=True)
    facts["ssh_keys"] = {"by_user": {"ubuntu": [{"type": "ssh-ed25519", "fingerprint": "SHA256:owner"}],
                                     "root": [{"type": "ssh-rsa", "fingerprint": "SHA256:stranger"}]}}
    report(client, token, facts)
    page = client.get(f"/servers/{server_id}").get_data(as_text=True)
    assert "A new SSH key can log in as root" in page and "These changes were mine" in page
    assert client.post(f"/servers/{server_id}/confirm", data={"kind": "nonsense"}).status_code == 400
    resp = client.post(f"/servers/{server_id}/confirm", data={"kind": "ssh_keys"})
    assert resp.status_code == 302 and resp.headers["Location"].endswith("#fix-heading")
    assert "A new SSH key can log in as root" not in client.get(f"/servers/{server_id}").get_data(as_text=True)
    report(client, token, facts)                                  # the confirmed key stays accepted
    assert "A new SSH key can log in as root" not in client.get(f"/servers/{server_id}").get_data(as_text=True)
    stranger = client.__class__(module.app)
    assert stranger.post(f"/servers/{server_id}/confirm", data={"kind": "ssh_keys"}).status_code == 302   # to login
    with module.sqlite3.connect(module.DB_PATH) as conn:
        baseline = module.json.loads(conn.execute("SELECT baseline_json FROM servers").fetchone()[0])
    assert "root SHA256:stranger" in baseline["ssh_keys"]


def test_time_to_fix_is_measured_from_reports(client_factory, insecure_facts):
    module, client = client_factory()
    sign_in(client)
    server_id, token = add_server(client)
    report(client, token, insecure_facts)
    fixed = dict(insecure_facts, accounts={"uid0_users": ["root"], "empty_password_users": []})
    report(client, token, fixed)
    page = client.get(f"/servers/{server_id}").get_data(as_text=True)
    assert '<span class="fixed-count">2</span> problems fixed so far' in page
    assert "within less than a minute of being found" in page
    home = client.get("/").get_data(as_text=True)
    assert "typical fix" in home and "&lt;1 min" in home
    report(client, token, insecure_facts)                       # the problems come back...
    page = client.get(f"/servers/{server_id}").get_data(as_text=True)
    assert "fixed so far" not in page                            # ...so they no longer count as fixed


def test_outside_problems_only_count_as_fixed_when_checked_from_outside(make_app):
    module = make_app()
    leak = [{"id": "env-file-exposed", "severity": "critical", "title": ".env", "scored": True}]
    with module.sqlite3.connect(module.DB_PATH) as conn:
        conn.execute("INSERT INTO servers (name, token_hash, created_at) VALUES ('s', 'h', '2026-12-11T10:00:00+00:00')")
        for when, findings, scan_id in (("10:00", leak, 1), ("10:15", [], None), ("10:30", [], 2)):
            conn.execute("""INSERT INTO reports (server_id, received_at, source_ip, score, grade, facts_json,
                            findings_json, scan_id) VALUES (1, ?, '203.0.113.9', 80, 'B', '{}', ?, ?)""",
                         (f"2026-12-11T{when}:00+00:00", module.json.dumps(findings), scan_id))
    with module.app.app_context():
        fixes, still_open = module.fix_history(module.db(), 1)
    assert len(fixes) == 1 and not still_open
    assert fixes[0]["fixed_at"].startswith("2026-12-11T10:30") and fixes[0]["seconds"] == 1800    # not at 10:15


def test_short_durations(make_app):
    module = make_app()
    assert [module.short_duration(s) for s in (30, 420, 9000, 36000, 200000)] == \
        ["<1 min", "7 min", "2.5 h", "10 h", "2.3 days"]


def test_simulation_lab_runs_and_keeps_history(client_factory, insecure_facts):
    module, client = client_factory()
    assert client.get("/lab").status_code == 302                                  # sign in first
    sign_in(client)
    assert "Start from a common setup" in client.get("/lab").get_data(as_text=True)
    resp = client.post("/lab/run", data={"source": "preset:student-flask", "horizon": "24h", "campaigns": "200"})
    assert resp.status_code == 302
    first = resp.headers["Location"]
    page = client.get(first).get_data(as_text=True)
    assert "simulated runs of 24 hours ended with a serious break-in" in page and "Fix these, in this order" in page
    fixed = client.post(first + "/fixed").headers["Location"]
    after = client.get(fixed).get_data(as_text=True)
    assert "after the fix plan" in after and "Before the fix plan" in after
    again = client.post(first + "/again").headers["Location"]
    assert again != first and client.get(again).status_code == 200
    md = client.get(first + "/report.md")
    assert md.mimetype == "text/markdown" and "attachment" in md.headers["Content-Disposition"]
    assert md.get_data(as_text=True).startswith("# Simulated attacks: A student's Flask project")
    history = client.get("/lab").get_data(as_text=True)
    assert history.count("A student&#39;s Flask project") >= 3 and "after fixes" in history


def test_simulation_lab_inputs_are_checked(client_factory, insecure_facts):
    _, client = client_factory()
    sign_in(client)
    assert client.post("/lab/run", data={"source": "preset:nope"}).status_code == 400
    assert client.post("/lab/run", data={"source": "rm -rf"}).status_code == 400
    server_id, token = add_server(client)
    waiting = client.post("/lab/run", data={"source": f"server:{server_id}"})
    assert "error=no-report" in waiting.headers["Location"]
    report(client, token, insecure_facts)
    real = client.post("/lab/run", data={"source": f"server:{server_id}"}).headers["Location"]
    assert "Your server&#39;s latest report" in client.get(real).get_data(as_text=True)
    custom = client.post("/lab/run", data={"source": "custom", "switch": ["redis_open", "not-a-switch"],
                                           "title": "<script>x</script>", "campaigns": "999999"})
    page = client.get(custom.headers["Location"]).get_data(as_text=True)
    assert "<script>x</script>" not in page and "&lt;script&gt;" in page
    assert "1,000 simulated runs" in page                                       # unknown counts fall back
    assert client.get("/lab/99999").status_code == 404


def test_public_example_simulation_and_learn_pages(client_factory):
    _, client = client_factory()
    example = client.get("/try/student-flask?seed=7")
    assert example.status_code == 200 and "How this simulation works" in example.get_data(as_text=True)
    same = client.get("/try/student-flask?seed=7").get_data(as_text=True)          # same seed, same simulation
    assert re.sub(r"seed=\d+", "", same) == re.sub(r"seed=\d+", "", example.get_data(as_text=True))
    assert client.get("/try/nothing").status_code == 404
    learn = client.get("/learn").get_data(as_text=True)
    assert "Every check, explained" in learn and "/learn/redis-no-password" in learn
    item = client.get("/learn/redis-no-password").get_data(as_text=True)
    assert "What can go wrong" in item and "In the attack simulation" in item
    assert client.get("/learn/risky-port-").status_code == 404


def test_no_automatic_scan_of_a_router_address(client_factory, insecure_facts):
    """Plan B: a laptop VM reports through the home router. Don't port-scan the home connection by itself."""
    module, client = client_factory()
    sign_in(client)
    server_id, token = add_server(client)
    facts = dict(insecure_facts, network={"addresses": ["192.168.1.50"], "has_public": False})
    report(client, token, facts, ip="8.8.8.8")
    with module.sqlite3.connect(module.DB_PATH) as conn:
        status, result = conn.execute("SELECT status, result_json FROM scans").fetchone()
    assert status == "refused" and "router" in json.loads(result)["refused"]
    assert "8.8.8.8" not in json.loads(result)["refused"]
    page = client.get(f"/servers/{server_id}").get_data(as_text=True)
    assert "has no public address of its own" in page


def test_server_with_its_own_public_address_is_still_scanned(client_factory, insecure_facts, monkeypatch):
    module, client = client_factory()
    started = []
    monkeypatch.setattr(module, "start_scan", lambda *a, **k: started.append(a[2]))
    sign_in(client)
    server_id, token = add_server(client)
    facts = dict(insecure_facts, network={"addresses": ["8.8.8.8"], "has_public": True})
    report(client, token, facts, ip="8.8.8.8")
    assert started == ["8.8.8.8"]


def test_old_agents_without_network_facts_behave_as_before(client_factory, insecure_facts, monkeypatch):
    module, client = client_factory()
    started = []
    monkeypatch.setattr(module, "start_scan", lambda *a, **k: started.append(a[2]))
    sign_in(client)
    server_id, token = add_server(client)
    report(client, token, {k: v for k, v in insecure_facts.items() if k != "network"}, ip="8.8.8.8")
    assert started == ["8.8.8.8"]
