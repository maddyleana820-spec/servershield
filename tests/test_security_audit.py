"""Security audit regression tests covering headers, CORS, XSS, RBAC, rate limits, DB pragmas, and secrets."""
import json

from conftest import add_server, create_user, sign_in


def test_security_headers_cors_and_debug_off(client_factory, insecure_facts):
    module, client = client_factory()
    assert module.app.debug is False and module.app.config["DEBUG"] is False

    sign_in(client)
    sid, token = add_server(client, "sec-box")
    client.post("/api/report", data=json.dumps(insecure_facts), content_type="application/json",
                headers={"Authorization": f"Bearer {token}"})
    client.post(f"/servers/{sid}/share")
    with module.sqlite3.connect(module.DB_PATH) as conn:
        slug = conn.execute("SELECT share_slug FROM servers WHERE id = ?", (sid,)).fetchone()[0]

    resp = client.get("/servers", headers={"Origin": "https://evil.example"})
    assert resp.status_code == 200
    assert "Access-Control-Allow-Origin" not in resp.headers
    assert resp.headers.get("X-Frame-Options") == "DENY"
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("Referrer-Policy") == "no-referrer"
    assert resp.headers.get("Cross-Origin-Opener-Policy") == "same-origin"
    assert resp.headers.get("Cross-Origin-Resource-Policy") == "same-origin"
    assert resp.headers.get("X-Permitted-Cross-Domain-Policies") == "none"
    assert "object-src 'none'" in resp.headers.get("Content-Security-Policy", "")
    assert "no-store" in resp.headers.get("Cache-Control", "")

    preflight = client.open("/servers", method="OPTIONS", headers={"Origin": "https://evil.example"})
    assert preflight.status_code == 204
    assert "Access-Control-Allow-Origin" not in preflight.headers

    assert client.post("/servers", data={"name": "csrf"}, headers={"Sec-Fetch-Site": "cross-site"}).status_code == 403

    badge = client.get(f"/r/{slug}/badge.svg")
    assert badge.status_code == 200
    assert badge.headers.get("Cross-Origin-Resource-Policy") == "cross-origin"


def test_admin_routes_hidden_from_unauthenticated_and_auditors(client_factory):
    module, admin = client_factory()
    create_user(module, "auditor@example.com")
    with module.sqlite3.connect(module.DB_PATH) as conn:
        auditor_id = conn.execute("SELECT id FROM users WHERE email = 'auditor@example.com'").fetchone()[0]

    # Visitors: managing accounts is hidden (404); the per-account tools the public feature pages link to ask
    # them to sign in, like every other signed-in page, instead of a dead-end 404.
    guest = module.app.test_client()
    assert guest.get("/users").status_code == 404
    for path in ("/gates", "/alerts", "/settings"):
        resp = guest.get(path)
        assert resp.status_code == 302 and "/login?next=" in resp.headers["Location"]
    for post_path in ("/scans/sweep", "/surface/scan", "/servers/bulk-ignore"):
        assert "/login" in guest.post(post_path, data={}).headers["Location"]

    sign_in(admin)
    assert admin.post("/users", data={"action": "role", "user_id": str(auditor_id), "role": "auditor"}).status_code == 302

    auditor = module.app.test_client()
    sign_in(auditor, email="auditor@example.com")
    # Auditor can view read-only dashboard pages, but receives 404 on admin routes
    assert auditor.get("/servers").status_code == 200
    assert auditor.get("/compliance").status_code == 200
    for hidden in ("/users", "/gates", "/alerts", "/settings"):
        assert auditor.get(hidden).status_code == 404
    for post_hidden in ("/scans/sweep", "/surface/scan", "/servers/bulk-ignore"):
        assert auditor.post(post_hidden, data={}).status_code == 404
    assert 'href="/users"' not in auditor.get("/servers").get_data(as_text=True)


def test_xss_escaping_and_exposed_files_blocked(client_factory, insecure_facts):
    _, client = client_factory()
    sign_in(client)
    payload = "<script>alert('xss')</script>"
    sid, token = add_server(client, payload)
    facts = dict(insecure_facts)
    facts["hostname"] = payload
    client.post("/api/report", data=json.dumps(facts), content_type="application/json",
                headers={"Authorization": f"Bearer {token}"})
    client.post(f"/servers/{sid}/notes", data={"notes": payload})

    html = client.get(f"/servers/{sid}").get_data(as_text=True)
    assert "<script>alert('xss')</script>" not in html
    assert "&lt;script&gt;alert" in html

    for sensitive in ("/static/../app.py", "/static/../servershield.db", "/static/.env", "/.env", "/.git/config"):
        assert client.get(sensitive).status_code == 404


def test_api_key_query_param_rejection_and_rate_limiting(client_factory):
    module, client = client_factory()
    sign_in(client)
    res = client.post("/gates", data={"action": "create_key", "name": "CI", "scope": "read"})
    import re
    raw_key = re.search(r'id="new-api-key">([^<]+)<', res.get_data(as_text=True)).group(1).strip()

    assert client.post("/api/report?token=leak", data="{}", content_type="application/json").status_code == 400
    assert client.get(f"/api/v1/servers?api_key={raw_key}").status_code == 400
    assert f"{raw_key[:7]}…" in client.get("/gates").get_data(as_text=True)
    assert raw_key not in client.get("/gates").get_data(as_text=True)

    module.API_RATE.clear()
    for _ in range(20):
        assert client.post("/scans/sweep").status_code == 302
    assert client.post("/scans/sweep").status_code == 429


def test_sqlite_security_pragmas_and_scrypt_hashing(client_factory):
    module, _ = client_factory()
    with module.app.app_context():
        conn = module.db()
        assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        assert conn.execute("PRAGMA trusted_schema").fetchone()[0] == 0
        assert conn.execute("PRAGMA secure_delete").fetchone()[0] == 1

    hashed = module.accounts.hash_password("correct horse battery")
    assert hashed.startswith("scrypt:32768:8:1$")
