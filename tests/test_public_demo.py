"""The public judge demo (PUBLIC_DEMO=1): one click into sample servers, read-only, and kept apart from real accounts."""
from conftest import OWNER, add_server, sign_in

REMOTE = {"REMOTE_ADDR": "203.0.113.50"}


def demo_client(make_app, **env):
    module = make_app(PUBLIC_DEMO="1", **env)
    return module, module.app.test_client()


def enter(client):
    resp = client.get("/demo", environ_base=REMOTE)
    assert resp.status_code == 302 and "/servers" in resp.headers["Location"]
    return resp


def test_demo_is_off_unless_switched_on(make_app):
    module = make_app()
    client = module.app.test_client()
    assert client.get("/demo", environ_base=REMOTE).status_code == 404
    assert "Explore the live demo" not in client.get("/", environ_base=REMOTE).get_data(as_text=True)


def test_a_visitor_from_anywhere_sees_the_sample_dashboard(make_app):
    module, client = demo_client(make_app)
    assert "Explore the live demo" in client.get("/", environ_base=REMOTE).get_data(as_text=True)
    enter(client)
    page = client.get("/servers?welcome=demo", environ_base=REMOTE).get_data(as_text=True)
    for name in ("sample-team-website", "sample-college-project", "sample-demo-vps"):
        assert name in page
    assert "Live demo with sample data" in page and "Welcome to the live demo" in page
    with module.sqlite3.connect(module.DB_PATH) as conn:
        demo_id = conn.execute("SELECT id FROM users WHERE role = 'demo'").fetchone()[0]
        server_ids = [r[0] for r in conn.execute("SELECT id FROM servers WHERE owner_id = ?", (demo_id,))]
    for server_id in server_ids:
        assert client.get(f"/servers/{server_id}", environ_base=REMOTE).status_code == 200
    for path in ("/lab", "/settings", "/alerts", "/gates", "/account", "/assistant"):
        assert client.get(path, environ_base=REMOTE).status_code == 200, path


def test_the_demo_cannot_change_anything(make_app):
    module, client = demo_client(make_app)
    enter(client)
    with module.sqlite3.connect(module.DB_PATH) as conn:
        server_id = conn.execute("SELECT s.id FROM servers s JOIN users u ON u.id = s.owner_id WHERE u.role = 'demo'").fetchone()[0]
        before = conn.execute("SELECT COUNT(*) FROM servers").fetchone()[0]
    for path, data in [("/servers", {"name": "x"}), (f"/servers/{server_id}/delete", {}), (f"/servers/{server_id}/token", {}),
                       (f"/servers/{server_id}/share", {}), ("/settings", {"action": "x"}), ("/account", {"action": "delete"}),
                       (f"/servers/{server_id}/scan", {}), ("/assistant/ask", {"q": "hi"})]:
        assert client.post(path, data=data, environ_base=REMOTE).status_code == 403, path
    assert client.get("/users", environ_base=REMOTE).status_code == 404
    with module.sqlite3.connect(module.DB_PATH) as conn:
        assert conn.execute("SELECT COUNT(*) FROM servers").fetchone()[0] == before


def test_the_demo_can_run_simulations(make_app):
    module, client = demo_client(make_app)
    enter(client)
    resp = client.post("/lab/run", data={"source": "preset:student-flask"}, environ_base=REMOTE)
    assert resp.status_code == 302 and "/lab/" in resp.headers["Location"]
    assert client.get(resp.headers["Location"], environ_base=REMOTE).status_code == 200


def test_the_demo_account_cannot_sign_in_with_a_password(make_app):
    module, client = demo_client(make_app)
    resp = client.post("/login", data={"email": module.accounts.DEMO_EMAIL, "password": ""}, environ_base=REMOTE)
    assert resp.status_code == 401


def test_the_demo_stays_apart_from_real_accounts(make_app):
    module, demo = demo_client(make_app)
    owner = module.app.test_client()
    sign_in(owner)
    add_server(owner, "my-real-box")
    enter(demo)
    assert "my-real-box" not in demo.get("/servers", environ_base=REMOTE).get_data(as_text=True)
    page = owner.get("/servers").get_data(as_text=True)
    assert "my-real-box" in page and "sample-demo-vps" not in page
    users = owner.get("/users").get_data(as_text=True)
    assert OWNER in users and module.accounts.DEMO_EMAIL not in users           # the demo isn't listed
    assert owner.get("/demo").headers["Location"].endswith("/servers")      # never replaces a real sign-in
    assert "my-real-box" in owner.get("/servers").get_data(as_text=True)


def test_a_fresh_install_with_the_demo_still_asks_for_its_first_admin(make_app):
    module = make_app(password=None, PUBLIC_DEMO="1")
    client = module.app.test_client()
    assert client.get("/login").headers["Location"].endswith("/signup")
    data = {"name": "Asha", "email": "asha@example.com", "password": "correct horse battery"}
    client.post("/signup", data=data)
    with module.sqlite3.connect(module.DB_PATH) as conn:
        assert conn.execute("SELECT role FROM users WHERE email = 'asha@example.com'").fetchone()[0] == "admin"
        assert conn.execute("""SELECT COUNT(*) FROM servers s JOIN users u ON u.id = s.owner_id
                               WHERE u.email = 'asha@example.com'""").fetchone()[0] == 0  # no sample servers for her


def test_demo_servers_are_never_scanned(make_app):
    module, _ = demo_client(make_app)
    with module.sqlite3.connect(module.DB_PATH) as conn:
        conn.row_factory = module.sqlite3.Row
        assert module.scheduled_outside_sweep(conn, force=True) == 0


def test_leaving_the_demo_to_make_a_real_account(make_app):
    module, client = demo_client(make_app)
    enter(client)
    page = client.get("/servers", environ_base=REMOTE).get_data(as_text=True)
    assert "Create an account" in page and 'action="/servers"' not in page   # no dead-end "Add server" form
    assert client.get("/signup", environ_base=REMOTE).status_code == 200     # signs the demo out, shows the form
    data = {"name": "Judge", "email": "judge@example.org", "password": "correct horse battery"}
    resp = client.post("/signup", data=data, environ_base=REMOTE)
    assert resp.status_code == 302
    with module.sqlite3.connect(module.DB_PATH) as conn:
        assert conn.execute("SELECT role FROM users WHERE email = 'judge@example.org'").fetchone()[0] == "user"
    assert "sample-demo-vps" not in client.get("/servers", environ_base=REMOTE).get_data(as_text=True)
