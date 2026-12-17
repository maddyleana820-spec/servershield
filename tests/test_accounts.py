"""Accounts: sign-up, sign-in, sessions, admin tools, and each user seeing only their own servers."""
import json

from conftest import OWNER, add_server, create_user, sign_in

REMOTE = {"REMOTE_ADDR": "203.0.113.9"}


def report(client, token, facts):
    return client.post("/api/report", data=json.dumps(facts), content_type="application/json",
                       headers={"Authorization": f"Bearer {token}"})


# ---------------------------------------------------------------- the first account

def test_first_sign_up_on_this_machine_makes_the_admin(client_factory):
    module, client = client_factory(password=None)
    resp = client.post("/signup", data={"name": "Asha", "email": "Asha@Example.com", "password": "correct horse battery"})
    assert resp.status_code == 302 and "/servers" in resp.headers["Location"]
    assert "Welcome, Asha" in client.get(resp.headers["Location"]).get_data(as_text=True)
    with module.sqlite3.connect(module.DB_PATH) as conn:
        email, admin, pw = conn.execute("SELECT email, is_admin, password_hash FROM users").fetchone()
    assert email == "asha@example.com" and admin == 1
    assert pw.startswith("scrypt:") and "correct horse" not in pw              # hashed, never stored as typed


def test_a_remote_first_sign_up_needs_no_setup_code_and_is_admin(client_factory):
    module, client = client_factory(password=None)
    data = {"name": "Eve", "email": "eve@example.com", "password": "correct horse battery"}
    assert client.post("/signup", data=data, environ_base=REMOTE).status_code == 302
    with module.sqlite3.connect(module.DB_PATH) as conn:
        assert conn.execute("SELECT is_admin FROM users WHERE email = 'eve@example.com'").fetchone()[0] == 1


def test_servers_from_before_accounts_go_to_the_first_account(make_app):
    module = make_app(password=None)
    with module.sqlite3.connect(module.DB_PATH) as conn:
        conn.execute("INSERT INTO servers (name, token_hash, created_at) VALUES ('old-box', 'h', '2026-01-01')")
        conn.execute("INSERT INTO settings (key, value) VALUES ('ai_provider', 'openai')")
    user = create_user(module, "first@example.com")
    with module.sqlite3.connect(module.DB_PATH) as conn:
        assert conn.execute("SELECT owner_id FROM servers").fetchone()[0] == user["id"]
        assert conn.execute("SELECT key FROM settings").fetchone()[0] == f"user:{user['id']}:ai_provider"


# ---------------------------------------------------------------- later sign-ups

def test_anyone_can_sign_up_but_only_the_first_account_is_the_site_admin(client_factory):
    module, client = client_factory()
    data = {"name": "Ben", "email": "ben@example.com", "password": "correct horse battery"}
    assert client.post("/signup", data=data, environ_base=REMOTE).status_code == 302
    assert client.get("/servers").status_code == 200                       # full use of their own servers
    assert client.get("/settings").status_code == 200
    assert client.get("/users").status_code == 404                         # but not of other people's accounts
    with module.sqlite3.connect(module.DB_PATH) as conn:
        assert conn.execute("SELECT role FROM users WHERE email = 'ben@example.com'").fetchone()[0] == "user"


def test_a_stranger_who_signs_up_cannot_delete_the_owner(client_factory):
    module, client = client_factory()
    owner_id = module.accounts.by_email(module.sqlite3.connect(module.DB_PATH), OWNER)[0]
    data = {"name": "Mallory", "email": "mallory@example.net", "password": "correct horse battery"}
    client.post("/signup", data=data, environ_base=REMOTE)
    resp = client.post("/users", data={"action": "delete", "user_id": owner_id, "confirm": OWNER}, environ_base=REMOTE)
    assert resp.status_code == 404
    with module.sqlite3.connect(module.DB_PATH) as conn:
        assert conn.execute("SELECT COUNT(*) FROM users WHERE email = ?", (OWNER,)).fetchone()[0] == 1


def test_weak_passwords_and_bad_emails_are_refused(client_factory):
    module, client = client_factory()
    with module.sqlite3.connect(module.DB_PATH) as conn:
        conn.execute("INSERT INTO settings (key, value) VALUES ('signups', 'open')")
    for email, password in [("not-an-email", "correct horse battery"), ("a@example.com", "short"),
                            ("b@example.com", "password123"), ("c@example.com", "aaaaaaaaaaaa")]:
        assert client.post("/signup", data={"name": "x", "email": email, "password": password}).status_code == 400
    taken = client.post("/signup", data={"name": "x", "email": OWNER.upper(), "password": "correct horse battery"})
    assert taken.status_code == 409


# ---------------------------------------------------------------- signing in

def test_wrong_email_and_wrong_password_look_the_same(client_factory):
    _, client = client_factory()
    a = sign_in(client, password="wrong-password")
    b = sign_in(client, email="nobody@example.com")
    assert a.status_code == b.status_code == 401
    assert "don&#39;t match" in a.get_data(as_text=True) and "don&#39;t match" in b.get_data(as_text=True)


def test_guessing_one_account_from_many_addresses_is_limited(client_factory):
    _, client = client_factory()
    for i in range(5):
        client.post("/login", data={"email": OWNER, "password": "wrong"}, environ_base={"REMOTE_ADDR": f"198.51.100.{i}"})
    assert sign_in(client).status_code == 429


def test_changing_the_password_signs_out_other_browsers(client_factory):
    module, laptop = client_factory()
    phone = module.app.test_client()
    sign_in(laptop)
    sign_in(phone)
    resp = laptop.post("/account", data={"action": "password", "current_password": "test-password",
                                         "new_password": "a much better passphrase"})
    assert resp.status_code == 302
    assert laptop.get("/servers").status_code == 200                       # this browser stays signed in
    assert phone.get("/servers").status_code == 302                        # the other one is signed out
    assert sign_in(phone, password="a much better passphrase").status_code == 302


def test_sign_out_everywhere(client_factory):
    module, laptop = client_factory()
    phone = module.app.test_client()
    sign_in(laptop)
    sign_in(phone)
    laptop.post("/account", data={"action": "everywhere"})
    assert laptop.get("/servers").status_code == 302 and phone.get("/servers").status_code == 302


# ---------------------------------------------------------------- each user sees only their own

def test_users_never_see_each_others_servers(client_factory, insecure_facts):
    module, alice = client_factory()
    create_user(module, "bob@example.com")
    bob = module.app.test_client()
    sign_in(alice)
    sign_in(bob, email="bob@example.com")
    server_id, token = add_server(alice, "alice-box")
    report(alice, token, insecure_facts)
    assert "alice-box" in alice.get("/servers").get_data(as_text=True)
    assert "alice-box" not in bob.get("/servers").get_data(as_text=True)
    for path in (f"/servers/{server_id}", f"/servers/{server_id}/status"):
        assert bob.get(path).status_code == 404
    for path, data in ((f"/servers/{server_id}/token", {}), (f"/servers/{server_id}/delete", {"confirm": "alice-box"}),
                       (f"/servers/{server_id}/share", {}), (f"/servers/{server_id}/alerts", {"webhook": ""})):
        assert bob.post(path, data=data).status_code == 404
    assert bob.post("/lab/run", data={"source": f"server:{server_id}"}).status_code == 404
    assert alice.get(f"/servers/{server_id}").status_code == 200           # still there, untouched


def test_simulations_and_ai_settings_are_per_user(client_factory):
    module, alice = client_factory()
    create_user(module, "bob@example.com")
    bob = module.app.test_client()
    sign_in(alice)
    sign_in(bob, email="bob@example.com")
    resp = alice.post("/lab/run", data={"source": "preset:student-flask", "campaigns": "200"})
    sim_id = int(resp.headers["Location"].rsplit("/", 1)[1])
    assert bob.get(f"/lab/{sim_id}").status_code == 404
    alice.post("/settings", data={"action": "save", "provider": "anthropic", "api_key": "sk-ant-alice-0000abcd"})
    assert "…abcd" in alice.get("/settings").get_data(as_text=True)
    assert "…abcd" not in bob.get("/settings").get_data(as_text=True)


def test_home_page_numbers_are_the_signed_in_users_only(client_factory, insecure_facts):
    module, alice = client_factory()
    create_user(module, "bob@example.com")
    bob = module.app.test_client()
    sign_in(alice)
    _, token = add_server(alice)
    report(alice, token, insecure_facts)
    sign_in(bob, email="bob@example.com")
    assert "attacks today" in alice.get("/").get_data(as_text=True)
    assert "attacks today" not in bob.get("/").get_data(as_text=True)
    assert "attacks today" not in module.app.test_client().get("/").get_data(as_text=True)


# ---------------------------------------------------------------- admins

def test_only_site_admins_reach_the_users_page_and_can_promote(client_factory):
    module, admin = client_factory()
    member_row = create_user(module, "member@example.com")
    member = module.app.test_client()
    sign_in(member, email="member@example.com")
    assert member.get("/users").status_code == 404
    sign_in(admin)
    assert "member@example.com" in admin.get("/users").get_data(as_text=True)
    admin.post("/users", data={"action": "role", "user_id": member_row["id"], "role": "admin"})
    assert member.get("/users").status_code == 200


def test_the_site_is_never_left_without_an_admin(client_factory):
    module, admin = client_factory()
    create_user(module, "next@example.com")
    sign_in(admin)
    admin.post("/account", data={"action": "delete", "password": "test-password"})
    with module.sqlite3.connect(module.DB_PATH) as conn:
        assert conn.execute("SELECT role FROM users WHERE email = 'next@example.com'").fetchone()[0] == "admin"


def test_an_admin_adds_a_person_with_a_one_time_password(client_factory):
    module, admin = client_factory()
    sign_in(admin)
    page = admin.post("/users", data={"action": "add", "name": "Chen", "email": "chen@example.com"}).get_data(as_text=True)
    import re
    password = re.search(r"Password: ([a-z0-9-]+)", page).group(1)
    chen = module.app.test_client()
    assert sign_in(chen, password=password, email="chen@example.com").status_code == 302


def test_deleting_an_account_removes_its_servers(client_factory, insecure_facts):
    module, admin = client_factory()
    member = create_user(module, "gone@example.com")
    client = module.app.test_client()
    sign_in(client, email="gone@example.com")
    _, token = add_server(client, "doomed")
    report(client, token, insecure_facts)
    sign_in(admin)
    assert admin.post("/users", data={"action": "delete", "user_id": member["id"], "confirm": "nope"}).status_code == 400
    admin.post("/users", data={"action": "delete", "user_id": member["id"], "confirm": "gone@example.com"})
    with module.sqlite3.connect(module.DB_PATH) as conn:
        assert conn.execute("SELECT COUNT(*) FROM servers").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 0
    assert client.get("/servers").status_code == 302                        # their browser is signed out
    assert report(client, token, insecure_facts).status_code == 401         # and their agent's token is dead


def test_any_account_can_delete_themselves_while_others_remain(client_factory):
    module, admin = client_factory()
    create_user(module, "other@example.com")
    sign_in(admin)
    resp = admin.post("/account", data={"action": "delete", "password": "test-password"})
    assert resp.status_code == 302
    with module.sqlite3.connect(module.DB_PATH) as conn:
        assert conn.execute("SELECT email FROM users").fetchall() == [("other@example.com",)]
