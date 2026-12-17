"""v2.3: fixes from the security review, and the features added with them."""
import json
import os
import stat
from datetime import datetime, timedelta, timezone

import pytest

import rules
from conftest import add_server, sign_in


def report(client, token, facts, ip="127.0.0.1"):
    return client.post("/api/report", data=json.dumps(facts), content_type="application/json",
                       headers={"Authorization": f"Bearer {token}"}, environ_base={"REMOTE_ADDR": ip})


def complete_facts():
    return {"running_as_root": True, "os": {"pretty_name": "Ubuntu 24.04 LTS"},
            "ssh": {"installed": True, "effective": {"passwordauthentication": "no"}},
            "ports": {"listening": [{"proto": "tcp", "port": 22, "reach": "all", "processes": ["sshd"]}]},
            "firewall": {"ufw": {"status": "active", "default_incoming": "deny", "rules": [{"to": "22/tcp", "action": "ALLOW"}]}},
            "accounts": {"uid0_users": ["root"], "login_users": ["root"], "empty_password_users": []},
            "protection": {"fail2ban": True}}


# ---------------------------------------------------------------- a fresh install: nobody is signed in

def test_a_fresh_install_asks_for_the_first_account(client_factory):
    _, client = client_factory(password=None)
    assert client.get("/servers").status_code == 302                       # no open dashboard, even locally
    assert client.get("/login").headers["Location"].endswith("/signup")
    remote = {"REMOTE_ADDR": "203.0.113.9"}
    assert client.post("/servers", data={"name": "x"}, environ_base=remote).status_code == 302
    page = client.get("/signup", environ_base=remote).get_data(as_text=True)
    assert "Create account" in page and "Setup code" not in page            # anyone can sign up without a setup code

# ---------------------------------------------------------------- missing data can't earn a good grade

@pytest.mark.parametrize("facts", [{}, {"running_as_root": True}, {"running_as_root": True, "ssh": {"error": "boom"}}])
def test_incomplete_reports_are_capped_at_c(facts):
    findings = rules.evaluate(facts)
    assert "report-incomplete" in {f["id"] for f in findings}
    assert rules.score(findings)[1] in ("C", "D", "F")


def test_a_complete_clean_report_still_gets_an_a():
    findings = rules.evaluate(complete_facts())
    assert rules.score(findings) == (100, "A")


def test_not_running_as_root_costs_points():
    facts = dict(complete_facts(), running_as_root=False)
    assert rules.score(rules.evaluate(facts))[0] < 100


def test_the_ci_gate_fails_an_incomplete_report(client_factory):
    _, client = client_factory()
    sign_in(client)
    server_id, token = add_server(client)
    client.post(f"/servers/{server_id}/share")
    report(client, token, {"running_as_root": True})
    import re
    page = client.get(f"/servers/{server_id}").get_data(as_text=True)
    slug = re.search(r"/r/([A-Za-z0-9_-]{8,64})", page).group(1)
    ci = client.application.test_client()
    fail = ci.get(f"/r/{slug}/gate?min=F")
    assert fail.status_code == 412 and "incomplete" in fail.get_data(as_text=True)
    assert ci.get(f"/r/{slug}/gate?min=F&allow_incomplete=1").status_code == 200
    assert ci.get(f"/r/{slug}/report.json").json["complete"] is False


# ---------------------------------------------------------------- broken reports never crash a page

BROKEN = [{"os": "a string"}, {"ports": {"listening": "x"}}, {"ports": {"listening": [{"port": "22", "reach": "all"}]}},
          {"ports": {"listening": [{"port": 99999}, {"port": True}, "junk"]}},
          {"docker": {"installed": True, "published": [{"host_port": 1}]}},
          {"ssh_activity": {"hourly": "abc", "top_usernames": 5, "top_ips": [["1.2.3.4"]]}},
          {"ssh_keys": {"by_user": {"root": "zz"}}, "running_as_root": True},
          {"accounts": {"login_users": "root"}}, {"firewall": {"ufw": {"rules": "x"}}}, {"network": [1, 2]}]


@pytest.mark.parametrize("facts", BROKEN)
def test_broken_reports_never_crash_the_pages(client_factory, facts):
    _, client = client_factory()
    sign_in(client)
    server_id, token = add_server(client)
    client.post(f"/servers/{server_id}/share")
    assert report(client, token, facts).status_code == 200
    assert client.get(f"/servers/{server_id}").status_code == 200
    assert client.get("/servers").status_code == 200
    assert client.get("/").status_code == 200


def test_clean_facts_keeps_good_data():
    facts = complete_facts()
    assert rules.clean_facts(facts)["ports"]["listening"][0]["port"] == 22
    assert rules.clean_facts({"ports": {"listening": [{"port": "8080"}]}})["ports"]["listening"][0]["port"] == 8080


# ---------------------------------------------------------------- public links show kinds of problems only

def test_public_link_hides_details_fixes_and_usernames(client_factory, insecure_facts):
    module, client = client_factory()
    sign_in(client)
    server_id, token = add_server(client)
    report(client, token, insecure_facts, ip="10.9.8.7")
    client.post(f"/servers/{server_id}/share")
    owner = client.get(f"/servers/{server_id}").get_data(as_text=True)
    import re
    slug = re.search(r"/r/([A-Za-z0-9_-]{8,64})", owner).group(1)
    visitor = module.app.test_client()
    public = visitor.get(f"/r/{slug}").get_data(as_text=True)
    assert "<h3>Fix</h3>" in owner and "<h3>Fix</h3>" not in public
    assert "sshd_config.d" in owner and "sshd_config.d" not in public                   # no commands
    assert "Usernames bots tried" in owner and "Usernames bots tried" not in public
    assert 'id="ports-heading"' not in public
    assert "only shown to the server" in public
    titles = [f["title"] for f in visitor.get(f"/r/{slug}/report.json").json["findings"]]
    assert titles and not any("port " in t or "container" in t for t in titles)


# ---------------------------------------------------------------- token rotation and deleting a server

def test_replacing_the_token_stops_the_old_one(client_factory, insecure_facts):
    _, client = client_factory()
    sign_in(client)
    server_id, old = add_server(client)
    assert report(client, old, insecure_facts).status_code == 200
    import re
    page = client.post(f"/servers/{server_id}/token").get_data(as_text=True)
    new = re.search(r"SERVERSHIELD_TOKEN=([A-Za-z0-9_-]+)", page).group(1)
    assert new != old and "old token has stopped working" in page
    assert report(client, old, insecure_facts).status_code == 401
    assert report(client, new, insecure_facts).status_code == 200


def test_deleting_a_server_needs_its_name(client_factory, insecure_facts):
    module, client = client_factory()
    sign_in(client)
    server_id, token = add_server(client, name="web-1")
    report(client, token, insecure_facts)
    wrong = client.post(f"/servers/{server_id}/delete", data={"confirm": "nope"})
    assert "manage=confirm" in wrong.headers["Location"]
    assert client.get(f"/servers/{server_id}").status_code == 200
    client.post(f"/servers/{server_id}/delete", data={"confirm": "web-1"})
    assert client.get(f"/servers/{server_id}").status_code == 404
    assert report(client, token, insecure_facts).status_code == 401
    with module.sqlite3.connect(module.DB_PATH) as conn:
        assert conn.execute("SELECT COUNT(*) FROM reports").fetchone()[0] == 0


def test_install_page_shows_the_agent_checksum_and_setup_command(client_factory):
    module, client = client_factory()
    sign_in(client)
    page = client.post("/servers", data={"name": "x"}).get_data(as_text=True)
    assert module.AGENT_SHA256 and module.AGENT_SHA256 in page and "sha256sum -c" in page
    assert "--setup" in page and "printf 'SERVERSHIELD_SERVER" not in page


# ---------------------------------------------------------------- an agent that goes quiet

def test_an_agent_that_goes_quiet_sends_one_alert(client_factory, insecure_facts, monkeypatch):
    module, client = client_factory()
    sign_in(client)
    server_id, token = add_server(client)
    sent = []
    monkeypatch.setattr(module, "send_alert_async", lambda url, text: sent.append(text))
    client.post(f"/servers/{server_id}/alerts", data={"webhook": "https://discord.com/api/webhooks/1/abc"})
    report(client, token, insecure_facts)
    sent.clear()
    long_ago = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat(timespec="seconds")
    with module.sqlite3.connect(module.DB_PATH) as conn:
        conn.execute("UPDATE servers SET last_seen_at = ?", (long_ago,))
        conn.commit()
        assert module.check_silent_agents(conn) == 1
        assert module.check_silent_agents(conn) == 0                  # only once
    assert "stopped reporting" in sent[0]
    report(client, token, insecure_facts)
    assert any("reporting again" in text for text in sent)


# ---------------------------------------------------------------- the agent

def test_agent_refuses_plain_http_to_the_internet(monkeypatch):
    import servershield_agent as agent
    monkeypatch.delenv("SERVERSHIELD_ALLOW_HTTP", raising=False)
    assert agent.server_url_problem("https://dash.example") is None
    assert "unencrypted" in agent.server_url_problem("http://dash.example")
    assert agent.server_url_problem("http://127.0.0.1:5000") is None
    assert agent.server_url_problem("http://192.168.1.4:8000") is None
    assert agent.server_url_problem("not a url")
    monkeypatch.setenv("SERVERSHIELD_ALLOW_HTTP", "1")
    assert agent.server_url_problem("http://dash.example") is None


def test_agent_writes_its_settings_for_root_only(tmp_path):
    import servershield_agent as agent
    path = tmp_path / "servershield.env"
    agent.write_config(str(path), "https://dash.example", "a" * 43)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert agent.load_config(str(path)) == {"SERVERSHIELD_SERVER": "https://dash.example", "SERVERSHIELD_TOKEN": "a" * 43}


def test_agent_never_follows_a_redirect():
    import urllib.error
    import urllib.request
    import servershield_agent as agent
    handler = agent._NoRedirects()
    request = urllib.request.Request("https://dash.example/api/report", headers={"Authorization": "Bearer x"})
    with pytest.raises(urllib.error.HTTPError):
        handler.redirect_request(request, None, 302, "Found", {}, "https://elsewhere.example/")
