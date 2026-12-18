"""v8.1 fixes: distro-aware CVE matching, safe fix scripts, real email DNS checks, and Telegram alerts."""
import json
import os
import re
import shutil
import subprocess

import pytest

import intel
import mainline
import rules
import servershield_agent as agent

SAMPLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_facts.json")


def facts_for(distro, version, packages=None, kernel=None):
    return {"os": {"id": distro, "version_id": version, "kernel": kernel}, "packages": packages or {}}


# ---------------------------------------------------------------- CVE matching

@pytest.mark.parametrize("a, b, want", [
    ("1:9.6p1-3ubuntu13", "1:9.6p1-3ubuntu13.3", -1), ("1:9.6p1-3ubuntu13.5", "1:9.6p1-3ubuntu13.3", 1),
    ("3.0.15-1~deb12u1", "3.0.15-1", -1), ("1.0~rc1", "1.0", -1), ("1.0+b1", "1.0", 1),
    ("5:7.0.15-1", "7.9", 1), ("2.35-0ubuntu3.8", "2.35-0ubuntu3.4", 1), ("6.8.0-49", "6.8.0-31.31", 1),
    ("1.2a-1", "1.2-1", 1), ("0:1.0", "1.0", 0),
])
def test_versions_compare_like_dpkg(a, b, want):
    assert mainline.dpkg_compare(a, b) == want


def test_patched_ubuntu_packages_are_not_reported():
    patched = facts_for("ubuntu", "24.04", {"openssh-server": "1:9.6p1-3ubuntu13.5", "libc6": "2.39-0ubuntu8.12",
                                             "xz-utils": "5.6.1+really5.4.5-1ubuntu0.4"}, kernel="6.8.0-90-generic")
    assert mainline.match_cves(patched) == []
    assert mainline.match_cves(facts_for("ubuntu", "22.04", {"libc6": "2.35-0ubuntu3.8"})) == []


def test_unpatched_packages_are_reported_with_the_distros_fixed_version():
    hits = mainline.match_cves(facts_for("ubuntu", "24.04", {"openssh-server": "1:9.6p1-3ubuntu13"}))
    assert [(h["cve"], h["fixed"], h["confidence"]) for h in hits] == [("CVE-2024-6387", "1:9.6p1-3ubuntu13.3", "distro")]
    assert [h["cve"] for h in mainline.match_cves(facts_for("ubuntu", "22.04", {}, kernel="5.15.0-100-generic"))] == ["CVE-2024-1086"]


def test_other_releases_fall_back_to_upstream_and_say_so():
    hits = mainline.match_cves(facts_for("rocky", "9", {"openssh-server": "8.7p1-38.el9"}))
    assert {h["cve"] for h in hits} == {"CVE-2024-6387", "CVE-2023-38408"}
    assert all(h["confidence"] == "upstream" and "may already have patched" in h["note"] for h in hits)
    assert mainline.match_cves(facts_for("ubuntu", "20.04", {"openssh-server": "1:8.2p1-4ubuntu0.11"}))[0]["cve"] != "CVE-2024-6387"


def test_xz_backdoor_only_matches_the_two_poisoned_releases():
    assert [h["cve"] for h in mainline.match_cves(facts_for("debian", "12", {"xz-utils": "5.6.1-1"}))] == ["CVE-2024-3094"]
    assert mainline.match_cves(facts_for("debian", "12", {"xz-utils": "5.6.1+really5.4.5-1"})) == []


def test_osv_gets_source_package_names_and_the_release():
    assert mainline.osv_ecosystem(facts_for("ubuntu", "24.04")) == "Ubuntu:24.04:LTS"
    assert mainline.osv_ecosystem(facts_for("ubuntu", "24.10")) == "Ubuntu:24.10"
    assert mainline.osv_ecosystem(facts_for("debian", "12")) == "Debian:12"
    assert mainline.osv_ecosystem(facts_for("rocky", "9")) is None
    names = [q[0] for q in mainline.osv_queries(facts_for("ubuntu", "24.04", {"openssh-server": "1", "libc6": "2",
                                                                               "docker-ce": "5:27", "libssl3t64": "3"}))]
    assert names == ["glibc", "openssl", "openssh"]


def test_osv_batch_answers_become_cve_hits(monkeypatch):
    sent = {}

    def fake_fetch(url, payload=None, timeout=6):
        sent["body"] = payload
        return {"results": [{"vulns": [{"id": "UBUNTU-CVE-2024-6387"}, {"id": "USN-6859-1"}, {"id": "UBUNTU-CVE-2024-6387"}]},
                            {}]}
    monkeypatch.setattr(intel, "_fetch_json", fake_fetch)
    out = intel.query_osv_batch([("openssh", "1:9.6p1-3ubuntu13", "openssh-server"), ("glibc", "2.39", "libc6")],
                                "Ubuntu:24.04:LTS")
    assert sent["body"]["queries"][0] == {"package": {"ecosystem": "Ubuntu:24.04:LTS", "name": "openssh"},
                                          "version": "1:9.6p1-3ubuntu13"}
    assert [h["cve"] for h in out["openssh-server"]] == ["CVE-2024-6387"]       # USN notices and repeats skipped
    assert "libc6" not in out


def test_epss_is_never_made_up():
    [hit] = intel.enrich_advisories([{"cve": "CVE-2024-6387", "cvss": 8.1, "kev": False}])
    assert hit["epss"] is None and hit["epss_pct"] is None and hit["tier"] == "P2 - High"
    [hit] = intel.enrich_advisories([{"cve": "CVE-2024-6387", "cvss": 8.1}], epss_map={"CVE-2024-6387": {"epss": 0.5}})
    assert hit["epss_pct"] == 50.0 and hit["tier"] == "P1 - Critical"
    [hit] = intel.enrich_advisories([{"cve": "CVE-2099-1", "cvss": None}])
    assert hit["tier"] == "P2 - High"


def test_agent_reads_packages_even_when_some_are_not_installed(monkeypatch):
    out = ("ii \topenssh-server\t1:9.6p1-3ubuntu13.20\nun \tlibssl3\t\nii \tlibc6\t2.39-0ubuntu8.12\n"
           "rc \tnginx\t1.24.0-2ubuntu7\n")
    monkeypatch.setattr(agent, "run", lambda cmd, *a, **k: (1, out, "dpkg-query: no packages found matching caddy"))
    assert agent.collect_packages() == {"openssh-server": "1:9.6p1-3ubuntu13.20", "libc6": "2.39-0ubuntu8.12"}


# ---------------------------------------------------------------- fix scripts

def insecure_script(**overrides):
    with open(SAMPLE) as f:
        facts = json.load(f)
    facts.update(overrides)
    findings = rules.evaluate(facts)
    return facts, findings, mainline.build_playbook("it's a test box", facts, findings)


def step_bodies(script):
    return re.findall(r"^step_\d+\(\) \{\n(.*?)^\}", script, flags=re.S | re.M)


def test_only_allowlisted_commands_are_ever_run():
    _, findings, script = insecure_script()
    bodies = "\n".join(step_bodies(script))
    for line in bodies.splitlines():
        cmd = line.strip().removesuffix(" || return 1")
        if not cmd:
            continue
        assert re.match(r"(mkdir|printf|check_ssh|install_pkg|apt-get|systemctl|journalctl|timedatectl|sysctl|chmod|"
                        r"echo|ufw)\b", cmd), cmd
    assert "docker compose" not in bodies and "reboot" not in bodies and "rm " not in bodies
    assert "Also fix these by hand" in script and "sudo reboot" in script.split("SERVERSHIELD_MANUAL")[1]


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_every_sample_script_is_valid_bash_and_dry_run_changes_nothing(tmp_path):
    import sample_data  # noqa: F401  (the sample servers' facts come from the same module the demo uses)
    _, _, script = insecure_script()
    path = tmp_path / "remediate.sh"
    path.write_text(script)
    assert subprocess.run(["bash", "-n", str(path)]).returncode == 0
    res = subprocess.run(["bash", str(path), "--dry-run"], capture_output=True, text=True, env={**os.environ, "SUDO_USER": "root"})
    assert res.returncode == 0 and "Dry run: nothing was changed." in res.stdout
    assert "[dry-run] 1/" in res.stdout


def test_lockout_guards():
    _, _, script = insecure_script()
    assert "authorized_keys" in script                         # no key: turning off passwords would lock you out
    assert "you are logged in as root" in script                # turning off root login while logged in as root
    assert "check_ssh 'passwordauthentication no'" in script    # the change must show up in sshd -T, or it's undone
    fw = {"ufw": {"status": "inactive", "default_incoming": None, "rules": []}}
    _, _, script = insecure_script(firewall=fw, ssh={"installed": True, "effective": {"port": ["2222"]}})
    assert script.index("ufw allow 2222/tcp") < script.index("ufw --force enable")


def test_rollback_restores_every_saved_path_and_removes_installed_packages():
    _, _, script = insecure_script()
    assert "--rollback" in script and "restore_path" in script and "installed.list" in script
    assert "/etc/ssh/sshd_config.d" in script and "ufw-was" in script and "perms.list" in script


# ---------------------------------------------------------------- email DNS checks

@pytest.fixture
def fake_dns(monkeypatch):
    def use(records):
        monkeypatch.setattr(mainline, "_query_txt_doh", lambda q: records.get((q, "TXT"), []))
        monkeypatch.setattr(mainline, "_query_record_doh", lambda q, t: records.get((q, t), []))
        monkeypatch.setattr(mainline, "_check_security_txt", lambda d: {"present": False, "path": None})
        monkeypatch.setattr(mainline, "_query_ct_subdomains", lambda d, limit=25: [])
        return mainline.audit_domain_surface("example.org")
    return use


def test_strong_email_setup(fake_dns):
    r = fake_dns({("example.org", "TXT"): ["v=spf1 include:_spf.google.com -all"],
                  ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=reject"],
                  ("google._domainkey.example.org", "TXT"): ["v=DKIM1; k=rsa; p=MIIBIjANBgkq"]})
    assert (r["spf"]["level"], r["dmarc"]["level"], r["dkim"]["level"]) == ("good", "good", "good")
    assert r["dkim"]["selectors"] == ["google"]


def test_weak_email_setups_are_not_called_ok(fake_dns):
    r = fake_dns({("example.org", "TXT"): ["v=spf1 +all"], ("_dmarc.example.org", "TXT"): ["v=DMARC1; p=none"]})
    assert r["spf"]["level"] == "bad" and not r["spf"]["ok"]
    assert r["dmarc"]["level"] == "weak" and not r["dmarc"]["ok"]
    assert r["dkim"]["level"] == "unknown"
    assert fake_dns({("example.org", "TXT"): ["v=spf1 -all", "v=spf1 ~all"]})["spf"]["level"] == "bad"
    assert fake_dns({("example.org", "TXT"): ["v=spf1 include:x"]})["spf"]["level"] == "weak"


def test_long_txt_records_are_joined():
    assert mainline._txt_value('"v=spf1 include:a " "include:b -all"') == "v=spf1 include:a include:b -all"


# ---------------------------------------------------------------- Telegram

TOKEN = "123456789:AAHfakeTokenForTestingOnly_abcdefghijk"


def test_telegram_needs_a_chat_and_sends_it(monkeypatch):
    good = f"https://api.telegram.org/bot{TOKEN}/sendMessage?chat_id=-1001234567890"
    assert mainline.validate_webhook(good)
    assert not mainline.validate_webhook(f"https://api.telegram.org/bot{TOKEN}/sendMessage")
    assert mainline.format_alert_payload(good, "hello")["chat_id"] == "-1001234567890"
    assert mainline.webhook_post_url(good) == f"https://api.telegram.org/bot{TOKEN}/sendMessage"


# ---------------------------------------------------------------- outdated agents (v8.2)

def test_outdated_agents_get_an_update_notice(client_factory, insecure_facts):
    from conftest import add_server, sign_in
    module, client = client_factory()
    sign_in(client)
    sid, token = add_server(client, "old-agent")
    facts = dict(insecure_facts, agent_version="0.2.0")
    client.post("/api/report", data=json.dumps(facts), content_type="application/json",
                headers={"Authorization": f"Bearer {token}"})
    assert module.LATEST_AGENT and module.agent_update({"agent_version": module.LATEST_AGENT}) is None
    page = client.get(f"/servers/{sid}").get_data(as_text=True)
    assert "Update this server's agent" in page and "0.2.0" in page and "/agent/servershield_agent.py -o" in page
    assert "Agent update" in client.get("/servers").get_data(as_text=True)
    facts["agent_version"] = module.LATEST_AGENT
    client.post("/api/report", data=json.dumps(facts), content_type="application/json",
                headers={"Authorization": f"Bearer {token}"})
    assert "Update this server" not in client.get(f"/servers/{sid}").get_data(as_text=True)


def test_review_fixes_bad_input_never_crashes(client_factory, insecure_facts):
    from conftest import add_server, sign_in
    _, client = client_factory()
    sign_in(client)
    sid, token = add_server(client, "x")
    client.post("/api/report", data=json.dumps(insecure_facts), content_type="application/json",
                headers={"Authorization": f"Bearer {token}"})
    assert client.post(f"/servers/{sid}/whatif", json=[1]).status_code == 200
    assert client.post(f"/servers/{sid}/whatif", json={"fixed": 5}).status_code == 200
    assert client.post("/login/passkey/complete", json={"challenge": 5, "credential": "x"}).status_code in (400, 401)
    assert client.post("/account/passkey/complete", json={"challenge": ["x"], "credential": "x"}).status_code == 400
    assert client.post("/lab/run", data={"source": "server:\u00b2"}).status_code == 400
    r = client.post(f"/servers/{sid}/tags", data={"tags": "a", "next": "//evil.example"})
    assert r.headers["Location"].endswith("/servers")
    assert not mainline.validate_webhook("https://169.254.169.254/latest/meta-data/", allow_custom=True)
    assert not mainline.validate_webhook("https://127.0.0.1/x", allow_custom=True)


# ---------------------------------------------------------------- hosting (v8.3)

def test_setup_code_protects_the_first_account_on_a_public_site(make_app):
    module = make_app(password=None, SETUP_CODE="code-from-render")
    client = module.app.test_client()
    remote = {"REMOTE_ADDR": "203.0.113.9"}
    data = {"name": "Stranger", "email": "stranger@example.net", "password": "correct horse battery"}
    assert 'name="setup_code"' in client.get("/signup", environ_base=remote).get_data(as_text=True)
    assert client.post("/signup", data=data, environ_base=remote).status_code == 403
    assert client.post("/signup", data={**data, "setup_code": "wrong"}, environ_base=remote).status_code == 403
    ok = client.post("/signup", data={**data, "setup_code": "code-from-render"}, environ_base=remote)
    assert ok.status_code == 302
    with module.sqlite3.connect(module.DB_PATH) as conn:
        assert conn.execute("SELECT role FROM users").fetchone()[0] == "admin"
    other = module.app.test_client()                       # once the admin exists, no code is asked
    assert 'name="setup_code"' not in other.get("/signup", environ_base=remote).get_data(as_text=True)


def test_without_a_setup_code_nothing_changes(make_app):
    module = make_app(password=None)
    client = module.app.test_client()
    assert 'name="setup_code"' not in client.get("/signup", environ_base={"REMOTE_ADDR": "203.0.113.9"}).get_data(as_text=True)


def test_hosting_files_match_the_app():
    import yaml
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "render.yaml")) as f:
        svc = yaml.safe_load(f)["services"][0]
    env = {e["key"]: e for e in svc["envVars"]}
    assert svc["healthCheckPath"] == "/health" and "gunicorn.conf.py" in svc["startCommand"]
    assert env["TRUST_PROXY"]["value"] == "1" and env["SETUP_CODE"].get("generateValue") is True
    assert env["SERVERSHIELD_VAULT_KEY"].get("generateValue") is True
    conf = {}
    exec(open(os.path.join(root, "server", "gunicorn.conf.py")).read(), conf)
    assert conf["workers"] == 1                             # background jobs must run exactly once


def test_ports_the_host_blocks_are_not_reported_as_filtered(monkeypatch):
    import outside
    monkeypatch.setenv("OUTSIDE_SKIP_PORTS", "25, 465,587,junk,99999")
    assert outside.skipped_ports() == {25, 465, 587}
    probed = []
    monkeypatch.setattr(outside, "probe_port", lambda ip, port: probed.append(port) or "closed")
    monkeypatch.setattr(outside, "web_checks", lambda *a, **k: {"sites": []})
    monkeypatch.setattr(outside, "service_checks", lambda *a, **k: {})
    result = outside.scan("127.0.0.1", allow_private=True)
    assert 25 not in probed and result["skipped_ports"] == [25]
    assert all(row["port"] != 25 for row in result["ports"])


def test_proxy_hops_picks_the_real_visitor_ip(make_app):
    # Two proxies in front: the browser's IP is the second-to-last entry in X-Forwarded-For.
    headers = {"X-Forwarded-For": "198.51.100.7, 203.0.113.250", "X-Forwarded-Proto": "https"}
    for hops, expected in (("1", "203.0.113.250"), ("2", "198.51.100.7")):
        module = make_app(password=None, TRUST_PROXY="1", PROXY_HOPS=hops)
        seen = {}

        @module.app.get(f"/_ip_probe_{hops}")
        def probe(seen=seen):
            from flask import request
            seen["ip"] = request.remote_addr
            return "ok"
        module.app.test_client().get(f"/_ip_probe_{hops}", headers=headers)
        assert seen["ip"] == expected


def test_agent_reads_its_addresses_without_the_ip_command(monkeypatch):
    trie = """Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 10.0.0.5
        /32 host LOCAL
     |-- 127.0.0.1
        /32 host LOCAL
     |-- 9.9.9.9
        /32 host LOCAL
Local:
     |-- 10.0.0.5
        /32 host LOCAL
"""
    inet6 = "00000000000000000000000000000001 01 80 10 80       lo\nfe800000000000000000000000000001 02 40 20 80     eth0\n"
    files = {"/proc/net/fib_trie": trie, "/proc/net/if_inet6": inet6}
    monkeypatch.setattr(agent, "run", lambda *a, **k: (127, "", "ip: not found"))
    monkeypatch.setattr(agent, "read_text", lambda path, *a, **k: files.get(path))
    net = agent.collect_network()
    assert net["addresses"] == ["10.0.0.5", "9.9.9.9"] and net["has_public"] is True
