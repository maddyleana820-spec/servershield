"""Tests for ServerShield v5.2 Threat Intel, Deep Hardening, Observatory, MITRE/SARIF/What-If, Vault & Passkeys."""
import hashlib
import importlib
import json
import secrets
import struct

from conftest import add_server, sign_in

import intel
import mainline
import outside
import passkeys
import rules
import servershield_agent as agent
import vault


def _cbor_uint(major, n):
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 256:
        return bytes([(major << 5) | 24, n])
    if n < 65536:
        return bytes([(major << 5) | 25]) + struct.pack(">H", n)
    return bytes([(major << 5) | 26]) + struct.pack(">I", n)


def _cbor_int(val):
    if val >= 0:
        return _cbor_uint(0, val)
    return _cbor_uint(1, -1 - val)


def _cbor_bytes(b):
    return _cbor_uint(2, len(b)) + b


def _cbor_text(s):
    b = s.encode("utf-8")
    return _cbor_uint(3, len(b)) + b


def _cbor_map(pairs):
    out = bytearray(_cbor_uint(5, len(pairs)))
    for k, v in pairs:
        out += _cbor_int(k) if isinstance(k, int) else _cbor_text(k)
        if isinstance(v, int):
            out += _cbor_int(v)
        elif isinstance(v, (bytes, bytearray)):
            out += _cbor_bytes(bytes(v))
        elif isinstance(v, str):
            out += _cbor_text(v)
        else:
            out += v
    return bytes(out)


def _der_encode_sig(r, s):
    def _enc_int(val):
        b = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return b"\x02" + bytes([len(b)]) + b

    rb, sb = _enc_int(r), _enc_int(s)
    return b"\x30" + bytes([len(rb) + len(sb)]) + rb + sb


def _sign_p256(priv_d, msg):
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    k = secrets.randbelow(passkeys._N - 1) + 1
    pt = passkeys._p_mul(k, (passkeys._GX, passkeys._GY))
    r = pt[0] % passkeys._N
    s = ((z + r * priv_d) * pow(k, passkeys._N - 2, passkeys._N)) % passkeys._N
    return _der_encode_sig(r, s)


def test_intel_osv_kev_epss_enrichment_and_sync(client_factory, insecure_facts, monkeypatch):
    _, client = client_factory()
    sign_in(client)
    sid, token = add_server(client, "intel-node")
    facts = dict(insecure_facts)
    facts["packages"] = {"openssh-server": "1:8.9p1-3ubuntu0.6", "nginx": "1.24.0-1"}
    res = client.post("/api/report", data=json.dumps(facts), content_type="application/json",
                      headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200

    monkeypatch.setattr(intel, "fetch_cisa_kev", lambda timeout=6: ["CVE-2024-6387", "CVE-2024-99999"])
    asked = {}

    def fake_osv(queries, ecosystem, timeout=6):
        asked["names"], asked["ecosystem"] = [q[0] for q in queries], ecosystem
        return {
        "nginx": [{
            "cve": "CVE-2024-99999", "pkg": "nginx", "installed": "1.24.0-1",
            "fixed": "1.24.0-2", "cvss": 8.6, "kev": False,
            "title": "Sample live OSV HTTP/2 vulnerability", "remediation": "apt install nginx",
        }]}
    monkeypatch.setattr(intel, "query_osv_batch", fake_osv)
    monkeypatch.setattr(intel, "fetch_epss_scores", lambda cves, timeout=6: {
        "CVE-2024-6387": {"epss": 0.91, "percentile": 0.99},
        "CVE-2024-99999": {"epss": 0.42, "percentile": 0.97},
    })

    sync_res = client.post("/cves/sync")
    assert sync_res.status_code == 302
    html = client.get("/cves").get_data(as_text=True)
    assert "CVE-2024-99999" in html
    assert "P1 - Critical" in html
    assert "91.0%" in html
    assert "42.0%" in html
    assert "openssh" in asked["names"] and "openssh-server" not in asked["names"]   # OSV knows source package names
    assert asked["ecosystem"].startswith(("Ubuntu:", "Debian:"))


def test_agent_new_collectors_and_deep_rules(monkeypatch):
    def fake_run(cmd):
        if cmd[:3] == ["ip6tables", "-S", "INPUT"]:
            return 0, "-P INPUT ACCEPT\n", ""
        if cmd[:3] == ["iptables", "-S", "INPUT"]:
            return 0, "-P INPUT DROP\n", ""
        if cmd[:3] == ["iptables", "-S", "DOCKER-USER"]:
            return 0, "-N DOCKER-USER\n-A DOCKER-USER -j RETURN\n", ""
        if cmd[:4] == ["ip", "-o", "link", "show"]:
            return 0, "3: wg0: <POINTOPOINT,NOARP,UP> mtu 1420\n", ""
        if cmd[:2] == ["systemd-analyze", "security"]:
            return 0, "nginx.service  7.8 EXPOSED\nsshd.service   2.1 OK\n", ""
        if cmd[:3] == ["docker", "info", "--format"]:
            return 0, "[seccomp apparmor]\n", ""
        if cmd[:3] == ["docker", "ps", "--format"]:
            return 0, "redis\t0.0.0.0:6379->6379/tcp\n", ""
        if cmd[:2] == ["docker", "ps"]:
            return 0, "abc123\n", ""
        if cmd[:2] == ["docker", "inspect"]:
            return 0, json.dumps([{
                "Name": "/redis",
                "HostConfig": {"Privileged": False, "SecurityOpt": ["seccomp=unconfined"], "Memory": 0, "NanoCpus": 0},
                "Config": {"User": "root"},
            }]), ""
        return 1, "", ""

    monkeypatch.setattr(agent, "run", fake_run)
    monkeypatch.setattr(agent.shutil, "which", lambda name: f"/usr/bin/{name}")

    fw = agent.collect_firewall()
    assert fw["ip6tables_input_policy"] == "ACCEPT"
    assert fw["docker_user_enforced"] is False
    assert fw["vpn_interfaces"] == ["wg0"]

    dk = agent.collect_docker()
    assert dk["rootless"] is False
    assert dk["unconfined_containers"] == ["redis"]
    assert dk["unlimited_containers"] == ["redis"]

    sd = agent.collect_systemd_security()
    assert sd["exposed"] == [{"unit": "nginx.service", "exposure": 7.8, "level": "EXPOSED"}]

    # Cloud DMI gate safely returns None outside cloud hardware
    monkeypatch.setattr(agent, "read_text", lambda p: "Dell Inc." if "sys_vendor" in p else "")
    assert agent.collect_cloud() == {"vendor": None, "imdsv1_enabled": None}

    # Evaluate combined facts against new rules
    facts = {
        "running_as_root": True,
        "firewall": fw,
        "docker": dk,
        "systemd": sd,
        "cloud": {"vendor": "amazon", "imdsv1_enabled": True},
    }
    obs = outside.observatory_issues({
        "content-security-policy": "default-src 'self' 'unsafe-inline'",
        "strict-transport-security": "max-age=3600",
        "set-cookie": "session=abc; Path=/",
    }, tls=True)
    assert len(obs) == 3

    findings = rules.evaluate(
        facts,
        outside={"ports": [{"port": 80, "state": "open"}, {"port": 443, "state": "open"}],
                 "open_ports": [80, 443], "web": {"sites": [], "observatory": obs}},
    )
    fids = {f["id"] for f in findings}
    for expected in (
        "ipv6-firewall-open",
        "docker-user-bypass",
        "docker-unconfined-container",
        "docker-no-resource-limits",
        "systemd-service-exposed",
        "cloud-imdsv1-enabled",
        "weak-security-headers",
    ):
        assert expected in fids, f"Missing rule finding {expected}"


def test_domain_surface_dnssec_mtasts_bimi_origin_leak(monkeypatch):
    def fake_txt_doh(name):
        if name == "example.com":
            return ["v=spf1 -all"]
        if name == "_dmarc.example.com":
            return ["v=DMARC1; p=reject"]
        if name == "_mta-sts.example.com":
            return ["v=STSv1; id=20250101"]
        if name == "default._bimi.example.com":
            return ["v=BIMI1; l=https://example.com/logo.svg"]
        return []

    def fake_rec_doh(name, rtype):
        if rtype == "CAA":
            return ["0 issue letsencrypt.org"]
        if rtype == "DS":
            return ["2371 13 2 DEADBEEF"]
        if rtype == "A":
            return ["104.21.10.20"]  # CDN IP differs from direct origin IP
        return []

    monkeypatch.setattr(mainline, "_query_txt_doh", fake_txt_doh)
    monkeypatch.setattr(mainline, "_query_record_doh", fake_rec_doh)
    monkeypatch.setattr(mainline, "_query_ct_subdomains", lambda d: ["api.example.com"])
    monkeypatch.setattr(mainline, "_check_security_txt", lambda d: {"present": True, "path": "/.well-known/security.txt"})
    monkeypatch.setattr(outside, "fetch", lambda ip, port, tls, dom, path, host_header=None: {"status": 200})

    audit = mainline.audit_domain_surface("example.com", demo=False, server_ip="198.51.100.42")
    assert audit["dnssec"]["ok"] is True
    assert audit["mta_sts"]["ok"] is True
    assert audit["bimi"]["ok"] is True
    assert audit["origin_leak"]["leaked"] is True
    assert "198.51.100.42" in audit["origin_leak"]["detail"]


def test_sarif_whatif_mitre_prometheus_and_playbook_rollback(client_factory, insecure_facts):
    _, client = client_factory()
    sign_in(client)
    sid, token = add_server(client, "prod-api")
    assert client.post("/api/report", data=json.dumps(insecure_facts), content_type="application/json",
                       headers={"Authorization": f"Bearer {token}"}).status_code == 200

    # MITRE badge in report HTML
    report_html = client.get(f"/servers/{sid}").get_data(as_text=True)
    assert "ATT&amp;CK T" in report_html
    assert "whatif-panel" in report_html

    # SARIF 2.1.0 download
    sarif_res = client.get(f"/servers/{sid}/report.sarif")
    assert sarif_res.status_code == 200
    sarif = json.loads(sarif_res.get_data(as_text=True))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "ServerShield"
    assert len(sarif["runs"][0]["results"]) > 0

    # What-If non-destructive grade simulation
    before = client.post(f"/servers/{sid}/whatif", json={"fixed": []}).get_json()
    all_fids = [r["ruleId"] for r in sarif["runs"][0]["results"]]
    after = client.post(f"/servers/{sid}/whatif", json={"fixed": all_fids}).get_json()
    assert after["score"] > before["score"]
    assert after["grade"] == "A"

    # Playbook includes --rollback support
    pb = client.get(f"/servers/{sid}/remediate.sh").get_data(as_text=True)
    assert "--rollback" in pb

    # Prometheus /metrics endpoint gated by auth or read X-API-Key
    gate_html = client.post("/gates", data={"action": "create_key", "name": "Prom", "scope": "read"}).get_data(as_text=True)
    import re
    raw_key = re.search(r'id="new-api-key">([^<]+)<', gate_html).group(1).strip()
    client.post("/logout")
    assert client.get("/metrics").status_code == 401
    assert client.get(f"/metrics?api_key={raw_key}").status_code == 400
    m_res = client.get("/metrics", headers={"X-API-Key": raw_key})
    assert m_res.status_code == 200
    body = m_res.get_data(as_text=True)
    assert "servershield_server_score" in body
    assert 'server="prod-api"' in body


def test_vault_encryption_and_sqlite_rate_limits(client_factory, monkeypatch):
    # Transparent when unset
    monkeypatch.delenv("SERVERSHIELD_VAULT_KEY", raising=False)
    assert vault.seal("sk-secret") == "sk-secret"
    assert vault.unseal("sk-secret") == "sk-secret"

    # Encrypted at rest when key set
    monkeypatch.setenv("SERVERSHIELD_VAULT_KEY", "master-passphrase-for-vault")
    sealed = vault.seal("sk-live-secret-123")
    assert sealed.startswith("v1:")
    assert "sk-live" not in sealed
    assert vault.unseal(sealed) == "sk-live-secret-123"

    # Rate limits persist in SQLite rate_limits table across memory clear
    module, client = client_factory()
    sign_in(client)
    with module.app.app_context():
        assert module.rate_limited(module.API_RATE, "unit-bucket-key", 2, 60) is False
        assert module.rate_limited(module.API_RATE, "unit-bucket-key", 2, 60) is False
        # Clear only in-memory dict directly (simulating a second worker process)
        dict.clear(module.API_RATE)
        assert module.rate_limited(module.API_RATE, "unit-bucket-key", 2, 60) is True


def test_webauthn_passkeys_end_to_end(client_factory):
    _, client = client_factory()
    sign_in(client)

    priv_d = secrets.randbelow(passkeys._N - 1) + 1
    pub_x, pub_y = passkeys._p_mul(priv_d, (passkeys._GX, passkeys._GY))
    cred_id = secrets.token_bytes(16)
    cred_id_b64 = passkeys.b64u_encode(cred_id)
    rp_id = "localhost"
    origin = "http://localhost"

    # Begin registration
    reg_begin = client.post("/account/passkey/begin")
    assert reg_begin.status_code == 200
    opts = reg_begin.get_json()
    challenge = opts["challenge"]

    cose_bytes = _cbor_map([(1, 2), (3, -7), (-1, 1), (-2, pub_x.to_bytes(32, "big")), (-3, pub_y.to_bytes(32, "big"))])
    auth_data = (
        hashlib.sha256(rp_id.encode()).digest()
        + bytes([0x41])  # UP + AT
        + struct.pack(">I", 1)
        + b"\x00" * 16
        + struct.pack(">H", len(cred_id))
        + cred_id
        + cose_bytes
    )
    att_obj = _cbor_map([("fmt", "none"), ("attStmt", _cbor_map([])), ("authData", auth_data)])
    client_data = json.dumps({"type": "webauthn.create", "challenge": challenge, "origin": origin}).encode()

    reg_fin = client.post("/account/passkey/complete", json={
        "challenge": challenge,
        "label": "Hardware Token",
        "credential": {
            "id": cred_id_b64,
            "response": {
                "clientDataJSON": passkeys.b64u_encode(client_data),
                "attestationObject": passkeys.b64u_encode(att_obj),
            },
        },
    })
    assert reg_fin.status_code == 200
    assert "Hardware Token" in client.get("/account").get_data(as_text=True)

    # Sign out, then sign back in using the Passkey
    client.post("/logout")
    assert client.get("/servers").status_code == 302

    auth_begin = client.post("/login/passkey/begin", json={"email": "owner@example.com"})
    assert auth_begin.status_code == 200
    a_opts = auth_begin.get_json()
    a_chal = a_opts["challenge"]
    assert a_opts["allowCredentials"][0]["id"] == cred_id_b64

    a_client_data = json.dumps({"type": "webauthn.get", "challenge": a_chal, "origin": origin}).encode()
    a_auth_data = hashlib.sha256(rp_id.encode()).digest() + bytes([0x01]) + struct.pack(">I", 2)
    sig = _sign_p256(priv_d, a_auth_data + hashlib.sha256(a_client_data).digest())

    auth_fin = client.post("/login/passkey/complete", json={
        "challenge": a_chal,
        "credential": {
            "id": cred_id_b64,
            "response": {
                "authenticatorData": passkeys.b64u_encode(a_auth_data),
                "clientDataJSON": passkeys.b64u_encode(a_client_data),
                "signature": passkeys.b64u_encode(sig),
            },
        },
    })
    assert auth_fin.status_code == 200
    assert auth_fin.get_json()["ok"] is True
    assert client.get("/servers").status_code == 200


def test_malware_process_ssh_sysctl_and_web_cors_compose_cipher(monkeypatch):
    # Agent runtime /proc suspicious executable detection
    monkeypatch.setattr(agent.os.path, "isdir", lambda p: p == "/proc")
    monkeypatch.setattr(agent.os, "listdir", lambda p: ["1", "4242", "self"])
    monkeypatch.setattr(
        agent.os,
        "readlink",
        lambda p: "/tmp/xmrig" if "/4242/" in p else "/usr/sbin/sshd",
    )
    monkeypatch.setattr(agent, "read_text", lambda p: "xmrig\n" if "/4242/comm" in p else "")
    procs = agent.collect_processes()
    assert len(procs["suspicious"]) == 1
    assert procs["suspicious"][0]["reason"] == "temp_path"

    # Outside compose_file & CORS reflection detectors
    comp_hit = outside.compose_file({
        "status": 200,
        "headers": {"content-type": "text/yaml"},
        "body": b"services:\n  db:\n    image: postgres:16\n    environment:\n      POSTGRES_PASSWORD: secret\n",
    })
    assert comp_hit == {}

    monkeypatch.setattr(
        outside,
        "fetch",
        lambda ip, port, tls, dom, path, host_header=None, extra_headers=None: {
            "status": 200,
            "headers": {
                "access-control-allow-origin": (extra_headers or {}).get("Origin", ""),
                "access-control-allow-credentials": "true",
            },
            "body": b"ok",
        },
    )
    assert outside.cors_check("203.0.113.10", 443, True, "example.com") is True

    facts = {
        "running_as_root": True,
        "ssh": {
            "installed": True,
            "effective": {
                "passwordauthentication": "no",
                "permitrootlogin": "no",
                "x11forwarding": "yes",
                "maxauthtries": "10",
            },
        },
        "compliance": {"aslr": 2, "tcp_syncookies": 0, "kptr_restrict": 0, "rp_filter": 0, "suid_dumpable": 2},
        "processes": procs,
    }
    ext = {
        "ports": [{"port": 443, "state": "open"}],
        "open_ports": [443],
        "web": {
            "sites": [{
                "port": 443,
                "tls": True,
                "cors_misconfigured": True,
                "leaks": {"compose_file": {"path": "/docker-compose.yml"}},
            }],
            "https": {"valid": True, "weak_cipher": "RC4-SHA (128-bit)"},
        },
    }
    fids = {f["id"] for f in rules.evaluate(facts, outside=ext)}
    for expected in (
        "suspicious-process-running",
        "ssh-weak-options",
        "kernel-sysctl-weak",
        "compose-file-exposed",
        "cors-misconfigured",
        "tls-weak-cipher",
    ):
        assert expected in fids, f"Missing rule finding {expected}"


def test_simulate_new_techniques_incident_brief_and_fleet_summary(client_factory, insecure_facts):
    import simulate

    # Verify new high-impact findings participate in Monte Carlo risk model & greedy plan
    sim_res = simulate.run([
        {"id": "cloud-imdsv1-enabled", "severity": "critical", "why": "IMDSv1 open"},
        {"id": "compose-file-exposed", "severity": "critical", "why": "Compose leaked"},
        {"id": "suspicious-process-running", "severity": "critical", "why": "/tmp/miner"},
        {"id": "cors-misconfigured", "severity": "warning", "why": "CORS wildcard"},
    ], campaigns=150, horizon="7d", seed=42)
    assert sim_res["p_serious"] > 0.5
    assert sim_res["plan"]["steps"]

    # Verify all-switches worst-case server fix_plan reaches 0.0 serious break-in risk & monotonic across all techniques
    import scenarios
    f_all, o_all, _ = scenarios.build([k for k, *_ in scenarios.SWITCHES])
    eval_all = rules.evaluate(f_all, o_all)
    worst = simulate.run(eval_all, campaigns=150, horizon="30d", passwords="weak", seed=42)
    step_ids = {s["id"] for s in worst["plan"]["steps"]}
    after_all = simulate.run([f for f in eval_all if f["id"] not in step_ids], campaigns=150, horizon="30d", passwords="weak", seed=42)
    assert after_all["p_serious"] == 0.0

    _, client = client_factory()
    sign_in(client)
    sid, token = add_server(client, "winner-node")
    assert client.post("/api/report", data=json.dumps(insecure_facts), content_type="application/json",
                       headers={"Authorization": f"Bearer {token}"}).status_code == 200

    # Brief markdown download & quiet button link on report page
    report_html = client.get(f"/servers/{sid}").get_data(as_text=True)
    assert f"/servers/{sid}/brief.md" in report_html
    brief = client.get(f"/servers/{sid}/brief.md")
    assert brief.status_code == 200
    md = brief.get_data(as_text=True)
    assert "# ServerShield Security & Triage Brief: winner-node" in md
    assert "ATT&CK" in md

    # Fleet summary API (session + API key)
    fleet_sess = client.get("/api/v1/fleet/summary").get_json()
    assert fleet_sess["total_servers"] == 1
    assert fleet_sess["graded_servers"] == 1

    import re
    gate_html = client.post("/gates", data={"action": "create_key", "name": "SIEM", "scope": "read"}).get_data(as_text=True)
    raw_key = re.search(r'id="new-api-key">([^<]+)<', gate_html).group(1).strip()
    client.post("/logout")
    assert client.get("/api/v1/fleet/summary").status_code == 401
    assert client.get(f"/api/v1/fleet/summary?api_key={raw_key}").status_code == 400
    api_res = client.get("/api/v1/fleet/summary", headers={"X-API-Key": raw_key})
    assert api_res.status_code == 200
    assert api_res.get_json()["servers"][0]["name"] == "winner-node"

