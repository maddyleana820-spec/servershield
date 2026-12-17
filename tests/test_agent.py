"""The agent's parsers, fed with real-looking command output (no root or real server needed)."""
import time

import pytest

import servershield_agent as agent

SS = """tcp   LISTEN 0      4096   127.0.0.53%lo:53        0.0.0.0:*    users:(("systemd-resolve",pid=595,fd=14))
tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=812,fd=3))
tcp   LISTEN 0      511          0.0.0.0:6379      0.0.0.0:*    users:(("redis-server",pid=900,fd=6))
tcp   LISTEN 0      4096       [::]:5432         [::]:*    users:(("postgres",pid=950,fd=7))
udp   UNCONN 0      0       127.0.0.1:323       0.0.0.0:*    users:(("chronyd",pid=700,fd=5))
"""
UFW = """Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp (OpenSSH)           ALLOW IN    Anywhere
80,443/tcp                 ALLOW IN    Anywhere
"""
LOG = """Invalid user admin from 203.0.113.5 port 50122
Connection closed by invalid user admin 203.0.113.5 port 50122 [preauth]
Failed password for root from 198.51.100.7 port 41234 ssh2
Failed password for root from 198.51.100.7 port 41236 ssh2
Accepted publickey for ubuntu from 203.0.113.200 port 51000 ssh2: ED25519 SHA256:abc
"""
DOCKER = "redis\t0.0.0.0:6380->6379/tcp, :::6380->6379/tcp\ninternal\t127.0.0.1:5000->5000/tcp\n"


@pytest.fixture
def fake_commands(monkeypatch):
    outputs = {}

    def fake_run(cmd, timeout=30):
        joined = " ".join(cmd)
        for prefix, out in outputs.items():
            if joined.startswith(prefix):
                return 0, out, ""
        return None, "", ""

    monkeypatch.setattr(agent, "run", fake_run)
    monkeypatch.setattr(agent, "process_user", lambda pid: "root")
    return outputs


@pytest.mark.parametrize("host,expected", [
    ("0.0.0.0", "all"), ("::", "all"), ("*", "all"), ("127.0.0.1", "local"), ("::1", "local"),
    ("10.0.0.4", "private"), ("192.168.1.5", "private"), ("fe80::1", "link-local"), ("8.8.8.8", "public"),
    ("::ffff:127.0.0.1", "local"),
])
def test_classify_host(host, expected):
    assert agent.classify_host(host) == expected


def test_listening_ports(fake_commands):
    fake_commands["ss -H -tulpn"] = SS
    ports = {(p["port"], p["proto"]): p for p in agent.collect_ports()["listening"]}
    assert ports[(53, "tcp")]["reach"] == "local"
    assert ports[(6379, "tcp")]["reach"] == "all"
    assert ports[(6379, "tcp")]["processes"] == ["redis-server"]
    assert ports[(5432, "tcp")]["reach"] == "all"
    assert ports[(323, "udp")]["reach"] == "local"


def test_ufw_rules(fake_commands):
    fake_commands["ufw status verbose"] = UFW
    ufw = agent.collect_firewall()["ufw"]
    assert ufw["status"] == "active" and ufw["default_incoming"] == "deny"
    assert {r["to"] for r in ufw["rules"]} == {"22/tcp (OpenSSH)", "80,443/tcp"}


def test_ssh_attacks_are_counted_once_per_connection(fake_commands):
    now = time.time()
    fake_commands["journalctl"] = "\n".join(f"{now - 3600 * 2 - 30:.3f} host sshd[1]: {line}" for line in LOG.splitlines())
    activity = agent.collect_ssh_activity()
    assert activity["failed_attempts"] == 3           # admin's two log lines are one connection
    assert activity["unique_ips"] == 2
    assert dict(activity["top_usernames"]) == {"root": 2, "admin": 1}
    assert activity["successful_logins"][0]["user"] == "ubuntu"
    assert sum(activity["hourly"]) == 3 and activity["hourly"][21] == 3


def test_docker_published_ports(fake_commands, monkeypatch):
    monkeypatch.setattr(agent.shutil, "which", lambda exe: "/usr/bin/" + exe)
    fake_commands["docker ps"] = DOCKER
    published = agent.collect_docker()["published"]
    assert {(p["container"], p["host_port"], p["reach"]) for p in published} == {
        ("redis", 6380, "all"), ("internal", 5000, "local")}


def test_sshd_effective_settings_and_cloud_init_override(fake_commands, monkeypatch, tmp_path):
    drop_in = tmp_path / "50-cloud-init.conf"
    drop_in.write_text("PasswordAuthentication yes\n")
    monkeypatch.setattr(agent, "ssh_config_files", lambda: [str(drop_in)])
    monkeypatch.setattr(agent.shutil, "which", lambda exe: "/usr/sbin/" + exe)
    fake_commands["sshd -T"] = "port 22\npermitrootlogin prohibit-password\npasswordauthentication yes\n"
    ssh = agent.collect_ssh()
    assert ssh["effective"]["passwordauthentication"] == "yes"
    assert ssh["password_auth_set_in"] == [{"file": str(drop_in), "value": "yes"}]


def test_config_file(tmp_path):
    conf = tmp_path / "servershield.env"
    conf.write_text("SERVERSHIELD_SERVER=https://example.test\nSERVERSHIELD_TOKEN='abc'\n# comment\n")
    assert agent.load_config(str(conf)) == {"SERVERSHIELD_SERVER": "https://example.test", "SERVERSHIELD_TOKEN": "abc"}


def test_a_broken_check_never_stops_the_report():
    def broken():
        raise RuntimeError("boom")
    assert agent.safe(broken) == {"error": "RuntimeError: boom"}


def test_first_attack_after_boot(monkeypatch):
    boot_ago = 3600.0
    now = time.time()
    lines = [f"{now - boot_ago + 30:.3f} host sshd[1]: Server listening on 0.0.0.0 port 22.\n",
             f"{now - boot_ago + 420:.3f} host sshd[2]: Invalid user admin from 203.0.113.5 port 50122\n",
             f"{now - boot_ago + 900:.3f} host sshd[3]: Failed password for root from 198.51.100.7 port 4 ssh2\n"]

    class FakeProc:
        stdout = iter(lines)
        def kill(self): pass
        def wait(self): pass

    monkeypatch.setattr(agent.shutil, "which", lambda exe: "/usr/bin/" + exe)
    monkeypatch.setattr(agent, "read_text", lambda path, **kw: f"{boot_ago} 100.0" if path == "/proc/uptime" else None)
    monkeypatch.setattr(agent.subprocess, "Popen", lambda *a, **kw: FakeProc())
    first = agent.first_attack_since_boot()
    assert 415 <= first["seconds_after_boot"] <= 425       # the first FAILED login, not the first log line


# ---------------------------------------------------------------- v1.1: SSH keys (fingerprints only)

KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL474ttY6f12ZWO5aDSalCDt/NnBK0vv7eY82r79Gxwc test@laptop"
KEY_FP = "SHA256:dcUREaow/ILmb9q8iNoqfwL5wrc7K97kwtKLHg1spoI"         # what  ssh-keygen -lf  prints for KEY


def test_ssh_key_fingerprints_match_ssh_keygen():
    assert agent.key_fingerprint(KEY) == {"type": "ssh-ed25519", "fingerprint": KEY_FP}
    assert agent.key_fingerprint('from="10.0.0.1",no-pty ' + KEY)["fingerprint"] == KEY_FP     # options first
    assert agent.key_fingerprint("# a comment") is None
    assert agent.key_fingerprint("ssh-ed25519 not*base64") is None


def test_ssh_keys_are_sent_as_fingerprints_only(tmp_path, monkeypatch):
    home = tmp_path / "ubuntu"
    (home / ".ssh").mkdir(parents=True)
    (home / ".ssh" / "authorized_keys").write_text(f"# my laptop\n{KEY}\n{KEY}\n\n")       # duplicates count once
    monkeypatch.setattr(agent, "login_accounts", lambda: [("ubuntu", str(home)), ("nobody-here", str(tmp_path / "x"))])
    monkeypatch.setattr(agent, "authorized_keys_files", lambda: [".ssh/authorized_keys", "%h/.ssh/authorized_keys2"])
    found = agent.collect_ssh_keys()
    assert found == {"by_user": {"ubuntu": [{"type": "ssh-ed25519", "fingerprint": KEY_FP}]}}
    assert "AAAAC3" not in repr(found) and "laptop" not in repr(found)          # no key, no comment


def test_network_addresses_mark_a_server_behind_a_router(monkeypatch):
    import json as _json
    import servershield_agent as agent
    sample = [{"ifname": "lo", "flags": ["LOOPBACK", "UP"], "addr_info": [{"local": "127.0.0.1"}]},
              {"ifname": "enp0s3", "flags": ["UP"], "addr_info": [{"local": "192.168.1.50"}, {"local": "fe80::1"}]}]
    monkeypatch.setattr(agent, "run", lambda cmd, **kw: (0, _json.dumps(sample), ""))
    assert agent.collect_network() == {"addresses": ["192.168.1.50"], "has_public": False}
    sample[1]["addr_info"].append({"local": "8.8.8.8"})
    assert agent.collect_network()["has_public"] is True
