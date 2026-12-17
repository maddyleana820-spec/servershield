"""Shared test helpers. The dashboard reads its settings when it is imported, so each test that needs
the app gets a freshly imported copy with its own temporary database."""
import importlib
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "server"))
sys.path.insert(0, os.path.join(ROOT, "agent"))

SAMPLE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_facts.json")


@pytest.fixture
def insecure_facts():
    with open(SAMPLE) as f:
        return json.load(f)


@pytest.fixture
def make_app(tmp_path, monkeypatch):
    def factory(password="test-password", **env):
        monkeypatch.setenv("SERVERSHIELD_DB", str(tmp_path / "test.db"))
        monkeypatch.delenv("SECRET_KEY", raising=False)
        monkeypatch.delenv("DASHBOARD_PASSWORD", raising=False)
        for key in ("TRUST_PROXY", "ALLOW_PRIVATE_SCAN", "DEMO_DATA"):
            monkeypatch.delenv(key, raising=False)
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        import app as module
        module = importlib.reload(module)
        module.app.config["TESTING"] = True
        module.FAILED_LOGINS.clear()
        module.SIGNUPS.clear()
        if password is not None:                  # an owner account, like after the first sign-up
            create_user(module, OWNER, password)
        return module
    return factory


@pytest.fixture
def client_factory(make_app):
    def factory(**kwargs):
        module = make_app(**kwargs)
        client = module.app.test_client()
        return module, client
    return factory


OWNER = "owner@example.com"


def create_user(module, email, password="test-password", name=None):
    import sqlite3
    conn = sqlite3.connect(module.DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        return dict(module.accounts.create(conn, email, name or email.split("@")[0], password))
    finally:
        conn.close()


def sign_in(client, password="test-password", email=OWNER):
    return client.post("/login", data={"email": email, "password": password})


def add_server(client, name="test-server"):
    import re
    html = client.post("/servers", data={"name": name}).get_data(as_text=True)
    token = re.search(r"SERVERSHIELD_TOKEN=([A-Za-z0-9_-]+)", html).group(1)
    server_id = int(re.search(r"/servers/(\d+)/status", html).group(1))
    return server_id, token
