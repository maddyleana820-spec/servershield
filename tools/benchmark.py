"""Measure how fast the dashboard handles the work it does most, on this machine.

Run from the repository root:  python tools/benchmark.py
It uses a temporary database and the sample report in tests/sample_facts.json, and prints a markdown table.
"""
import json
import os
import re
import sqlite3
import statistics
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "server"))
tmp = tempfile.mkdtemp()
os.environ["SERVERSHIELD_DB"] = os.path.join(tmp, "bench.db")
for key in ("PUBLIC_DEMO", "DEMO_DATA", "TRUST_PROXY", "SECRET_KEY"):
    os.environ.pop(key, None)

import app as dashboard  # noqa: E402
import rules  # noqa: E402
import simulate  # noqa: E402


def timed(fn, runs):
    samples = []
    for _ in range(runs):
        start = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - start) * 1000)
    return samples


def row(label, samples):
    first = samples[0]
    rest = samples[1:] or samples
    return (f"| {label} | {statistics.median(rest):.1f} ms | {max(rest):.1f} ms | {first:.1f} ms | "
            f"{len(samples)} |")


facts = json.load(open(os.path.join(ROOT, "tests", "sample_facts.json")))
conn = sqlite3.connect(dashboard.DB_PATH)
conn.row_factory = sqlite3.Row
dashboard.accounts.create(conn, "bench@example.com", "bench", "bench-password-123")
conn.close()
client = dashboard.app.test_client()
client.post("/login", data={"email": "bench@example.com", "password": "bench-password-123"})
html = client.post("/servers", data={"name": "bench"}).get_data(as_text=True)
token = re.search(r"SERVERSHIELD_TOKEN=([A-Za-z0-9_-]+)", html).group(1)
server_id = int(re.search(r"/servers/(\d+)/status", html).group(1))
body = json.dumps(facts)


def post_report():
    r = client.post("/api/report", data=body, content_type="application/json",
                    headers={"Authorization": f"Bearer {token}"}, environ_base={"REMOTE_ADDR": "127.0.0.1"})
    assert r.status_code == 200, r.status_code


def report_page():
    assert client.get(f"/servers/{server_id}").status_code == 200


findings = rules.evaluate(facts)
lines = ["| What | Median | Slowest | First run | Runs |", "|---|---:|---:|---:|---:|",
         row("Agent report accepted and graded (`POST /api/report`)", timed(post_report, 50)),
         row("Server report page rendered (`GET /servers/<id>`)", timed(report_page, 50)),
         row("Attack simulation, 1,000 campaigns", timed(lambda: simulate.run(findings, campaigns=1000, seed=1), 5)),
         row("Attack simulation, 5,000 campaigns", timed(lambda: simulate.run(findings, campaigns=5000, seed=1), 3))]
print(f"Python {sys.version.split()[0]}, {os.cpu_count()} CPUs\n")
print("\n".join(lines))
