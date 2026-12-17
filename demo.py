"""
Show ServerShield on your laptop with SAMPLE data, no servers needed:

    pip install -r server/requirements.txt
    python demo.py                      # then open http://127.0.0.1:5000

Every page shows a "Sample data" banner. The sample servers below are made up, but their grades
are not typed in by hand: each sample report goes through the same rules as a real one.
IP addresses come from ranges reserved for documentation (203.0.113.x, 198.51.100.x, 192.0.2.x),
so they belong to nobody.
"""

import os
import sqlite3
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(HERE, "server", "demo.db")
os.environ["SERVERSHIELD_DB"] = DB
os.environ["DEMO_DATA"] = "1"
os.environ.pop("DASHBOARD_PASSWORD", None)   # older versions; accounts replaced it
sys.path.insert(0, os.path.join(HERE, "server"))
if os.path.exists(DB):
    os.remove(DB)

import app as dashboard  # noqa: E402  (creates the database tables)
import sample_data  # noqa: E402


def seed():
    with sqlite3.connect(DB) as conn:
        sample_data.seed(conn)
        conn.commit()
    conn = sqlite3.connect(DB)          # the sample owner: signs in automatically on this machine
    conn.row_factory = sqlite3.Row
    dashboard.accounts.create(conn, "demo@example.com", "Demo owner", "sample-password-2026")
    conn.close()


if __name__ == "__main__":
    seed()
    port_number = int(os.environ.get("PORT", 5000))
    print(f"\n  ServerShield demo with SAMPLE data: http://127.0.0.1:{port_number}\n")
    dashboard.app.run(host="127.0.0.1", port=port_number, debug=False)
