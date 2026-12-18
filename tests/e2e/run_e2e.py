"""End-to-end check of ServerShield's core behaviour on a real Linux machine (run in GitHub Actions).

It starts the real dashboard (gunicorn), creates the admin account, adds a server, downloads the agent and checks
its SHA-256, runs the agent as root against this machine, waits for the outside check, and then checks the grade,
the findings, a deliberately leaky website being caught from outside, the Simulation Lab and the CI gate.

    python tests/e2e/run_e2e.py            # needs: pip install -r server/requirements.txt requests; sudo for the agent

Writes a Markdown summary to $GITHUB_STEP_SUMMARY when it's set. Exit code 1 if any check fails.
"""
import hashlib
import html
import json
import os
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time

import requests

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PORT = int(os.environ.get("E2E_PORT", "8765"))
LEAKY_PORT = 8080                       # one of the ports the outside check always probes
BASE = f"http://127.0.0.1:{PORT}"
results = []


def check(name, ok, detail=""):
    results.append((name, bool(ok), str(detail)[:160]))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)
    return ok


def wait_for(url, seconds=30):
    for _ in range(seconds * 4):
        try:
            if requests.get(url, timeout=2).status_code == 200:
                return True
        except requests.RequestException:
            pass
        time.sleep(0.25)
    return False


def main():
    work = tempfile.mkdtemp(prefix="servershield-e2e-")
    db = os.path.join(work, "servershield.db")
    procs = []
    try:
        # a deliberately careless website: its .env file can be downloaded (fake values)
        site = os.path.join(work, "site")
        os.makedirs(site)
        with open(os.path.join(site, ".env"), "w") as f:
            f.write("DATABASE_URL=postgres://fake:fake@db/fake\nSECRET_KEY=not-a-real-secret\n")
        with open(os.path.join(site, "index.html"), "w") as f:
            f.write("<h1>test site</h1>\n")
        procs.append(subprocess.Popen([sys.executable, "-m", "http.server", str(LEAKY_PORT), "--bind", "127.0.0.1"],
                                      cwd=site, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))

        env = {**os.environ, "SERVERSHIELD_DB": db, "PORT": str(PORT), "ALLOW_PRIVATE_SCAN": "1",
               "PUBLIC_DEMO": "1"}
        procs.append(subprocess.Popen([shutil.which("gunicorn") or "gunicorn", "app:app", "-c", "gunicorn.conf.py",
                                       "--bind", f"127.0.0.1:{PORT}"], cwd=os.path.join(ROOT, "server"), env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        if not check("dashboard starts (gunicorn) and /health answers", wait_for(BASE + "/health")):
            return

        s = requests.Session()
        s.headers["Origin"] = BASE
        r = s.post(BASE + "/signup", data={"name": "CI", "email": "ci@example.org",
                                           "password": "correct horse battery staple"}, allow_redirects=False)
        check("first account is created (admin)", r.status_code == 302, r.status_code)

        page = html.unescape(s.post(BASE + "/servers", data={"name": "github-runner"}).text)
        token = re.search(r"SERVERSHIELD_TOKEN=([A-Za-z0-9_-]+)", page)
        sid = re.search(r"/servers/(\d+)/status", page)
        shown_sha = re.search(r"echo '([0-9a-f]{64})  /opt/servershield", page)
        if not check("server added; install page shows a token", token and sid):
            return
        token, sid = token.group(1), int(sid.group(1))

        agent = s.get(BASE + "/agent/servershield_agent.py").content
        agent_path = os.path.join(work, "servershield_agent.py")
        with open(agent_path, "wb") as f:
            f.write(agent)
        check("downloaded agent matches the SHA-256 on the page",
              shown_sha and hashlib.sha256(agent).hexdigest() == shown_sha.group(1))

        cmd = [sys.executable, "-I", agent_path]
        if os.geteuid() != 0 and shutil.which("sudo"):
            cmd = ["sudo", "-n", f"SERVERSHIELD_SERVER={BASE}", f"SERVERSHIELD_TOKEN={token}", "python3", "-I", agent_path]
        started = time.time()
        p = subprocess.run(cmd, env={**os.environ, "SERVERSHIELD_SERVER": BASE, "SERVERSHIELD_TOKEN": token},
                           capture_output=True, text=True, timeout=300)
        check("real agent runs (read-only) and the dashboard accepts its report", p.returncode == 0,
              (p.stdout + p.stderr).strip().splitlines()[-1] if (p.stdout + p.stderr).strip() else p.returncode)
        check("agent run time", True, f"{time.time() - started:.1f} s")

        conn = sqlite3.connect(db)
        row = conn.execute("SELECT score, grade, facts_json, findings_json FROM reports WHERE server_id = ? "
                           "ORDER BY id DESC LIMIT 1", (sid,)).fetchone()
        if not check("report stored with a grade", row and row[1] in "ABCDF", row and f"{row[1]} ({row[0]}/100)"):
            return
        facts, findings = json.loads(row[2]), json.loads(row[3])
        check("agent ran as root (full checks)", facts.get("running_as_root") is True)
        check("agent reported package versions (for CVE matching)", len(facts.get("packages") or {}) >= 3,
              f"{len(facts.get('packages') or {})} packages")
        bad = [k for k, v in facts.items() if isinstance(v, dict) and "error" in v]
        check("no part of the agent's report failed", not bad, bad or "all sections OK")
        check("findings explained in plain English", findings and all(f.get("title") and f.get("why") for f in findings),
              f"{len(findings)} findings")

        for _ in range(120):                                  # the outside check runs in the background
            st = conn.execute("SELECT status FROM scans WHERE server_id = ? ORDER BY id DESC LIMIT 1", (sid,)).fetchone()
            if st and st[0] in ("done", "error", "refused"):
                break
            time.sleep(0.5)
        check("outside check (scan from outside the server) finished", st and st[0] == "done", st and st[0])
        result = json.loads(conn.execute("SELECT result_json FROM scans WHERE server_id = ? ORDER BY id DESC LIMIT 1",
                                         (sid,)).fetchone()[0] or "{}")
        sites = [w for w in (result.get("web") or {}).get("sites", []) if w.get("port") == LEAKY_PORT]
        env_leak = sites and (sites[0].get("env") or {}).get("exposed")
        check("outside check catches the downloadable .env file", env_leak,
              sites and (sites[0].get("env") or {}).get("names"))

        report_page = s.get(BASE + f"/servers/{sid}").text
        check("report page shows the .env finding", "env file" in report_page.lower())
        s.post(BASE + f"/servers/{sid}/share")
        slug = conn.execute("SELECT share_slug FROM servers WHERE id = ?", (sid,)).fetchone()[0]
        gate = requests.get(BASE + f"/r/{slug}/gate")
        grade_ok = row[1] == "A" and row[0] >= 80
        check("CI gate answers 412 for a failing grade (200 when it passes)",
              gate.status_code == (200 if grade_ok else 412), gate.status_code)
        sim = s.post(BASE + "/lab/run", data={"source": f"server:{sid}"}, allow_redirects=False)
        check("Simulation Lab simulates attacks on this server", sim.status_code == 302 and "/lab/" in sim.headers.get("Location", ""))
        sarif = s.get(BASE + f"/servers/{sid}/report.sarif")
        check("SARIF 2.1.0 export", sarif.ok and sarif.json().get("version") == "2.1.0")
        script = s.get(BASE + f"/servers/{sid}/remediate.sh").text
        script_path = os.path.join(work, "remediate.sh")
        with open(script_path, "w") as f:
            f.write(script)
        check("fix script is valid bash", subprocess.run(["bash", "-n", script_path]).returncode == 0)
        dry = subprocess.run(["bash", script_path, "--dry-run"], capture_output=True, text=True)
        check("fix script --dry-run changes nothing", "Dry run: nothing was changed." in dry.stdout)
        demo = requests.get(BASE + "/demo", allow_redirects=False)
        check("public read-only demo for judges", demo.status_code == 302)
    finally:
        for proc in procs:
            proc.send_signal(signal.SIGTERM)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
    passed = sum(ok for _, ok, _ in results)
    summary = [f"## ServerShield end-to-end check: {passed}/{len(results)} passed", "",
               "Real dashboard, real agent (as root) on this GitHub runner, real outside check against a "
               "deliberately leaky local website.", "", "| Check | Result | Detail |", "|---|---|---|"]
    summary += [f"| {name} | {'✅' if ok else '❌'} | {detail.replace('|', '/')} |" for name, ok, detail in results]
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write("\n".join(summary) + "\n")
    print(f"\n{passed}/{len(results)} checks passed")
    sys.exit(0 if results and passed == len(results) else 1)
