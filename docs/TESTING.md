# How ServerShield is tested

Every push to `main` runs three jobs in GitHub Actions ([workflow](../.github/workflows/tests.yml)). Each job writes
its results (test names, coverage table, lint and security-scan counts, end-to-end steps) to the run's **Summary**
page, under the repository's **Actions** tab.

| Job | What it runs | Passes when |
|---|---|---|
| `quality` | `ruff check .` (pyflakes errors, syntax errors, likely bugs) and `bandit -r server agent -ll` (security scan) | no lint errors, no medium or high security findings |
| `tests` | `pytest` with coverage for `server/` and `agent/` | all 300 tests pass |
| `end-to-end` | `python tests/e2e/run_e2e.py`: the real agent and the real dashboard together | all 20 steps pass |

Results on 18 Dec 2026 (Python 3.13, 4 CPUs): **300 tests passed**, **83% line coverage**, ruff **0 errors**,
bandit **0 high and 0 medium** findings, end-to-end **20 of 20 steps**, accessibility **0 WCAG 2.1 AA violations on
13 pages**.

## Run it yourself

```bash
pip install -r server/requirements.txt pytest pytest-cov ruff bandit requests
python -m pytest -q                                       # 300 tests, under a minute
python -m pytest --cov=server --cov=agent -q              # with coverage
ruff check .
bandit -r server agent -ll
sudo -E python tests/e2e/run_e2e.py                       # the agent needs root for its full checks
python tools/benchmark.py                                 # speed, on your machine
python tools/gen_checks_doc.py                            # regenerate docs/CHECKS.md
```

## The 300 tests, by file

| File | Tests | What they prove |
|---|---:|---|
| `test_outside.py` | 49 | The outside scanner: it refuses private and internal addresses unless the test switch is on, and its detectors (open ports, Redis, `.env` and `.git` downloads, directory listings, debug pages, database backups, metrics endpoints) find what they should, with a no-false-alarm test for each. `.env` detection keeps setting names, never values. Scans only this machine's loopback. |
| `test_simulate.py` | 39 | The Simulation Lab: simulated servers are graded by the real rules; the attack simulation is repeatable with a seed, honest about its assumptions, and its risk drops as problems are fixed. |
| `test_v81_fixes.py` | 34 | Distro-aware CVE matching (`dpkg` version order, Ubuntu/Debian fixed versions), fix scripts (allowlist only, SSH lockout guard, `--dry-run`, `--rollback`), SPF/DMARC/DKIM grading, Telegram alerts, proxy-hop handling, and the agent reading its addresses without the `ip` command. |
| `test_app.py` | 28 | The dashboard: sign-in, the agent API (bad tokens, bad JSON), escaping of attacker-chosen text, privacy on public links, alerts, and security headers (CSP, `X-Frame-Options`). |
| `test_hardening.py` | 26 | Fixes from the security review: incomplete reports capped at C, a report from a non-root agent loses points, broken reports never crash a page, public links hide details, a replaced token stops working, the agent refuses plain HTTP to the internet and never follows a redirect. |
| `test_rules.py` | 26 | Grading rules, including how the outside check confirms or downgrades what the agent reports. |
| `test_agent.py` | 21 | The agent's parsers, fed real-looking command output (no root or real server needed). |
| `test_accounts.py` | 18 | Sign-up, sign-in, sessions, admin tools, and each user seeing only their own servers. |
| `test_assistant.py` | 17 | The AI assistant: the API key never reaches the browser, what the model may see (no IPs, keys or tokens), the chat endpoint. |
| `test_features.py` | 10 | Settings that persist and apply, accepting a risk, notes, JSON export, TOTP two-factor sign-in and the audit log, compliance and drift workflows, sitemap and robots files. |
| `test_public_demo.py` | 9 | The judge demo: one click into sample servers, read-only, kept apart from real accounts. |
| `test_advanced.py` | 8 | Threat intel, deep hardening, Observatory, MITRE/SARIF/What-If, vault and passkeys. |
| `test_mainline.py` | 7 | Every sidebar page renders with no CSP errors; tags and snapshot diffs; fix-script download and lockout guards; CVE, compliance and attack-surface pages; alert channels, snooze, API keys and CI gates; removing a server needs its name typed. |
| `test_security_audit.py` | 5 | Headers, CORS, XSS, role checks, rate limits, database settings, secrets. |
| `test_catalog.py` | 3 | Every finding the rules can report has a plain-English explanation. |
| **Total** | **300** | |

## Coverage

Line coverage measured with `pytest-cov` on 18 Dec 2026. CI prints the same table on every run.

| Module | Coverage | | Module | Coverage |
|---|---:|---|---|---:|
| `catalog.py` | 100% | | `passkeys.py` | 76% |
| `sample_data.py` | 100% | | `outside.py` | 76% |
| `scenarios.py` | 100% | | `assistant.py` | 69% |
| `rules.py` | 96% | | `intel.py` | 65% |
| `accounts.py` | 94% | | `servershield_agent.py` | 58% |
| `simulate.py` | 93% | | | |
| `charts.py` | 91% | | | |
| `vault.py` | 90% | | | |
| `app.py` | 86% | | | |
| `mainline.py` | 82% | | **Overall** | **83%** |

The agent's number is lower because many of its branches only run on a real server (systemd, Docker, cloud metadata).
The end-to-end job covers those by running the real agent as root on the CI machine.

## The end-to-end run

`tests/e2e/run_e2e.py` sets up a deliberately leaky website (a fake `.env` file with made-up values on port 8080),
starts the dashboard with gunicorn exactly as hosting does, and then checks, step by step:

1. the dashboard starts and `/health` answers
2. the first account is created (and becomes admin)
3. a server is added and its install page shows a token
4. the downloaded agent matches the SHA-256 shown on the page
5. the real agent runs (read-only) and the dashboard accepts its report
6. the agent's run time is recorded
7. the report is stored with a grade
8. the agent ran as root (full checks)
9. the agent reported package versions (for CVE matching)
10. no part of the agent's report failed
11. every finding is explained in plain English
12. the outside check (from outside the server) finished
13. the outside check caught the downloadable `.env` file
14. the report page shows that finding
15. the CI gate answers 412 for a failing grade (200 when it passes)
16. the Simulation Lab simulates attacks on this server
17. the SARIF 2.1.0 export is valid
18. the generated fix script is valid bash
19. `--dry-run` of the fix script changes nothing
20. the public read-only demo works

It exits with an error if any step fails, so a broken flow fails the build.

## Accessibility

`tools/screenshots_a11y.js` opens 13 pages of the public demo in Chromium, takes the README screenshots and runs
[axe-core](https://github.com/dequelabs/axe-core) 4.14.1 with the WCAG 2.0/2.1 A and AA rules. Result: **0 violations
on all 13 pages** ([raw results](screenshots/a11y.json)). The first run found low-contrast text in the sidebar and on
warning colours, a link told apart only by colour, and three unlabelled dropdowns; these were fixed in v8.4.

## Speed

`python tools/benchmark.py`, 18 Dec 2026, Python 3.13 on a 4-CPU machine, SQLite database, sample report from
`tests/sample_facts.json`:

| What | Median | Slowest | First run | Runs |
|---|---:|---:|---:|---:|
| Agent report accepted and graded (`POST /api/report`) | 2.4 ms | 3.0 ms | 3.3 ms | 50 |
| Server report page rendered (`GET /servers/<id>`) | 4.1 ms | 5.3 ms | 57.1 ms | 50 |
| Attack simulation, 1,000 campaigns | 185 ms | 190 ms | 163 ms | 5 |
| Attack simulation, 5,000 campaigns | 1.49 s | 1.53 s | 1.42 s | 3 |

The home page loads in 10 requests and about 298 KB on a first visit; all CSS and JavaScript together are 212 KB, or
50 KB gzipped. There are no outside scripts, fonts or trackers: the Content-Security-Policy allows only the
dashboard's own files.
