# ServerShield v2.3: test results (12 Dec 2026)

v2.3: `python -m pytest`: **188 passed** (the 162 below plus 26 in `tests/test_hardening.py` for the v2.3 fixes; see CHANGELOG.md).

## v2.1 results

## Automated tests
`python -m pytest`: **162 passed** (agent 21, dashboard 28, catalog 3, outside check 48, rules 23, simulation 39).

## End-to-end run on Ubuntu 24.04
Real agent and real dashboard, against a deliberately weak sandbox server with fake secrets.

| Step | Result |
|---|---|
| Weak server: password + root SSH logins, firewall off, fake `.env` and `.git` on the website, dev server on 8080 | **Grade F, 0/100**, 14 findings |
| Outside check confirmed | `.env` and `.git` downloadable, file listing, no HTTPS, open dev servers |
| Attack log (auth.log fallback, 140 simulated lines) | 145 failed logins from 11 IPs, `root` most tried |
| After the recommended fixes + a new outside check | **Grade C, 60/100**; "7 problems fixed so far" |

## Simulation Lab (1,000 runs × 7 days each)
| Setup | Serious break-in | First break-in |
|---|---|---|
| A forgotten server | 100% | 46 min |
| Docker and Redis behind UFW | 100% | 4 h 6 min |
| A student's Flask project | 100% | 5 h 3 min |
| A PHP site with leftovers | 100% | 12 h |
| A brand-new cloud server | 52% | 2 days |
| The fixed test server | 12% | 2 days |
| A well-run server | 0% | none |

Every report page and Markdown download loaded.

## Browser check
7 pages (home, servers, report, Lab, simulation, Learn, 404) at 1360 px and 390 px: no horizontal overflow, no JavaScript errors.

## Changes in v2.1
The agent now reports the server's own addresses. A server with no public address of its own (a laptop VM
behind a home router) is no longer port-scanned automatically through the router's address. Cloud VMs behind
NAT can still be checked with one click.
