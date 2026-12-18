# 🛡️ ServerShield

**See what attackers see on your server, and fix it with copy-paste commands.**

ServerShield checks a Linux server **from the inside and from the internet**, grades it from
**A to F**, explains every problem in plain English (what it is, what can go wrong, how to fix
it), **simulates what attackers would do** with the problems it finds, and gives you **the exact
commands to fix them**. It's built for students and small teams running their first VPS.

![ServerShield home page](docs/screenshots/landing.webp)

## For judges: what's proven, and where

**Live site:** [maddy820.pythonanywhere.com](https://maddy820.pythonanywhere.com) (click **Explore the live demo**:
read-only sample servers, no sign-up).

| Claim | Evidence | Where to check |
|---|---|---|
| It works end to end | The real agent and the real dashboard, run together on every push: 20 of 20 steps pass (agent install and checksum, grade, outside scan catching a leaked `.env`, CI gate, SARIF, fix script dry run, public demo) | [Actions](https://github.com/maddyleana820-spec/servershield/actions) → latest run → **Summary**; [`tests/e2e/run_e2e.py`](tests/e2e/run_e2e.py) |
| It's tested | **300 tests**, **83% line coverage**, listed file by file | [docs/TESTING.md](docs/TESTING.md); coverage table in every CI run |
| The code is clean and safe | `ruff`: 0 errors. `bandit` security scan: **0 high, 0 medium**; every reviewed low-risk line carries a `# nosec` reason | `quality` job in [Actions](https://github.com/maddyleana820-spec/servershield/actions) |
| It's secure by design | Strict Content-Security-Policy (no inline scripts, nothing from other sites), CSRF origin checks, rate limits, scrypt passwords, passkeys and TOTP, every agent field validated and size-capped (`clean_facts` in [`server/rules.py`](server/rules.py)), outside scans refuse private addresses | [docs/TESTING.md](docs/TESTING.md) (security tests); [Safety model](#safety-model) |
| It's accessible | **0 WCAG 2.1 AA violations on 13 pages** (axe-core 4.14.1) | [`docs/screenshots/a11y.json`](docs/screenshots/a11y.json); rerun with [`tools/screenshots_a11y.js`](tools/screenshots_a11y.js) |
| It's fast | Agent report graded in **2.4 ms** (median); report page in **4.1 ms**; 1,000 simulated attack campaigns in **0.19 s**; home page 10 requests, about 298 KB | [docs/TESTING.md#speed](docs/TESTING.md#speed); rerun with `python tools/benchmark.py` |
| Every check maps to a real problem | **103 checks** in 9 categories, each with severity, what can go wrong and its MITRE ATT&CK technique | [docs/CHECKS.md](docs/CHECKS.md) (generated from the code) |
| It can be run cheaply | $0 on Render Free for the demo; **$7.25/month** on Render Starter with a disk; no paid APIs | [docs/BUSINESS.md](docs/BUSINESS.md) |

## Why it exists

A new server gets password-guessing attempts within hours of going online. Beginners leave
password logins on, databases open and `.env` files downloadable. And a firewall can lie: Docker
publishes ports through its own rules, so `ufw deny 6379` can say *blocked* while the internet
can still reach Redis. Only a check **from outside** shows the truth. ServerShield does both, then
shows what an attacker would actually do with what it found.

![A report: the grade, each problem explained, and what the internet can see](docs/screenshots/report.webp)

## Live demo for visitors and judges

Set `PUBLIC_DEMO=1` on a hosted dashboard and anyone can click **Explore the live demo** (or open `/demo`):
a read-only account with clearly labelled sample servers, the Simulation Lab and every tool, no sign-up.
Nothing in the demo can be changed, its sample servers are never scanned, and real accounts never see it.

## Try it in one minute (sample data)

```bash
pip install -r server/requirements.txt
python demo.py          # open http://127.0.0.1:5000
```

If port 5000 is busy (on a Mac, AirPlay uses it), run `PORT=5050 python demo.py` instead
(Windows: `set PORT=5050` first). The demo runs on your laptop with clearly labelled **sample**
servers. Their grades are computed by the same rules as real reports. The Simulation Lab and the
Learn pages work in the demo too.

## What you get

- **A grade from A to F** for each server, with the most dangerous problem first.
- **Every problem explained** in three parts: *What it is*, *What can go wrong* and *What we found on
  this server*, then a **Fix** block with only the commands to run (one Copy button, no commentary).
  The [Learn pages](server/catalog.py) ([full table](docs/CHECKS.md)) explain all 103 checks the same way, for anyone, with the fix.
- **CVE matching that knows your distribution:** the agent reports the exact versions of 31 security-sensitive packages. They are compared the way `dpkg` compares versions, against each distribution's own fixed version (Ubuntu 22.04/24.04, Debian 12, from OSV.dev's data), so a patched Ubuntu package isn't flagged just because its main version number is old. On other releases a match is marked "check first". **Sync** asks **OSV.dev** (by source package and release), **CISA KEV** and **FIRST EPSS**; EPSS is shown only when it was really fetched. Priority tiers `P1 - Critical` to `P3 - Standard`.
- **Interactive What-If Simulator & Export Suite:** Simulate remediation score impact non-destructively right on any server report, map findings to **MITRE ATT&CK** and **CIS / SOC 2 / PCI-DSS v4**, and export **JSON**, **SARIF 2.1.0** (`/servers/<id>/report.sarif`), **Markdown Triage Brief** (`/servers/<id>/brief.md`), **Prometheus `/metrics`**, or **Fleet Summary JSON** (`/api/v1/fleet/summary`).
- **Hardened Accounts & Vault:** Passwordless **WebAuthn Passkeys** (NIST P-256), TOTP 2FA, SQLite-backed rate limits, optional at-rest secret sealing (set `SERVERSHIELD_VAULT_KEY`, or secrets are stored as plain text).
- **Fix scripts you can trust:** `remediate.sh` runs only an allowlist of well-known fixes (SSH settings, fail2ban, automatic updates, firewall, kernel settings, file permissions) and lists everything else as steps to do by hand. Before changing anything it checks for a working SSH key (and refuses to turn off root login while you're logged in as root). It checks each SSH change with `sshd -t` and `sshd -T` and undoes it if it doesn't take effect, stops at the first error, and `--rollback` restores every saved file, the firewall state, file permissions and the packages it installed. Tested for real in an isolated sandbox, rollback included.
- **Email DNS checks that grade, not just look:** SPF (`+all`, missing `all` and duplicate records are flagged), DMARC (`p=none` is "weak"), DKIM at 33 common selector names, plus CAA, DNSSEC, MTA-STS and security.txt.
- **An AI assistant that knows your report:** add your own API key (Anthropic's Claude, OpenAI, Google
  Gemini, OpenRouter or any OpenAI-compatible API, including a model on your own machine) and ask what
  a finding means or how to fix it without locking yourself out. Every finding has an "Ask the
  assistant" button. The key is stored on the dashboard and never sent to the browser; the assistant sees the
  report with IP addresses removed, never SSH keys, logins or tokens.
- **The Simulation Lab:** play out days of attacks against a server, a thousand times over, and get
  a report: the chance of a break-in, how attackers got in, what they took, one simulated week
  step by step, and **the order of fixes that lowers the risk fastest**. Simulate your real servers,
  six common setups (a student's Flask project, Docker and Redis behind UFW, a PHP site with
  leftovers…) or a server you build yourself. Run it again as often as you like; every run is kept
  and can be downloaded as a Markdown report or saved as a PDF.
- **Signs of a break-in:** a new SSH key, a new account that can log in, a new open port or a
  changed scheduled job since you last confirmed them. One click on "These changes were mine"
  tells ServerShield they're normal.
- **An alert when an agent goes quiet:** if a server stops reporting for 45 minutes, Discord or Slack
  hears about it (it may be down, or someone may have stopped the agent), and again when it's back.
- **Replace a token or delete a server** from its report page, for example after a break-in.
- **Time to fix:** how long each problem took to go away, and the typical time on the home page.
- **A security gate for CI:** one `curl` line fails a GitHub Actions deploy when a server drops
  below a grade you choose (`/r/<link>/gate?min=B&max_dangers=0`), plus a JSON report.
- **Discord or Slack alerts** for new dangers, a **public read-only link** (IP addresses hidden),
  a **grade badge** for your README, **live updates** on the open report page, and **impact
  numbers** on the home page counted from real reports.

## What it checks

| Inside (agent on the server) | Outside (from the internet) |
|---|---|
| SSH password and root logins, including the cloud-init override | Which ports really answer, compared with what the agent sees |
| Databases listening on all networks | Redis, Memcached, Elasticsearch and the Docker API answering without a password |
| Docker ports that skip UFW, rootless/seccomp/AppArmor/resource caps, `DOCKER-USER` & Docker API | `.env` files, `.git` folders, `docker-compose.yml`, backups & VS Code `sftp.json` |
| Firewall, IPv6 parity (`ip6tables`), VPN interfaces, fail2ban, automatic/pending updates | PHP info pages, Apache status, phpMyAdmin/Adminer, CORS origin reflection |
| Systemd unit sandboxing (`systemd-analyze security`), cloud IMDSv1 SSRF guard, kernel sysctls | HTTPS certificate/cipher strength, Observatory header quality, debug pages |
| Running `/tmp` & unlinked binary malware detector, new SSH keys, accounts, open ports & cron jobs | DNSSEC, MTA-STS, BIMI, CT subdomains, CDN origin IP leaks & risky ports |
| **SSH login attacks over the last 24 hours, hour by hour** | |

Score: start at 100; each danger −20, warning −8, notice −2. A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40.
A report that is missing a core part (SSH settings, open ports, firewall or accounts) or that couldn't be read
can't score better than C, and the CI gate fails it, so missing data never looks like a safe server. An agent
that didn't run as root loses points for the checks it skipped.

![The Simulation Lab report for a student's Flask project](docs/screenshots/simulation.webp)

## How the attack simulation works

It's a model, not a prediction, and every report says so and lists its assumptions. For each
problem it assumes how soon automated attackers usually find it (for example, an open Redis within
about 6 hours) and how often their attack works, then plays out many separate runs with random
timing. Password guessing depends on an assumption you choose (strong, typical or weak passwords),
and runs faster without fail2ban. One leak can lead to another: a leaked database password opens
an exposed database. Where ServerShield measured something on the real server, such as how soon
bots first tried SSH, the measurement replaces the assumption. The fix plan removes one problem at
a time, re-runs the simulation and picks the fix that lowers the risk most. See
[`server/simulate.py`](server/simulate.py).

## How it works

```mermaid
flowchart LR
    A["Agent on your server<br/>(read-only, push-only)"] -- "HTTPS report every 15 min<br/>(token stored as a hash)" --> D["Dashboard<br/>Flask + SQLite"]
    D --> R["Rules engine<br/>grade A–F + explanations"]
    D -- "background check of the<br/>agent's own address" --> O["Outside check<br/>ports, services, leaked files,<br/>debug mode, TLS"]
    O --> R
    R --> S["Simulation Lab<br/>attack simulation + fix plan"]
    R --> U["Report page, public link,<br/>badge, CI gate, PDF"]
    R --> W["Discord / Slack alert"]
```

- **Agent** ([`agent/servershield_agent.py`](agent/servershield_agent.py)): one Python file, standard
  library only. It reads settings and runs "show me" commands, then sends a JSON report.
- **Dashboard** ([`server/`](server/)): `rules.py` turns facts into findings, `catalog.py` explains
  them, `outside.py` checks from the internet, `simulate.py` and `scenarios.py` run the Simulation
  Lab, `charts.py` draws server-side SVG charts, and `app.py` ties it together.

## Safety model

- **The agent never changes anything and never accepts commands.** Even a hacked dashboard can't
  run anything on your servers.
- **It never sends secrets:** no password hashes, keys or file contents. For SSH keys it sends only
  fingerprints; for scheduled jobs only a fingerprint of each file. For an exposed `.env` file the
  dashboard keeps only the variable *names*, never the values.
- **The outside check only scans the IP address your own agent reported from**, so it can't be
  pointed at someone else's server, and only **public** addresses (private, loopback and
  cloud-internal ones such as 169.254.169.254 are refused). It only asks ordinary questions: does
  a port answer, a harmless hello to Redis, Memcached, Elasticsearch and Docker, and ordinary web
  requests for the pages bots ask every website for. It never logs in, sends data or exploits
  anything, and it never keeps a page's contents.
- **Agent tokens are shown once** and stored as SHA-256 hashes. `--setup` asks for the token at a hidden
  prompt, so it never lands in shell history, and writes it to a root-only file. The agent refuses to send it
  over plain `http://` to the internet and never follows a redirect with it. The install page shows the
  agent's SHA-256, so you can check the file you downloaded.
- **Every report is checked on arrival:** fields of the wrong type are cleaned up before anything reads them,
  so a broken or forged report can't crash a page.
- **The dashboard:** strict Content-Security-Policy (no CDNs, no inline scripts or styles),
  refuses cross-site form posts and escapes attacker-controlled text (such as usernames bots tried).
- **Accounts:** each person signs in with an email and password and sees only their own servers, simulations
  and AI key. Passwords are hashed with scrypt; sign-in is rate-limited per address and per account and
  expires after 12 hours; changing a password signs out every other browser. Anyone can sign up and every account is an admin, while keeping their own servers, simulations and AI settings private.
- **Public links show the grade and the kinds of problems only:** no details, fix commands, open ports, file
  paths, account or container names, usernames bots tried or logins, and addresses are partly hidden.
- **Alerts only go to real Discord or Slack webhook addresses**, so the dashboard can't be used to
  call other URLs.

## Design and accessibility

**Soft glass.** Neumorphic surfaces for what you work with (raised cards and tiles, buttons that press in, sunken
inputs) and frosted glass for what floats (the navy sidebar, the header, banners), over slowly drifting colour light.
The home page centres on a risk dial with the sample server's ports orbiting it and glass cards that follow the cursor.
Text is kept short: each finding opens to what was found and the fix, with the background folded under "Why it matters". See [docs/DESIGN.md](docs/DESIGN.md).

Motion is everywhere but quiet: the sidebar and header slide in, cards and table rows rise in one after another,
numbers count up, sparklines draw, ports pop in on the sample report, buttons ripple when pressed and gather a glassy
highlight as the cursor approaches, and a faint hex grid in the workspace glows under the cursor. All of it is plain
CSS and one small script ([`server/static/fx.js`](server/static/fx.js)), and it switches off for people who ask for
reduced motion. Every page keeps a strict Content-Security-Policy: no inline scripts or styles, nothing loaded from
other sites.

![Servers: KPI tiles and every server at a glance](docs/screenshots/servers.webp)

![The assistant answering a question about a server's report](docs/screenshots/assistant.webp)

<details>
<summary><b>More screenshots</b> (all taken from the read-only demo at 2x)</summary>

| | |
|---|---|
| ![CVE matching with OSV, CISA KEV and EPSS](docs/screenshots/cves.webp) | ![Compliance mapping to CIS, SOC 2 and PCI-DSS](docs/screenshots/compliance.webp) |
| CVEs, matched to each distribution's fixed version | Compliance: CIS, SOC 2 and PCI-DSS v4 |
| ![Fix scripts with dry run and rollback](docs/screenshots/playbooks.webp) | ![Attack surface: what the internet sees](docs/screenshots/surface.webp) |
| Fix scripts with `--dry-run` and `--rollback` | Attack surface: what the internet can see |
| ![Alert channels](docs/screenshots/alerts.webp) | ![CI gates and API keys](docs/screenshots/gates.webp) |
| Alerts: Discord, Slack, Telegram, email, webhooks | CI gates and API keys |
| ![The Simulation Lab](docs/screenshots/lab.webp) | ![Learn pages](docs/screenshots/learn.webp) |
| The Simulation Lab | Learn: all 103 checks explained |

</details>

## Deploy

**Fastest: Render.** The repository has a [`render.yaml`](render.yaml) Blueprint: on Render, **New → Blueprint**,
**Connect** the repository, **Deploy Blueprint**. Free HTTPS, the live demo on, and a generated setup code that protects the admin
account. Step by step: **[DEPLOY.md](DEPLOY.md#host-it-on-render-about-15-minutes-no-server-needed)**.

**Your own server:** step by step in **[DEPLOY.md](DEPLOY.md)**. On a fresh Ubuntu server, one command sets up
gunicorn, Caddy (automatic HTTPS), a firewall, fail2ban and automatic updates:

```bash
sudo bash deploy/setup-dashboard.sh your-name.duckdns.org
```

There's also a [`Dockerfile`](Dockerfile). For a convincing demo server, see
[deploy/DEMO-SERVER.md](deploy/DEMO-SERVER.md).

| Variable | Why |
|---|---|
| `TRUST_PROXY=1` | behind an HTTPS proxy: records the real server IP and marks cookies secure. **Only when the proxy is the only way in** (see DEPLOY.md) |
| `SERVERSHIELD_DB` | path to the SQLite file on a **persistent** disk |
| `ALLOW_PRIVATE_SCAN=1` | testing on your own laptop only: lets the outside check scan 127.0.0.1 |
| `PUBLIC_DEMO=1` | adds the read-only live demo (`/demo`) with sample servers, for judges and visitors |
| `SETUP_CODE` | on a public site: the first (admin) account must enter it at `/signup` |
| `SERVERSHIELD_VAULT_KEY` | encrypts stored secrets (AI key, SMTP password); without it they're stored as plain text |
| `PROXY_HOPS` | with `TRUST_PROXY=1`: how many proxies sit in front (default 1); see DEPLOY.md, "Check it" |
| `OUTSIDE_SKIP_PORTS` | ports your host blocks outgoing (Render: `25,465,587`); the outside check reports them as "not checked" instead of "filtered" |

## How ServerShield compares

| Category | Tools / Websites | How they compare to ServerShield |
|---|---|---|
| Linux Host Auditing & Hardening | Lynis (CISOfy), OpenSCAP, CIS-CAT | Deep OS/CIS compliance audits via CLI; lack ServerShield's outside-in scan, plain-English fixes, and attack simulation. |
| Host Intrusion Detection (HIDS / SIEM) | Wazuh, OSSEC, Falco, CrowdSec | Continuous agent monitoring, log/rootkit detection, and active IP blocking; heavier enterprise setup compared to ServerShield's single-file push-only agent. |
| External Attack Surface & Port Visibility | Shodan, Censys, UpGuard, Intruder.io, Detectify | Show what the internet sees on your public IP/domain (ports, banners, exposed files), but don't correlate against inside OS/SSH/UFW config. |
| Web, TLS & Exposed-File Scanners | Qualys SSL Labs, Mozilla Observatory, SecurityHeaders.com, Nuclei (ProjectDiscovery) | Grade HTTPS/headers or probe for `.env`/`.git`/debug endpoints from outside; ServerShield bundles those checks with inside server context. |
| Lightweight Self-Hosted Dashboards | Beszel, Netdata, Uptime Kuma | Similar lightweight self-hosted feel for VPS owners, though focused on CPU/memory/uptime monitoring rather than security grading. |
| Attack & Breach Simulation | MITRE Caldera, Infection Monkey | Active red-team/breach-and-attack simulation inside a network, whereas ServerShield runs a safe Monte Carlo risk model over configuration findings. |

## Tests

```bash
pip install -r server/requirements.txt pytest && python -m pytest -q
```

300 tests (agent parsers, rules, outside scanner safety limits and detectors, accounts, the assistant, the
Simulation Lab, fix scripts, the public demo, security regressions), 83% line coverage, plus an end-to-end run of
the real agent against the real dashboard. GitHub Actions runs all of it, with ruff and bandit, on every push. Full
list, coverage, accessibility audit and speed numbers: **[docs/TESTING.md](docs/TESTING.md)**.

## Project layout

```
agent/servershield_agent.py   the read-only agent (one file)
server/app.py                 dashboard: pages, agent API, alerts, outside checks, Simulation Lab, assistant
server/assistant.py           the AI assistant: providers, the encrypted API key, what the model may see
server/rules.py               findings, score and grade
server/catalog.py             plain-English explanations for every finding
server/simulate.py            the attack simulation and fix plan
server/scenarios.py           simulated servers: a well-run start plus switches that break one thing
server/outside.py             the outside check
server/charts.py              server-side SVG charts
server/templates/, static/    pages, styles (style.css, theme.css, home.css), effects (fx.js), fonts
demo.py                       sample-data demo
deploy/                       setup script and demo-server guide
tests/                        pytest suite; tests/e2e/run_e2e.py runs the real agent against the real dashboard
tools/                        benchmark.py, screenshots_a11y.js (screenshots + accessibility audit), gen_checks_doc.py
docs/CHECKS.md, TESTING.md, BUSINESS.md   every check; how it's tested; who it's for and what it costs
docs/PITCH.md                 pitch, demo script and judges' Q&A
docs/ServerShield-pitch-draft.pptx   draft slides with speaker notes
```

## Credits

Built in 48 hours for **Rack It Up 2026** (theme: Developer Tools & Infra).
Fonts: Inter and JetBrains Mono, under the SIL Open Font License (licences in
`server/static/fonts/`).

## License

ServerShield is released under the **[MIT License](LICENSE)**: you may use, copy, change and share it, including
commercially, as long as the copyright and license notice stay with it. It comes with no warranty. The bundled
fonts keep their own SIL Open Font License.
