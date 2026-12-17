# ServerShield: pitch kit

Everything for the mentor meeting, the demo video, the slides and the judges' questions.
Numbers in **[brackets]** are ones you measure yourselves on your real demo server. Never fill
them in with guesses.

---

## The one-liner

> **ServerShield checks your Linux server from the inside and from the internet, explains every
> problem, simulates what attackers would do with it, and gives you the exact commands to fix it.**

## 30-second version (say this out loud)

"When students rent their first server, they leave password logins on, databases open and `.env`
files downloadable, and bots find them within hours. Tools like Lynis or Nessus are built for
security teams. ServerShield is built for us: one read-only Python file on the server, a grade
from A to F, and copy-paste fixes. It does two things most tools don't: it checks the server from
the **outside** too, because your firewall can say *blocked* while the internet says *open*, and it
**simulates the attacks**, so you see which problem would get you hacked first."

## What makes it different (use these words)

1. **Inside + outside.** The agent reports what the server thinks; the dashboard checks what the
   internet can really reach, and flags the gap ("UFW says blocked, Docker published it anyway").
2. **Fixes, not just findings.** Every problem has the exact commands, plus a lockout warning
   when a change could cut you off.
3. **Safe by design.** The agent is read-only and push-only: it never accepts commands, so even a
   hacked dashboard can't touch your server. The scanner only checks the address your own agent
   reported from, never someone else's.
4. **Built for beginners.** Every problem says what it is, what can go wrong and how to fix it,
   in plain English, with a single grade and a security inspection look anyone understands.
5. **It shows consequences, not just findings.** The Simulation Lab plays out days of attacks a
   thousand times and ranks the fixes by how much risk each one removes. Every assumption is shown.

---

## Mentor walkthrough (5 minutes, tomorrow morning)

If the real VPS isn't ready, show the sample-data demo on your laptop:

```bash
pip install -r server/requirements.txt
```
```bash
python demo.py
```

Then open http://127.0.0.1:5000 (if port 5000 is busy, on a Mac for example, run `PORT=5050 python demo.py`
and open http://127.0.0.1:5050) and follow this order:

1. **Home page (30 s):** read the headline, then point at the "Your firewall says blocked. The
   internet says open." picture: "This is our core idea."
2. **Your servers (20 s):** four servers with grades F, F and A, plus one waiting for its first
   report.
3. **sample-demo-vps report (2 min):** the F grade card and the verdict sentence. Open finding #2,
   "Docker exposes a database… We reached it from outside your server, so this is confirmed".
   Then the **Seen from the internet** panel: port 6379 open, and the `.env` file downloadable.
   Show a fix and its **Copy** button.
4. **sample-college-project (45 s):** finding #1, "Anyone can open your app's debugger console".
   Open it: *What it is*, *What can go wrong*, *What we found*, *How to fix it*. Then scroll to the
   two break-in signs: a listener on port 4444 and a new cron job appeared after the console was
   left open. "ServerShield notices what changed, not just what's misconfigured."
5. **Simulation Lab (1 min):** click **Simulate attacks on this server**. Read the headline risk,
   then the step-by-step week, then **Fix these, in this order**. Click **Simulate it after the
   fix plan**: the risk drops to 0%. "Every number comes from a model whose assumptions are listed
   at the bottom. Run it again and the timing changes; the conclusion doesn't."
6. **sample-team-website (20 s):** the A grade, the "checks passed" list and the "fixed so far"
   list with how long each fix took.
7. **Security (45 s):** the agent's code is one file anyone can read. It's read-only and
   push-only, tokens are stored as hashes, public links hide IP addresses, sign-ins expire after
   12 hours, and the dashboard has a strict Content-Security-Policy. Mention the **158 automated
   tests**, the end-to-end test against a deliberately broken server, and the zero accessibility
   violations.
8. **Ask the mentor:** "What would make you trust this on your own server?" and "Which part
   should we lead with in the pitch?"

---

## Demo video script (3:00 maximum)

| Time | Screen | Say |
|---|---|---|
| 0:00–0:15 | The demo server's terminal, then the attack chart | "We created this server [time] ago. In its first 24 hours, bots tried to log in [N] times." *(real numbers)* |
| 0:15–0:35 | Home page | "ServerShield checks a Linux server from the inside and from the internet, grades it from A to F, and tells you exactly how to fix it." |
| 0:35–1:05 | Install page, five steps | "One read-only Python file. Five copy-paste commands. It never changes anything and never accepts commands." |
| 1:05–1:50 | Report: F grade, findings, Seen from the internet | "Password logins on, a `.env` file anyone can download. And here's what no inside-only tool sees: UFW says Redis is blocked, but Docker skipped UFW. We reached it from outside, so it's confirmed." |
| 1:50–2:30 | Fix it live (deploy/DEMO-SERVER.md), run the agent, then Check again from outside | "Three copy-paste fixes…" The open report page says **New report: grade [X]** by itself; click **Show it**: "…and the grade goes from F to [grade]. It even lists what we fixed." |
| 2:30–2:50 | Simulation Lab report for the demo server, then "after the fix plan" | "And this is what would have happened if we hadn't: in [N]% of simulated weeks, attackers got in. The fix plan takes it to [N]%." |
| 2:50–3:00 | Home page | "ServerShield: see what attackers see, before they do." |

Recording tips: 1080p, browser zoomed to 110–125%, no notifications, and say the real numbers.

---

## Slides (put this text into the official Rack It Up template)

A ready-made draft with real screenshots and speaker notes: **[docs/ServerShield-pitch-draft.pptx](ServerShield-pitch-draft.pptx)**.
Copy its slides into the official template and replace every [bracketed] placeholder with your own numbers and links.

1. **ServerShield.** See what attackers see on your server, and fix it with copy-paste commands.
   Team name, theme: Developer Tools & Infra.
2. **The problem.** A new VPS gets attacked within hours [your measured time]. Students leave
   password logins on, databases open and `.env` files public. Existing tools (Lynis, Nessus,
   Shodan) are built for security teams, not beginners.
3. **The insight.** Your firewall says blocked; the internet says open. Docker skips UFW, cloud
   firewalls differ, settings override each other. You have to check from both sides.
4. **The solution.** A read-only agent (one Python file) checks the inside; the dashboard checks
   the outside, grades A–F, explains each problem (what it is, what can go wrong, how to fix it)
   and gives exact fixes with lockout warnings.
5. **Demo.** Screenshots: the F report, Seen from the internet, the fix, then the better grade.
6. **The Simulation Lab.** Days of attacks played out a thousand times: the chance of a break-in,
   how attackers got in, one simulated week step by step, and the fix plan that takes the risk to
   zero. Assumptions are listed on every report.
7. **How it works (technical depth).** Agent → HTTPS report → Flask rules engine → background
   outside check (ports, services that answer anyone, leaked files, debug mode, TLS) → re-grade →
   break-in signs against a remembered baseline → alerts → Monte Carlo attack simulation with a
   greedy fix plan. A strict CSP, tokens stored as SHA-256 hashes, 158 automated tests, an
   end-to-end test against a deliberately broken server, zero accessibility violations.
8. **Safety and privacy.** Read-only and push-only agent; it only scans the address your agent
   reports from, and only public addresses; no file contents are stored; public links hide IPs.
9. **Impact.** [N] login attempts on our demo server in 24 hours; [N] classmates or teams tried
   it; average grade before/after [X → Y]. The live dashboard's home page counts these from real
   reports (servers checked, problems found then fixed, password guesses by bots): read them off
   it the morning you submit. Who it's for: students, small teams, and hosting
   companies like Rack'Em (who could show a ServerShield grade to every new customer).
10. **What's next.** More Linux distributions (RHEL family), fix verification, team accounts,
   explanations in Tamil and Hindi, and an AI explain button.

---

## Questions judges will probably ask

**How is this different from Lynis, Nessus or Shodan?**
Lynis only looks inside and is written for experts; Nessus is a paid enterprise scanner; Shodan
only looks outside, at everyone. ServerShield combines the inside and outside views of *your own*
server, explains them in plain English, and gives the fix commands.

| Category | Tools / Websites | How they compare to ServerShield |
|---|---|---|
| Linux Host Auditing & Hardening | Lynis (CISOfy), OpenSCAP, CIS-CAT | Deep OS/CIS compliance audits via CLI; lack ServerShield's outside-in scan, plain-English fixes, and attack simulation. |
| Host Intrusion Detection (HIDS / SIEM) | Wazuh, OSSEC, Falco, CrowdSec | Continuous agent monitoring, log/rootkit detection, and active IP blocking; heavier enterprise setup compared to ServerShield's single-file push-only agent. |
| External Attack Surface & Port Visibility | Shodan, Censys, UpGuard, Intruder.io, Detectify | Show what the internet sees on your public IP/domain (ports, banners, exposed files), but don't correlate against inside OS/SSH/UFW config. |
| Web, TLS & Exposed-File Scanners | Qualys SSL Labs, Mozilla Observatory, SecurityHeaders.com, Nuclei (ProjectDiscovery) | Grade HTTPS/headers or probe for `.env`/`.git`/debug endpoints from outside; ServerShield bundles those checks with inside server context. |
| Lightweight Self-Hosted Dashboards | Beszel, Netdata, Uptime Kuma | Similar lightweight self-hosted feel for VPS owners, though focused on CPU/memory/uptime monitoring rather than security grading. |
| Attack & Breach Simulation | MITRE Caldera, Infection Monkey | Active red-team/breach-and-attack simulation inside a network, whereas ServerShield runs a safe Monte Carlo risk model over configuration findings. |

**Is the attack simulation real?**
It's a model, and it says so on every report. For each problem it assumes how soon bots usually
find it and how often the attack works, then plays out a thousand runs with random timing. All the
assumptions are listed under "How this simulation works", and where ServerShield measured
something on the real server (how soon bots first tried SSH), it uses the measurement instead. The
point isn't the exact percentage: it's which problem gets you hacked first and which fix matters
most. Change the password assumption and you can see how much that one setting matters.

**Isn't scanning servers illegal or abusable?**
We only scan the IP address your own agent sent its report from. Sending a report proves you
control that machine. Private, loopback and cloud-internal addresses are refused, the probes are
gentle (connects, one Redis PING, and a few normal web requests per site: `/`, `/.env`,
`/.git/HEAD`, `/console` and a made-up page), and checks are rate-limited.

**Isn't asking for /console with "Host: localhost" an attack?**
It's one ordinary GET, the same one bots send. We only note whether the console page is there and
never keep the page (it contains a secret). Since Werkzeug 3.0.3, Flask hides the console unless
the Host header says localhost, but anyone can set that header, so we check what an attacker
would see.

**What if your dashboard gets hacked?**
The agent never accepts commands; it only sends reports. A hacked dashboard can't run anything on
your servers. Tokens are stored as hashes, so a stolen database can't be used to fake reports.

**Why not just use UFW?**
Docker publishes ports through its own firewall rules, which skip UFW. Docker's own
documentation says Docker and UFW are incompatible. Our outside check catches exactly this.

**Do you store secrets?**
No. The agent never sends password hashes, keys or file contents. For an exposed `.env` file we
keep only the variable names (so you know which keys to change), never the values.

**How accurate is it? False alarms?**
Rules use the server's effective settings (for example `sshd -T`, not just the config file), and
the outside check confirms or downgrades inside findings. We tested against sites that return
their home page for every address, so they don't trigger false `.env` alerts. We tested the
debug-mode checks against a real Flask app in debug mode (an automated test) and a real Django
5.2 site with `DEBUG = True`. 158 automated tests cover the parsers, rules, explanations, simulation and
safety limits, and an end-to-end test ran the real agent and outside check against a deliberately
broken server.

**How is the grade calculated?**
Start at 100; each danger −20, warning −8, notice −2; each problem counts once.
A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F below 40.

**Which systems does it support?**
Ubuntu and Debian today (most student VPSs). The RHEL family is next.

**Why Python's standard library only for the agent?**
Nothing to install on the server, and the whole agent is one file anyone can read before
running it.

**Did you build it during the hackathon?**
Yes, all of it during the 48 hours. The git history shows it.

**What's the business?**
Free for students. Hosting companies can offer it to customers (fewer hacked servers means fewer
support tickets and abuse reports); team features later.

**Where's the AI?**
Honest answer: the checks are deterministic rules, so results are reliable and explainable. An AI
"explain this in simple words / in Tamil" button is on our roadmap.

---

## Saved for the semi-final round (16–17 Dec)

Only the top 10 per theme get a "refined submission" with a note on what changed. Keep these for it:

- **Rocky, Alma and Fedora support** (dnf updates, firewalld, /var/log/secure)
- **"Explain simply" and Tamil/Hindi explanations** for each finding
- **Team accounts**, so teammates can sign in with their own passwords
- **Fixes from real users:** whatever your classmates found confusing on day one
- **Agent update notice** when a server runs an older agent

## Measure these before you submit (real numbers only)

- [ ] How long after the demo server started the first failed login came. ServerShield measures this
      for you: see the Login attacks panel ("Bots first tried to log in … after this server started")
- [ ] Failed logins in its first 24 hours, and how many different addresses they came from
- [ ] The demo server's grade before and after the live fixes
- [ ] How many classmates or other teams tried ServerShield, and their average first grade
- [ ] One quote from someone who used it

## Submission checklist (Unstop)

- [ ] Project name and theme (Developer Tools & Infra)
- [ ] Live link: `https://YOUR-DOMAIN` (and the demo server's public report link)
- [ ] Public GitHub repository
- [ ] Demo video, 3 minutes or less
- [ ] Slides (PPT or PDF) on the official Rack It Up template
- [ ] Submit by 4 PM Sunday, two hours early

## Sources for the facts above

- Docker and UFW: Docker's documentation, "Packet filtering and firewalls"
  (docs.docker.com/engine/network/packet-filtering-firewalls/)
- `.env` files exploited at scale: Palo Alto Networks Unit 42, "Leaked Environment Variables
  Allow Large-Scale Extortion Operation in Cloud Environments" (August 2024; the attackers
  targeted 110,000 domains)
