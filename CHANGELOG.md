# Changelog

## v8.4 (18 Dec 2026): proof for judges

- **CI shows its work:** three GitHub Actions jobs. `quality` runs ruff (lint) and bandit (security scan: 0 high,
  0 medium); `tests` runs all 300 tests with coverage (83%) and prints the coverage table on the run's Summary page;
  `end-to-end` runs the real agent against the real dashboard (`tests/e2e/run_e2e.py`, 20 steps: install and
  checksum, grade, outside scan catching a leaked `.env`, CI gate, SARIF, fix script dry run, public demo).
- **Accessibility:** an axe-core WCAG 2.1 AA audit of 13 pages found low-contrast sidebar and warning text, a link
  told apart only by colour, and three dropdowns without a label. All fixed: 0 violations on all 13 pages.
  `tools/screenshots_a11y.js` reruns the audit and retakes the screenshots.
- **New docs:** `docs/CHECKS.md` (all 103 checks, generated from the code, with severity, what can go wrong and
  MITRE ATT&CK technique), `docs/TESTING.md` (every test file, coverage, the end-to-end steps, accessibility and
  speed), `docs/BUSINESS.md` (users, model, running costs from Render's price list). The README now opens with a
  "For judges" table linking each claim to its evidence. The old "81 checks" count was wrong: it is 103.
- **Fresh screenshots** of 13 pages at 2x, as WebP (about 3 MB in all).
- **`tools/benchmark.py`** measures report grading (2.4 ms median), the report page (4.1 ms) and the simulation
  (1,000 campaigns in 0.19 s).
- **Agent 0.5.3:** on servers without the `ip` command, the agent now reads its addresses from `/proc`, so the
  network part of the report no longer fails there. 1 new test (300 in all).
- Small clean-ups found by ruff (unused variables and imports) and bandit (each reviewed line now carries a
  `# nosec` reason).

## v8.3 (17 Dec 2026): ready to host

- **One-click hosting on Render:** `render.yaml` (Blueprint) with free HTTPS, the live demo on, real visitor IPs and
  secure cookies behind Render's proxy, a health check, and two generated secrets. `DEPLOY.md` has a step-by-step
  "Host it on Render" guide (free vs. paid with a disk, keeping it awake, custom domain, troubleshooting).
- **Setup code for public sites:** with `SETUP_CODE` set, the first (admin) account must enter it, so a stranger
  can't claim the admin account of a freshly started site. Wrong codes count towards the sign-up limit.
- **Background jobs run once:** gunicorn now runs one worker with 8 threads everywhere (`server/gunicorn.conf.py`,
  Dockerfile, VPS script). With 2 workers each ran its own watchdog, so scheduled outside scans and "server went
  quiet" alerts could happen twice.
- **No false "filtered" results on Render:** Render blocks outgoing connections to port 25 (and 465/587 on the free
  plan), so the outside check would have reported a server's mail port as firewalled whatever its real state.
  `OUTSIDE_SKIP_PORTS` (set in `render.yaml`) leaves those out, and the report says they weren't checked. The
  guide also notes that email alerts on Render's free plan need a provider's port 2525.
- **Agent 0.5.2: runs without root.** Listing a root-only folder (`/etc/sudoers.d`, `/var/spool/cron/crontabs`)
  crashed that part of the report when the agent wasn't root. It now skips what it can't read. Found by GitHub's
  test run, which runs as a normal user; the whole suite now also passes as a non-root user.
- **`PROXY_HOPS`** (default 1): how many proxies sit in front of the app. DEPLOY.md now has a 30-second check
  after deploying that the dashboard records your real IP (the outside check scans the address a report comes
  from), and says to set `PROXY_HOPS=2` if it doesn't. Blueprint steps in the guide now match Render's docs
  (**Connect**, then **Deploy Blueprint**).
- The database folder is created automatically (e.g. a fresh disk). The start-up log says whether the admin
  account still needs creating and whether a setup code is required.
- Tested by running the exact Render build and start commands with Render's proxy headers: HTTPS-only cookies,
  HSTS, install commands with the public https address, the setup code, the encrypted AI key, the live demo and a
  real agent report (15/15).
- 4 new tests (298 in all).

## v8.2 (17 Dec 2026): inspected page by page

A browser crawl of every page (as a visitor, the live demo and a signed-in owner), an independent code review, and
an end-to-end run with the real agent on Ubuntu 24.04 (outside scan, break-in signs, Lab, API, gates, accounts).

- **Console errors fixed.** `/sitemap.xml` showed 4 errors in Chrome (its XML viewer styles itself inline, which the
  page's strict CSP blocked): machine-readable files now get a CSP that allows that. The
  "Cross-Origin-Opener-Policy header has been ignored" error on every page when the dashboard is opened over plain
  HTTP at a network address (a phone testing your laptop) is gone: that header is only sent where browsers use it
  (HTTPS and localhost).
- **Dead ends fixed.** Settings, Alerts and Deploy Gates answered "page not found" to signed-out visitors who
  followed a link from the feature pages; they now ask them to sign in, like every other page. (Managing accounts
  stays hidden.)
- **Security fixes from the review:**
  - a wrong 2FA code typed together with the password was never counted, so the 6-digit code could be guessed
    without limit; it now counts as a failed try (locked after 5 in 10 minutes);
  - sign-in and sign-up limits were counted separately in each gunicorn worker, so with 2 workers the "5 tries"
    limit was really about 10; they're now counted in the database, shared by all workers (tested: exactly 5,
    then locked);
  - custom webhooks crashed the Alerts page for any host name, and the check meant to keep them off private
    addresses didn't work: now the host must resolve only to public internet addresses, checked again when
    each alert is sent (no `localhost`, `10.x`, `169.254.169.254` metadata service). SMTP servers too, and only
    mail ports; port 465 now uses TLS from the start;
  - two "go back to" redirects accepted `//other-site`; all of them now use one safe check;
  - malformed JSON (a list, a number, a string credential) to the What-If, passkey and Lab endpoints caused server
    errors; they now get a clean 400.
- **Outdated agents are flagged.** A server running an older agent than the dashboard serves shows "Agent update"
  in the list and, on its report, the one-line command that replaces the agent and sends a fresh report.
- Agent file header no longer says "v0.2".
- 2 new tests (294 in all).

## v8.1 (17 Dec 2026): fixes that work for real

Each of these was found by testing the features with real inputs, and each fix was tested the same way.

- **Fix scripts (`remediate.sh`) rebuilt.** v8.0's script ran English instructions ("Easiest: put Caddy in front of
  your app...") as commands, so a real run changed the SSH settings and then crashed at step 2. One server's script
  wasn't even valid bash (an apostrophe in "app's"), and `--rollback` couldn't undo the SSH change because it lives in
  `sshd_config.d`. Now:
  - only an allowlist of well-known fixes runs; everything else is printed as "do these yourself";
  - before changing anything: tools present, an SSH key for the account you use, and no turning off root login while
    you're logged in as root (otherwise it stops with "Nothing was changed");
  - each SSH change must pass `sshd -t` **and** show up in `sshd -T`, or it's removed again and SSH isn't reloaded;
  - the SSH port (and 80/443 if a website listens there) is allowed before the firewall is switched on;
  - it stops at the first error and says how to undo; `--rollback` restores `sshd_config.d`, `sysctl.d`, the apt
    auto-upgrade file, `/etc/ufw`, file permissions and the firewall state, and removes packages it installed.
  - Tested by running the real scripts in an isolated mount namespace (real `sshd -t`/`sshd -T`): a full run plus
    rollback left `/etc/ssh` byte-for-byte as before; a failure half-way, logged in as root, and an `sshd_config`
    that ignores `sshd_config.d` all behaved as described; `--dry-run` changed nothing.
- **CVE matching no longer flags patched servers.** Versions are compared like `dpkg` does (checked against `dpkg`
  on 1,400+ pairs), against Ubuntu 22.04/24.04 and Debian 12's own fixed versions taken from OSV.dev. A fully patched
  Ubuntu 24.04 (OpenSSH `9.6p1-3ubuntu13.5`) used to show regreSSHion as P1 Critical; now it shows nothing. Other
  releases fall back to the main version number and say "check first". Corrected data: CVE-2023-29491 is ncurses
  (not sudo), CVE-2023-41053 is a low-severity Redis ACL issue (CVSS 3.3), CVE-2024-5535 is 9.1.
- **The agent now actually reports package versions.** `dpkg-query` exits with 1 whenever one watched package isn't
  installed (almost always), and v8.0's agent then threw the whole answer away, so CVE matching found nothing on real
  servers. It now reads the output anyway, counts only installed packages, and watches 31 packages (agent 0.5.1).
- **Live OSV lookups fixed:** asks by source package (`openssh`, `glibc`) and release (`Ubuntu:24.04:LTS`,
  `Debian:12`), one query per server; answers that no longer match the installed version are dropped. **EPSS is
  never made up:** the built-in "offline" EPSS numbers are gone; without a sync it says "sync to fetch".
- **Email DNS checks:** DKIM is now really checked (33 common selectors, in parallel). SPF is graded (`+all` is unsafe,
  no `all` is weak, two records are broken) and DMARC too (`p=none` and `pct<100` are weak). Long TXT records split
  into chunks are joined. The surface score now counts SPF/DMARC/DKIM by strength.
- **Telegram alerts work:** Telegram needs the chat with every message, so the address is now
  `https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<CHAT_ID>`, checked when saved, and the chat is sent.
- 26 new tests (292 in all).

## v8.0 (17 Dec 2026): live demo for judges, and a sign-up fix

- **Live demo for judges and visitors.** Set `PUBLIC_DEMO=1` and the home page shows **Explore the live demo**;
  `/demo` signs anyone into a read-only account with clearly labelled sample servers. Visitors can open every
  report, page and tool and run attack simulations (up to 12 every 10 minutes from one address), but adding,
  changing, deleting and scanning are switched off and explained on a "switched off in the demo" page. The demo
  never replaces a real sign-in, isn't listed on the Users page, can't sign in with a password, and its sample
  servers are never scanned. Its data is rebuilt at start-up and every 6 hours, so it works on hosts that wipe
  their disk. "Create an account" leaves the demo for a real account.
- **Security fix: a stranger could take over the site.** In v7.9 anyone could sign up, and every account was an
  admin that could open the Users page and delete other people's accounts. Now only the first account (and anyone
  an admin promotes) is a site admin. Everyone else who signs up still gets full use of their own servers, but
  can't see or manage other accounts. If the last admin deletes their account, the oldest remaining account
  becomes the admin. Users page: "Make admin", "Remove admin", "Make read-only auditor", "Make member".
  **After upgrading, check the Users page** for accounts you don't recognise from before.
- The sample servers moved from demo.py into `server/sample_data.py`, shared by the laptop demo and the live demo.
- 11 new tests (266 in all).

## v5.1: accounts

- **Sign up and sign in with an email and password**, in place of the one shared `DASHBOARD_PASSWORD` (which is now ignored).
- **Each person sees only their own servers**, reports, simulations and AI key. Another person's server is "not found", never "forbidden".
- **The first account is the admin.** On this machine it needs nothing; from anywhere else it needs the setup code that's printed in the log (or set with `SETUP_CODE`). Servers, simulations and AI settings from an older version move to this first account.
- **Users page for admins:** open or close sign-ups (closed by default), add a person with a one-time password, reset a password, make or remove admins, and delete an account with everything it owns.
- **Account page:** change name, email and password, sign out everywhere, and delete your account.
- **Security:** scrypt password hashes; wrong email and wrong password give the same answer in the same time; 5 wrong tries per address and per account every 10 minutes; changing the password signs out other browsers; 12-hour sign-ins.
- Sign-in and sign-up pages have a show-password button and a strength meter. The demo signs in as a sample owner (`demo@example.com` / `sample-password-2026`).
- 16 new tests, including that one user can't open, change, delete, simulate or share another user's server.

## v5.0: soft glass

- New material: neumorphism for things you work with (cards, KPI tiles, buttons that press in, sunken inputs and tables), glass for things that float (sidebar, header, banners, toasts, assistant replies).
- Slow-drifting blue, orange and green light behind every page, so the glass has colour to frost.
- New home page: a raised risk dial whose ring fills to the sample server's break-in risk, its ports orbiting it (exposed ones pulse red), and glass cards that drift with the cursor. Below it are three start tiles and a live stats strip.
- New sign-in: one glass card in place of the split navy panel. `_hero.html` removed.
- All motion is off under reduced-motion. No new scripts or inline styles, so the CSP is unchanged.

## v4.0 (12 Dec 2026): service-desk redesign

- **A light service-desk app on every page**, modelled on the RTC Service Desk: navy sidebar (Monitor, Help,
  Account), a sticky header with breadcrumb, date and "Add server", a light workspace with white cards, and the
  orange / blue / green stripe. Inter text. The dark theme is gone.
- **Servers page rebuilt:** four KPI tiles (servers, dangers, warnings, login attacks), a table with grade, problems as
  badges, a score sparkline and last report, plus an "Add a server" card. Rows open the report.
- **Home and sign-in as a split screen:** navy panel with three features; white panel with three quick actions, a
  sample report and live stats.
- **Less text:** findings open to "What we found" and "Fix", with the background folded under "Why it matters";
  shorter report, Lab and simulation copy.
- **Lots of motion, all optional:** sliding sidebar and header, cards and rows rising in, number count-ups,
  drawing sparklines, popping ports, button ripples, glassy buttons near the cursor, a hex grid that glows under
  the cursor. Off with reduced motion.
- Removed Space Grotesk (only Inter and JetBrains Mono remain).


## v3.1 (12 Dec 2026): light, editorial redesign

- **Light by default**, modelled on a professional security firm's site: off-white `#f5f5f5` page, white cards on
  `#e4e4e6` hairlines with 16px corners, crimson `#ff1b41` as the single accent, Space Grotesk headlines, Inter text and
  small JetBrains Mono labels. Crimson primary buttons with a soft glow; white outlined secondary buttons.
- **Dark theme on a toggle** (moon button in the top bar), remembered per browser and applied before the page paints.
- **The home page follows the reference's structure:** a headline with one crimson phrase and two buttons beside a
  sample report on a soft crimson glow, a white stats band with monospace notes, two-by-two service cards, step and
  promise columns under thin rules with monospace labels, a simulated week, the Learn library and a "Shall we check
  your first server?" close.
- The cursor effects stay, retuned for light: the hex grid is faint ink, the cursor warms it crimson to coral with a
  soft glow, and buttons gather a glassy highlight as the cursor approaches. Sections fade up once as you scroll.
- Viewport corner marks, a two-line wordmark, a white footer.
- Fonts: Inter and Space Grotesk added (self-hosted, SIL OFL); Barlow and Schibsted Grotesk removed.
- Fixed leftovers from the old themes: the simulation page's big risk number was invisible, the Lab header had a
  yellow radar, preset cards had hazard stripes.


## v3.0 (12 Dec 2026): new design and the AI assistant

### New design
- **Glass over a hex field.** A night-blue theme for every page: a field of hexagons behind the content that the
  cursor lights with a teal-to-iris gradient, frosted-glass panels, and buttons that gather light as the cursor
  approaches. Pages arrive as glass condensing into focus; findings glide open. See docs/DESIGN.md.
- **A new home page** in the style of a professional security firm's site: a clear headline and two actions, a
  live sample report, a stats band (real numbers from your dashboard once it has reports), what it checks, how it
  works, a simulated week, the agent's promises, the Learn library and a closing call to action.
- New navigation (Servers, Simulation Lab, Assistant, Learn, Settings) and footer.
- **Fixes show only the fix:** the "How to fix it" section is now a **Fix** block with just the commands. The
  time estimate and the explanatory `# comments` are gone, and the Copy button copies clean commands. Safety
  warnings (such as SSH lockout) moved up, next to what was found. Learn pages show the real fix commands instead
  of a paragraph.
- Removed the 2.3 MB design kit the old home page used, and with it the home page's `style-src 'unsafe-inline'`
  exception: every page now has the same strict Content-Security-Policy. The static folder went from 2.8 MB to
  about 0.5 MB.

### AI assistant
- **Settings, then AI assistant:** choose Anthropic (Claude, default model `claude-sonnet-5-5`), OpenAI, Google
  Gemini, OpenRouter, or any OpenAI-compatible API (https, or http://localhost for a model on your own machine),
  paste your key, and press **Save and test**.
- The key is stored **encrypted** (HMAC-SHA256 stream cipher with encrypt-then-MAC, keyed from `SECRET_KEY`), is
  never sent back to the browser, and is only used for requests from the dashboard to the provider. Requests
  never follow redirects.
- **Assistant page:** a chat that can read one server's latest report (findings and fixes, with every IPv4 and
  IPv6 address removed; never SSH key fingerprints, logins or the token). Replies render Markdown safely (DOM
  nodes, never `innerHTML`), with Copy buttons on code.
- **Ask the assistant** on every finding opens the chat with a question about it.
- Limits: sign-in required, JSON only (so a cross-site form can't post), 12 questions a minute, size limits on
  the conversation.
- 17 new tests (`tests/test_assistant.py`): 205 in total, all passing.


## v2.3 (12 Dec 2026): security review fixes

### Fixed
- **Docker instructions allowed IP spoofing.** DEPLOY.md published gunicorn to the internet (`-p 8000:8000`)
  while setting `TRUST_PROXY=1`, so anyone could forge `X-Forwarded-For`: unlimited password guesses (the rate
  limit never triggered) and outside scans of any address. The example now binds to `127.0.0.1` behind a proxy,
  and DEPLOY.md, README and the Dockerfile explain when `TRUST_PROXY=1` is safe.
- **No password meant an open dashboard.** Without `DASHBOARD_PASSWORD` the dashboard now only answers requests
  from its own machine (the laptop demo still works); everyone else gets a page saying how to set a password.
- **Missing data looked like a safe server.** An empty report graded **A (98)** and passed the CI gate. Now a
  report missing a core part (SSH settings, open ports, firewall, accounts), with a part that failed, or with a
  rule that crashed, gets a "report is incomplete" warning and can't grade better than C. The gate fails it
  (unless `?allow_incomplete=1`), and `report.json` has `"complete": false`. An agent that didn't run as root
  now loses points instead of getting an unscored note.
- **Broken reports crashed the report page (HTTP 500).** Every report is cleaned on arrival
  (`rules.clean_facts`): each field the dashboard reads is set to the expected type, and pages read reports
  through `display_facts`. Template filters also handle missing values; this fixed a crash on any report without
  SSH attack data.
- **Public links gave away too much.** They now show the grade and the kinds of problems only. Details, fix
  commands, open ports, file paths, account and container names, outside-check specifics and the usernames bots
  tried (people sometimes type a password there) stay private.
- **The agent's token could leak.** The agent refuses plain `http://` to internet addresses (it's allowed for
  localhost and private networks, or with `SERVERSHIELD_ALLOW_HTTP=1`), and it never follows a redirect with the
  token.
- The install page put the token in a `printf` command, which lands in shell history. It now uses
  `--setup` (below), with a manual option that uses an editor.
- Removed dead code on the home page that ran database queries on every visit.
- Removed the UI kit's unused development pages and scripts (`_lab/`, `_hover-test.html`, `check.html`,
  `check.mjs`, `diagrams/lab.html`). Nothing linked to them, but they were served publicly.
- The install steps' layout broke when a step had more than three parts.

### Added
- **`--setup` for the agent:** `sudo python3 servershield_agent.py --setup https://your-dashboard` asks for the
  token at a hidden prompt, writes `/etc/servershield.env` with mode 600 (created that way, then moved into
  place), and sends a first report.
- **Agent checksum:** the install page shows the SHA-256 of the agent the dashboard serves, with a
  `sha256sum -c` command to check the download.
- **Alerts when an agent goes quiet:** a background check every 5 minutes sends one Discord/Slack alert when a
  server hasn't reported for 45 minutes (it may be down, or someone may have stopped the agent), and another when
  it reports again. The database makes sure only one gunicorn worker sends it.
- **Replace a server's token** (after a leak or a break-in): the old token stops working at once, and the install
  page waits for a report sent with the new one.
- **Delete a server** and everything stored about it, confirmed by typing its name.
- 26 new tests (`tests/test_hardening.py`): 188 in total, all passing.

### Not changed
- The Simulation Lab's model. Its odds are still hand-picked assumptions, and "serious break-in" still counts
  leaked secrets (a downloaded `.env`) as serious, so the student Flask preset shows 100% even with strong
  passwords. Consider leading with the "full control" figure, or citing sources for the odds.
- Break-in detection still trusts the server: an attacker with root can read the token and send clean
  reports. The new quiet-agent alert and token replacement help, but can't fully close this.
