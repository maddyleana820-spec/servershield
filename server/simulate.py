"""
Attack simulation: what could happen to a server with these problems if it stays online as it is.

This is a model, not a prediction. For each problem it assumes how soon automated attackers typically
find it and how often their attack works, then plays out many independent "campaigns" (a week of bots,
for example) with random timing. Every assumption is listed on the report. Where ServerShield measured
something on the real server (such as how soon bots first tried SSH), the measurement is used instead.
"""

import bisect
import math
import random
import statistics

import catalog

HORIZONS = {"24h": (24, "24 hours"), "7d": (168, "7 days"), "30d": (720, "30 days")}
PASSWORDS = {   # chance per day that bots guess a password once they keep trying (with fail2ban-style blocking)
    "strong": (0.0, "long random passwords"),
    "typical": (0.02, "typical passwords (a word and some numbers)"),
    "weak": (0.35, "weak passwords (on common password lists)"),
}
NO_PROTECTION_FACTOR = 5          # without fail2ban, bots guess about this many times faster
ROOT_FACTOR = 2                   # bots aim most guesses at root
OUTCOMES = {                      # what an attacker can end up with, most serious first
    "control": "Full control of the server",
    "data": "Data stolen or wiped",
    "secrets": "Passwords and keys stolen",
    "code": "Source code stolen",
    "info": "Useful details leaked",
}
SERIOUS = ("control", "data", "secrets")


def step(gives, chance, delay_h, text):
    return {"gives": gives, "chance": chance, "delay_h": delay_h, "text": text}


# How each problem gets attacked. find: typical hours until bots find and try it. guess: password guessing
# (its chance per day comes from the password assumption times this factor). steps: what can follow.
TECHNIQUES = {
    "ssh-password-login": {"find": 0.3, "found": "Bots start guessing SSH passwords",
                           "guess": (1, "control", "A bot guesses a password and logs in over SSH")},
    "ssh-empty-passwords": {"find": 1, "found": "A bot tries the account that has no password",
                            "needs": "empty-passwords",
                            "steps": [step("control", 0.95, 0.05, "It logs in over SSH without a password")]},
    "redis-no-password": {"find": 6, "found": "A scanner finds Redis answering without a password",
                          "steps": [step("data", 1.0, 0.1, "It reads and wipes the data in Redis"),
                                    step("control", 0.7, 0.5, "It writes its own SSH key through Redis and logs in")]},
    "docker-api-exposed": {"find": 4, "found": "A bot finds Docker's remote API open",
                           "steps": [step("control", 0.95, 0.2, "It starts a container with the server's disk "
                                                                "mounted and takes over")]},
    "database-exposed": {"find": 6, "found": "A bot finds the database port open",
                         "guess": (1, "data", "It guesses the database password and copies the data"),
                         "answered": [step("data", 1.0, 0.2, "It copies and wipes the data, then leaves a ransom note")]},
    "docker-database-exposed": {"find": 6, "found": "A bot finds the database that Docker published",
                                "guess": (1, "data", "It guesses the database password and copies the data"),
                                "answered": [step("data", 1.0, 0.2, "It copies and wipes the data, then leaves a "
                                                                    "ransom note")]},
    "debugger-console-exposed": {"find": 24, "found": "A scanner finds the Flask debugger console",
                                 "steps": [step("control", 0.2, 0.5, "It works out the console's PIN and runs "
                                                                     "commands on the server")],
                                 "pin_off": [step("control", 0.95, 0.1, "It runs commands on the server: the PIN is off")]},
    "env-file-exposed": {"find": 8, "found": "A bot downloads /.env",
                         "steps": [step("secrets", 1.0, 0.0, "It now has the app's passwords and API keys")]},
    "git-folder-exposed": {"find": 24, "found": "A scanner downloads the .git folder",
                           "steps": [step("code", 1.0, 0.2, "It rebuilds your source code"),
                                     step("secrets", 0.3, 1.0, "It finds an old password in the code's history")]},
    "sql-dump-exposed": {"find": 24, "found": "A bot downloads the database backup",
                         "steps": [step("data", 1.0, 0.0, "Every user account in the backup is now leaked")]},
    "sftp-settings-exposed": {"find": 48, "found": "A bot downloads .vscode/sftp.json",
                              "steps": [step("info", 1.0, 0.0, "It learns your server address and user name")],
                              "password": [step("secrets", 1.0, 0.0, "It now has your server password")]},
    "db-admin-exposed": {"find": 24, "found": "A bot finds the database admin page",
                         "guess": (0.5, "data", "It guesses a database login on the admin page")},
    "phpinfo-exposed": {"find": 24, "found": "A scanner reads the PHP info page",
                        "steps": [step("info", 1.0, 0.0, "It learns your exact versions and file paths")]},
    "directory-listing": {"find": 12, "found": "A crawler opens the file list",
                          "steps": [step("info", 1.0, 0.0, "It browses every file in the folder")]},
    "ds-store-exposed": {"find": 72, "found": "A scanner reads .DS_Store",
                         "steps": [step("info", 1.0, 0.0, "It learns the names of hidden files")]},
    "server-status-exposed": {"find": 48, "found": "A scanner opens Apache's status page",
                              "steps": [step("info", 1.0, 0.0, "It watches visitors' pages and addresses live")]},
    "django-debug-on": {"find": 48, "found": "A scanner triggers Django's debug page",
                        "steps": [step("info", 1.0, 0.0, "It sees your URL list and settings")]},
    "dev-server-exposed": {"find": 12, "found": "A scanner finds the development server",
                           "steps": [step("info", 0.8, 0.5, "An error page shows it parts of your code")]},
    "risky-port-23": {"find": 1, "found": "A botnet finds Telnet",
                      "guess": (2, "control", "It guesses a login over Telnet")},
    "risky-port-445": {"find": 3, "found": "A worm scanner finds Windows file sharing (SMB)",
                       "steps": [step("control", 0.05, 0.5, "An SMB bug lets it in")]},
    "risky-port-21": {"find": 6, "found": "A bot finds FTP",
                      "guess": (1, "data", "It guesses an FTP login and downloads files")},
    "risky-port-3389": {"find": 3, "found": "A bot finds Remote Desktop",
                        "guess": (1, "control", "It guesses a Remote Desktop login")},
    "risky-port-8888": {"find": 12, "found": "A scanner finds Jupyter",
                        "steps": [step("control", 0.6, 0.2, "It opens a notebook and runs commands")]},
    "risky-port-5601": {"find": 24, "found": "A scanner finds Kibana",
                        "steps": [step("data", 0.6, 0.2, "It reads your logs and data")]},
    "risky-port-5672": {"find": 24, "found": "A bot finds RabbitMQ",
                        "guess": (1, "data", "It guesses a login and reads your app's messages")},
    "security-updates-pending": {"find": 72, "found": "An exploit kit tries published bugs in outdated packages",
                                 "steps": [step("control", 0.15, 1.0, "One of the unpatched bugs works")]},
    "os-end-of-life": {"find": 48, "found": "An exploit kit tries old bugs that this Linux version never fixed",
                       "steps": [step("control", 0.35, 1.0, "One of the never-fixed bugs works")]},
    "docker-privileged-container": {"find": 36, "found": "An app bug lands in a privileged container",
                                    "steps": [step("control", 0.65, 0.3, "It breaks out via docker.sock or host devices to root")]},
    "actuator-exposed": {"find": 12, "found": "A scanner finds Spring Boot /actuator/env",
                         "steps": [step("secrets", 0.9, 0.1, "It reads environment secrets from /actuator/env")]},
    "wp-config-exposed": {"find": 10, "found": "A bot downloads the wp-config.php backup",
                          "steps": [step("secrets", 1.0, 0.0, "It gets the database password and salts")]},
    "metrics-exposed": {"find": 24, "found": "A scanner reads Prometheus /metrics",
                        "steps": [step("info", 1.0, 0.0, "It maps internal endpoints and software versions")]},
    "sudo-nopasswd": {"find": 72, "found": "An attacker with a shell checks sudo -l",
                      "steps": [step("control", 0.5, 0.1, "Passwordless sudo escalates straight to root")]},
    "sensitive-file-permissions": {"find": 72, "found": "A local bug reads world-accessible config files",
                                   "steps": [step("secrets", 0.7, 0.2, "It extracts password hashes or alters sudoers")]},
    "kernel-aslr-disabled": {"find": 96, "found": "A memory bug hits a kernel with ASLR off",
                             "steps": [step("control", 0.35, 0.5, "Without ASLR, local privilege escalation succeeds")]},
    "tls-deprecated-protocol": {"find": 120, "found": "An on-path attacker downgrades a visitor to TLS 1.0/1.1",
                                "steps": [step("info", 0.25, 0.5, "Old TLS protocol weaknesses expose session traffic")]},
    "cloud-imdsv1-enabled": {"find": 6, "found": "An SSRF probe queries unauthenticated cloud IMDSv1 (169.254.169.254)",
                             "steps": [step("secrets", 0.9, 0.1, "It extracts temporary cloud IAM role credentials from metadata"),
                                       step("control", 0.55, 0.4, "It pivots using stolen IAM credentials to alter compute/keys")]},
    "docker-unconfined-container": {"find": 48, "found": "An exploit lands inside a container without seccomp or AppArmor confinement",
                                    "steps": [step("control", 0.5, 0.3, "Unconfined kernel syscalls let the exploit escape to host root")]},
    "docker-user-bypass": {"find": 8, "found": "A scanner reaches a container port bypassing host UFW rules via DOCKER-USER",
                           "steps": [step("data", 0.45, 0.4, "It probes the unfirewalled container service for default access")]},
    "ipv6-firewall-open": {"find": 12, "found": "An IPv6 scanner connects directly because ip6tables INPUT is ACCEPT",
                           "steps": [step("data", 0.4, 0.5, "It enumerates internal services exposed only over IPv6")]},
    "systemd-service-exposed": {"find": 72, "found": "An attacker exploits a service running without systemd sandboxing",
                                "steps": [step("secrets", 0.6, 0.3, "Unrestricted filesystem access exposes host secrets and keys")]},
    "cors-misconfigured": {"find": 24, "found": "A malicious origin abuses permissive CORS reflection with credentials",
                           "steps": [step("data", 0.65, 0.2, "It exfiltrates authenticated API data cross-origin")]},
    "compose-file-exposed": {"find": 18, "found": "A bot downloads the public /docker-compose.yml manifest",
                             "steps": [step("secrets", 0.95, 0.0, "It extracts hardcoded database/API secrets and internal topology")]},
    "suspicious-process-running": {"find": 1, "found": "An unlinked /tmp binary is actively running on the host",
                                   "steps": [step("control", 0.9, 0.05, "An existing foothold is already executing unauthorized code")]},
    # Newly modeled techniques so real Grade D/F servers match their true risk exposure
    "no-firewall": {"find": 36, "found": "A mass scanner discovers unfirewalled internal ports on the host",
                    "steps": [step("info", 0.8, 0.2, "It maps internal daemons that should have been hidden"),
                              step("data", 0.35, 1.0, "It exploits an unfirewalled background service")]},
    "no-https": {"find": 36, "found": "An attacker intercepts unencrypted HTTP login and session traffic",
                 "steps": [step("secrets", 0.45, 0.5, "Plain-text session cookies or credentials are captured in transit")]},
    "no-auto-updates": {"find": 96, "found": "An exploit kit tries recently disclosed bugs left unpatched",
                        "steps": [step("control", 0.14, 1.0, "A newly published flaw works before manual patching runs")]},
    "app-runs-as-root": {"find": 72, "found": "A flaw in a network app runs directly under root (UID 0)",
                         "steps": [step("control", 0.45, 0.4, "Because the process runs as root, compromise is immediate")]},
    "docker-bypasses-ufw": {"find": 10, "found": "A scanner reaches a Docker port that skipped UFW",
                            "steps": [step("data", 0.35, 0.4, "It accesses a container service left open around UFW")]},
    "swagger-exposed": {"find": 24, "found": "A scanner downloads the public OpenAPI/Swagger schema",
                        "steps": [step("info", 1.0, 0.0, "It maps every hidden admin route and API parameter")]},
    "graphql-exposed": {"find": 24, "found": "A scanner runs introspection against the public GraphQL endpoint",
                        "steps": [step("info", 1.0, 0.0, "It downloads your full API data model and mutations")]},
    "tls-weak-cipher": {"find": 120, "found": "An attacker downgrades TLS to a weak legacy cipher",
                        "steps": [step("info", 0.3, 0.5, "Weak cipher suites expose portions of encrypted traffic")]},
    "tls-certificate-invalid": {"find": 96, "found": "Visitors click past an untrusted HTTPS certificate warning",
                                "steps": [step("info", 0.4, 0.5, "Conditioned users accept a spoofed certificate on public Wi-Fi")]},
    "extra-root-accounts": {"find": 72, "found": "Bots test credentials against extra UID 0 backdoor accounts",
                            "steps": [step("control", 0.25, 0.5, "A dormant root-equivalent account provides unrestricted control")]},
    "ssh-weak-keys": {"find": 96, "found": "An attacker abuses a legacy deprecated SSH key",
                      "steps": [step("control", 0.12, 1.0, "An old compromised ssh-rsa or ssh-dss key grants login")]},
    "docker-env-secrets": {"find": 36, "found": "An attacker inspects or leaks container environment secrets",
                           "steps": [step("secrets", 0.4, 0.2, "Plain-text database and API credentials are harvested from Env")]},
    "web-world-writable": {"find": 60, "found": "A low-privilege bug writes into a world-writable web folder",
                           "steps": [step("control", 0.4, 0.3, "It uploads a web shell into /var/www and executes commands")]},
    "egress-unrestricted": {"find": 96, "found": "An exploited app opens an outbound shell across an open firewall",
                            "steps": [step("info", 0.4, 0.2, "It connects to external command servers unobstructed")]},
    "admin-ports-not-vpn-bound": {"find": 12, "found": "Bots scan public admin ports instead of WireGuard/Tailscale",
                                  "steps": [step("info", 0.5, 0.1, "They probe public SSH/DB banners directly")]},
    "postgres-trust-auth": {"find": 48, "found": "A local process connects to Postgres using pg_hba trust auth",
                            "steps": [step("data", 0.85, 0.1, "It dumps tables and alters roles with zero password")]},
    "database-no-tls": {"find": 120, "found": "A network tap inspects plaintext database queries",
                        "steps": [step("info", 0.3, 0.2, "Database credentials and rows travel without TLS")]},
    "no-audit-logging": {"find": 144, "found": "An intruder escalates privileges while auditd is inactive",
                         "steps": [step("info", 0.5, 0.2, "Sensitive command and sudo activity goes unlogged")]},
    "sudo-anomaly-spike": {"find": 12, "found": "Repeated local sudo brute-force probes run continuously",
                           "steps": [step("control", 0.25, 0.5, "An automated script attempts local privilege escalation")]},
    "no-backups-detected": {"find": 120, "found": "Ransomware or wiper malware lands with no automated backups",
                            "steps": [step("data", 0.25, 0.2, "Data encryption leaves zero recovery snapshots")]},
    "stale-backups": {"find": 120, "found": "Incident hits while recent backups are over 7 days old",
                      "steps": [step("data", 0.15, 0.2, "Outdated snapshots fail to restore recent records")]},
    "cert-renewal-unhealthy": {"find": 120, "found": "A failed renewal timer leaves HTTPS certs expired",
                               "steps": [step("info", 0.4, 0.2, "Visitors see expired TLS errors on critical endpoints")]},
    "no-swap-configured": {"find": 144, "found": "A traffic spike hits a low-RAM server without swap",
                           "steps": [step("info", 0.25, 0.2, "Linux OOM killer stops protection or DB daemons")]},
    "livepatch-inactive": {"find": 120, "found": "An exploit targets an unpatched live kernel bug",
                           "steps": [step("control", 0.1, 1.0, "Kernel vulnerability works before scheduled reboot")]},
    "unexpected-suid-binaries": {"find": 48, "found": "A low-privilege shell discovers a custom SUID binary",
                                 "steps": [step("control", 0.75, 0.1, "Custom SUID binary escalates straight to root")]},
    "proxy-insecure-upstream": {"find": 96, "found": "Traffic is intercepted between proxy and plaintext upstream",
                                "steps": [step("secrets", 0.35, 0.2, "Session headers or API keys leak in plaintext transit")]},
    "proxy-no-rate-limit": {"find": 24, "found": "A bot sprays high-speed requests through an unthrottled proxy",
                            "steps": [step("info", 0.6, 0.1, "Rapid unthrottled probing enumerates login/API routes")]},
    "disk-inodes-full": {"find": 72, "found": "An app log storm exhausts all free filesystem inodes",
                         "steps": [step("info", 0.5, 0.1, "Logging and security tools stop writing state")]},
    "readonly-mount-detected": {"find": 48, "found": "A read-only disk halt interrupts host services",
                                "steps": [step("data", 0.2, 0.1, "Pending database transactions drop or corrupt")]},
    "raid-degraded": {"find": 96, "found": "A degraded RAID array loses its remaining drive",
                      "steps": [step("data", 0.3, 0.2, "Unmirrored volume failure causes severe data loss")]},
}

MODIFIERS = {
    "no-bruteforce-protection", "ssh-root-login", "empty-passwords",
    "no-firewall", "app-runs-as-root", "no-auto-updates",
}
BREAK_IN_SIGNS = {"new-ssh-keys", "new-login-accounts", "new-open-ports", "scheduled-jobs-changed", "config-files-changed", "sudo-anomaly-spike"}
_PORT_EXPOSED = {
    "database-exposed", "docker-database-exposed", "redis-no-password", "docker-api-exposed",
    "docker-bypasses-ufw", "risky-port-21", "risky-port-23", "risky-port-445",
    "risky-port-3389", "risky-port-5601", "risky-port-5672", "risky-port-8888",
}


def plan(findings, passwords="typical", ssh_first_attack_h=None):
    """Turn findings into the attacks this simulation plays: [(finding id, find hours, steps, guess)]."""
    ids = {f["id"]: f for f in findings}
    p_day = PASSWORDS.get(passwords, PASSWORDS["typical"])[0]
    has_no_fw = "no-firewall" in ids
    app_as_root = "app-runs-as-root" in ids
    no_auto = "no-auto-updates" in ids

    attacks = []
    for fid in sorted(ids):
        tech = TECHNIQUES.get(fid)
        if tech is None or (tech.get("needs") and tech["needs"] not in ids):
            continue
        f = ids[fid]
        find_h = tech["find"]
        if fid == "ssh-password-login" and ssh_first_attack_h:
            find_h = max(ssh_first_attack_h, 0.01)                    # measured on this server
        elif has_no_fw and fid in _PORT_EXPOSED:
            find_h = max(0.5, find_h * 0.55)                          # unfirewalled host ports get discovered sooner

        steps = list(tech.get("steps", []))
        if fid == "debugger-console-exposed" and (f.get("evidence") or {}).get("pin_off"):
            steps = list(tech["pin_off"])
        if fid == "sftp-settings-exposed" and (f.get("evidence") or {}).get("password"):
            steps = steps + list(tech["password"])

        # App running as UID 0 monotonically increases RCE / escalation impact
        if app_as_root:
            if fid in ("django-debug-on", "dev-server-exposed") and len(steps) < 2:
                steps = steps + [step("control", 0.25, 0.8, "App flaw escalates directly to root because the app runs as UID 0")]
            elif fid == "debugger-console-exposed" and not (f.get("evidence") or {}).get("pin_off"):
                steps = [step("control", 0.7, 0.3, "It exploits the console straight to root because the app runs as UID 0")]
            elif fid == "security-updates-pending":
                steps = [step("control", min(0.95, steps[0]["chance"] * 1.5), steps[0]["delay_h"], steps[0]["text"])]

        if no_auto and fid == "security-updates-pending":
            steps = [step(steps[0]["gives"], min(0.95, steps[0]["chance"] * 1.8), steps[0]["delay_h"], steps[0]["text"])]

        guess = None
        if "answered" in tech and "answered" in f.get("why", ""):
            steps = list(tech["answered"])                            # it answered us without a password
        elif tech.get("guess"):
            factor, gives, text = tech["guess"]
            rate = p_day * factor
            if fid == "ssh-password-login":
                if "no-bruteforce-protection" in ids:
                    rate *= NO_PROTECTION_FACTOR
                if "ssh-root-login" in ids:
                    rate *= ROOT_FACTOR
                    text = "A bot guesses root's password and logs in over SSH"
            per_hour = -math.log(1 - min(rate, 0.999)) / 24 if rate > 0 else 0.0
            guess = {"per_hour": per_hour, "per_day": min(rate, 0.999), "gives": gives, "text": text}
        attacks.append({"id": fid, "find": find_h, "found": tech["found"], "steps": steps, "guess": guess})
    return attacks


_EXTENDED_ATTACKS = {
    "cloud-imdsv1-enabled", "docker-unconfined-container", "docker-user-bypass",
    "ipv6-firewall-open", "systemd-service-exposed", "cors-misconfigured",
    "compose-file-exposed", "suspicious-process-running",
    "no-firewall", "no-https", "no-auto-updates", "app-runs-as-root",
    "docker-bypasses-ufw", "swagger-exposed", "graphql-exposed",
    "tls-weak-cipher", "tls-certificate-invalid", "extra-root-accounts",
    "ssh-weak-keys", "docker-env-secrets", "web-world-writable",
    "egress-unrestricted", "admin-ports-not-vpn-bound", "postgres-trust-auth",
    "database-no-tls", "no-audit-logging", "sudo-anomaly-spike",
    "no-backups-detected", "stale-backups",
    "cert-renewal-unhealthy", "no-swap-configured", "livepatch-inactive",
    "unexpected-suid-binaries", "proxy-insecure-upstream", "proxy-no-rate-limit",
    "disk-inodes-full", "readonly-mount-detected", "raid-degraded",
}
ALL_ATTACKS = sorted(k for k in TECHNIQUES if k not in _EXTENDED_ATTACKS) + sorted(_EXTENDED_ATTACKS)
_ATTACK_IDX = {aid: i for i, aid in enumerate(ALL_ATTACKS)}
DRAWS = 7                         # random numbers set aside for each kind of attack in each campaign


def campaign_draws(rng):
    """The same random numbers for each kind of attack whether or not this server has it (CRN)."""
    return {aid: [rng.random() for _ in range(DRAWS)] for aid in ALL_ATTACKS}


def wait(u, mean):
    return -math.log(1 - u) * mean


def play_draws(draws, attacks, horizon, ssh_passwords):
    """One campaign using pre-generated CRN draws: returns events (hours, attack id, outcome or None, text)."""
    events, found = [], {}
    for attack in attacks:
        aid = attack["id"]
        u = draws[aid]
        t_found = -math.log(1.0 - u[0]) * attack["find"]
        if t_found > horizon:
            continue
        found[aid] = t_found
        events.append((t_found, aid, None, attack["found"]))
        for i, s in enumerate(attack["steps"][:2]):
            if u[1 + 2 * i] < s["chance"]:
                t = t_found + s["delay_h"] * (0.5 + u[2 + 2 * i])
                if t <= horizon:
                    events.append((t, aid, s["gives"], s["text"]))
        g = attack["guess"]
        if g and g["per_hour"] > 0:
            t = t_found + (-math.log(1.0 - u[5]) / g["per_hour"])
            if t <= horizon:
                events.append((t, aid, g["gives"], g["text"]))

    # One leak leads to another: leaked credentials open exposed databases or SSH password auth.
    leaks = [(t, aid) for t, aid, gives, _ in events if gives == "secrets"]
    if leaks:
        t_leak, _ = min(leaks)
        db = next((d for d in ("database-exposed", "docker-database-exposed") if d in found), None)
        if db is not None and max(t_leak, found[db]) + 0.2 <= horizon:
            events.append((max(t_leak, found[db]) + 0.2, "chain", "data",
                           "It logs in to the exposed database with a leaked password"))
        cred_leaks = [(t, aid) for t, aid in leaks if aid in (
            "sftp-settings-exposed", "compose-file-exposed", "env-file-exposed", "wp-config-exposed", "actuator-exposed"
        )]
        if ssh_passwords and cred_leaks:
            t_cred, c_aid = cred_leaks[0]
            # SFTP/compose often contain server login directly; .env/actuator/wp reuse password ~40% of the time (u[6])
            chain_u = draws[c_aid][6]
            if (c_aid in ("sftp-settings-exposed", "compose-file-exposed") or chain_u < 0.4) and t_cred + 0.3 <= horizon:
                events.append((t_cred + 0.3, "chain", "control", "It logs in over SSH with a leaked/reused password"))
    events.sort(key=lambda e: e[0])
    return events


def play(rng, attacks, horizon, ssh_passwords):
    """One campaign: a list of events (hours, attack id, outcome or None, text), in time order."""
    return play_draws(campaign_draws(rng), attacks, horizon, ssh_passwords)


def _fast_measure(draws_list, attacks, horizon, ssh_passwords):
    """Fast CRN campaign summary used by both summarise() and fix_plan() so counts ALWAYS agree."""
    campaigns = len(draws_list)
    serious_at, control_at, entry = [], [], {}
    outcome_hits = {"control": 0, "data": 0, "secrets": 0, "code": 0, "info": 0}
    has_db = any(a["id"] in ("database-exposed", "docker-database-exposed") for a in attacks)

    for draws in draws_list:
        first_control = first_data = first_secrets = first_code = first_info = None
        first_serious_t = None
        first_serious_aid = None
        db_found_t = None
        min_cred_leak = None

        for attack in attacks:
            aid = attack["id"]
            u = draws[aid]
            t_found = -math.log(1.0 - u[0]) * attack["find"]
            if t_found > horizon:
                continue
            if has_db and aid in ("database-exposed", "docker-database-exposed"):
                if db_found_t is None or t_found < db_found_t:
                    db_found_t = t_found

            steps = attack["steps"]
            if len(steps) >= 1:
                s = steps[0]
                if u[1] < s["chance"]:
                    t = t_found + s["delay_h"] * (0.5 + u[2])
                    if t <= horizon:
                        g = s["gives"]
                        if g == "control":
                            if first_control is None or t < first_control:
                                first_control = t
                            if first_serious_t is None or t < first_serious_t:
                                first_serious_t, first_serious_aid = t, aid
                        elif g == "data":
                            if first_data is None or t < first_data:
                                first_data = t
                            if first_serious_t is None or t < first_serious_t:
                                first_serious_t, first_serious_aid = t, aid
                        elif g == "secrets":
                            if first_secrets is None or t < first_secrets:
                                first_secrets = t
                            if first_serious_t is None or t < first_serious_t:
                                first_serious_t, first_serious_aid = t, aid
                            if aid in ("sftp-settings-exposed", "compose-file-exposed", "env-file-exposed", "wp-config-exposed", "actuator-exposed"):
                                if aid in ("sftp-settings-exposed", "compose-file-exposed") or u[6] < 0.4:
                                    if min_cred_leak is None or t < min_cred_leak:
                                        min_cred_leak = t
                        elif g == "code":
                            if first_code is None or t < first_code:
                                first_code = t
                        elif g == "info":
                            if first_info is None or t < first_info:
                                first_info = t
                if len(steps) >= 2:
                    s = steps[1]
                    if u[3] < s["chance"]:
                        t = t_found + s["delay_h"] * (0.5 + u[4])
                        if t <= horizon:
                            g = s["gives"]
                            if g == "control":
                                if first_control is None or t < first_control:
                                    first_control = t
                                if first_serious_t is None or t < first_serious_t:
                                    first_serious_t, first_serious_aid = t, aid
                            elif g == "data":
                                if first_data is None or t < first_data:
                                    first_data = t
                                if first_serious_t is None or t < first_serious_t:
                                    first_serious_t, first_serious_aid = t, aid
                            elif g == "secrets":
                                if first_secrets is None or t < first_secrets:
                                    first_secrets = t
                                if first_serious_t is None or t < first_serious_t:
                                    first_serious_t, first_serious_aid = t, aid
                                if aid in ("sftp-settings-exposed", "compose-file-exposed", "env-file-exposed", "wp-config-exposed", "actuator-exposed"):
                                    if aid in ("sftp-settings-exposed", "compose-file-exposed") or u[6] < 0.4:
                                        if min_cred_leak is None or t < min_cred_leak:
                                            min_cred_leak = t
                            elif g == "code":
                                if first_code is None or t < first_code:
                                    first_code = t
                            elif g == "info":
                                if first_info is None or t < first_info:
                                    first_info = t
            g = attack["guess"]
            if g and g["per_hour"] > 0:
                t = t_found + (-math.log(1.0 - u[5]) / g["per_hour"])
                if t <= horizon:
                    gg = g["gives"]
                    if gg == "control":
                        if first_control is None or t < first_control:
                            first_control = t
                        if first_serious_t is None or t < first_serious_t:
                            first_serious_t, first_serious_aid = t, aid
                    elif gg == "data":
                        if first_data is None or t < first_data:
                            first_data = t
                        if first_serious_t is None or t < first_serious_t:
                            first_serious_t, first_serious_aid = t, aid
                    elif gg == "secrets":
                        if first_secrets is None or t < first_secrets:
                            first_secrets = t
                        if first_serious_t is None or t < first_serious_t:
                            first_serious_t, first_serious_aid = t, aid

        if first_secrets is not None:
            if db_found_t is not None:
                tc = max(first_secrets, db_found_t) + 0.2
                if tc <= horizon and (first_data is None or tc < first_data):
                    first_data = tc
            if ssh_passwords and min_cred_leak is not None:
                ts = min_cred_leak + 0.3
                if ts <= horizon and (first_control is None or ts < first_control):
                    first_control = ts

        if first_control is not None:
            outcome_hits["control"] += 1
            control_at.append(first_control)
        if first_data is not None:
            outcome_hits["data"] += 1
        if first_secrets is not None:
            outcome_hits["secrets"] += 1
        if first_code is not None:
            outcome_hits["code"] += 1
        if first_info is not None:
            outcome_hits["info"] += 1
        if first_serious_t is not None:
            serious_at.append(first_serious_t)
            entry[first_serious_aid] = entry.get(first_serious_aid, 0) + 1

    serious_at.sort()
    control_at.sort()
    return serious_at, control_at, entry, outcome_hits, campaigns


def summarise(attacks, campaigns, hours, seed, ids, precomputed_draws=None):
    if precomputed_draws is None:
        rng = random.Random(seed)
        precomputed_draws = [campaign_draws(rng) for _ in range(campaigns)] if attacks else []
    campaigns = len(precomputed_draws) if attacks else campaigns
    ssh_passwords = "ssh-password-login" in ids
    grid = [hours * i / 48 for i in range(49)]
    if attacks:
        serious_at, control_at, entry, outcome_hits, campaigns = _fast_measure(
            precomputed_draws, attacks, hours, ssh_passwords
        )
    else:
        serious_at, control_at, entry = [], [], {}
        outcome_hits = {k: 0 for k in OUTCOMES}

    bisect_right = bisect.bisect_right
    names = {"chain": "One leak leading to another"}
    return {
        "p_serious": len(serious_at) / campaigns,
        "p_control": len(control_at) / campaigns,
        "median_hours": statistics.median(serious_at) if serious_at else None,
        "curve": {"t": [round(t, 2) for t in grid],
                  "serious": [round(bisect_right(serious_at, t) / campaigns, 4) for t in grid],
                  "control": [round(bisect_right(control_at, t) / campaigns, 4) for t in grid]},
        "entry": sorted(({"id": aid, "name": names.get(aid) or (catalog.explain(aid) or {}).get("name", aid),
                          "share": n / campaigns} for aid, n in entry.items()), key=lambda e: -e["share"]),
        "outcomes": [{"key": k, "label": OUTCOMES[k], "share": outcome_hits[k] / campaigns} for k in OUTCOMES],
    }


def example(attacks, hours, seed, ids, defenses, precomputed_draws=None):
    """One campaign told as a story: pick the actual run closest to the median break-in time."""
    ssh_pw = "ssh-password-login" in ids
    chosen = []
    if attacks:
        if precomputed_draws:
            sample = precomputed_draws[:min(len(precomputed_draws), 200)]
            tries = []
            for d in sample:
                events = play_draws(d, attacks, hours, ssh_pw)
                first = min((t for t, _, g, _ in events if g in SERIOUS), default=None)
                tries.append((first, events))
            # If the sample had no break-ins despite positive overall risk, scan remaining draws for one
            timed = sorted((t, i) for i, (t, _) in enumerate(tries) if t is not None)
            if not timed and len(precomputed_draws) > 200:
                for d in precomputed_draws[200:]:
                    events = play_draws(d, attacks, hours, ssh_pw)
                    first = min((t for t, _, g, _ in events if g in SERIOUS), default=None)
                    if first is not None:
                        tries.append((first, events))
                        timed = [(first, len(tries) - 1)]
                        break
            chosen = tries[timed[len(timed) // 2][1]][1] if timed else tries[0][1]
        else:
            rng = random.Random(seed + 1)
            tries = []
            for _ in range(60):
                events = play(rng, attacks, hours, ssh_pw)
                first = min((t for t, _, g, _ in events if g in SERIOUS), default=None)
                tries.append((first, events))
            timed = sorted((t, i) for i, (t, _) in enumerate(tries) if t is not None)
            chosen = tries[timed[len(timed) // 2][1]][1] if timed else tries[0][1]

    story = [{"t": round(t, 3), "text": text, "kind": "breach" if gives in SERIOUS else
              "leak" if gives else "found", "gives": gives} for t, _, gives, text in chosen]
    drng = random.Random(seed + 2)
    for find_h, text in defenses:
        t = drng.expovariate(1 / find_h)
        if t <= hours:
            story.append({"t": round(t, 3), "text": text, "kind": "blocked", "gives": None})
    story.sort(key=lambda e: e["t"])
    return story[:24]


def fix_plan(findings, campaigns, horizon, passwords, seed, ssh_first_attack_h, max_steps=30,
             precomputed_draws=None):
    """Which fixes, in which order, lower the risk fastest? Runs on the exact same draws as summarise()."""
    hours = HORIZONS.get(horizon, HORIZONS["7d"])[0]
    if precomputed_draws is None:
        rng = random.Random(seed)
        precomputed_draws = [campaign_draws(rng) for _ in range(campaigns)]
    campaigns = len(precomputed_draws)

    def measure(fs):
        ids = {f["id"] for f in fs}
        attacks = plan(fs, passwords, ssh_first_attack_h)
        if not attacks:
            return {"p_serious": 0.0, "p_control": 0.0, "median_hours": None,
                    "key": (0.0, 0.0, -float(hours * 10))}
        serious_at, control_at, _, _, n = _fast_measure(precomputed_draws, attacks, hours, "ssh-password-login" in ids)
        p_ser = len(serious_at) / n
        p_ctrl = len(control_at) / n
        med = statistics.median(serious_at) if serious_at else None
        median_key = med if med is not None else hours * 10
        return {"p_serious": round(p_ser, 4), "p_control": round(p_ctrl, 4),
                "median_hours": med,
                "key": (round(p_ser, 4), round(p_ctrl, 4), -round(median_key, 2))}

    current = list(findings)
    now = measure(current)
    start_point = now
    steps = []
    while len(steps) < max_steps:
        candidates = list(dict.fromkeys(f["id"] for f in current if f["id"] in TECHNIQUES or f["id"] in MODIFIERS))
        if not candidates or now["p_serious"] == 0:
            break
        scored = []
        for fid in candidates:
            rest = [f for f in current if f["id"] != fid]
            scored.append((measure(rest), fid, rest))
        best, fid, rest = min(scored, key=lambda x: x[0]["key"])
        if best["key"] >= now["key"]:
            break
        entry = catalog.explain(fid) or {}
        steps.append({"id": fid, "name": entry.get("name", fid), "minutes": entry.get("minutes"),
                      "p_serious": best["p_serious"], "p_control": best["p_control"],
                      "median_hours": best["median_hours"]})
        current, now = rest, best
    return {"start": {"p_serious": start_point["p_serious"], "p_control": start_point["p_control"],
                      "median_hours": start_point["median_hours"]}, "steps": steps}


def attack_graph(findings, result):
    """Build a structured kill-chain graph + choke points for the simulation report."""
    ids = {f["id"]: f for f in findings}
    entry_shares = {e["id"]: e["share"] for e in result.get("entry", [])}
    outcome_shares = {o["key"]: o["share"] for o in result.get("outcomes", [])}
    steps = (result.get("plan") or {}).get("steps") or []
    start_ser = ((result.get("plan") or {}).get("start") or {}).get("p_serious", result.get("p_serious", 0))

    nodes = [{"id": "internet", "label": "Internet Bots", "stage": 0, "severity": "info", "share": 1.0}]
    edges = []

    present_entries = [aid for aid in entry_shares if aid in ids]
    if not present_entries:
        present_entries = [f["id"] for f in findings if f["id"] in TECHNIQUES][:4]
    present_entries = sorted(present_entries, key=lambda aid: (-entry_shares.get(aid, 0), aid))[:5]

    pivots = []
    if "no-firewall" in ids:
        pivots.append(("pivot-fw", "No Firewall Exposure", "warning"))
    if "no-bruteforce-protection" in ids or "ssh-root-login" in ids:
        pivots.append(("pivot-brute", "Unblocked Guessing", "critical"))
    if "app-runs-as-root" in ids or "sudo-nopasswd" in ids:
        pivots.append(("pivot-root", "UID 0 Escalation", "critical"))
    if any(fid in ids for fid in ("env-file-exposed", "compose-file-exposed", "sftp-settings-exposed", "wp-config-exposed", "actuator-exposed")):
        pivots.append(("pivot-creds", "Credential Reuse Chain", "warning"))

    for pid, label, sev in pivots[:3]:
        nodes.append({"id": pid, "label": label, "stage": 2, "severity": sev, "share": None})

    for aid in present_entries:
        meta = catalog.explain(aid) or {}
        f = ids.get(aid) or {}
        sev = f.get("severity", "warning")
        nodes.append({"id": f"e:{aid}", "label": meta.get("name", aid), "stage": 1, "severity": sev,
                      "share": entry_shares.get(aid, 0.0)})
        edges.append({"from": "internet", "to": f"e:{aid}", "share": entry_shares.get(aid, 0.0)})

        # Connect entry node to relevant pivots or straight to final outcomes
        linked_pivot = None
        if aid in ("ssh-password-login",) and any(p[0] == "pivot-brute" for p in pivots):
            linked_pivot = "pivot-brute"
        elif aid in _PORT_EXPOSED and any(p[0] == "pivot-fw" for p in pivots):
            linked_pivot = "pivot-fw"
        elif aid in ("env-file-exposed", "compose-file-exposed", "sftp-settings-exposed", "wp-config-exposed", "actuator-exposed") and any(p[0] == "pivot-creds" for p in pivots):
            linked_pivot = "pivot-creds"
        elif aid in ("debugger-console-exposed", "django-debug-on", "dev-server-exposed", "web-world-writable") and any(p[0] == "pivot-root" for p in pivots):
            linked_pivot = "pivot-root"

        tech = TECHNIQUES.get(aid) or {}
        step_outcomes = {s["gives"] for s in tech.get("steps", [])}
        if tech.get("guess"):
            step_outcomes.add(tech["guess"][1])
        if aid == "ssh-password-login":
            step_outcomes.add("control")
        if not step_outcomes:
            step_outcomes.add("info")

        if linked_pivot:
            edges.append({"from": f"e:{aid}", "to": linked_pivot, "share": entry_shares.get(aid, 0.0)})
            for out_key in sorted(step_outcomes):
                edges.append({"from": linked_pivot, "to": f"o:{out_key}", "share": outcome_shares.get(out_key, 0.0)})
        else:
            for out_key in sorted(step_outcomes):
                edges.append({"from": f"e:{aid}", "to": f"o:{out_key}", "share": outcome_shares.get(out_key, 0.0)})

    # Ensure credential chain edges link out to DB / SSH when reachable
    if any(p[0] == "pivot-creds" for p in pivots):
        if "database-exposed" in ids or "docker-database-exposed" in ids:
            edges.append({"from": "pivot-creds", "to": "o:data", "share": outcome_shares.get("data", 0.0)})
        if "ssh-password-login" in ids:
            edges.append({"from": "pivot-creds", "to": "o:control", "share": outcome_shares.get("control", 0.0)})

    active_outcomes = [k for k in ("secrets", "data", "control") if outcome_shares.get(k, 0) > 0]
    if not active_outcomes and outcome_shares.get("info", 0) > 0:
        active_outcomes = ["info"]
    for out_key in active_outcomes:
        nodes.append({"id": f"o:{out_key}", "label": OUTCOMES[out_key], "stage": 3,
                      "severity": "critical" if out_key == "control" else "warning",
                      "share": outcome_shares.get(out_key, 0.0)})

    # Filter edges so both ends exist in nodes and dedup
    valid_ids = {n["id"] for n in nodes}
    seen_e, clean_edges = set(), []
    for e in edges:
        if e["from"] in valid_ids and e["to"] in valid_ids:
            k = (e["from"], e["to"])
            if k not in seen_e:
                seen_e.add(k)
                clean_edges.append(e)

    choke_points = []
    prev_p = start_ser
    for st in steps[:3]:
        drop = max(0.0, prev_p - st["p_serious"])
        prev_p = st["p_serious"]
        if drop > 0 or st["id"] in ids:
            choke_points.append({
                "id": st["id"],
                "name": st["name"],
                "drop": round(drop, 4),
                "after": st["p_serious"],
            })
    return {"nodes": nodes, "edges": clean_edges, "choke_points": choke_points}


def run(findings, campaigns=1000, horizon="7d", passwords="typical", seed=None, ssh_first_attack_h=None,
        defenses=(), with_fixes=True):
    """Play many campaigns and summarise them. Returns a JSON-ready dict."""
    hours, horizon_label = HORIZONS.get(horizon, HORIZONS["7d"])
    campaigns = max(50, min(int(campaigns), 5000))
    seed = random.randrange(1, 10**9) if seed is None else int(seed)
    attacks = plan(findings, passwords, ssh_first_attack_h)
    ids = {f["id"] for f in findings}
    rng = random.Random(seed)
    precomputed = [campaign_draws(rng) for _ in range(campaigns)] if attacks else None

    result = summarise(attacks, campaigns, hours, seed, ids, precomputed_draws=precomputed)
    result.update(campaigns=campaigns, horizon=horizon, horizon_hours=hours, horizon_label=horizon_label,
                  passwords=passwords, passwords_label=PASSWORDS.get(passwords, PASSWORDS["typical"])[1],
                  seed=seed, attacks=len(attacks), measured_ssh=bool(ssh_first_attack_h),
                  assumptions=assumptions(attacks), signs=sorted(ids & BREAK_IN_SIGNS))
    result["example"] = example(attacks, hours, seed, ids, defenses, precomputed_draws=precomputed)
    result["plan"] = fix_plan(findings, campaigns, horizon, passwords, seed,
                              ssh_first_attack_h, precomputed_draws=precomputed) if with_fixes else None
    result["attack_graph"] = attack_graph(findings, result)
    return result


def describe_hours(h):
    if h < 1:
        return f"about {max(1, round(h * 60))} minutes"
    if h < 48:
        return f"about {round(h)} hour{'s' if round(h) != 1 else ''}"
    return f"about {round(h / 24)} days"


def assumptions(attacks):
    rows = []
    for a in attacks:
        entry = catalog.explain(a["id"]) or {}
        if a["guess"]:
            chance = f"{a['guess']['per_day'] * 100:.0f}% a day of guessing" if a["guess"]["per_day"] else \
                "never: the password is too strong to guess"
            gives = OUTCOMES[a["guess"]["gives"]]
        else:
            order = list(OUTCOMES)
            main = min(a["steps"], key=lambda s: order.index(s["gives"]), default=None)   # the worst outcome
            chance = f"{main['chance'] * 100:.0f}%" if main else "-"
            gives = OUTCOMES[main["gives"]] if main else "-"
        rows.append({"name": entry.get("name", a["id"]), "find": describe_hours(a["find"]), "chance": chance,
                     "gives": gives})
    return rows
