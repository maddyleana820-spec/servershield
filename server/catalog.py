"""
Plain-English explanations for every problem ServerShield can report.

Each rule in rules.py says what it found on THIS server ("We downloaded /.env, it holds 3 settings").
This file says what the problem is in general, and what can go wrong because of it, so every finding
can be shown as: What it is / What can go wrong / What we found / How to fix it.
"""

import functools

CATEGORIES = ["Logins", "Network", "Docker", "Website", "Apps", "Accounts", "Updates", "Break-in signs",
              "Server health", "Agent"]

E = {}   # finding id -> explanation


def add(fid, category, name, what, harm, minutes):
    E[fid] = {"id": fid, "category": category, "name": name, "what": what, "harm": harm, "minutes": minutes}


# ---------------------------------------------------------------- logins
add("ssh-password-login", "Logins", "Password logins over SSH",
    "SSH is how you log in to your server from your laptop. With password logins switched on, anyone on the "
    "internet can try to log in by guessing a password, and bots do that all day long.",
    ["Bots try thousands of common passwords every day. One weak or reused password is enough to let them in.",
     "Once in, they can read everything on the server, install crypto miners or use it to attack others.",
     "SSH keys can't be guessed, so a key-only server makes all of those attempts useless."], 5)
add("ssh-root-login", "Logins", "Root can log in with a password",
    "root is the all-powerful account on Linux. If SSH lets root log in with a password, a bot only has to "
    "guess one password to own the whole server.",
    ["root is the first name every bot tries, so it gets the most guesses.",
     "A correct guess gives full control at once: no other account or sudo password stands in the way."], 2)
add("ssh-empty-passwords", "Logins", "SSH lets accounts without a password log in",
    "PermitEmptyPasswords lets an account that has no password log in over SSH without typing anything.",
    ["Together with an account that has no password, anyone who knows the user name gets in."], 2)
add("ssh-weak-options", "Logins", "SSH allows permissive options or forwarding",
    "Settings such as X11Forwarding, AllowAgentForwarding, or high MaxAuthTries widen SSH attack surface.",
    ["A compromised bastion host with agent forwarding exposes downstream servers using that forwarded key."], 5)
add("ssh-weak-keys", "Logins", "Weak or deprecated SSH key types authorized",
    "Authorized keys include legacy ssh-dss or ssh-rsa keys instead of modern Ed25519 or ECDSA keys.",
    ["Legacy DSA and SHA-1 RSA signatures no longer meet modern cryptographic standards."], 10)
add("excessive-ssh-keys", "Logins", "Large number of authorized SSH keys",
    "An account permits 10 or more SSH public keys, making orphaned contractor or old laptop access likely.",
    ["Stale keys left behind on a server are invisible when only key-based access is audited."], 15)
add("no-bruteforce-protection", "Logins", "Nothing blocks password-guessing bots",
    "Tools like fail2ban watch the login log and block an address after a few wrong passwords.",
    ["Without one, bots can keep guessing at full speed, all day.",
     "Thousands of failed logins also bury the few log lines that would show a real break-in."], 5)

# ---------------------------------------------------------------- network
add("no-firewall", "Network", "No firewall",
    "A firewall decides which ports the internet can reach. Without one, every program that listens on the "
    "network is public, including ones you forgot about.",
    ["A test server, database or admin page started by mistake is reachable at once.",
     "Bots scan the whole internet all the time, so new open ports are found within hours."], 5)
add("firewall-unknown", "Network", "Couldn't check the firewall",
    "The agent couldn't read the firewall settings. That usually means it didn't run as root.",
    ["We can't tell whether your ports are protected, so problems there stay hidden."], 2)
add("database-exposed", "Network", "Database reachable from the internet",
    "Databases such as PostgreSQL, MySQL, Redis or MongoDB are meant to be used by your own apps. When one "
    "listens on a public address, anyone on the internet can connect to it.",
    ["Bots scan for database ports and try default and weak passwords.",
     "Databases without a password get copied, wiped and held for ransom, sometimes within hours.",
     "A stolen database leaks your users' emails and password hashes."], 5)
add("database-listens-everywhere", "Network", "Database listens on all networks",
    "The database accepts connections from any network. Only a firewall keeps the internet out today.",
    ["One firewall change, or a new Docker container, exposes it at once.",
     "If it only listens on 127.0.0.1, a firewall mistake can't expose it."], 5)
add("redis-no-password", "Network", "Redis answers without a password",
    "Redis is a fast in-memory database. Reachable from the internet with no password, it runs any command "
    "anyone sends it.",
    ["Attackers can read or delete everything in it.",
     "Known tricks can let them write files on the server through Redis, such as their own SSH key, which "
     "leads to full control.",
     "Open Redis servers are a favourite target of crypto-mining bots."], 5)
add("other-open-ports", "Network", "Other ports open to the internet",
    "More ports answer from the internet than the usual SSH and website ports.",
    ["Each open port is one more program attackers can probe for bugs."], 5)
add("risky-port-23", "Network", "Telnet open to the internet",
    "Telnet is an old remote-login service that sends everything, passwords included, as plain text.",
    ["Botnets such as Mirai spread by trying default passwords on Telnet.",
     "Anyone on the network path can read the password as you type it."], 2)
add("risky-port-445", "Network", "Windows file sharing (SMB) open to the internet",
    "SMB is the Windows file-sharing protocol (Samba on Linux). It's meant for local networks only.",
    ["Worms such as WannaCry spread through SMB open to the internet.",
     "Shared folders can leak files, and old versions have serious holes."], 2)
add("risky-port-21", "Network", "FTP open to the internet",
    "FTP is an old file-transfer service that sends passwords and files as plain text.",
    ["Passwords can be read by anyone on the network path, and bots guess FTP passwords constantly.",
     "SFTP, which comes with SSH, does the same job safely."], 5)
add("risky-port-3389", "Network", "Remote Desktop open to the internet",
    "Remote Desktop gives a full graphical login to the machine.",
    ["It's attacked with password guessing all day, and it's a common way in for ransomware gangs."], 5)
add("risky-port-8888", "Network", "Jupyter open to the internet",
    "Jupyter notebooks run code. An open notebook server lets whoever reaches it run commands on the machine.",
    ["Bots look for open Jupyter servers to install crypto miners."], 5)
add("risky-port-5601", "Network", "Kibana open to the internet",
    "Kibana is a dashboard for searching logs and data stored in Elasticsearch.",
    ["Anyone who reaches it can read your logs and data, which often hold personal details."], 5)
add("risky-port-5672", "Network", "RabbitMQ open to the internet",
    "RabbitMQ passes messages between your apps. It should only be reachable by them.",
    ["Default or weak passwords let attackers read or inject messages that your apps trust."], 5)
add("risky-port-", "Network", "Risky service open to the internet",
    "A service that shouldn't be public answers from the internet.",
    ["These services are scanned and attacked constantly."], 5)
add("ipv6-firewall-open", "Network", "IPv6 firewall policy is open",
    "Your IPv4 firewall drops unsolicited traffic, but ip6tables INPUT still allows everything by default.",
    ["Bots and scanners probing AAAA/IPv6 addresses can reach services you assumed were firewalled."], 5)
add("egress-unrestricted", "Network", "Outbound server traffic is unrestricted",
    "The host firewall allows all outbound connections by default without egress filtering.",
    ["If an app is compromised, malware can easily open reverse shells or exfiltrate data to arbitrary hosts."], 15)
add("admin-ports-not-vpn-bound", "Network", "Admin or database ports listen on public interfaces alongside VPN",
    "A mesh VPN interface is active, yet sensitive admin or database ports still bind to all network addresses.",
    ["Binding SSH and databases exclusively to your WireGuard or Tailscale interface hides them from internet scanners."], 10)

# ---------------------------------------------------------------- docker
add("docker-database-exposed", "Docker", "Docker exposes a database",
    "Docker published a database's port on every network. Docker adds its own firewall rules ahead of "
    "UFW's, so 'ufw deny' doesn't block it.",
    ["The database is reachable from the internet even though UFW says it's blocked.",
     "It then faces the same theft, wiping and ransom as any open database."], 5)
add("docker-database-listens", "Docker", "Docker publishes a database on all networks",
    "Docker publishes the database on every network. Something outside the server, usually your cloud "
    "provider's firewall, blocks it today.",
    ["UFW won't protect it. Change one cloud firewall setting and it's open to everyone."], 5)
add("docker-bypasses-ufw", "Docker", "Docker ports skip your firewall",
    "Ports published by Docker are routed before UFW checks its rules, so UFW can't block them.",
    ["You may believe a port is closed because UFW says so, while the internet can reach it."], 10)
add("docker-api-exposed", "Docker", "Docker's remote control API is open",
    "The Docker API starts, stops and creates containers. Without TLS client certificates, it doesn't ask "
    "who is calling.",
    ["Anyone who reaches it can start a container that mounts your whole disk, which means full root control.",
     "Bots search for open Docker APIs to run crypto miners on other people's servers."], 5)
add("docker-privileged-container", "Docker", "Container has host-root access",
    "A container runs in privileged mode or mounts the host's docker.sock socket.",
    ["An attacker who compromises that container can escape and take full root control of the host."], 10)
add("docker-user-bypass", "Docker", "DOCKER-USER firewall chain allows all traffic",
    "Docker inserts container forwarding rules before host UFW rules; without filtering rules in DOCKER-USER, published ports stay open.",
    ["Publicly mapped container ports bypass host firewall expectations."], 5)
add("docker-unconfined-container", "Docker", "Container disables seccomp or AppArmor",
    "One or more running containers explicitly disable Linux kernel syscall or AppArmor confinement.",
    ["Any vulnerability inside the container gets broader kernel attack surface to attempt an escape."], 10)
add("docker-no-resource-limits", "Docker", "Containers lack CPU and memory limits",
    "Running containers have no memory ceiling or CPU quota set in HostConfig.",
    ["A memory leak or traffic spike in one container can trigger the Linux OOM killer across the whole host."], 5)
add("docker-env-secrets", "Docker", "Sensitive secret variable names in running containers",
    "Running containers hold environment variable names matching passwords, tokens, or API keys.",
    ["Anyone who inspects container metadata or exploits a debug route can read plain-text credentials."], 15)
add("docker-latest-tag", "Docker", "Containers pinned to floating :latest image tag",
    "Running containers pull mutable :latest or untagged images instead of versioned digests.",
    ["Unpinned tags can silently ship breaking or unreviewed upstream changes on restart."], 10)
add("web-world-writable", "Website", "World-writable files inside web root",
    "Files or folders inside /var/www or /srv allow any local user to modify served content or scripts.",
    ["A low-privilege bug can inject malicious scripts or web shells directly into your public site."], 5)

# ---------------------------------------------------------------- website
add("env-file-exposed", "Website", ".env file can be downloaded",
    "A .env file holds an app's secrets: database passwords, API keys, secret keys. When it sits in the "
    "website's folder, anyone can download it with a browser.",
    ["Bots ask every website for /.env, so a leaked one is found quickly.",
     "With your database password or cloud keys, attackers can read your data or run up huge cloud bills.",
     "Hiding the file isn't enough: every secret in it has to be changed."], 10)
add("git-folder-exposed", "Website", ".git folder can be downloaded",
    "The .git folder holds your project's full history. When the website serves it, anyone can download it "
    "and rebuild your source code.",
    ["Attackers read your code to find bugs to exploit.",
     "Any password or key ever committed is in the history, even if a later commit deleted it."], 10)
add("sql-dump-exposed", "Website", "Database backup can be downloaded",
    "A database backup (an .sql file) was left in the website's folder.",
    ["Anyone can download everything in it: user accounts, emails, password hashes.",
     "Leaking people's personal data can also break data-protection laws."], 5)
add("sftp-settings-exposed", "Website", "VS Code SFTP settings can be downloaded",
    "The VS Code SFTP extension keeps your server's address, user name and sometimes your password in "
    ".vscode/sftp.json. That folder was uploaded with the site.",
    ["With the password, an attacker can log straight in to your server.",
     "Even without it, they learn your user name and where your files live."], 10)
add("phpinfo-exposed", "Website", "PHP settings page is public",
    "phpinfo() prints PHP's whole setup: versions, file paths, modules and environment variables.",
    ["It tells attackers exactly which known bugs to try.",
     "Environment variables sometimes include passwords and keys."], 2)
add("server-status-exposed", "Website", "Apache status page is public",
    "Apache's server-status page shows live traffic: each visitor's address and the page they're opening.",
    ["It leaks your visitors' privacy and private links, such as ones with tokens in them."], 5)
add("db-admin-exposed", "Website", "Database admin page is public",
    "phpMyAdmin and Adminer are web pages for managing databases. On the internet, they're a login page "
    "that anyone can try.",
    ["Bots guess passwords on these pages constantly.",
     "Old versions have had serious security holes; one bug can hand over the whole database."], 10)
add("metrics-exposed", "Website", "Metrics endpoint is public",
    "A Prometheus /metrics page answers strangers on the internet.",
    ["It reveals internal routes, software versions, memory usage and traffic patterns to attackers."], 5)
add("actuator-exposed", "Website", "Spring Boot Actuator is public",
    "Spring Boot's /actuator endpoints answer strangers on the internet.",
    ["Endpoints such as /actuator/env or /actuator/heapdump can leak environment variables, API keys and memory."], 10)
add("wp-config-exposed", "Website", "WordPress config backup is public",
    "An editor backup of wp-config.php sits in the web root.",
    ["Anyone can download your database username, password and WordPress secret salts."], 5)
add("swagger-exposed", "Website", "API documentation is public",
    "Swagger UI or an OpenAPI specification is reachable without authentication.",
    ["Attackers get a complete map of every endpoint, parameter and hidden admin route."], 5)
add("graphql-exposed", "Website", "GraphQL explorer is public",
    "GraphiQL or GraphQL Playground is open to anyone on the internet.",
    ["Strangers can introspect your entire data schema and test queries directly."], 5)
add("ds-store-exposed", "Website", "A Mac .DS_Store file is public",
    "Macs create .DS_Store files that list the files in a folder. One was uploaded with your site.",
    ["It reveals file names, including backups and private pages you thought nobody could find."], 2)
add("directory-listing", "Website", "Website lists its files",
    "Instead of a page, the web server shows a list of every file in the folder.",
    ["Anyone can browse and download everything there: backups, configuration files and code."], 2)
add("no-https", "Website", "No HTTPS",
    "HTTPS encrypts the traffic between visitors and your site. Without it, everything travels as plain text.",
    ["Anyone on the same Wi-Fi or network can read passwords and cookies.",
     "Browsers mark the site as 'Not secure'."], 15)
add("http-not-redirected", "Website", "HTTP doesn't redirect to HTTPS",
    "Your site works on HTTPS, but the plain http:// address doesn't send visitors there.",
    ["People who type the address without https:// stay on the unencrypted version."], 5)
add("tls-certificate-invalid", "Website", "HTTPS certificate isn't trusted",
    "Browsers check that a site's certificate is valid, not expired, and issued for its exact name.",
    ["Visitors see a full-page security warning, and many leave.",
     "It teaches people to click past warnings, which helps real attackers."], 10)
add("tls-certificate-expiring", "Website", "HTTPS certificate expires soon",
    "Certificates only last a few months and have to be renewed.",
    ["When it runs out, every visitor gets a security warning until it's renewed."], 5)
add("tls-deprecated-protocol", "Website", "Deprecated TLS protocol enabled",
    "The server still accepts TLS 1.0 or TLS 1.1 connections.",
    ["Older TLS versions have known cryptographic weaknesses and fail modern compliance checks."], 5)
add("tls-weak-cipher", "Website", "Weak TLS cipher suite negotiated",
    "HTTPS accepted a cipher suite using fewer than 128 bits or legacy RC4/3DES primitives.",
    ["On-path attackers can exploit weak ciphers to recover sensitive tokens or session cookies."], 5)
add("cors-misconfigured", "Website", "Permissive CORS origin reflection",
    "The web app echoes arbitrary Origin headers while allowing credentials.",
    ["Any malicious webpage visited by a logged-in user can make credentialed requests and read private API data."], 5)
add("proxy-insecure-upstream", "Website", "Reverse proxy forwards over plaintext HTTP",
    "Nginx or Caddy proxies incoming traffic via http:// to a non-local upstream address.",
    ["Traffic between the reverse proxy and remote backend travels unencrypted across the network."], 10)
add("proxy-no-rate-limit", "Website", "Reverse proxy lacks request rate limits",
    "Nginx or Caddy reverse proxy routes traffic without limit_req or rate_limit flood guards.",
    ["Automated login brute-forcing and HTTP flood spikes hit application workers directly without throttling."], 10)
add("compose-file-exposed", "Website", "Docker Compose manifest is public",
    "docker-compose.yml sits inside the web root and can be downloaded by anyone.",
    ["Compose manifests list container services, internal hostnames, image versions, and environment passwords."], 5)
add("no-hsts", "Website", "Browsers aren't told to insist on HTTPS",
    "The Strict-Transport-Security header tells browsers to always use HTTPS for your site.",
    ["Without it, a visitor's very first request can be intercepted on a hostile network."], 2)
add("server-version-shown", "Website", "Web server shows its version",
    "The Server header tells every visitor which web server and version you run.",
    ["Attackers match the version against lists of known bugs."], 2)
add("missing-security-headers", "Website", "Security headers missing",
    "Headers such as Content-Security-Policy and X-Content-Type-Options tell browsers to block common attacks.",
    ["Without them, injected scripts and clickjacking are easier to pull off."], 10)
add("weak-security-headers", "Website", "Observatory security header weaknesses",
    "Your security headers exist, but contain weak directives such as CSP 'unsafe-inline', short HSTS max-age, or cookies missing HttpOnly/Secure.",
    ["Weak directives undermine the protection those headers are meant to give browsers."], 10)

# ---------------------------------------------------------------- apps
add("app-runs-as-root", "Apps", "Your app runs as root",
    "A program that the network can reach runs as root, the all-powerful account.",
    ["Any bug in the app, such as an unsafe file upload, gives the attacker the whole server instead of "
     "just your app."], 15)
add("debugger-console-exposed", "Apps", "Flask debugger console is open",
    "In debug mode, Flask's Werkzeug debugger offers a console that runs Python code. It's meant only for "
    "your own laptop.",
    ["Anyone who gets past its PIN can run any command on your server.",
     "Attackers know ways to work out the PIN, and sometimes the PIN is switched off."], 10)
add("django-debug-on", "Apps", "Django runs with DEBUG = True",
    "Django's debug mode shows detailed error pages. It's meant for development only.",
    ["Strangers see your URL list and, when something breaks, your code, settings and request data.",
     "That map of your app helps attackers find a weak spot."], 5)
add("dev-server-exposed", "Apps", "Development server on the internet",
    "Servers like flask run, npm start or Django's runserver are made for testing on your laptop.",
    ["They slow down or crash under real traffic.",
     "They can show error pages full of your code, and their makers say never to use them in production."], 15)
add("postgres-trust-auth", "Apps", "PostgreSQL pg_hba.conf allows passwordless trust logins",
    "A PostgreSQL authentication rule uses the trust method, accepting connections without a password or certificate.",
    ["Any local process or reachable client matching that rule gains immediate database access."], 5)
add("database-no-tls", "Apps", "Database server disables TLS encryption",
    "PostgreSQL or MySQL/MariaDB configuration explicitly disables TLS encryption in transit.",
    ["Database credentials and query payloads travel unencrypted across sockets or internal links."], 10)

# ---------------------------------------------------------------- accounts
add("empty-passwords", "Accounts", "Accounts with no password",
    "Some accounts on this server have no password at all.",
    ["Anyone who reaches a login for that account gets in without guessing.",
     "Attackers who get a foothold use such accounts to move around unnoticed."], 2)
add("extra-root-accounts", "Accounts", "Extra accounts with root power",
    "An account other than root has user ID 0, which gives it the same unlimited power as root.",
    ["Hidden root accounts are a classic backdoor left behind by attackers.",
     "Even if you made it yourself, it's one more way to take over the server."], 5)
add("sudo-nopasswd", "Accounts", "Passwordless sudo enabled",
    "A sudoers rule lets an account run commands as root without entering a password.",
    ["Any bug or stolen session in that account turns straight into root access."], 5)
add("sensitive-file-permissions", "Accounts", "Sensitive system files readable or writable",
    "Critical files such as /etc/shadow, /etc/sudoers or sshd_config have overly broad permissions.",
    ["Local users or compromised apps can read password hashes or escalate privileges."], 5)
add("unexpected-suid-binaries", "Accounts", "Unexpected SUID or SGID binaries in local bin paths",
    "Custom binaries under /usr/local/bin or /usr/local/sbin carry setuid or setgid privilege bits.",
    ["Compromised low-privilege accounts can abuse custom SUID binaries for instant root escalation."], 10)

# ---------------------------------------------------------------- updates
add("no-auto-updates", "Updates", "Security updates don't install automatically",
    "Linux gets security fixes every week. Without automatic updates, they only install when you remember.",
    ["Known holes stay open for weeks, while attackers use published bugs within days.",
     "Many break-ins use bugs that already had a fix."], 5)
add("security-updates-pending", "Updates", "Security updates waiting",
    "Fixes for known security holes are available but not installed.",
    ["The holes are public, so attackers know exactly what to try."], 10)
add("reboot-required", "Updates", "A restart is waiting",
    "Some updates, such as a new kernel, only take effect after a restart.",
    ["Until you restart, the old version with its known holes keeps running."], 5)
add("apt-lists-stale", "Updates", "The update list is old",
    "The server hasn't refreshed its list of available updates for a while.",
    ["It can't install security fixes it doesn't know about."], 2)
add("os-end-of-life", "Updates", "Operating system no longer supported",
    "This version of Linux doesn't get security updates any more.",
    ["Holes found from now on will never be fixed on this server, and the list grows every month."], 60)
add("livepatch-inactive", "Updates", "Kernel live patching is installed but inactive",
    "Canonical Livepatch is present on the host without an active subscription or running status.",
    ["Critical kernel CVEs remain exposed between scheduled maintenance reboots."], 5)

# ---------------------------------------------------------------- break-in signs
add("new-ssh-keys", "Break-in signs", "New SSH key",
    "Keys in authorized_keys can log in without a password. ServerShield remembers the keys it saw and "
    "tells you when a new one appears.",
    ["Attackers who get in add their own key so they can come back, even after you change every password.",
     "If nobody on your team added it, assume someone else controls the server."], 10)
add("new-login-accounts", "Break-in signs", "New login account",
    "A new account that can log in appeared since you last confirmed the accounts.",
    ["Attackers create accounts with harmless-looking names to keep a way in."], 10)
add("new-open-ports", "Break-in signs", "New open port",
    "A program started listening on the network since you last confirmed the open ports.",
    ["Backdoors and remote-control tools listen on a port and wait for the attacker to connect."], 10)
add("scheduled-jobs-changed", "Break-in signs", "Scheduled jobs changed",
    "Cron jobs and systemd timers start programs automatically.",
    ["Attackers add a scheduled job so their program, often a crypto miner, comes back after you stop it."], 10)
add("config-files-changed", "Break-in signs", "Critical config files changed",
    "Core authentication or privilege files changed since you last confirmed them.",
    ["Unexpected edits to /etc/passwd, /etc/sudoers or sshd_config can indicate tampering."], 10)

# ---------------------------------------------------------------- server health
add("disk-almost-full", "Server health", "Disk almost full",
    "The server's main disk is nearly full.",
    ["Databases and logs stop writing, and apps crash.", "Updates, including security fixes, fail to install."],
    10)
add("failed-services", "Server health", "Services have crashed",
    "systemd reports that some services failed to start or crashed.",
    ["A crashed protection service, such as fail2ban, silently stops protecting you."], 10)
add("time-not-synced", "Server health", "Clock isn't synced",
    "The server's clock isn't kept in step with internet time servers.",
    ["HTTPS and logins can fail, and log times become hard to trust after an incident."], 2)
add("kernel-aslr-disabled", "Server health", "Kernel ASLR is disabled",
    "Address space layout randomization is turned off on this kernel.",
    ["Memory-corruption bugs become much more reliable for attackers to exploit."], 5)
add("memory-pressure", "Server health", "Memory almost full",
    "RAM usage is critically high on this server.",
    ["The kernel OOM killer can stop your database or web app unexpectedly."], 10)
add("high-cpu-load", "Server health", "High CPU load",
    "The 1-minute load average exceeds the server's CPU capacity.",
    ["Sustained CPU saturation degrades availability and can signal runaway jobs or abuse."], 10)
add("systemd-service-exposed", "Server health", "Systemd services lack sandboxing",
    "systemd-analyze security flagged active services with an exposure score of 7.0 or higher.",
    ["If an exposed daemon is exploited, it can access sensitive paths or escalate privileges unnecessarily."], 15)
add("cloud-imdsv1-enabled", "Server health", "Cloud IMDSv1 metadata endpoint reachable",
    "Unauthenticated requests to 169.254.169.254 succeed without requiring an IMDSv2 session token.",
    ["A single SSRF bug in a web app or proxy can extract cloud IAM credentials from instance metadata."], 5)
add("kernel-sysctl-weak", "Server health", "Relaxed Linux kernel sysctl hardening",
    "Security kernel tunables such as kptr_restrict, tcp_syncookies, rp_filter, or suid_dumpable are weakened.",
    ["Attackers with a shell or network flood gain kernel pointer leaks or weaken SYN/spoofing protections."], 5)
add("suspicious-process-running", "Break-in signs", "Suspicious temp or deleted binary running",
    "A running process executes directly out of /tmp, /dev/shm, or an unlinked file on disk.",
    ["Cryptominers, reverse shells, and fileless implants commonly delete their executable or run from /tmp to hide."], 15)
add("sudo-anomaly-spike", "Break-in signs", "Repeated failed sudo elevation attempts",
    "Journal logs recorded 15 or more failed sudo password attempts within the last 24 hours.",
    ["A compromised service user or script may be trying to brute-force or probe local root escalation paths."], 10)
add("no-backups-detected", "Server health", "No automated backup tool or schedule detected",
    "No backup utility, cron backup schedule, or backup archive directory was found on the host.",
    ["Ransomware, accidental deletion, or disk failure leaves you with no automated recovery path."], 20)
add("stale-backups", "Server health", "Latest backup snapshot is older than 7 days",
    "The newest file in detected backup directories is more than 168 hours old.",
    ["Stale backups can mean scheduled backup jobs silently failed or stopped running."], 15)
add("no-audit-logging", "Server health", "Linux kernel audit daemon (auditd) is inactive",
    "auditd is installed or controlled by systemd but is not actively recording security audit events.",
    ["Without auditd, privilege escalation, sudo misuse, and sensitive file tampering leave thinner forensic trails."], 10)
add("cert-renewal-unhealthy", "Server health", "Certificate or renewal systemd timer failed",
    "One or more systemd timers, such as certbot or ACME renewal units, are in a failed state.",
    ["Silent timer failures cause HTTPS certificates to expire unexpectedly."], 10)
add("no-swap-configured", "Server health", "No swap space configured on low-memory host",
    "The host reports zero swap space alongside modest RAM capacity.",
    ["Memory spikes trigger immediate Linux OOM kills of databases or application processes."], 10)
add("disk-inodes-full", "Server health", "Filesystem inode table is nearly full",
    "Available filesystem inodes are nearly exhausted even if gigabytes of disk space remain free.",
    ["Once free inodes hit zero, applications and logs fail to create any new files or sockets."], 15)
add("readonly-mount-detected", "Server health", "Filesystem unexpectedly mounted read-only",
    "A core Linux mount such as /, /var, /home, or /srv transitioned into read-only (ro) mode.",
    ["Read-only remounts usually signal underlying storage errors and halt all database and log writes."], 20)
add("raid-degraded", "Server health", "Software RAID array is degraded",
    "Linux mdadm status in /proc/mdstat indicates a failed or missing mirror member.",
    ["A second disk failure before resync causes complete data loss across the array."], 30)

# ---------------------------------------------------------------- agent
add("agent-not-root", "Agent", "The agent didn't run as root",
    "Some checks, such as the real SSH settings, the firewall and the password file, need root to read.",
    ["Those checks were skipped, so problems there can't be seen."], 1)
add("report-incomplete", "Agent", "The report is incomplete",
    "Part of the agent's report was missing, empty or couldn't be read, such as the SSH settings or the open ports.",
    ["Problems in the missing part can't be seen, so the grade could look better than the server really is.",
     "An attacker who controls the server could send reports like this to hide what they did."], 5)
add("rule-error-", "Agent", "A check couldn't run",
    "The report was missing data that one of the checks needs.",
    ["That check was skipped for this report."], 1)


def explain(fid):
    """The explanation for a finding id, falling back to its family (risky-port-*, rule-error-*)."""
    if fid in E:
        return E[fid]
    for prefix in ("risky-port-", "rule-error-"):
        if fid.startswith(prefix):
            return E[prefix]
    return None


@functools.lru_cache(maxsize=1)
def library():
    """Every security check, grouped by category, for the Learn pages. (The "Agent" notes explain the
    agent's own state, not a security problem, so they have pages but aren't listed as checks.)"""
    groups = {c: [] for c in CATEGORIES if c != "Agent"}
    for entry in E.values():
        if not entry["id"].endswith("-") and entry["category"] in groups:
            groups[entry["category"]].append(entry)
    return [(c, sorted(items, key=lambda e: e["name"])) for c, items in groups.items() if items]
