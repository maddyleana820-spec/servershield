# Every check ServerShield runs

_Generated from the code by `python tools/gen_checks_doc.py`; do not edit by hand._

ServerShield runs **103 security checks** in 9 categories. Each row says what the check looks
for, the first thing that can go wrong because of it (the problem it addresses), how serious it is when found,
and the MITRE ATT&CK technique it is mapped to in SARIF exports. *depends* means the rule picks the severity
from what it finds (for example, how many packages are out of date).

| Category | Checks |
|---|---:|
| Logins | 7 |
| Network | 16 |
| Docker | 10 |
| Website | 29 |
| Apps | 6 |
| Accounts | 5 |
| Updates | 6 |
| Break-in signs | 7 |
| Server health | 17 |
| **Total** | **103** |

## Logins (7)

| Check | ID | Severity | What can go wrong | MITRE ATT&CK |
|---|---|---|---|---|
| Large number of authorized SSH keys | `excessive-ssh-keys` | info | Stale keys left behind on a server are invisible when only key-based access is audited. | T1078.004 Excessive Authorized SSH Keys |
| Nothing blocks password-guessing bots | `no-bruteforce-protection` | warning | Without one, bots can keep guessing at full speed, all day. | T1190 General Exposure / Hardening |
| Password logins over SSH | `ssh-password-login` | critical | Bots try thousands of common passwords every day. One weak or reused password is enough to let them in. | T1110 / T1078 Credential Access / Valid Accounts |
| Root can log in with a password | `ssh-root-login` | critical | root is the first name every bot tries, so it gets the most guesses. | T1078.003 Valid Accounts: Local Root |
| SSH allows permissive options or forwarding | `ssh-weak-options` | info | A compromised bastion host with agent forwarding exposes downstream servers using that forwarded key. | T1563.001 SSH Hijacking / Agent Forwarding Risk |
| SSH lets accounts without a password log in | `ssh-empty-passwords` | critical | Together with an account that has no password, anyone who knows the user name gets in. | T1078 Valid Accounts (Empty Password) |
| Weak or deprecated SSH key types authorized | `ssh-weak-keys` | warning | Legacy DSA and SHA-1 RSA signatures no longer meet modern cryptographic standards. | T1098.004 Deprecated SSH Keys Authorized |

## Network (16)

| Check | ID | Severity | What can go wrong | MITRE ATT&CK |
|---|---|---|---|---|
| Admin or database ports listen on public interfaces alongside VPN | `admin-ports-not-vpn-bound` | depends | Binding SSH and databases exclusively to your WireGuard or Tailscale interface hides them from internet scanners. | T1133 Publicly Exposed Admin Ports |
| Couldn't check the firewall | `firewall-unknown` | info | We can't tell whether your ports are protected, so problems there stay hidden. | T1190 General Exposure / Hardening |
| Database listens on all networks | `database-listens-everywhere` | warning | One firewall change, or a new Docker container, exposes it at once. | T1190 General Exposure / Hardening |
| Database reachable from the internet | `database-exposed` | critical | Bots scan for database ports and try default and weak passwords. | T1190 General Exposure / Hardening |
| FTP open to the internet | `risky-port-21` | warning | Passwords can be read by anyone on the network path, and bots guess FTP passwords constantly. | T1190 General Exposure / Hardening |
| IPv6 firewall policy is open | `ipv6-firewall-open` | warning | Bots and scanners probing AAAA/IPv6 addresses can reach services you assumed were firewalled. | T1133 Unfiltered IPv6 External Surface |
| Jupyter open to the internet | `risky-port-8888` | warning | Bots look for open Jupyter servers to install crypto miners. | T1190 General Exposure / Hardening |
| Kibana open to the internet | `risky-port-5601` | warning | Anyone who reaches it can read your logs and data, which often hold personal details. | T1190 General Exposure / Hardening |
| No firewall | `no-firewall` | warning | A test server, database or admin page started by mistake is reachable at once. | T1133 / T1046 External Remote Services & Port Discovery |
| Other ports open to the internet | `other-open-ports` | info | Each open port is one more program attackers can probe for bugs. | T1190 General Exposure / Hardening |
| Outbound server traffic is unrestricted | `egress-unrestricted` | info | If an app is compromised, malware can easily open reverse shells or exfiltrate data to arbitrary hosts. | T1041 / T1071 Exfiltration / C2 Over Unrestricted Egress |
| RabbitMQ open to the internet | `risky-port-5672` | warning | Default or weak passwords let attackers read or inject messages that your apps trust. | T1190 General Exposure / Hardening |
| Redis answers without a password | `redis-no-password` | critical | Attackers can read or delete everything in it. | T1190 General Exposure / Hardening |
| Remote Desktop open to the internet | `risky-port-3389` | warning | It's attacked with password guessing all day, and it's a common way in for ransomware gangs. | T1190 General Exposure / Hardening |
| Telnet open to the internet | `risky-port-23` | critical | Botnets such as Mirai spread by trying default passwords on Telnet. | T1190 General Exposure / Hardening |
| Windows file sharing (SMB) open to the internet | `risky-port-445` | critical | Worms such as WannaCry spread through SMB open to the internet. | T1190 General Exposure / Hardening |

## Docker (10)

| Check | ID | Severity | What can go wrong | MITRE ATT&CK |
|---|---|---|---|---|
| Container disables seccomp or AppArmor | `docker-unconfined-container` | warning | Any vulnerability inside the container gets broader kernel attack surface to attempt an escape. | T1611 Escape to Host |
| Container has host-root access | `docker-privileged-container` | critical | An attacker who compromises that container can escape and take full root control of the host. | T1611 Escape to Host |
| Containers lack CPU and memory limits | `docker-no-resource-limits` | info | A memory leak or traffic spike in one container can trigger the Linux OOM killer across the whole host. | T1611 Escape to Host |
| Containers pinned to floating :latest image tag | `docker-latest-tag` | info | Unpinned tags can silently ship breaking or unreviewed upstream changes on restart. | T1611 Escape to Host |
| DOCKER-USER firewall chain allows all traffic | `docker-user-bypass` | warning | Publicly mapped container ports bypass host firewall expectations. | T1611 Escape to Host |
| Docker exposes a database | `docker-database-exposed` | critical | The database is reachable from the internet even though UFW says it's blocked. | T1611 Escape to Host |
| Docker ports skip your firewall | `docker-bypasses-ufw` | warning | You may believe a port is closed because UFW says so, while the internet can reach it. | T1611 Escape to Host |
| Docker publishes a database on all networks | `docker-database-listens` | warning | UFW won't protect it. Change one cloud firewall setting and it's open to everyone. | T1611 Escape to Host |
| Docker's remote control API is open | `docker-api-exposed` | critical | Anyone who reaches it can start a container that mounts your whole disk, which means full root control. | T1611 Escape to Host |
| Sensitive secret variable names in running containers | `docker-env-secrets` | warning | Anyone who inspects container metadata or exploits a debug route can read plain-text credentials. | T1552.007 Container Environment Secrets |

## Website (29)

| Check | ID | Severity | What can go wrong | MITRE ATT&CK |
|---|---|---|---|---|
| .env file can be downloaded | `env-file-exposed` | critical | Bots ask every website for /.env, so a leaked one is found quickly. | T1190 / T1552 Exploit Public App & Credential Exposure |
| .git folder can be downloaded | `git-folder-exposed` | critical | Attackers read your code to find bugs to exploit. | T1190 / T1213 Exposed Source Repository |
| A Mac .DS_Store file is public | `ds-store-exposed` | info | It reveals file names, including backups and private pages you thought nobody could find. | T1190 General Exposure / Hardening |
| API documentation is public | `swagger-exposed` | info | Attackers get a complete map of every endpoint, parameter and hidden admin route. | T1190 General Exposure / Hardening |
| Apache status page is public | `server-status-exposed` | warning | It leaks your visitors' privacy and private links, such as ones with tokens in them. | T1190 General Exposure / Hardening |
| Browsers aren't told to insist on HTTPS | `no-hsts` | info | Without it, a visitor's very first request can be intercepted on a hostile network. | T1190 General Exposure / Hardening |
| Database admin page is public | `db-admin-exposed` | warning | Bots guess passwords on these pages constantly. | T1190 General Exposure / Hardening |
| Database backup can be downloaded | `sql-dump-exposed` | critical | Anyone can download everything in it: user accounts, emails, password hashes. | T1190 General Exposure / Hardening |
| Deprecated TLS protocol enabled | `tls-deprecated-protocol` | warning | Older TLS versions have known cryptographic weaknesses and fail modern compliance checks. | T1190 General Exposure / Hardening |
| Docker Compose manifest is public | `compose-file-exposed` | critical | Compose manifests list container services, internal hostnames, image versions, and environment passwords. | T1552.001 Exposed Deployment Manifest Secrets |
| GraphQL explorer is public | `graphql-exposed` | info | Strangers can introspect your entire data schema and test queries directly. | T1190 General Exposure / Hardening |
| HTTP doesn't redirect to HTTPS | `http-not-redirected` | info | People who type the address without https:// stay on the unencrypted version. | T1190 General Exposure / Hardening |
| HTTPS certificate expires soon | `tls-certificate-expiring` | warning | When it runs out, every visitor gets a security warning until it's renewed. | T1190 General Exposure / Hardening |
| HTTPS certificate isn't trusted | `tls-certificate-invalid` | critical | Visitors see a full-page security warning, and many leave. | T1190 General Exposure / Hardening |
| Metrics endpoint is public | `metrics-exposed` | warning | It reveals internal routes, software versions, memory usage and traffic patterns to attackers. | T1190 General Exposure / Hardening |
| No HTTPS | `no-https` | warning | Anyone on the same Wi-Fi or network can read passwords and cookies. | T1190 General Exposure / Hardening |
| Observatory security header weaknesses | `weak-security-headers` | info | Weak directives undermine the protection those headers are meant to give browsers. | T1190 General Exposure / Hardening |
| PHP settings page is public | `phpinfo-exposed` | warning | It tells attackers exactly which known bugs to try. | T1190 General Exposure / Hardening |
| Permissive CORS origin reflection | `cors-misconfigured` | warning | Any malicious webpage visited by a logged-in user can make credentialed requests and read private API data. | T1190 Cross-Origin Credential Exposure |
| Reverse proxy forwards over plaintext HTTP | `proxy-insecure-upstream` | warning | Traffic between the reverse proxy and remote backend travels unencrypted across the network. | T1040 Plaintext Reverse Proxy Upstream Traffic |
| Reverse proxy lacks request rate limits | `proxy-no-rate-limit` | info | Automated login brute-forcing and HTTP flood spikes hit application workers directly without throttling. | T1110 / T1498 Unthrottled Proxy / Brute-Force Exposure |
| Security headers missing | `missing-security-headers` | info | Without them, injected scripts and clickjacking are easier to pull off. | T1190 General Exposure / Hardening |
| Spring Boot Actuator is public | `actuator-exposed` | critical | Endpoints such as /actuator/env or /actuator/heapdump can leak environment variables, API keys and memory. | T1190 General Exposure / Hardening |
| VS Code SFTP settings can be downloaded | `sftp-settings-exposed` | critical | With the password, an attacker can log straight in to your server. | T1190 General Exposure / Hardening |
| Weak TLS cipher suite negotiated | `tls-weak-cipher` | warning | On-path attackers can exploit weak ciphers to recover sensitive tokens or session cookies. | T1040 / T1557 Weak Transport Cipher Negotiation |
| Web server shows its version | `server-version-shown` | info | Attackers match the version against lists of known bugs. | T1190 General Exposure / Hardening |
| Website lists its files | `directory-listing` | warning | Anyone can browse and download everything there: backups, configuration files and code. | T1190 General Exposure / Hardening |
| WordPress config backup is public | `wp-config-exposed` | critical | Anyone can download your database username, password and WordPress secret salts. | T1190 General Exposure / Hardening |
| World-writable files inside web root | `web-world-writable` | warning | A low-privilege bug can inject malicious scripts or web shells directly into your public site. | T1505.003 Writable Web Root / Web Shell Risk |

## Apps (6)

| Check | ID | Severity | What can go wrong | MITRE ATT&CK |
|---|---|---|---|---|
| Database server disables TLS encryption | `database-no-tls` | warning | Database credentials and query payloads travel unencrypted across sockets or internal links. | T1040 Unencrypted Database Connections |
| Development server on the internet | `dev-server-exposed` | warning | They slow down or crash under real traffic. | T1190 General Exposure / Hardening |
| Django runs with DEBUG = True | `django-debug-on` | critical | Strangers see your URL list and, when something breaks, your code, settings and request data. | T1190 General Exposure / Hardening |
| Flask debugger console is open | `debugger-console-exposed` | critical | Anyone who gets past its PIN can run any command on your server. | T1190 General Exposure / Hardening |
| PostgreSQL pg_hba.conf allows passwordless trust logins | `postgres-trust-auth` | critical | Any local process or reachable client matching that rule gains immediate database access. | T1078 Passwordless Database Trust Rule |
| Your app runs as root | `app-runs-as-root` | warning | Any bug in the app, such as an unsafe file upload, gives the attacker the whole server instead of just your app. | T1190 General Exposure / Hardening |

## Accounts (5)

| Check | ID | Severity | What can go wrong | MITRE ATT&CK |
|---|---|---|---|---|
| Accounts with no password | `empty-passwords` | critical | Anyone who reaches a login for that account gets in without guessing. | T1190 General Exposure / Hardening |
| Extra accounts with root power | `extra-root-accounts` | critical | Hidden root accounts are a classic backdoor left behind by attackers. | T1190 General Exposure / Hardening |
| Passwordless sudo enabled | `sudo-nopasswd` | warning | Any bug or stolen session in that account turns straight into root access. | T1548.003 Abuse Elevation Control: Sudo |
| Sensitive system files readable or writable | `sensitive-file-permissions` | critical | Local users or compromised apps can read password hashes or escalate privileges. | T1552.001 Unsecured Credentials in Files |
| Unexpected SUID or SGID binaries in local bin paths | `unexpected-suid-binaries` | critical | Compromised low-privilege accounts can abuse custom SUID binaries for instant root escalation. | T1548.001 Setuid and Setgid Privilege Escalation |

## Updates (6)

| Check | ID | Severity | What can go wrong | MITRE ATT&CK |
|---|---|---|---|---|
| A restart is waiting | `reboot-required` | warning | Until you restart, the old version with its known holes keeps running. | T1190 General Exposure / Hardening |
| Kernel live patching is installed but inactive | `livepatch-inactive` | info | Critical kernel CVEs remain exposed between scheduled maintenance reboots. | T1068 Pending Kernel Livepatch Exposure |
| Operating system no longer supported | `os-end-of-life` | warning | Holes found from now on will never be fixed on this server, and the list grows every month. | T1190 General Exposure / Hardening |
| Security updates don't install automatically | `no-auto-updates` | warning | Known holes stay open for weeks, while attackers use published bugs within days. | T1190 General Exposure / Hardening |
| Security updates waiting | `security-updates-pending` | warning | The holes are public, so attackers know exactly what to try. | T1190 General Exposure / Hardening |
| The update list is old | `apt-lists-stale` | info | It can't install security fixes it doesn't know about. | T1190 General Exposure / Hardening |

## Break-in signs (7)

| Check | ID | Severity | What can go wrong | MITRE ATT&CK |
|---|---|---|---|---|
| Critical config files changed | `config-files-changed` | warning | Unexpected edits to /etc/passwd, /etc/sudoers or sshd_config can indicate tampering. | T1190 General Exposure / Hardening |
| New SSH key | `new-ssh-keys` | critical | Attackers who get in add their own key so they can come back, even after you change every password. | T1190 General Exposure / Hardening |
| New login account | `new-login-accounts` | warning | Attackers create accounts with harmless-looking names to keep a way in. | T1190 General Exposure / Hardening |
| New open port | `new-open-ports` | warning | Backdoors and remote-control tools listen on a port and wait for the attacker to connect. | T1190 General Exposure / Hardening |
| Repeated failed sudo elevation attempts | `sudo-anomaly-spike` | warning | A compromised service user or script may be trying to brute-force or probe local root escalation paths. | T1548.003 Repeated Sudo Elevation Failures |
| Scheduled jobs changed | `scheduled-jobs-changed` | warning | Attackers add a scheduled job so their program, often a crypto miner, comes back after you stop it. | T1190 General Exposure / Hardening |
| Suspicious temp or deleted binary running | `suspicious-process-running` | critical | Cryptominers, reverse shells, and fileless implants commonly delete their executable or run from /tmp to hide. | T1059 / T1036 Execution / Masquerading Deleted Binary |

## Server health (17)

| Check | ID | Severity | What can go wrong | MITRE ATT&CK |
|---|---|---|---|---|
| Certificate or renewal systemd timer failed | `cert-renewal-unhealthy` | warning | Silent timer failures cause HTTPS certificates to expire unexpectedly. | T1556 / T1562 Failed TLS / Maintenance Timer |
| Clock isn't synced | `time-not-synced` | info | HTTPS and logins can fail, and log times become hard to trust after an incident. | T1190 General Exposure / Hardening |
| Cloud IMDSv1 metadata endpoint reachable | `cloud-imdsv1-enabled` | critical | A single SSRF bug in a web app or proxy can extract cloud IAM credentials from instance metadata. | T1552.005 Unsecured Credentials: Cloud Instance Metadata API |
| Disk almost full | `disk-almost-full` | critical | Databases and logs stop writing, and apps crash. | T1190 General Exposure / Hardening |
| Filesystem inode table is nearly full | `disk-inodes-full` | critical | Once free inodes hit zero, applications and logs fail to create any new files or sockets. | T1499 Filesystem Inode Exhaustion |
| Filesystem unexpectedly mounted read-only | `readonly-mount-detected` | critical | Read-only remounts usually signal underlying storage errors and halt all database and log writes. | T1485 / T1499 Read-Only Remounted Storage |
| High CPU load | `high-cpu-load` | info | Sustained CPU saturation degrades availability and can signal runaway jobs or abuse. | T1190 General Exposure / Hardening |
| Kernel ASLR is disabled | `kernel-aslr-disabled` | warning | Memory-corruption bugs become much more reliable for attackers to exploit. | T1190 General Exposure / Hardening |
| Latest backup snapshot is older than 7 days | `stale-backups` | warning | Stale backups can mean scheduled backup jobs silently failed or stopped running. | T1490 Stale Backup Snapshots |
| Linux kernel audit daemon (auditd) is inactive | `no-audit-logging` | info | Without auditd, privilege escalation, sudo misuse, and sensitive file tampering leave thinner forensic trails. | T1562.001 Impair Defenses: Missing Audit Logging |
| Memory almost full | `memory-pressure` | warning | The kernel OOM killer can stop your database or web app unexpectedly. | T1190 General Exposure / Hardening |
| No automated backup tool or schedule detected | `no-backups-detected` | warning | Ransomware, accidental deletion, or disk failure leaves you with no automated recovery path. | T1490 Inhibit System Recovery (No Backups) |
| No swap space configured on low-memory host | `no-swap-configured` | info | Memory spikes trigger immediate Linux OOM kills of databases or application processes. | T1499 Resource Exhaustion / OOM Instability |
| Relaxed Linux kernel sysctl hardening | `kernel-sysctl-weak` | info | Attackers with a shell or network flood gain kernel pointer leaks or weaken SYN/spoofing protections. | T1068 Relaxed Kernel Hardening Controls |
| Services have crashed | `failed-services` | info | A crashed protection service, such as fail2ban, silently stops protecting you. | T1190 General Exposure / Hardening |
| Software RAID array is degraded | `raid-degraded` | critical | A second disk failure before resync causes complete data loss across the array. | T1485 Degraded RAID Array Risk |
| Systemd services lack sandboxing | `systemd-service-exposed` | depends | If an exposed daemon is exploited, it can access sensitive paths or escalate privileges unnecessarily. | T1543.002 Create or Modify System Process: Systemd Service |
