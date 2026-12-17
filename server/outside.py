"""
Outside check: look at a server the way the internet sees it.

Safety rules, built in rather than optional:
  * We only ever check the IP address that the server's own agent reported from.
    Sending a report proves you control that machine, so ServerShield can't be used
    to scan someone else's server.
  * Only public internet addresses. Private, loopback and cloud-internal addresses
    are refused (no poking at the dashboard's own network).
  * Only gentle probes: "does this port answer?", a harmless hello to Redis (PING), Memcached
    (version), Elasticsearch (GET /) and Docker (GET /version), and ordinary web requests for
    pages that bots ask every website for: /, /.env, /.git/HEAD, /console, a made-up page (to
    see the "not found" page), common backup and settings files, PHP info and status pages,
    and database admin pages. Nothing is exploited, logged into or changed.
  * File contents are never stored: only whether a file is exposed (and, for .env,
    the variable NAMES so the owner knows which secrets to change).
"""

import concurrent.futures
import errno
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import time
from datetime import datetime, timezone

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "Mail (SMTP)", 80: "Website (HTTP)", 443: "Website (HTTPS)",
    445: "Windows file sharing (SMB)", 1433: "SQL Server", 2375: "Docker API", 2376: "Docker API (TLS)",
    3000: "Dev server", 3306: "MySQL/MariaDB", 3389: "Remote Desktop", 5000: "Dev server",
    5432: "PostgreSQL", 5601: "Kibana", 5672: "RabbitMQ", 6379: "Redis", 8000: "Dev server",
    8080: "Website (alt. port)", 8443: "Website (alt. HTTPS)", 8888: "Jupyter", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB",
}
WEB_PORTS_HTTP = (80, 8080, 8000, 5000, 3000)
MAX_PORTS = 200
CONNECT_TIMEOUT = 2.0


def skipped_ports():
    """Ports this dashboard's host won't let it connect to (OUTSIDE_SKIP_PORTS, e.g. "25,465,587" on Render, which
    blocks outgoing mail ports). Probing them would always fail and wrongly report them as filtered, so they're left
    out and the report says they weren't checked."""
    out = set()
    for part in os.environ.get("OUTSIDE_SKIP_PORTS", "").split(","):
        part = part.strip()
        if part.isascii() and part.isdecimal() and 0 < int(part) < 65536:
            out.add(int(part))
    return out
HTTP_TIMEOUT = 5.0
READ_LIMIT = 64 * 1024
USER_AGENT = "ServerShield-OutsideCheck/1.0 (requested by this server's owner)"
MISSING_PAGE = "/servershield-check-404"     # a page no site has: shows us the site's "not found" page
SECURITY_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
}


class ScanRefused(Exception):
    """The target is not something we are willing to scan."""


def is_public_target(ip):
    """True for an address the outside check would scan without ALLOW_PRIVATE_SCAN."""
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr.is_global


def check_target(ip, allow_private=False):
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        raise ScanRefused("The agent's address isn't a valid IP address.") from None
    if addr.version == 6 and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    if not addr.is_global and not allow_private:
        raise ScanRefused(       # no address in the message: it can appear on public links
            "The agent reported from a private address, so it can't be checked from the internet. "
            "Outside checks run automatically when the agent reports from a public address, as it "
            "does on a normal VPS.")
    return str(addr)


# ---------------------------------------------------------------- ports

def probe_port(ip, port):
    """'open' (answers), 'closed' (actively refused) or 'filtered' (no answer: a firewall dropped it)."""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(CONNECT_TIMEOUT)
            code = sock.connect_ex((ip, port))
    except (socket.timeout, OSError):
        return "filtered"
    if code == 0:
        return "open"
    if code == errno.ECONNREFUSED:
        return "closed"
    return "filtered"


def read_banner(ip, port, send=None, limit=200):
    """Read the first line a service sends (optionally after sending a harmless command)."""
    try:
        with socket.create_connection((ip, port), timeout=3) as sock:
            if send:
                sock.sendall(send)
            data = sock.recv(limit)
    except OSError:
        return None
    return data.decode("utf-8", errors="replace").strip().splitlines()[0][:120] if data.strip() else None


def redis_auth(ip, port):
    """PING Redis. '+PONG' means it answers anyone, with no password."""
    reply = read_banner(ip, port, send=b"PING\r\n")
    if reply is None:
        return "unknown"
    if reply.startswith("+PONG"):
        return "none"
    if reply.startswith("-NOAUTH") or "AUTH" in reply.upper():
        return "required"
    if reply.startswith("-DENIED"):
        return "protected"
    return "unknown"


# ---------------------------------------------------------------- web

class _PinnedHTTP(http.client.HTTPConnection):
    """Always connects to the verified IP; the domain (if any) is only used as the Host header."""

    def __init__(self, ip, port, host_name):
        super().__init__(host_name or ip, port, timeout=HTTP_TIMEOUT)
        self._ip = ip

    def connect(self):
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class _PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, ip, port, host_name, context):
        super().__init__(host_name or ip, port, timeout=HTTP_TIMEOUT, context=context)
        self._ip = ip
        self._sni = host_name

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni)


def _insecure_context():
    """Only for the exposure probes (/.env, /.git/HEAD, headers). We send no credentials and trust
    nothing we receive, and we must still see a site whose certificate is broken, because a
    broken certificate doesn't stop attackers downloading its .env file. The certificate itself
    is checked properly, with full verification, in check_certificate()."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def fetch(ip, port, tls, host_name, path, host_header=None, extra_headers=None):
    """GET one page. host_header replaces the Host header (the TLS name stays the domain)."""
    conn = _PinnedHTTPS(ip, port, host_name, _insecure_context()) if tls else _PinnedHTTP(ip, port, host_name)
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"}
    if host_header:
        headers["Host"] = host_header
    if extra_headers:
        headers.update(extra_headers)
    try:
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        body = response.read(READ_LIMIT)
        return {"status": response.status, "headers": {k.lower(): v for k, v in response.getheaders()}, "body": body}
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return None
    finally:
        conn.close()


ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{0,60})\s*=", re.M)


def env_exposure(response):
    """Is this response really a .env file? (Many sites answer every path with their home page.)"""
    if not response or response["status"] != 200:
        return None
    text = response["body"].decode("utf-8", errors="replace")
    if "<html" in text[:4096].lower() or "text/html" in response["headers"].get("content-type", ""):
        return None
    lines = [l for l in text.splitlines() if l.strip() and not l.strip().startswith("#")]
    names = ENV_LINE.findall(text)
    if not names or len(names) < 0.6 * len(lines):
        return None
    return {"exposed": True, "count": len(names), "names": sorted(set(names))[:12]}


def git_exposure(response):
    if not response or response["status"] != 200:
        return None
    body = response["body"][:200].strip()
    if body.startswith(b"ref: refs/") or re.fullmatch(rb"[0-9a-f]{40}", body):
        return {"exposed": True}
    return None


# A folder listing instead of a web page: nginx/Apache/lighttpd ("Index of /"), python -m http.server
# ("Directory listing for /") and Caddy's file_server browse page.
LISTING = re.compile(rb"<title>\s*(?:Index of /|Directory listing for /)|class=\"breadcrumbs\">Folder Path<", re.I)


def directory_listing(response):
    if not response or response["status"] != 200:
        return False
    return bool(LISTING.search(response["body"][:READ_LIMIT]))


# Django's debug 404 page and its "install worked" page say so in words. Its debug error page (also used for
# the 400 "DisallowedHost" error) says so too, but at the very end of ~90 KB, past what we read; near its top
# it has a table that only debug pages show: "Django Version:", "Exception Type:".
DJANGO_DEBUG = re.compile(r"seeing\s+this\s+(?:error|page)\s+because\s+(?:you\s+have\s+)?DEBUG\s*=\s*True")
DJANGO_ERROR_TABLE = re.compile(r"Django\s+Version:.{0,400}?Exception\s+Type:", re.S)


def django_debug(response):
    if not response:
        return False
    text = re.sub(r"<[^>]+>", " ", response["body"].decode("utf-8", errors="replace"))
    return bool((DJANGO_DEBUG.search(text) and "Django" in text) or DJANGO_ERROR_TABLE.search(text))


def werkzeug_console(response):
    """Flask/Werkzeug's debugger console. Returns {"pin_off": bool} or None. The page holds a secret: never kept."""
    if not response or response["status"] != 200:
        return None
    body = response["body"]
    if b"Werkzeug" not in body or not (b"CONSOLE_MODE = true" in body
                                       or (b"Interactive Console" in body and b"__debugger__" in body)):
        return None
    return {"pin_off": b"EVALEX_TRUSTED = true" in body}      # true for a stranger: the PIN is switched off


DEV_SERVERS = (("werkzeug/", "Flask's development server"),
               ("wsgiserver/", "a Python test server (such as Django's runserver)"),
               ("simplehttp/", "python -m http.server"), ("basehttp/", "a Python test server (http.server)"))


def dev_server_name(response):
    """The development servers say who they are in the Server header."""
    server = (response or {}).get("headers", {}).get("server", "").lower()
    return next((name for prefix, name in DEV_SERVERS if server.startswith(prefix)), None)


def debugger_check(ip, port, tls, domain):
    """/console as a stranger asks for it. Werkzeug 3.0.3+ hides it unless the Host header says localhost,
    and anyone can send that header, so we try both."""
    found = werkzeug_console(fetch(ip, port, tls, domain, "/console"))
    return found or werkzeug_console(fetch(ip, port, tls, domain, "/console", host_header="localhost"))


# ---------------------------------------------------------------- leaked files and admin pages
# Files bots ask every website for. Each detector must recognise the real thing, so that a site which
# answers every address with its home page never causes a false alarm. Contents are never kept.

def _ok(response):
    return bool(response) and response["status"] == 200 and bool(response["body"].strip())


def _html(response):
    head = response["body"][:4096].lower()
    return b"<html" in head or b"<!doctype html" in head or "text/html" in response["headers"].get("content-type", "")


SQL_HEADER = re.compile(r"^-- (?:MySQL dump|MariaDB dump|PostgreSQL database dump|phpMyAdmin SQL Dump|Adminer \S+ \S+ dump)",
                        re.M | re.I)


def sql_dump(response):
    """A database backup: mysqldump, pg_dump, phpMyAdmin, Adminer or SQLite (.dump) output."""
    if not _ok(response) or _html(response):
        return None
    text = response["body"][:16384].decode("utf-8", errors="replace")
    statements = (re.search(r"^\s*CREATE TABLE", text, re.M | re.I)
                  and re.search(r"^\s*(?:INSERT INTO|COPY \S+ .*FROM stdin)", text, re.M | re.I))
    return {} if SQL_HEADER.search(text) or statements else None


def phpinfo_page(response):
    if not _ok(response):
        return None
    return {} if b"phpinfo()" in response["body"] and b"PHP Version" in response["body"] else None


def sftp_settings(response):
    """.vscode/sftp.json from the VS Code SFTP extension. Only notes WHETHER it holds a password."""
    if not _ok(response) or _html(response):
        return None
    text = re.sub(r"^\s*//.*$", "", response["body"].decode("utf-8", errors="replace"), flags=re.M)
    try:
        data = json.loads(text)
    except ValueError:
        return None
    configs = [c for c in (data if isinstance(data, list) else [data]) if isinstance(c, dict) and "host" in c]
    if not configs or not any(k in c for c in configs for k in ("username", "password", "remotePath", "protocol")):
        return None
    return {"password": any(c.get("password") or c.get("passphrase") for c in configs)}


def ds_store(response):
    return {} if _ok(response) and response["body"][:8] == b"\x00\x00\x00\x01Bud1" else None


def apache_status(response):
    return {} if _ok(response) and b"Apache Server Status for" in response["body"] else None


def db_admin_page(response):
    if not _ok(response):
        return None
    body = response["body"]
    if b"phpMyAdmin" in body and (b"pma_username" in body or b"pmahomme" in body or b"Welcome to phpMyAdmin" in body):
        return {"name": "phpMyAdmin"}
    if b"Adminer" in body and b"auth[driver]" in body:
        return {"name": "Adminer"}
    return None


def metrics_page(response):
    """Prometheus/OpenMetrics endpoint: plain text with # HELP and # TYPE lines."""
    if not _ok(response) or _html(response):
        return None
    body = response["body"][:16384]
    return {} if b"# HELP " in body and b"# TYPE " in body else None


def actuator_page(response):
    """Spring Boot Actuator (/actuator or /actuator/env)."""
    if not _ok(response) or _html(response):
        return None
    try:
        data = json.loads(response["body"].decode("utf-8", errors="replace"))
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    if "propertySources" in data:
        return {}
    links = data.get("_links")
    if isinstance(links, dict) and any(k in links for k in ("env", "beans", "heapdump", "mappings")):
        return {}
    return None


def wp_config_backup(response):
    if not _ok(response) or _html(response):
        return None
    body = response["body"][:16384]
    return {} if b"DB_NAME" in body and b"DB_PASSWORD" in body else None


def swagger_page(response):
    if not _ok(response):
        return None
    body = response["body"][:16384]
    if b"swagger-ui" in body.lower() or b"SwaggerUIBundle" in body:
        return {}
    if not _html(response):
        try:
            data = json.loads(body.decode("utf-8", errors="replace"))
            if isinstance(data, dict) and ("openapi" in data or "swagger" in data) and "paths" in data:
                return {}
        except ValueError:
            pass
    return None


def graphql_page(response):
    if not _ok(response):
        return None
    low = response["body"][:16384].lower()
    return {} if b"graphiql" in low or b"graphql playground" in low else None


def compose_file(response):
    """Detect exposed docker-compose.yml / compose.yml containing service definitions or secrets."""
    if not _ok(response) or _html(response):
        return None
    text = response["body"][:16384].decode("utf-8", errors="replace")
    if re.search(r"(?m)^services:\s*$", text) and any(k in text for k in ("image:", "ports:", "environment:", "build:")):
        return {}
    return None


def cors_check(ip, port, tls, domain):
    """Probe whether CORS reflects an untrusted Origin with credentials allowed."""
    probe_origin = "https://untrusted-audit.example"
    try:
        resp = fetch(ip, port, tls, domain, "/", extra_headers={"Origin": probe_origin})
    except TypeError:
        return False
    if not resp:
        return False
    hdrs = resp.get("headers") or {}
    acao = str(hdrs.get("access-control-allow-origin", "")).strip()
    acac = str(hdrs.get("access-control-allow-credentials", "")).strip().lower()
    return acac == "true" and (acao == probe_origin or acao == "*")


LEAK_PROBES = (
    ("sql_dump", ("/backup.sql", "/dump.sql", "/db.sql", "/database.sql"), sql_dump),
    ("phpinfo", ("/phpinfo.php", "/info.php"), phpinfo_page),
    ("sftp_settings", ("/.vscode/sftp.json",), sftp_settings),
    ("ds_store", ("/.DS_Store",), ds_store),
    ("server_status", ("/server-status",), apache_status),
    ("db_admin", ("/phpmyadmin/", "/adminer.php"), db_admin_page),
    ("metrics", ("/metrics",), metrics_page),
    ("actuator", ("/actuator/env", "/actuator"), actuator_page),
    ("wp_config", ("/wp-config.php~", "/wp-config.php.bak"), wp_config_backup),
    ("swagger", ("/swagger-ui.html", "/openapi.json"), swagger_page),
    ("graphql", ("/graphql",), graphql_page),
    ("compose_file", ("/docker-compose.yml", "/compose.yml"), compose_file),
)


def leak_checks(pool, ip, port, tls, domain):
    """Ask for every file in LEAK_PROBES at once. Returns {kind: {"path": ..., ...}} for what was found."""
    asked = {(kind, path): pool.submit(fetch, ip, port, tls, domain, path)
             for kind, paths, _ in LEAK_PROBES for path in paths}
    found = {}
    for kind, paths, detect in LEAK_PROBES:
        for path in paths:
            hit = detect(asked[(kind, path)].result())
            if hit is not None:
                found[kind] = {"path": path, **hit}
                break
    return found


# ---------------------------------------------------------------- services that should never answer strangers

def memcached_answers(ip, port=11211):
    reply = read_banner(ip, port, send=b"version\r\n")
    return {"auth": "none", "version": reply[8:28]} if reply and reply.startswith("VERSION ") else {"auth": "unknown"}


def elasticsearch_answers(ip, port=9200):
    """GET / shows the cluster's name and version, unless security (a password) is switched on."""
    for tls in (False, True):                         # Elasticsearch 8 uses HTTPS by default
        response = fetch(ip, port, tls, None, "/")
        if response is None:
            continue
        body = response["body"]
        if response["status"] == 200 and (b"You Know, for Search" in body or b"opensearch.org" in body
                                          or (b'"cluster_name"' in body and b'"version"' in body)):
            try:
                version = str(json.loads(body)["version"]["number"])[:20]
            except (ValueError, KeyError, TypeError):
                version = None
            return {"auth": "none", "version": version}
        if response["status"] in (401, 403):
            return {"auth": "required"}
    return {"auth": "unknown"}


def docker_answers(ip, port=2375):
    """GET /version answers only if the Docker API has no TLS client check: then it's root for anyone."""
    response = fetch(ip, port, port == 2376, None, "/version")
    if response and response["status"] == 200:
        try:
            data = json.loads(response["body"])
        except ValueError:
            data = None
        if isinstance(data, dict) and "ApiVersion" in data:
            return {"auth": "none", "version": str(data.get("Version", ""))[:20] or None}
    return {"auth": "unknown"}


def service_checks(ip, open_ports):
    found = {}
    if 11211 in open_ports:
        found["memcached"] = {"port": 11211, **memcached_answers(ip)}
    if 9200 in open_ports:
        found["elasticsearch"] = {"port": 9200, **elasticsearch_answers(ip)}
    for port in (2375, 2376):
        if port in open_ports and (found.get("docker") or {}).get("auth") != "none":
            found["docker"] = {"port": port, **docker_answers(ip, port)}
    return found


def _deprecated_tls(ip, domain):
    """True for each deprecated TLS version (1.0 / 1.1) that the server still accepts."""
    bad = []
    for label, ver_name in (("TLSv1", "TLSv1"), ("TLSv1.1", "TLSv1_1")):
        ver = getattr(ssl.TLSVersion, ver_name, None)
        if ver is None:
            continue
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            with socket.create_connection((ip, 443), timeout=2.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain):
                    bad.append(label)
        except (OSError, ssl.SSLError, ValueError):
            pass
    return bad


def check_certificate(ip, domain):
    """Is the HTTPS certificate valid for the domain, when does it expire, and are old TLS/ciphers off?"""
    context = ssl.create_default_context()
    cipher_info = None
    try:
        with socket.create_connection((ip, 443), timeout=HTTP_TIMEOUT) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert()
                tls_version = tls.version()
                cipher_info = tls.cipher()
    except ssl.SSLCertVerificationError as exc:
        return {"valid": False, "error": exc.verify_message or "the certificate isn't trusted"}
    except (OSError, ssl.SSLError) as exc:
        return {"valid": False, "error": f"HTTPS handshake failed ({type(exc).__name__})"}
    expires = ssl.cert_time_to_seconds(cert["notAfter"])
    weak_cipher = None
    if cipher_info and len(cipher_info) >= 3:
        cname, _, bits = cipher_info[0], cipher_info[1], cipher_info[2]
        if (isinstance(bits, int) and bits < 128) or any(w in str(cname).upper() for w in ("RC4", "3DES", "NULL", "EXPORT", "DES-")):
            weak_cipher = f"{cname} ({bits}-bit)"
    return {"valid": True, "error": None, "tls_version": tls_version,
            "weak_cipher": weak_cipher,
            "deprecated_tls": _deprecated_tls(ip, domain),
            "expires": datetime.fromtimestamp(expires, timezone.utc).strftime("%d %b %Y"),
            "days_left": int((expires - time.time()) // 86400)}


def observatory_issues(headers, tls=True):
    """Grade the quality of HTTP security headers (beyond mere presence, Mozilla Observatory style)."""
    issues = []
    csp = str(headers.get("content-security-policy", "") or "")
    if csp:
        if "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
            issues.append("CSP allows 'unsafe-inline' or 'unsafe-eval'")
        if re.search(r"(?:^|[;\s])\*(?:\s|;|$)", csp):
            issues.append("CSP allows wildcard '*' script or default sources")
    hsts = str(headers.get("strict-transport-security", "") or "")
    if tls and hsts:
        m = re.search(r"max-age=(\d+)", hsts, re.I)
        if not m or int(m.group(1)) < 15552000:
            issues.append("HSTS max-age is shorter than 180 days (15552000s)")
    cookie_raw = headers.get("set-cookie", "")
    cookies = cookie_raw if isinstance(cookie_raw, (list, tuple)) else ([cookie_raw] if cookie_raw else [])
    for c in cookies[:10]:
        low = str(c).lower()
        if "httponly" not in low or (tls and "secure" not in low):
            issues.append("Set-Cookie header lacks HttpOnly or Secure attribute")
            break
    return issues


def web_checks(ip, domain, open_ports):
    sites, homes, main = [], {}, None
    candidates = [(443, True)] if 443 in open_ports else []
    candidates += [(p, False) for p in WEB_PORTS_HTTP if p in open_ports]
    for port, tls in candidates[:4]:
        home = fetch(ip, port, tls, domain, "/")
        if home is None:
            continue
        homes[port] = home
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            env = pool.submit(fetch, ip, port, tls, domain, "/.env")
            git = pool.submit(fetch, ip, port, tls, domain, "/.git/HEAD")
            missing = pool.submit(fetch, ip, port, tls, domain, MISSING_PAGE)
            console = pool.submit(debugger_check, ip, port, tls, domain)
            cors_hit = pool.submit(cors_check, ip, port, tls, domain)
            leaks = leak_checks(pool, ip, port, tls, domain)
            sites.append({"port": port, "tls": tls, "status": home["status"],
                          "env": env_exposure(env.result()), "git": git_exposure(git.result()),
                          "listing": directory_listing(home),
                          "django_debug": django_debug(home) or django_debug(missing.result()),
                          "debugger": console.result(), "cors_misconfigured": bool(cors_hit.result()),
                          "dev_server": dev_server_name(home), "leaks": leaks})
        if main is None and port in (443, 80):
            main = (port, tls, home)

    result = {"sites": sites, "https": None, "redirects_to_https": None, "missing_headers": None,
              "hsts": None, "server_header": None, "observatory": []}
    if 443 in open_ports:
        result["https"] = check_certificate(ip, domain) if domain else {"valid": None, "error": None}
    if 80 in homes:
        plain = homes[80]
        location = plain["headers"].get("location", "")
        result["redirects_to_https"] = 300 <= plain["status"] < 400 and location.startswith("https://")
    if main is not None:
        _, tls, home = main
        headers = home["headers"]
        result["missing_headers"] = [name for key, name in SECURITY_HEADERS.items() if key not in headers]
        if "x-frame-options" not in headers and "frame-ancestors" not in headers.get("content-security-policy", ""):
            result["missing_headers"].append("X-Frame-Options")
        result["hsts"] = ("strict-transport-security" in headers) if tls else None
        result["observatory"] = observatory_issues(headers, tls=tls)
        server = headers.get("server", "")
        result["server_header"] = server.strip()[:80] if re.search(r"\d", server) else None
    return result


# ---------------------------------------------------------------- the whole check

def scan(ip, domain=None, extra_ports=(), allow_private=False):
    ip = check_target(ip, allow_private)
    started = time.time()
    skip = skipped_ports()
    ports = list(dict.fromkeys(list(COMMON_PORTS) + sorted(int(p) for p in extra_ports if 0 < int(p) < 65536)))[:MAX_PORTS]
    skipped = sorted(p for p in ports if p in skip)
    ports = [p for p in ports if p not in skip]
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        states = dict(zip(ports, pool.map(lambda p: probe_port(ip, p), ports)))
    open_ports = {p for p, s in states.items() if s == "open"}

    port_rows = []
    for port in ports:
        row = {"port": port, "service": COMMON_PORTS.get(port), "state": states[port]}
        if port == 22 and port in open_ports:
            row["banner"] = read_banner(ip, 22)
        port_rows.append(row)

    redis = {"port": 6379, "auth": redis_auth(ip, 6379)} if 6379 in open_ports else None
    web = web_checks(ip, domain, open_ports)
    return {
        "target": ip,
        "domain": domain,
        "ports": port_rows,
        "open_ports": sorted(open_ports),
        "skipped_ports": skipped,
        "redis": redis,
        "services": service_checks(ip, open_ports),
        "web": web,
        "duration_s": round(time.time() - started, 1),
    }
