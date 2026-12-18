"""
ServerShield dashboard v8.4 (Flask + SQLite)

Run locally:   python app.py            (then open http://127.0.0.1:5000)
Production:    gunicorn app:app --bind 0.0.0.0:$PORT

Environment variables:
  SERVERSHIELD_DB      path of the SQLite file (default: servershield.db next to this file)
  TRUST_PROXY=1        when a hosting platform's HTTPS proxy sits in front (real client IP, secure cookies)
  DEMO_DATA=1          set by demo.py: shows a "Sample data" banner and switches outside checks off
  PUBLIC_DEMO=1        adds a read-only demo account with sample servers for visitors (/demo)
"""

import gzip
import hashlib
import inspect
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import statistics
import threading
import time
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlsplit
from xml.sax.saxutils import escape as xml_escape

from flask import (make_response, Flask, Response, abort, g, has_app_context, jsonify, redirect,
                   render_template, request, send_from_directory, url_for)
import jinja2
from werkzeug.middleware.proxy_fix import ProxyFix

import assistant
import catalog
import charts
import intel
import mainline
import outside
import accounts
import passkeys
import rules
import sample_data
import scenarios
import simulate
import vault

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_DIR = os.path.join(HERE, "..", "agent")
DB_PATH = os.environ.get("SERVERSHIELD_DB", os.path.join(HERE, "servershield.db"))
BEHIND_PROXY = os.environ.get("TRUST_PROXY") == "1"
STALE_AFTER_SECONDS = 45 * 60        # the agent reports every 15 minutes
AUTO_SCAN_EVERY = 6 * 3600           # outside check: automatically every 6 hours per server
RESCAN_WAIT = 120                    # the "Check again" button: at most once every 2 minutes
OUTSIDE_MAX_AGE = 24 * 3600          # older outside results no longer count towards the score
# Testing only: lets the outside check scan private/loopback addresses (e.g. 127.0.0.1 on your laptop).
ALLOW_PRIVATE_SCAN = os.environ.get("ALLOW_PRIVATE_SCAN") == "1"
DEMO_DATA = os.environ.get("DEMO_DATA") == "1"
# A public, read-only demo account with sample servers, for judges and visitors: "Explore the live demo" on the
# home page, or open /demo. It never touches real accounts, and its sample servers are never scanned.
PUBLIC_DEMO = os.environ.get("PUBLIC_DEMO") == "1"
# On a public website, whoever opens /signup first becomes the admin. Set SETUP_CODE (Render's blueprint generates
# one) and the first account must enter it, unless it's created on this same machine.
SETUP_CODE = os.environ.get("SETUP_CODE", "").strip()
DEMO_RESEED_HOURS = 6                # sample data older than this is rebuilt, so its times stay "recent"
DEMO_SIM_LIMIT = 30                  # the demo account keeps only its newest simulations

def agent_checksum():
    """SHA-256 of the agent file this dashboard serves, so people can check what they downloaded."""
    try:
        with open(os.path.join(AGENT_DIR, "servershield_agent.py"), "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


AGENT_SHA256 = agent_checksum()


def latest_agent_version():
    """AGENT_VERSION of the agent this dashboard serves."""
    try:
        with open(os.path.join(AGENT_DIR, "servershield_agent.py"), encoding="utf-8") as f:
            m = re.search(r'^AGENT_VERSION = "([0-9][0-9A-Za-z.+~-]*)"', f.read(), re.M)
        return m.group(1) if m else None
    except OSError:
        return None


LATEST_AGENT = latest_agent_version()


def agent_update(facts):
    """{"current": "0.2.0", "latest": "0.5.1"} when a server runs an older agent than this dashboard serves."""
    if not LATEST_AGENT or not facts:
        return None
    current = str(facts.get("agent_version") or "").strip() or "unknown"
    if current != "unknown" and mainline.dpkg_compare(current, LATEST_AGENT) >= 0:
        return None
    return {"current": current, "latest": LATEST_AGENT}


def hash_token(token):
    # Agent tokens are 256-bit random values, not passwords people choose, so they can't be guessed;
    # a fast hash is the right tool here (the same approach GitHub uses for its API tokens).
    return hashlib.sha256(token.encode()).hexdigest()


app = Flask(__name__)
app.debug = False
app.config.update(
    DEBUG=False,
    PROPAGATE_EXCEPTIONS=False,
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,   # agent reports are small: refuse anything over 2 MB
)
SESSION_COOKIE = "servershield_session"
DEMO_OUT_COOKIE = "servershield_demo_out"
SECURE_COOKIES = BEHIND_PROXY or os.environ.get("COOKIE_SECURE") == "1"
SIGN_IN_HOURS = 12
if os.environ.get("DASHBOARD_PASSWORD"):
    app.logger.warning("DASHBOARD_PASSWORD is no longer used: ServerShield now has accounts. Open /signup to create yours.")
if BEHIND_PROXY:
    # PROXY_HOPS: how many proxies add themselves to X-Forwarded-For in front of the app (1 for most platforms).
    # If the visitor IP the dashboard records is a proxy's, not yours, raise it (see DEPLOY.md, "Check it").
    _hops = os.environ.get("PROXY_HOPS", "1")
    PROXY_HOPS = int(_hops) if _hops.isascii() and _hops.isdecimal() and 1 <= int(_hops) <= 5 else 1
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=PROXY_HOPS, x_proto=1, x_host=1)

def _asset_version():
    static_dir = os.path.join(HERE, "static")
    mtimes = []
    for name in ("theme.js", "style.css", "theme.css", "soft.css", "fx.js", "app.js"):
        try:
            mtimes.append(int(os.path.getmtime(os.path.join(static_dir, name))))
        except OSError:
            pass
    return str(max(mtimes) if mtimes else 1)


ASSET_V = _asset_version()
SIGNAL = {"critical": "Danger", "warning": "Warning", "info": "Notice"}
app.jinja_env.globals.update(
    signal=SIGNAL,
    asset_v=ASSET_V,
    learnable={fid for fid in catalog.E if not fid.endswith("-")},
    switch_label=lambda key: scenarios.SWITCH[key][1] if key in scenarios.SWITCH else key,
    explain=catalog.explain,
    mitre_for=mainline.mitre_for_finding,
)
REACH = {  # how far a listening port can be reached, most exposed first
    "all": ("Any network", "open", 3), "public": ("Any network", "open", 3),
    "private": ("Private network", "private", 2), "unknown": ("Unknown", "private", 2),
    "link-local": ("Local link only", "local", 1), "local": ("This server only", "local", 0),
}

# Our own pages load nothing from other sites, so the policy can be strict.
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; "
       "connect-src 'self'; object-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")

SCHEMA = """
CREATE TABLE IF NOT EXISTS servers (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    created_at   TEXT NOT NULL,
    last_seen_at TEXT,
    last_ip      TEXT,
    share_slug   TEXT,
    domain       TEXT,
    alert_webhook TEXT,
    alert_state  TEXT,
    baseline_json TEXT,                 -- what the break-in checks remember (keys, accounts, ports, jobs)
    ignored_json TEXT,                  -- finding IDs the owner accepted risk on
    snoozed_findings_json TEXT,         -- mapping finding ID -> ISO UTC timestamp while snoozed
    notes        TEXT,                  -- owner's short notes about this server
    tags         TEXT,                  -- comma-separated environment tags (e.g. prod, api)
    snooze_until TEXT,                  -- ISO timestamp while alerts are snoozed
    alert_format TEXT DEFAULT 'auto',   -- slack, discord, teams, telegram, webhook, auto
    alert_routing TEXT DEFAULT 'all'    -- all, critical_only
);
CREATE TABLE IF NOT EXISTS reports (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id     INTEGER NOT NULL REFERENCES servers(id),
    received_at   TEXT NOT NULL,
    source_ip     TEXT,
    score         INTEGER NOT NULL,
    grade         TEXT NOT NULL,
    facts_json    TEXT NOT NULL,
    findings_json TEXT NOT NULL,
    scan_id       INTEGER               -- the outside check this report was graded with, if any
);
CREATE INDEX IF NOT EXISTS idx_reports_server ON reports (server_id, id);
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id   INTEGER NOT NULL REFERENCES servers(id),
    target_ip   TEXT NOT NULL,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    status      TEXT NOT NULL,          -- running, done, refused or error
    result_json TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_server ON scans (server_id, id);
CREATE TABLE IF NOT EXISTS simulations (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at    TEXT NOT NULL,
    title         TEXT NOT NULL,
    source        TEXT NOT NULL,        -- preset:<key>, custom or server:<id>
    inputs_json   TEXT NOT NULL,        -- findings, switches and measurements the run started from
    options_json  TEXT NOT NULL,        -- campaigns, horizon, passwords
    score         INTEGER NOT NULL,
    grade         TEXT NOT NULL,
    result_json   TEXT NOT NULL,
    parent_id     INTEGER               -- "after the fix plan" runs point at the run they improve on
);
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS login_challenges (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS api_keys (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id),
    name         TEXT NOT NULL,
    key_prefix   TEXT NOT NULL,
    key_hash     TEXT NOT NULL UNIQUE,
    scope        TEXT NOT NULL DEFAULT 'gate',
    created_at   TEXT NOT NULL,
    last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys (user_id, id);
CREATE TABLE IF NOT EXISTS domain_audits (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    server_id   INTEGER NOT NULL REFERENCES servers(id),
    domain      TEXT NOT NULL,
    checked_at  TEXT NOT NULL,
    status      TEXT NOT NULL,
    result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_domain_audits_server ON domain_audits (server_id, id);
CREATE TABLE IF NOT EXISTS intel_cache (
    key          TEXT PRIMARY KEY,
    fetched_at   TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS rate_limits (
    bucket     TEXT NOT NULL,
    key        TEXT NOT NULL,
    hits_json  TEXT NOT NULL,
    updated_at REAL NOT NULL,
    PRIMARY KEY (bucket, key)
);
CREATE TABLE IF NOT EXISTS passkey_challenges (
    challenge  TEXT PRIMARY KEY,
    user_id    INTEGER,
    kind       TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);
""" + accounts.USERS_SCHEMA


# ---------------------------------------------------------------- database

def _configure_sqlite(conn, set_wal=False):
    if set_wal:
        conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA trusted_schema=OFF")
    conn.execute("PRAGMA secure_delete=ON")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA temp_store=MEMORY")
    conn.execute("PRAGMA cache_size=-8000")


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH, timeout=10)
        g.db.row_factory = sqlite3.Row
        _configure_sqlite(g.db)
    return g.db


@app.teardown_appcontext
def close_db(_error):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    os.makedirs(os.path.dirname(os.path.abspath(DB_PATH)), exist_ok=True)   # e.g. a fresh /var/data disk
    with sqlite3.connect(DB_PATH) as conn:
        _configure_sqlite(conn, set_wal=True)
        conn.executescript(SCHEMA)
        columns = {row[1] for row in conn.execute("PRAGMA table_info(servers)")}
        if "share_slug" not in columns:                    # upgrade a v0.1 database
            conn.execute("ALTER TABLE servers ADD COLUMN share_slug TEXT")
        if "domain" not in columns:                        # upgrade a v0.2 database
            conn.execute("ALTER TABLE servers ADD COLUMN domain TEXT")
        for column in ("alert_webhook", "alert_state", "baseline_json", "ignored_json", "snoozed_findings_json",
                       "notes", "tags", "snooze_until", "alert_format", "alert_routing"):
            if column not in columns:
                conn.execute(f"ALTER TABLE servers ADD COLUMN {column} TEXT")
        if "scan_id" not in {row[1] for row in conn.execute("PRAGMA table_info(reports)")}:
            conn.execute("ALTER TABLE reports ADD COLUMN scan_id INTEGER")
        user_cols = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
        if "totp_secret" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT")
        if "role" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'admin'")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_servers_share ON servers (share_slug)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_lookup ON scans (server_id, status, target_ip, id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions (expires_at)")
        for table in ("servers", "simulations"):                 # upgrade a database from before accounts (v5.0)
            if "owner_id" not in {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN owner_id INTEGER REFERENCES users(id)")
            conn.execute(f"CREATE INDEX IF NOT EXISTS idx_{table}_owner ON {table} (owner_id)")
        conn.execute("UPDATE users SET is_admin = 1 WHERE is_admin = 0 AND (role IS NULL OR role NOT IN ('auditor', 'demo'))")
    if os.name == "posix" and os.path.exists(DB_PATH):
        os.chmod(DB_PATH, 0o600)


def latest_report(server_id):
    return db().execute("SELECT * FROM reports WHERE server_id = ? ORDER BY id DESC LIMIT 1", (server_id,)).fetchone()


def get_server_or_404(server_id):
    """A server of the signed-in user. Someone else's server is "not found", exactly like one that doesn't exist."""
    server = db().execute("SELECT * FROM servers WHERE id = ? AND owner_id = ?", (server_id, uid())).fetchone()
    if server is None:
        abort(404)
    return server


def get_setting(key, default=None):
    row = db().execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    return row[0] if row and row[0] is not None else default


def user_key(key):
    return f"user:{uid()}:{key}"


def get_user_setting(key, default=None):
    return get_setting(user_key(key), default)


def set_user_setting(key, value):
    set_setting(user_key(key), value)


def set_setting(key, value):
    if value is None:
        db().execute("DELETE FROM settings WHERE key = ?", (key,))
    else:
        db().execute("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                     (key, value))


AUTO_SCAN_CHOICES = [(0, "Manual only"), (1, "Every hour"), (6, "Every 6 hours"), (12, "Every 12 hours"), (24, "Every 24 hours")]


def _setting_for(conn, owner_id, key, default=None):
    if owner_id is None:
        return default
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (f"user:{owner_id}:{key}",)).fetchone()
    return row[0] if row and row[0] is not None else default


def _bounded_int(raw, default, low, high):
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, value))


def parse_extra_ports(text):
    ports = []
    for part in re.split(r"[\s,]+", (text or "").strip()):
        if not part:
            continue
        if not part.isdigit() or not (1 <= int(part) <= 65535):
            return None
        p = int(part)
        if p not in ports:
            ports.append(p)
    return ports[:20]


def user_prefs(conn=None, owner_id=None):
    """Per-user monitoring, grading and Simulation Lab defaults."""
    conn = conn or db()
    owner_id = uid() if owner_id is None else owner_id
    auto_h = _bounded_int(_setting_for(conn, owner_id, "pref_auto_scan_hours"), 6, 0, 24)
    if auto_h not in {h for h, _ in AUTO_SCAN_CHOICES}:
        auto_h = 6
    horizon = _setting_for(conn, owner_id, "pref_sim_horizon", "7d")
    passwords = _setting_for(conn, owner_id, "pref_sim_passwords", "typical")
    campaigns = _bounded_int(_setting_for(conn, owner_id, "pref_sim_campaigns"), 1000, 200, 5000)
    raw_ports = _setting_for(conn, owner_id, "pref_extra_scan_ports") or ""
    extra_ports = parse_extra_ports(raw_ports) or []
    return {
        "stale_minutes": _bounded_int(_setting_for(conn, owner_id, "pref_stale_minutes"), 45, 15, 1440),
        "auto_scan_hours": auto_h,
        "disk_warn_percent": _bounded_int(_setting_for(conn, owner_id, "pref_disk_warn_percent"), 85, 50, 95),
        "default_webhook": _setting_for(conn, owner_id, "pref_default_webhook") or "",
        "extra_scan_ports": extra_ports,
        "extra_scan_ports_text": ", ".join(str(p) for p in extra_ports),
        "sim_horizon": horizon if horizon in simulate.HORIZONS else "7d",
        "sim_passwords": passwords if passwords in simulate.PASSWORDS else "typical",
        "sim_campaigns": campaigns if campaigns in CAMPAIGN_CHOICES else 1000,
    }


# ---------------------------------------------------------------- time and formatting helpers

def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_time(text):
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        try:
            dt = datetime.strptime(text, "%Y-%m-%d %H:%M UTC")   # v0.1 format
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def seconds_since(text):
    dt = parse_time(text)
    return None if dt is None else (datetime.now(timezone.utc) - dt).total_seconds()


@app.template_filter("ago")
def ago(text):
    seconds = seconds_since(text)
    if seconds is None:
        return "never"
    if seconds < 60:
        return "just now"
    minutes = int(seconds // 60)
    if minutes < 60:
        return f"{minutes} minute{'s' if minutes != 1 else ''} ago"
    hours = minutes // 60
    if hours < 48:
        return f"{hours} hour{'s' if hours != 1 else ''} ago"
    return f"{hours // 24} days ago"


@app.template_filter("stamp")
def stamp(text):
    dt = parse_time(text)
    return dt.strftime("%d %b %Y, %H:%M UTC") if dt else "unknown time"


def defined(value):
    """Templates read reports that may lack a field: treat Jinja's "undefined" as None."""
    return None if isinstance(value, jinja2.Undefined) else value


@app.template_filter("num")
def num(value):
    try:
        return f"{int(defined(value)):,}"
    except (TypeError, ValueError):
        return "0"


@app.template_filter("duration")
def duration(seconds):
    """7 -> 'less than a minute', 420 -> '7 minutes', 5400 -> '1 hour 30 minutes'."""
    try:
        seconds = int(defined(seconds))
    except (TypeError, ValueError):
        return ""
    if seconds < 60:
        return "less than a minute"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes} minute{'s' if minutes != 1 else ''}"
    hours, rest = divmod(minutes, 60)
    if hours < 48:
        text = f"{hours} hour{'s' if hours != 1 else ''}"
        return text + (f" {rest} minute{'s' if rest != 1 else ''}" if rest and hours < 6 else "")
    return f"{hours // 24} days"


@app.template_filter("short_duration")
def short_duration(seconds):
    """For big numbers: 420 -> '7 min', 9000 -> '2.5 h', 200000 -> '2.3 days'."""
    try:
        seconds = float(defined(seconds))
    except (TypeError, ValueError):
        return ""
    if seconds < 60:
        return "<1 min"
    if seconds < 3600:
        return f"{int(seconds // 60)} min"
    hours = seconds / 3600
    if hours < 48:
        return f"{hours:.1f} h".replace(".0 h", " h") if hours < 10 else f"{round(hours)} h"
    return f"{seconds / 86400:.1f} days".replace(".0 days", " days")


@app.template_filter("cmdparts")
def cmdparts(line):
    """Split a trailing '  # comment' off a command so it can be shown dimmer."""
    match = re.search(r"\s+(#\s.*)$", str(line))
    return (line[:match.start()], match.group(1)) if match else (line, "")


@app.template_filter("reach_label")
def reach_label(reach):
    return REACH.get(reach, REACH["unknown"])[0]


@app.template_filter("reach_class")
def reach_class(reach):
    return REACH.get(reach, REACH["unknown"])[1]


def mask_ip(ip):
    """203.0.113.7 -> 203.0.x.x for public pages."""
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return "hidden"
    if addr.version == 4:
        first, second = str(addr).split(".")[:2]
        return f"{first}.{second}.x.x"
    return addr.exploded.split(":")[0] + ":…"


VERDICTS = {
    "A": "In good shape. Keep the agent running so you hear about new problems early.",
    "B": "Mostly safe. A few warnings are worth fixing this week.",
    "C": "Needs work. Fix the warnings below before you trust this server with real users.",
    "D": "At risk. Attackers have ways in: fix the dangers below today.",
    "F": "Serious problems. Attackers have easy ways in: start with the dangers below.",
}


def verdict(grade, counts):
    text = VERDICTS.get(grade, "")
    if grade in ("D", "F") and counts.get("critical"):
        n = counts["critical"]
        text = text.replace("the dangers below", f"the {n} danger{'s' if n != 1 else ''} below")
    return text


def severity_counts(findings):
    counts = Counter(f["severity"] for f in findings if f.get("scored", True))
    return {"critical": counts["critical"], "warning": counts["warning"], "info": counts["info"]}


def merge_ports(listening):
    """One row per port: IPv4 and IPv6 sockets for the same port are merged, keeping the most exposed."""
    merged = {}
    for p in listening or []:
        proto = str(p.get("proto", "tcp"))[:3]
        key = (proto, p.get("port"))
        rank = REACH.get(p.get("reach"), REACH["unknown"])[2]
        current = merged.get(key)
        if current is None:
            merged[key] = {**p, "proto": proto, "rank": rank}
        else:
            current["processes"] = sorted(set(current.get("processes") or []) | set(p.get("processes") or []))
            if rank > current["rank"]:
                current.update(reach=p.get("reach"), rank=rank)
    return sorted(merged.values(), key=lambda p: (-p["rank"], p.get("port") or 0))


# ---------------------------------------------------------------- security: headers, login, CSRF

PUBLIC_SEO_ENDPOINTS = {"landing", "learn", "learn_item", "features_hub", "feature_page", "try_simulation"}
PUBLIC_MACHINE_ENDPOINTS = {"sitemap_xml", "robots_txt", "llms_txt", "schema_json"}


@app.after_request
def security_headers(response):
    if request.endpoint in PUBLIC_MACHINE_ENDPOINTS and not (response.mimetype or "").startswith("text/html"):
        # XML/text/JSON can't run scripts; browsers style their own XML viewer inline, which 'style-src self' blocks.
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:")
    response.headers.setdefault("Content-Security-Policy", CSP)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.is_secure or (request.host or "").split(":")[0] in ("localhost", "127.0.0.1", "[::1]"):
        # Browsers only honour COOP on trustworthy origins and log a console error for it on plain-HTTP addresses.
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["Cross-Origin-Resource-Policy"] = "cross-origin" if request.endpoint == "badge" else "same-origin"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    if request.path.startswith("/static/"):
        response.headers.setdefault("Cache-Control", "public, max-age=86400")
    elif request.endpoint in PUBLIC_MACHINE_ENDPOINTS:
        response.headers.setdefault("Cache-Control", "public, max-age=3600")
    elif request.endpoint in PUBLIC_SEO_ENDPOINTS and g.get("user") is None:
        response.headers.setdefault("Cache-Control", "public, max-age=300")
    elif request.endpoint != "badge":
        response.headers.setdefault("Cache-Control", "no-store, private")
        response.headers.setdefault("Pragma", "no-cache")
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    if g.get("_session_token"):
        response.set_cookie(SESSION_COOKIE, g._session_token, max_age=SIGN_IN_HOURS * 3600,
                            httponly=True, samesite="Lax", secure=SECURE_COOKIES)
    elif g.get("_session_token") == "":
        response.delete_cookie(SESSION_COOKIE, httponly=True, samesite="Lax", secure=SECURE_COOKIES)
    if DEMO_DATA:
        if g.get("_demo_signed_out") is True:
            response.set_cookie(DEMO_OUT_COOKIE, "1", max_age=SIGN_IN_HOURS * 3600,
                                httponly=True, samesite="Lax", secure=SECURE_COOKIES)
        elif g.get("_demo_signed_out") is False:
            response.delete_cookie(DEMO_OUT_COOKIE, httponly=True, samesite="Lax", secure=SECURE_COOKIES)
    if (not response.direct_passthrough and "gzip" in request.headers.get("Accept-Encoding", "").lower()
            and "Content-Encoding" not in response.headers and 200 <= response.status_code < 300
            and (response.mimetype or "").startswith(("text/", "application/json", "application/javascript", "image/svg+xml"))):
        body = response.get_data()
        if len(body) >= 1024:
            response.set_data(gzip.compress(body, compresslevel=5))
            response.headers["Content-Encoding"] = "gzip"
            response.headers["Content-Length"] = str(len(response.get_data()))
            response.headers.add("Vary", "Accept-Encoding")
    return response


@app.before_request
def block_cross_site_posts():
    """Browsers send an Origin/Sec-Fetch-Site header; refuse cross-site POSTs and CORS preflights."""
    if request.method == "OPTIONS":
        return Response("", status=204, headers={"Cache-Control": "no-store"})
    if request.method == "POST" and request.path != "/api/report":
        origin = request.headers.get("Origin")
        if origin and origin != "null" and urlsplit(origin).netloc != request.host:
            abort(403)
        if request.headers.get("Sec-Fetch-Site") == "cross-site":
            abort(403)


def local_request():
    """True when the visitor is on this same machine (the demo on a laptop)."""
    try:
        return ipaddress.ip_address(request.remote_addr or "").is_loopback
    except ValueError:
        return False


def current_user():
    """The signed-in account, or None. A sign-in ends after SIGN_IN_HOURS, when the account is deleted, or when
    signed out from another browser."""
    if "user" in g:
        return g.user
    g.user = None
    raw = request.cookies.get(SESSION_COOKIE)
    if raw:
        row = db().execute("""SELECT s.expires_at, u.* FROM sessions s
                              JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?""",
                           (hash_token(raw),)).fetchone()
        if row is not None and row["expires_at"] > time.time():
            g.user = row
            return g.user
        if row is not None:
            db().execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(raw),))
            db().commit()
    if DEMO_DATA and local_request() and request.cookies.get(DEMO_OUT_COOKIE) != "1":
        # The laptop demo opens straight into the sample owner's dashboard.
        g.user = db().execute("SELECT * FROM users ORDER BY id LIMIT 1").fetchone()
    return g.user


def signed_in():
    return current_user() is not None


def uid():
    user = current_user()
    return user["id"] if user else None


def is_admin():
    """Full use of the signed-in account's own servers and tools (everyone but auditors and the demo)."""
    user = current_user()
    if user is None:
        return False
    return bool(user["is_admin"]) and accounts.role_of(user) not in ("auditor", "demo")


def is_site_admin():
    """May manage other people's accounts: the first account, and anyone an admin promotes."""
    user = current_user()
    return user is not None and bool(user["is_admin"]) and accounts.role_of(user) == "admin"


def is_demo_user():
    return accounts.is_demo(current_user())


@app.context_processor
def inject_auth():
    user = current_user()
    demo_user = accounts.is_demo(user)
    return {"signed_in": user is not None, "user": user, "is_admin": is_admin(), "is_site_admin": is_site_admin(),
            "demo_user": demo_user, "public_demo": PUBLIC_DEMO,
            "role_label": ("Demo" if demo_user else "Admin" if is_site_admin() else
                           "Auditor" if user is not None and accounts.role_of(user) == "auditor" else "Member"),
            "demo_data": DEMO_DATA or demo_user, "ai_ready": user is not None and bool(vault.unseal(get_user_setting("ai_key"))),
            "is_public_seo": request.endpoint in PUBLIC_SEO_ENDPOINTS}


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not signed_in():
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    """Hide these tools (404) from unauthenticated visitors and read-only auditors. The public demo account may
    look at them (GET) but not use them."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not signed_in():                      # a visitor following a link: sign in first, like other pages
            return redirect(url_for("login", next=request.path))
        if not (is_admin() or (is_demo_user() and request.method == "GET")):
            abort(404)
        return view(*args, **kwargs)
    return wrapper


def site_admin_required(view):
    """Managing other people's accounts: site admins only (404 for everyone else)."""
    @wraps(view)
    def wrapper(*args, **kwargs):
        if not is_site_admin():
            abort(404)
        return view(*args, **kwargs)
    return wrapper


class RateBucket(defaultdict):
    """Per-worker sliding-window bucket backed by SQLite rate_limits when inside a request context."""

    def __init__(self, name):
        super().__init__(list)
        self.bucket_name = name

    def clear(self):
        super().clear()
        try:
            if has_app_context():
                db().execute("DELETE FROM rate_limits WHERE bucket = ?", (self.bucket_name,))
                db().commit()
        except sqlite3.Error:
            pass


FAILED_LOGINS = RateBucket("failed_logins")  # ip or "email:<address>" -> times of recent wrong passwords
SIGNUPS = RateBucket("signups")              # ip -> times of recent sign-ups
API_RATE = RateBucket("api")                 # api/public endpoint sliding-window rate limits
LOGIN_LIMIT, LOGIN_WINDOW = 5, 600


class SharedHits:
    """Recent hits for one key, stored in SQLite so every gunicorn worker sees the same count (an in-memory list
    per worker would let an attacker multiply the limit by the number of workers)."""

    def __init__(self, bucket, key, window):
        self.bucket, self.key, self.window = bucket, key, window
        try:
            _, self.hits, _ = _db_rate_recent(bucket.bucket_name, key, window)
        except sqlite3.Error:
            self.hits = list(_recent(bucket, key, window))

    def __len__(self):
        return len(self.hits)

    def append(self, when):
        try:
            conn, hits, now = _db_rate_recent(self.bucket.bucket_name, self.key, self.window)
            hits.append(when)
            conn.execute("""INSERT INTO rate_limits (bucket, key, hits_json, updated_at) VALUES (?, ?, ?, ?)
                            ON CONFLICT(bucket, key) DO UPDATE SET hits_json = excluded.hits_json,
                            updated_at = excluded.updated_at""", (self.bucket.bucket_name, self.key, json.dumps(hits[-50:]), now))
            conn.commit()
            self.hits = hits
        except sqlite3.Error:
            _recent(self.bucket, self.key, self.window).append(when)


def _db_rate_recent(bucket_name, key, window):
    now = time.time()
    conn = db()
    row = conn.execute("SELECT hits_json FROM rate_limits WHERE bucket = ? AND key = ?", (bucket_name, key)).fetchone()
    hits = json.loads(row["hits_json"]) if row else []
    recent = [t for t in hits if now - t < window]
    return conn, recent, now


def rate_limited(bucket, key, limit, window):
    now = time.time()
    if isinstance(bucket, RateBucket) and has_app_context():
        try:
            conn, recent, now = _db_rate_recent(bucket.bucket_name, key, window)
            if len(recent) >= limit:
                return True
            recent.append(now)
            conn.execute(
                """INSERT INTO rate_limits (bucket, key, hits_json, updated_at) VALUES (?, ?, ?, ?)
                   ON CONFLICT(bucket, key) DO UPDATE SET hits_json = excluded.hits_json, updated_at = excluded.updated_at""",
                (bucket.bucket_name, key, json.dumps(recent), now),
            )
            conn.commit()
            return False
        except sqlite3.Error:
            pass
    recent = _recent(bucket, key, window)
    if len(recent) >= limit:
        return True
    recent.append(now)
    return False


def _trim_cache(cache, limit=500):
    while len(cache) > limit:
        cache.pop(next(iter(cache)), None)


def _recent(bucket, key, window):
    if len(bucket) > 1000:
        bucket.clear()
    bucket[key] = [t for t in bucket[key] if time.time() - t < window]
    return bucket[key]


def json_body():
    """The request's JSON object, or {} for anything else (a list, a string, bad JSON), so handlers never crash on it."""
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else {}


def json_str(data, key, limit=500):
    value = data.get(key)
    return value.strip()[:limit] if isinstance(value, str) else ""


def local_path(target, default):
    """target if it's a path on this site, else default (never //other.site, /\\other.site or a URL with a scheme)."""
    target = target or ""
    if (not target.startswith("/") or target.startswith(("//", "/\\")) or any(c in target for c in "\r\n\t")
            or ":" in target.split("?", 1)[0]):
        return default
    return target


def safe_next(default):
    return local_path(request.args.get("next"), default)


def start_session(user):
    raw = secrets.token_urlsafe(32)
    now = int(time.time())
    conn = db()
    conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
    conn.execute("INSERT INTO sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                 (hash_token(raw), user["id"], now, now + SIGN_IN_HOURS * 3600))
    conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now_iso(), user["id"]))
    conn.commit()
    g._session_token = raw
    g._demo_signed_out = False
    g.user = user


def end_session():
    raw = request.cookies.get(SESSION_COOKIE)
    if raw:
        db().execute("DELETE FROM sessions WHERE token_hash = ?", (hash_token(raw),))
        db().commit()
    g._session_token = ""
    g.user = None


@app.route("/login", methods=["GET", "POST"])
def login():
    if is_demo_user():                           # leaving the demo to sign in for real
        end_session()
    if signed_in():
        return redirect(url_for("servers"))
    if accounts.count(db()) == 0:
        return redirect(url_for("signup"))
    error, status, email, challenge = None, 200, "", None
    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        conn = db()
        raw_challenge = request.form.get("challenge")
        if raw_challenge:
            row = conn.execute("SELECT user_id, expires_at FROM login_challenges WHERE token_hash = ?",
                               (hash_token(raw_challenge),)).fetchone()
            user = accounts.by_id(conn, row["user_id"]) if row and row["expires_at"] > time.time() else None
            if user is None:
                error, status = "Your 2FA prompt expired. Sign in again.", 401
            else:
                email = user["email"]
                by_ip = SharedHits(FAILED_LOGINS, ip, LOGIN_WINDOW)
                by_email = SharedHits(FAILED_LOGINS, f"email:{email}", LOGIN_WINDOW)
                if len(by_ip) >= LOGIN_LIMIT or len(by_email) >= LOGIN_LIMIT:
                    error, status = "Too many wrong tries. Wait 10 minutes, then try again.", 429
                elif accounts.verify_totp(user["totp_secret"], request.form.get("totp")):
                    conn.execute("DELETE FROM login_challenges WHERE token_hash = ?", (hash_token(raw_challenge),))
                    accounts.log_audit(conn, user["id"], "login", "2FA verified", ip)
                    start_session(user)
                    return redirect(safe_next(url_for("servers")))
                else:
                    by_ip.append(time.time())
                    by_email.append(time.time())
                    accounts.log_audit(conn, user["id"], "login_failed", "Wrong 2FA code", ip)
                    conn.commit()
                    challenge = raw_challenge
                    error, status = "That 2FA code isn't right. Try again.", 401
        else:
            email = accounts.clean_email(request.form.get("email"))
            by_ip, by_email = SharedHits(FAILED_LOGINS, ip, LOGIN_WINDOW), SharedHits(FAILED_LOGINS, f"email:{email}", LOGIN_WINDOW)
            if len(by_ip) >= LOGIN_LIMIT or len(by_email) >= LOGIN_LIMIT:
                error, status = "Too many wrong tries. Wait 10 minutes, then try again.", 429
            else:
                user = accounts.by_email(conn, email)
                if accounts.verify(user, request.form.get("password", "")[:accounts.MAX_PASSWORD]):
                    if user["totp_secret"]:
                        code = (request.form.get("totp") or "").strip()
                        if code and accounts.verify_totp(user["totp_secret"], code):
                            accounts.log_audit(conn, user["id"], "login", "2FA verified", ip)
                            start_session(user)
                            return redirect(safe_next(url_for("servers")))
                        if code:                 # a wrong code counts as a failed try, like on the 2FA page
                            by_ip.append(time.time())
                            by_email.append(time.time())
                            accounts.log_audit(conn, user["id"], "login_failed", "Wrong 2FA code", ip)
                            error, status = "That 2FA code isn't right. Try again.", 401
                        challenge = secrets.token_urlsafe(24)
                        now = int(time.time())
                        conn.execute("DELETE FROM login_challenges WHERE expires_at <= ?", (now,))
                        conn.execute("INSERT INTO login_challenges (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                                     (hash_token(challenge), user["id"], now + 300))
                        conn.commit()
                        return render_template("login.html", error=error, email=email, can_sign_up=True,
                                               challenge=challenge), status
                    accounts.log_audit(conn, user["id"], "login", "Password sign-in", ip)
                    start_session(user)
                    return redirect(safe_next(url_for("servers")))
                by_ip.append(time.time())
                by_email.append(time.time())
                if user is not None:
                    accounts.log_audit(conn, user["id"], "login_failed", "Wrong password", ip)
                    conn.commit()
                error, status = "That email and password don't match. Try again.", 401
    return render_template("login.html", error=error, email=email, can_sign_up=True, challenge=challenge), status


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if is_demo_user():                           # leaving the demo to make a real account
        end_session()
    if signed_in():
        return redirect(url_for("servers"))
    first = accounts.count(db()) == 0
    need_code = first and bool(SETUP_CODE) and not local_request()
    form, error, status = {}, None, 200
    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        form = {"name": accounts.clean_name(request.form.get("name")), "email": accounts.clean_email(request.form.get("email"))}
        password = request.form.get("password", "")
        if len(SharedHits(SIGNUPS, ip, 3600)) >= 5:
            error, status = "Too many new accounts from here. Try again in an hour.", 429
        elif need_code and not secrets.compare_digest((request.form.get("setup_code") or "").strip().encode(),
                                                      SETUP_CODE.encode()):
            SharedHits(SIGNUPS, ip, 3600).append(time.time())      # wrong codes count towards the limit
            error, status = ("That setup code isn't right. It's the SETUP_CODE value in your host's environment "
                             "settings (on Render: your service, then Environment)."), 403
        else:
            error = (accounts.email_problem(form["email"]) or accounts.password_problem(password, form["email"]))
            status = 400 if error else 200
        if error is None:
            try:
                user = accounts.create(db(), form["email"], form["name"], password)
            except ValueError:
                error, status = "There's already an account with that email. Sign in instead.", 409
            else:
                SharedHits(SIGNUPS, ip, 3600).append(time.time())
                start_session(user)
                return redirect(url_for("servers", welcome=1))
    return render_template("signup.html", first=first, need_code=need_code, form=form, error=error), status


# ---------------------------------------------------------------- the public demo (PUBLIC_DEMO=1)

DEMO_ALLOWED_POSTS = {"logout", "login", "signup", "demo_enter", "lab_run", "lab_again", "lab_fixed", "server_whatif"}
DEMO_RUNS = RateBucket("demo_runs")          # ip -> simulations the demo ran recently


def ensure_public_demo(conn, force=False):
    """Make sure the demo account exists with fresh sample servers. Rebuilt when it's older than
    DEMO_RESEED_HOURS (so "last report 10 minutes ago" stays true) or when force is set. Returns the account."""
    conn.row_factory = sqlite3.Row
    conn.commit()
    conn.execute("BEGIN IMMEDIATE")              # several gunicorn workers may start at once: one builds it
    try:
        user = conn.execute("SELECT * FROM users WHERE role = 'demo'").fetchone()
        seeded = conn.execute("SELECT value FROM settings WHERE key = 'demo_seeded_at'").fetchone()
        fresh = seeded is not None and time.time() - float(seeded[0]) < DEMO_RESEED_HOURS * 3600
        if user is not None and fresh and not force:
            conn.execute("COMMIT")
            return user
        if user is None:
            cur = conn.execute("""INSERT INTO users (email, name, password_hash, is_admin, created_at, role)
                                  VALUES (?, 'Demo visitor', ?, 0, ?, 'demo')""",
                               (accounts.DEMO_EMAIL, accounts.hash_password(secrets.token_urlsafe(32)), now_iso()))
            user_id = cur.lastrowid
        else:
            user_id = user["id"]
            for (server_id,) in conn.execute("SELECT id FROM servers WHERE owner_id = ?", (user_id,)).fetchall():
                for table in ("reports", "scans", "domain_audits"):
                    conn.execute(f"DELETE FROM {table} WHERE server_id = ?", (server_id,))  # nosec B608: table names come from the fixed tuple above; values are bound
                _fix_cache.pop(server_id, None)
            conn.execute("DELETE FROM servers WHERE owner_id = ?", (user_id,))
            conn.execute("DELETE FROM simulations WHERE owner_id = ?", (user_id,))
            conn.execute("DELETE FROM settings WHERE key LIKE ?", (f"user:{user_id}:%",))
        sample_data.seed(conn, owner_id=user_id)
        conn.execute("""INSERT INTO settings (key, value) VALUES ('demo_seeded_at', ?)
                        ON CONFLICT(key) DO UPDATE SET value = excluded.value""", (str(time.time()),))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    _impact_cache.pop(user_id, None)
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


@app.route("/demo", methods=["GET", "POST"])
def demo_enter():
    """Sign in to the read-only demo account. Never replaces a real person's sign-in."""
    if not PUBLIC_DEMO:
        abort(404)
    user = current_user()
    if user is not None and not accounts.is_demo(user):
        return redirect(url_for("servers"))
    demo = ensure_public_demo(db())
    if user is None or user["id"] != demo["id"]:
        start_session(demo)
    return redirect(url_for("servers", welcome="demo"))


@app.before_request
def demo_is_read_only():
    """The demo account can look at everything and run simulations, but can't change or delete anything."""
    if request.method != "POST" or request.endpoint in (None, "static", "receive_report"):
        return None
    if not is_demo_user():
        return None
    if request.endpoint not in DEMO_ALLOWED_POSTS:
        message = ("This is the read-only demo, so changes are switched off. "
                   "Create your own account to add servers and change settings.")
        if request.accept_mimetypes.best == "application/json" or request.is_json or request.path.startswith("/api/"):
            return jsonify(error=message), 403
        return render_template("demo_blocked.html", message=message), 403
    if request.endpoint in ("lab_run", "lab_again", "lab_fixed"):
        if rate_limited(DEMO_RUNS, request.remote_addr or "unknown", 12, 600):
            return render_template("demo_blocked.html", message="The demo has run a lot of simulations from here. "
                                   "Wait a few minutes and try again."), 429
        conn = db()
        conn.execute("""DELETE FROM simulations WHERE owner_id = ? AND id NOT IN
                        (SELECT id FROM simulations WHERE owner_id = ? ORDER BY id DESC LIMIT ?)""",
                     (uid(), uid(), DEMO_SIM_LIMIT - 1))
        conn.commit()
    return None


@app.post("/logout")
def logout():
    end_session()
    if DEMO_DATA:
        g._demo_signed_out = True
    return redirect(url_for("landing"))


@app.route("/account", methods=["GET", "POST"])
@login_required
def account():
    user, conn = current_user(), db()
    notice, error, section = request.args.get("saved"), None, None
    if request.method == "POST":
        action = request.form.get("action")
        if action == "profile":
            section = "profile"
            name = accounts.clean_name(request.form.get("name"))
            email = accounts.clean_email(request.form.get("email"))
            other = accounts.by_email(conn, email)
            error = (None if name else "Add your name.") or accounts.email_problem(email) or \
                ("Another account already uses that email." if other is not None and other["id"] != user["id"] else None)
            if error is None:
                conn.execute("UPDATE users SET name = ?, email = ? WHERE id = ?", (name, email, user["id"]))
                conn.commit()
                return redirect(url_for("account", saved="profile"))
        elif action == "password":
            section = "password"
            new = request.form.get("new_password", "")
            if not accounts.verify(user, request.form.get("current_password", "")):
                error = "Your current password isn't right."
            else:
                error = accounts.password_problem(new, user["email"])
            if error is None:
                accounts.set_password(conn, user["id"], new)
                accounts.log_audit(conn, user["id"], "password_changed", "Password updated", request.remote_addr)
                start_session(accounts.by_id(conn, user["id"]))      # stay signed in here, signed out everywhere else
                return redirect(url_for("account", saved="password"))
        elif action == "totp_setup":
            secret = accounts.generate_totp_secret()
            set_user_setting("pending_totp", secret)
            conn.commit()
            return redirect(url_for("account", saved="totp_setup") + "#twofa")
        elif action == "totp_enable":
            section = "twofa"
            secret = get_user_setting("pending_totp")
            if not secret:
                error = "Start 2FA setup first."
            elif not accounts.verify_totp(secret, request.form.get("totp_code")):
                error = "That 6-digit code didn't match. Check your authenticator app and try again."
            else:
                conn.execute("UPDATE users SET totp_secret = ? WHERE id = ?", (secret, user["id"]))
                set_user_setting("pending_totp", None)
                accounts.log_audit(conn, user["id"], "totp_enabled", "TOTP 2FA enabled", request.remote_addr)
                conn.commit()
                return redirect(url_for("account", saved="totp_on") + "#twofa")
        elif action == "totp_disable":
            section = "twofa"
            if not accounts.verify(user, request.form.get("password", "")):
                error = "Your password isn't right."
            else:
                conn.execute("UPDATE users SET totp_secret = NULL WHERE id = ?", (user["id"],))
                set_user_setting("pending_totp", None)
                accounts.log_audit(conn, user["id"], "totp_disabled", "TOTP 2FA disabled", request.remote_addr)
                conn.commit()
                return redirect(url_for("account", saved="totp_off") + "#twofa")
        elif action == "everywhere":
            accounts.log_audit(conn, user["id"], "sign_out_everywhere", "Revoked all sessions", request.remote_addr)
            accounts.sign_out_everywhere(conn, user["id"])
            end_session()
            return redirect(url_for("login"))
        elif action == "delete":
            section = "delete"
            if not accounts.verify(user, request.form.get("password", "")):
                error = "Your password isn't right."
            else:
                for server_id in accounts.delete(conn, user["id"]):
                    _fix_cache.pop(server_id, None)
                end_session()
                return redirect(url_for("landing"))
        else:
            abort(400)
    servers_count = conn.execute("SELECT COUNT(*) FROM servers WHERE owner_id = ?", (user["id"],)).fetchone()[0]
    pending_totp = get_user_setting("pending_totp") if not user["totp_secret"] else None
    audit_events = conn.execute("SELECT created_at, event, detail, ip FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT 15",
                                (user["id"],)).fetchall()
    user_passkeys = conn.execute("SELECT id, label, created_at FROM passkeys WHERE user_id = ? ORDER BY id DESC",
                                 (user["id"],)).fetchall()
    return render_template("account.html", notice=notice, error=error, section=section,
                           servers_count=servers_count, pending_totp=pending_totp,
                           totp_uri=accounts.totp_uri(user["email"], pending_totp) if pending_totp else None,
                           audit_events=audit_events, passkeys=user_passkeys), 400 if error else 200


@app.post("/account/passkey/begin")
@login_required
def passkey_register_begin():
    user, conn = current_user(), db()
    existing = [r["credential_id"] for r in conn.execute(
        "SELECT credential_id FROM passkeys WHERE user_id = ?", (user["id"],)).fetchall()]
    rp_id = request.host.split(":")[0]
    opts = passkeys.registration_options(user["id"], user["email"], user["name"], rp_id=rp_id, exclude_ids=existing)
    now = int(time.time())
    conn.execute("DELETE FROM passkey_challenges WHERE expires_at <= ?", (now,))
    conn.execute("INSERT INTO passkey_challenges (challenge, user_id, kind, expires_at) VALUES (?, ?, 'register', ?)",
                 (opts["challenge"], user["id"], now + 300))
    conn.commit()
    return jsonify(opts)


@app.post("/account/passkey/complete")
@login_required
def passkey_register_complete():
    user, conn = current_user(), db()
    data = json_body()
    challenge = json_str(data, "challenge")
    label = json_str(data, "label", 50) or "Passkey"
    row = conn.execute("SELECT user_id, expires_at FROM passkey_challenges WHERE challenge = ? AND kind = 'register'",
                       (challenge,)).fetchone()
    if row is None or row["user_id"] != user["id"] or row["expires_at"] <= time.time():
        return jsonify(error="Passkey prompt expired. Start registration again."), 400
    conn.execute("DELETE FROM passkey_challenges WHERE challenge = ?", (challenge,))
    rp_id = request.host.split(":")[0]
    origin = f"{request.scheme}://{request.host}"
    try:
        cred = data.get("credential") if isinstance(data.get("credential"), dict) else {}
        verified = passkeys.verify_registration(cred, challenge, rp_id, origin)
    except ValueError as exc:
        conn.commit()
        return jsonify(error=str(exc)), 400
    conn.execute(
        """INSERT INTO passkeys (user_id, credential_id, public_key_json, sign_count, label, created_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (user["id"], verified["credential_id"], verified["public_key_json"], verified["sign_count"], label, now_iso()),
    )
    accounts.log_audit(conn, user["id"], "passkey_added", label, request.remote_addr)
    conn.commit()
    return jsonify(ok=True, label=label)


@app.post("/account/passkey/delete")
@login_required
def passkey_delete():
    pk_id = request.form.get("passkey_id", type=int)
    conn = db()
    conn.execute("DELETE FROM passkeys WHERE id = ? AND user_id = ?", (pk_id, uid()))
    accounts.log_audit(conn, uid(), "passkey_removed", f"id={pk_id}", request.remote_addr)
    conn.commit()
    return redirect(url_for("account", saved="passkey_removed") + "#twofa")


@app.post("/login/passkey/begin")
def passkey_login_begin():
    ip = request.remote_addr or "unknown"
    if rate_limited(FAILED_LOGINS, f"pkbegin:{ip}", 20, 300):
        return jsonify(error="Too many requests. Try again shortly."), 429
    data = json_body()
    email = accounts.clean_email(json_str(data, "email", 254))
    conn = db()
    cred_ids = []
    uid_hint = None
    if email:
        user = accounts.by_email(conn, email)
        if user is not None:
            uid_hint = user["id"]
            cred_ids = [r["credential_id"] for r in conn.execute(
                "SELECT credential_id FROM passkeys WHERE user_id = ?", (user["id"],)).fetchall()]
    rp_id = request.host.split(":")[0]
    opts = passkeys.authentication_options(rp_id, cred_ids)
    now = int(time.time())
    conn.execute("DELETE FROM passkey_challenges WHERE expires_at <= ?", (now,))
    conn.execute("INSERT INTO passkey_challenges (challenge, user_id, kind, expires_at) VALUES (?, ?, 'login', ?)",
                 (opts["challenge"], uid_hint, now + 300))
    conn.commit()
    return jsonify(opts)


@app.post("/login/passkey/complete")
def passkey_login_complete():
    ip = request.remote_addr or "unknown"
    if rate_limited(FAILED_LOGINS, f"pklogin:{ip}", 10, 300):
        return jsonify(error="Too many sign-in attempts. Wait a few minutes."), 429
    data = json_body()
    challenge = json_str(data, "challenge")
    cred = data.get("credential") if isinstance(data.get("credential"), dict) else {}
    cred_id = cred.get("id") if isinstance(cred.get("id"), str) else ""
    conn = db()
    ch = conn.execute("SELECT user_id, expires_at FROM passkey_challenges WHERE challenge = ? AND kind = 'login'",
                      (challenge,)).fetchone()
    if ch is None or ch["expires_at"] <= time.time():
        return jsonify(error="Passkey challenge expired. Try again."), 401
    pk = conn.execute("SELECT * FROM passkeys WHERE credential_id = ?", (cred_id,)).fetchone()
    if pk is None or (ch["user_id"] is not None and pk["user_id"] != ch["user_id"]):
        return jsonify(error="Unknown passkey credential."), 401
    conn.execute("DELETE FROM passkey_challenges WHERE challenge = ?", (challenge,))
    rp_id = request.host.split(":")[0]
    origin = f"{request.scheme}://{request.host}"
    try:
        new_count = passkeys.verify_authentication(cred, pk["public_key_json"], pk["sign_count"], challenge, rp_id, origin)
    except ValueError as exc:
        accounts.log_audit(conn, pk["user_id"], "login_failed", f"Passkey rejected: {exc}", ip)
        conn.commit()
        return jsonify(error=str(exc)), 401
    user = accounts.by_id(conn, pk["user_id"])
    if user is None:
        return jsonify(error="Account not found."), 401
    conn.execute("UPDATE passkeys SET sign_count = ? WHERE id = ?", (new_count, pk["id"]))
    accounts.log_audit(conn, user["id"], "login", "Passkey verified", ip)
    start_session(user)
    return jsonify(ok=True, redirect=url_for("servers"))


@app.get("/account/audit.json")
@login_required
def account_audit_json():
    rows = db().execute("SELECT created_at, event, detail, ip FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT 100",
                        (uid(),)).fetchall()
    response = jsonify(events=[dict(r) for r in rows])
    response.headers["Cache-Control"] = "no-store"
    return response


@app.route("/users", methods=["GET", "POST"])
@site_admin_required
def users():
    conn, me = db(), current_user()
    notice, error, created = request.args.get("saved"), None, None
    if request.method == "POST":
        action = request.form.get("action")
        if action == "add":
            name = accounts.clean_name(request.form.get("name"))
            email = accounts.clean_email(request.form.get("email"))
            error = accounts.email_problem(email)
            if error is None:
                password = accounts.temporary_password()
                try:
                    user = accounts.create(conn, email, name, password)
                    created = {"name": user["name"], "email": user["email"], "password": password}
                except ValueError:
                    error = "There's already an account with that email."
        else:
            target = accounts.by_id(conn, request.form.get("user_id", type=int))
            if target is None or accounts.is_demo(target):
                abort(404)
            if target["id"] == me["id"]:
                error = "Change your own account on the Account page."
            elif action == "reset":
                password = accounts.temporary_password()
                accounts.set_password(conn, target["id"], password)
                created = {"name": target["name"], "email": target["email"], "password": password, "reset": True}
            elif action == "role":
                new_role = request.form.get("role", "admin")
                if new_role not in ("admin", "user", "auditor") or accounts.is_demo(target):
                    abort(400)
                conn.execute("UPDATE users SET role = ?, is_admin = ? WHERE id = ?",
                             (new_role, 0 if new_role == "auditor" else 1, target["id"]))
                accounts.log_audit(conn, me["id"], "role_updated", f"{target['email']} -> {new_role}", request.remote_addr)
                conn.commit()
                return redirect(url_for("users", saved="role"))
            elif action == "delete":
                if (request.form.get("confirm") or "").strip().lower() != target["email"]:
                    error = f"Type {target['email']} to confirm."
                else:
                    for server_id in accounts.delete(conn, target["id"]):
                        _fix_cache.pop(server_id, None)
                    return redirect(url_for("users", saved="deleted"))
            else:
                abort(400)
    people = conn.execute("""SELECT u.*, (SELECT COUNT(*) FROM servers s WHERE s.owner_id = u.id) AS servers
                             FROM users u WHERE u.role IS NULL OR u.role != 'demo' ORDER BY u.id""").fetchall()
    return render_template("users.html", people=people, notice=notice, error=error, created=created), 400 if error else 200


# ---------------------------------------------------------------- pages

@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/")
def landing():
    response = make_response(render_template("landing.html", impact=impact_stats(uid()) if signed_in() else None,
                                             sample=sample_board(),
                                             story=landing_story(), library=catalog.library()))
    return response


PANEL_PORTS = [(22, "SSH"), (80, "Web"), (443, "HTTPS"), (3306, "MySQL"), (5432, "PostgreSQL"), (6379, "Redis"),
               (5000, "Dev server"), (8080, "Web (alt.)"), (9200, "Elasticsearch"), (27017, "MongoDB")]


def port_panel(open_ports):
    """Ten well-known ports as the internet sees them: expected (SSH, web), exposed, or closed. Open ports
    that aren't in the usual ten take the place of closed ones, so nothing open is left out."""
    if open_ports is None:
        return None
    opened, names = set(open_ports), dict(PANEL_PORTS)
    extra = [p for p in sorted(opened) if p not in names][:4]
    keep = [p for p in names if p in opened or p in rules.EXPECTED_PORTS]
    filler = [p for p in names if p not in keep][:max(0, 10 - len(keep) - len(extra))]
    return [{"port": p, "name": names.get(p) or outside.COMMON_PORTS.get(p, "Other"),
             "state": "closed" if p not in opened else "expected" if p in rules.EXPECTED_PORTS else "exposed"}
            for p in sorted(set(keep + extra + filler))]


_landing_cache = {}


def sample_board():
    """When no server is shared, the hero shows a simulated student project, labelled as simulated."""
    if "board" not in _landing_cache:
        inputs = scenario_inputs(scenarios.PRESET["student-flask"][2])
        facts, outside_result, _ = scenarios.build(scenarios.PRESET["student-flask"][2])
        _landing_cache["board"] = {
            "grade": inputs["grade"], "score": inputs["score"], "ports": port_panel(outside_result["open_ports"]),
            "outside_problems": len([f for f in inputs["findings"] if rules.seen_from_outside(f)]),
            "dangers": severity_counts(inputs["findings"])["critical"]}
    return _landing_cache["board"]


def landing_story():
    """A simulated week of a student's Flask project, for the home page (same numbers as /try/student-flask)."""
    if "story" not in _landing_cache:
        inputs = scenario_inputs(scenarios.PRESET["student-flask"][2])
        result = run_simulation(inputs, {"horizon": "7d", "passwords": "typical", "campaigns": 1000}, seed=2026)
        _landing_cache["story"] = {"events": result["example"][:8], "p_serious": result["p_serious"],
                                   "p_control": result["p_control"], "median_hours": result["median_hours"],
                                   "plan": (result.get("plan") or {}).get("steps", [])[:4]}
    return _landing_cache["story"]


SERIOUS = ("critical", "warning")
_impact_cache = {}


def impact_stats(owner_id):
    """What this dashboard has done so far, counted from its own reports, never estimated.
    A problem counts as fixed when a report had it, a later report didn't, and it hasn't come back
    (see fix_history for the outside check's part)."""
    conn = db()
    mine = "server_id IN (SELECT id FROM servers WHERE owner_id = ?)"
    key = (tuple(conn.execute(f"SELECT COUNT(*), MAX(id) FROM reports WHERE {mine}", (owner_id,)).fetchone())  # nosec B608: {mine} is a constant clause; values are bound
           + tuple(conn.execute(f"SELECT COUNT(*), MAX(finished_at) FROM scans WHERE {mine}", (owner_id,)).fetchone())  # nosec B608: {mine} is a constant clause; values are bound
           + (int(time.time() // 600),))             # time windows move too: recount at least every 10 minutes
    cached = _impact_cache.get(owner_id)
    if cached and cached[0] == key:
        return cached[1]
    checked = fixed = attacks = 0
    times = []
    latest_sql = ("SELECT server_id, facts_json, received_at FROM reports "
                  "WHERE id IN (SELECT MAX(id) FROM reports WHERE " + mine + " GROUP BY server_id)")  # nosec B608: constant
    latest_rows = conn.execute(latest_sql, (owner_id,)).fetchall()
    for server_id, facts_json, received_at in latest_rows:
        checked += 1
        lasting = lasting_fixes(conn, server_id)
        fixed += len(lasting)
        times += [x["seconds"] for x in lasting if x["seconds"] is not None]
        if (seconds_since(received_at) or 0) <= 24 * 3600:
            attacks += rules.get(json.loads(facts_json), "ssh_activity", "failed_attempts", default=0) or 0
    scans = conn.execute(f"SELECT COUNT(*) FROM scans WHERE status = 'done' AND {mine}", (owner_id,)).fetchone()[0]  # nosec B608: {mine} is a constant clause; values are bound
    value = {"servers": checked, "fixed": fixed, "attacks": attacks, "scans": scans,
             "median_fix": statistics.median(times) if times else None} if checked else None
    _impact_cache[owner_id] = (key, value)
    _trim_cache(_impact_cache)
    return value


def normalize_tags(raw):
    seen, out = set(), []
    for part in str(raw or "").split(","):
        tag = re.sub(r"[^a-z0-9_-]", "", part.strip().lower())[:24]
        if tag and tag not in seen:
            seen.add(tag)
            out.append(tag)
    return out[:10]


def _golden_baseline(conn, owner_id):
    raw = _setting_for(conn, owner_id, "baseline_server_id")
    if not raw or not str(raw).isdigit():
        return None, None
    bid = int(raw)
    srv = conn.execute("SELECT id, name FROM servers WHERE id = ? AND owner_id = ?", (bid, owner_id)).fetchone()
    if srv is None:
        return None, None
    rep = conn.execute("SELECT * FROM reports WHERE server_id = ? ORDER BY id DESC LIMIT 1", (bid,)).fetchone()
    return srv, rep


@app.get("/servers")
@login_required
def servers():
    conn = db()
    tag_filter = re.sub(r"[^a-z0-9_-]", "", (request.args.get("tag") or "").strip().lower())[:24]
    rows = conn.execute("""
        SELECT s.*, r.score, r.grade, r.facts_json, r.findings_json
        FROM servers s
        LEFT JOIN reports r ON r.id = (SELECT MAX(id) FROM reports WHERE server_id = s.id)
        WHERE s.owner_id = ?
        ORDER BY s.id DESC""", (uid(),)).fetchall()
    baseline_srv, baseline_rep = _golden_baseline(conn, uid())
    scores_by_server = defaultdict(list)
    if rows:
        for sid, score in conn.execute("""
            SELECT server_id, score FROM (
                SELECT server_id, score, ROW_NUMBER() OVER (PARTITION BY server_id ORDER BY id DESC) AS rn
                FROM reports
                WHERE server_id IN (SELECT id FROM servers WHERE owner_id = ?)
            ) WHERE rn <= 12 ORDER BY server_id, rn DESC""", (uid(),)):
            scores_by_server[sid].append(score)
    stale_after = user_prefs()["stale_minutes"] * 60
    all_tags = set()
    items = []
    for row in rows:
        srv_tags = normalize_tags(row["tags"] if "tags" in row.keys() else "")
        all_tags.update(srv_tags)
        if tag_filter and tag_filter not in srv_tags:
            continue
        facts = json.loads(row["facts_json"]) if row["facts_json"] else {}
        findings = json.loads(row["findings_json"]) if row["findings_json"] else []
        age = seconds_since(row["last_seen_at"])
        is_base = bool(baseline_srv and row["id"] == baseline_srv["id"])
        drift = None
        if baseline_rep and row["facts_json"] and not is_base:
            drift = mainline.compute_fleet_drift(baseline_rep, row)
        items.append({"row": row, "os": rules.get(facts, "os", "pretty_name"), "tags": srv_tags,
                      "counts": severity_counts(findings),
                      "attacks": rules.get(facts, "ssh_activity", "failed_attempts"),
                      "trend": charts.tiny_sparkline(scores_by_server.get(row["id"], [])),
                      "stale": age is not None and age > stale_after,
                      "is_baseline": is_base, "drift": drift,
                      "agent_update": agent_update(facts) if row["facts_json"] else None})
    return render_template("servers.html", items=items, all_tags=sorted(all_tags), tag_filter=tag_filter,
                           baseline_server=baseline_srv,
                           deleted=request.args.get("deleted"),
                           welcome=request.args.get("welcome") if request.args.get("welcome") in ("1", "demo") else None)


@app.post("/servers")
@login_required
def add_server():
    name = (request.form.get("name") or "").strip()[:60] or "my-server"
    tags = ", ".join(normalize_tags(request.form.get("tags"))) or None
    token = secrets.token_urlsafe(32)
    webhook = user_prefs()["default_webhook"] or None
    cur = db().execute("INSERT INTO servers (name, token_hash, created_at, owner_id, alert_webhook, tags) VALUES (?, ?, ?, ?, ?, ?)",
                       (name, hash_token(token), now_iso(), uid(), webhook, tags))
    accounts.log_audit(db(), uid(), "server_added", name, request.remote_addr)
    db().commit()
    # The token is shown ONCE. Only its hash is stored, so a leaked database can't be used to send fake reports.
    return render_template("created.html", server_id=cur.lastrowid, name=name, token=token,
                           dashboard_url=request.host_url.rstrip("/"), agent_sha256=AGENT_SHA256)


@app.post("/servers/<int:server_id>/tags")
@login_required
def set_server_tags(server_id):
    get_server_or_404(server_id)
    tags = ", ".join(normalize_tags(request.form.get("tags"))) or None
    db().execute("UPDATE servers SET tags = ? WHERE id = ?", (tags, server_id))
    db().commit()
    return redirect(local_path(request.form.get("next"), url_for("servers")))


@app.post("/servers/bulk-ignore")
@admin_required
def bulk_ignore_by_tag():
    tag = re.sub(r"[^a-z0-9_-]", "", (request.form.get("tag") or "").strip().lower())
    fid = (request.form.get("finding_id") or "").strip()[:80]
    if not fid:
        abort(400)
    conn = db()
    rows = conn.execute("SELECT id, tags, ignored_json FROM servers WHERE owner_id = ?", (uid(),)).fetchall()
    updated = 0
    for r in rows:
        if tag and tag not in normalize_tags(r["tags"]):
            continue
        ignored = set(json.loads(r["ignored_json"]) if r["ignored_json"] else [])
        if fid not in ignored:
            ignored.add(fid)
            conn.execute("UPDATE servers SET ignored_json = ? WHERE id = ?", (json.dumps(sorted(ignored)), r["id"]))
            updated += 1
    conn.commit()
    for r in rows:
        if not tag or tag in normalize_tags(r["tags"]):
            rescore_latest(conn, r["id"])
            _fix_cache.pop(r["id"], None)
    accounts.log_audit(conn, uid(), "bulk_ignore", f"{fid} tag={tag or 'all'} count={updated}", request.remote_addr)
    conn.commit()
    return redirect(url_for("diff_view", saved=f"ignored-{updated}"))


@app.post("/servers/<int:server_id>/token")
@login_required
def rotate_token(server_id):
    """Replace a server's token, for example after it leaked or the server was broken into.
    The old token stops working at once."""
    server = get_server_or_404(server_id)
    token = secrets.token_urlsafe(32)
    db().execute("UPDATE servers SET token_hash = ? WHERE id = ?", (hash_token(token), server_id))
    db().commit()
    latest = latest_report(server_id)
    return render_template("created.html", server_id=server_id, name=server["name"], token=token, rotated=True,
                           after_report=latest["id"] if latest else 0,
                           dashboard_url=request.host_url.rstrip("/"), agent_sha256=AGENT_SHA256)


@app.post("/servers/<int:server_id>/delete")
@login_required
def delete_server(server_id):
    """Remove a server and everything ServerShield stored about it after explicit confirmation."""
    server = get_server_or_404(server_id)
    typed = (request.form.get("confirm") or "").strip()
    from_list = request.form.get("from_list") == "1"
    ok = (typed.lower() == "confirm") if from_list else (typed.lower() == "confirm" or typed == server["name"])
    if not ok:
        if from_list:
            return redirect(url_for("servers", deleted="confirm"))
        return redirect(url_for("server_report", server_id=server_id, manage="confirm") + "#manage")
    conn = db()
    conn.execute("DELETE FROM reports WHERE server_id = ?", (server_id,))
    conn.execute("DELETE FROM scans WHERE server_id = ?", (server_id,))
    conn.execute("DELETE FROM domain_audits WHERE server_id = ?", (server_id,))
    conn.execute("DELETE FROM servers WHERE id = ?", (server_id,))
    accounts.log_audit(conn, uid(), "server_deleted", server["name"], request.remote_addr)
    conn.commit()
    _fix_cache.pop(server_id, None)
    return redirect(url_for("servers", deleted="1" if from_list else None))


PUBLIC_CHECK_TEXT = {"bad": "Problem found", "warn": "Needs attention", "good": "OK", "unknown": "Couldn't tell"}


def public_title(finding):
    """On public pages a finding shows only what kind of problem it is: no ports, paths, account or container
    names, key fingerprints or commands that would hand a visitor a map of the server's weak spots."""
    entry = catalog.explain(finding["id"])
    return entry["name"] if entry else SIGNAL.get(finding.get("severity"), "Problem")


def public_finding(finding):
    return {**finding, "title": public_title(finding), "why": "", "fix": [], "warning": None, "evidence": None}


def report_context(server, public):
    report = latest_report(server["id"])
    ctx = {"server": server, "report": report, "public": public, "signal": SIGNAL,
           "signature": findings_signature(report["findings_json"]) if report else None}
    if report is None:
        return ctx
    facts = rules.display_facts(json.loads(report["facts_json"]))
    findings = json.loads(report["findings_json"])
    if public:
        findings = [public_finding(f) for f in findings]
    rows = db().execute("SELECT score, grade, received_at FROM reports WHERE server_id = ? ORDER BY id DESC LIMIT 30",
                        (server["id"],)).fetchall()
    history = [{"score": r["score"], "when": stamp(r["received_at"])} for r in reversed(rows)]

    activity = dict(facts.get("ssh_activity") or {})
    source_ip = report["source_ip"]
    if public:   # shared pages: hide where the server and its owner are
        activity["top_ips"] = [(mask_ip(ip), count) for ip, count in activity.get("top_ips") or []]
        activity["successful_logins"] = []
        source_ip = None

    age = seconds_since(server["last_seen_at"])
    stale_after = user_prefs(db(), server["owner_id"])["stale_minutes"] * 60
    counts = severity_counts(findings)
    baseline_srv, baseline_rep = (None, None) if public else _golden_baseline(db(), uid())
    is_baseline = bool(baseline_srv and server["id"] == baseline_srv["id"])
    fleet_drift = (
        mainline.compute_fleet_drift(baseline_rep, report)
        if (baseline_rep and not public and not is_baseline) else None
    )
    snoozed_map = {} if public else load_snoozed(db(), server["id"])
    changes = changes_since_previous(server["id"], findings, public)
    verify_delta = None
    if not public and len(rows) >= 2:
        prev_rep = rows[1]
        diff_pts = report["score"] - prev_rep["score"]
        if diff_pts > 0 or (changes and changes.get("fixed")):
            verify_delta = {"prev_score": prev_rep["score"], "prev_grade": prev_rep["grade"],
                            "score_diff": diff_pts, "fixed_count": len((changes or {}).get("fixed", []))}

    ctx.update(
        changes=changes,
        verify_delta=verify_delta,
        is_baseline=is_baseline,
        baseline_server=baseline_srv,
        fleet_drift=fleet_drift,
        snoozed_map=snoozed_map,
        tags=normalize_tags(server["tags"] if "tags" in server.keys() else ""),
        all_tags=sorted({t for row in db().execute("SELECT tags FROM servers WHERE owner_id = ?", (server["owner_id"],))
                         for t in normalize_tags(row[0])}),
        facts=facts,
        to_fix=[f for f in findings if f["severity"] != "info" and not f.get("ignored")],
        notes=[f for f in findings if f["severity"] == "info" and not f.get("ignored")],
        ignored=[] if public else [f for f in findings if f.get("ignored")],
        compliance=rules.compliance_summary(findings),
        mitre_map=mainline.MITRE_MAP,
        counts=counts,
        verdict=verdict(report["grade"], counts),
        passed=rules.passed_checks(facts, outside_for(db(), server["id"], report["source_ip"]), findings),
        history=charts.score_sparkline(history),
        activity=activity,
        hourly=charts.hourly_columns(activity.get("hourly")),
        # people sometimes type a password into the username field, so the names bots tried stay private
        usernames=None if public else charts.username_bars(activity.get("top_usernames")),
        ports=merge_ports(rules.get(facts, "ports", "listening", default=[])),
        source_ip=source_ip,
        stale=age is not None and age > stale_after,
        share_url=url_for("public_report", slug=server["share_slug"], _external=True) if server["share_slug"] else None,
        badge_url=url_for("badge", slug=server["share_slug"], _external=True) if server["share_slug"] else None,
        gate_url=url_for("public_gate", slug=server["share_slug"], _external=True) if server["share_slug"] else None,
        outside=outside_context(server, report, facts, public),
        scan_notice=request.args.get("scan"),
        alert_notice=request.args.get("alerts"),
        webhook_label=None if public else mask_webhook(server["alert_webhook"]),
        domain_notice=request.args.get("domain"),
        manage_notice=request.args.get("manage"),
    )
    fixed = sorted(lasting_fixes(db(), server["id"]), key=lambda x: x["fixed_at"], reverse=True)
    if public:
        fixed = [{**x, "title": public_title(x)} for x in fixed]
    times = [x["seconds"] for x in fixed if x["seconds"] is not None]
    ctx.update(fixes=fixed[:8], fix_count=len(fixed), fix_median=statistics.median(times) if times else None)
    return ctx


_fix_cache = {}


def fix_history(conn, server_id):
    """Every danger or warning that went away, oldest first: its title, when it was first reported, when it was
    gone and how long that took. Returns (fixes, still_open). A problem that only the outside check can see
    counts as gone only in a report that was graded with an outside check."""
    key = tuple(conn.execute("""SELECT COUNT(*), MAX(id), SUM(LENGTH(findings_json)), MAX(scan_id)
                                FROM reports WHERE server_id = ?""", (server_id,)).fetchone())
    cached = _fix_cache.get(server_id)
    if cached and cached[0] == key:
        return cached[1]
    open_since, fixes = {}, []
    for row in conn.execute("SELECT received_at, findings_json, scan_id FROM reports WHERE server_id = ? ORDER BY id",
                            (server_id,)):
        current = {f["id"]: f for f in json.loads(row["findings_json"])
                   if f["severity"] in SERIOUS and f.get("scored", True)}
        for fid in [i for i in open_since if i not in current]:
            if row["scan_id"] is None and (fid in rules.OUTSIDE_IDS or fid.startswith("risky-port-")):
                continue                                   # not checked from outside this time: can't tell
            since, last = open_since.pop(fid)
            found, gone = parse_time(since), parse_time(row["received_at"])
            fixes.append({"id": fid, "title": last["title"], "severity": last["severity"], "found_at": since,
                          "fixed_at": row["received_at"],
                          "seconds": (gone - found).total_seconds() if found and gone else None})
        for fid, f in current.items():
            open_since[fid] = (open_since[fid][0] if fid in open_since else row["received_at"], f)
    result = (fixes, open_since)
    _fix_cache[server_id] = (key, result)
    _trim_cache(_fix_cache)
    return result


def lasting_fixes(conn, server_id):
    """The latest fix of each problem that hasn't come back."""
    fixes, still_open = fix_history(conn, server_id)
    return list({x["id"]: x for x in fixes if x["id"] not in still_open}.values())


def changes_since_previous(server_id, findings, public=False):
    """What got fixed, and what's new, compared with the report before this one."""
    rows = db().execute("SELECT findings_json FROM reports WHERE server_id = ? ORDER BY id DESC LIMIT 2",
                        (server_id,)).fetchall()
    if len(rows) < 2:
        return None
    previous = {f["id"]: f for f in json.loads(rows[1]["findings_json"]) if f.get("scored", True)}
    current = {f["id"]: f for f in findings if f.get("scored", True)}
    if public:
        previous = {i: public_finding(f) for i, f in previous.items()}
    fixed = [previous[i]["title"] for i in previous if i not in current]
    new = [(current[i]["severity"], current[i]["title"]) for i in current if i not in previous]
    return {"fixed": fixed, "new": new} if fixed or new else None


@app.get("/servers/<int:server_id>")
@login_required
def server_report(server_id):
    ctx = report_context(get_server_or_404(server_id), public=False)
    if ctx.get("report"):
        ctx["agent_update"] = agent_update(json.loads(ctx["report"]["facts_json"]))
        ctx["dashboard_url"] = request.host_url.rstrip("/")
    return render_template("report.html", **ctx)


@app.get("/servers/<int:server_id>/report.json")
@login_required
def server_report_json(server_id):
    """Full JSON export for the signed-in server owner."""
    server = get_server_or_404(server_id)
    report = latest_report(server_id)
    findings = json.loads(report["findings_json"]) if report else []
    facts = rules.display_facts(json.loads(report["facts_json"])) if report else {}
    outside_result = outside_for(db(), server_id, report["source_ip"]) if report else None
    response = jsonify(
        server=server["name"], notes=server["notes"] or "",
        grade=report["grade"] if report else None, score=report["score"] if report else None,
        checked_at=iso_utc(report["received_at"]) if report else None,
        source_ip=report["source_ip"] if report else None,
        counts=severity_counts(findings),
        findings=[f for f in findings if not f.get("ignored")],
        ignored=[f for f in findings if f.get("ignored")],
        compliance=rules.compliance_summary(findings),
        telemetry={k: (facts.get("system") or {}).get(k) for k in ("disk_used_percent", "memory_used_percent", "load_1m", "cpu_count", "uptime_seconds")},
        passed=rules.passed_checks(facts, outside_result, findings) if report else [],
        outside=outside_result,
        complete=not any(f["id"] == "report-incomplete" and not f.get("ignored") for f in findings),
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/servers/<int:server_id>/report.sarif")
@login_required
def server_report_sarif(server_id):
    """SARIF 2.1.0 export for GitHub Advanced Security and CI security dashboards."""
    server = get_server_or_404(server_id)
    report = latest_report(server_id)
    findings = json.loads(report["findings_json"]) if report else []
    sarif = mainline.build_sarif(server["name"], findings)
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", server["name"]).strip("-") or "server"
    return Response(json.dumps(sarif, indent=2), status=200, mimetype="application/sarif+json",
                    headers={"Content-Disposition": f'attachment; filename="servershield-{slug}.sarif"',
                             "Cache-Control": "no-store"})


@app.get("/servers/<int:server_id>/brief.md")
@login_required
def server_report_brief(server_id):
    """Portable Markdown Security Assessment & Incident Triage Brief."""
    server = get_server_or_404(server_id)
    report = latest_report(server_id)
    findings = json.loads(report["findings_json"]) if report else []
    facts = rules.display_facts(json.loads(report["facts_json"])) if report else {}
    outside_result = outside_for(db(), server_id, report["source_ip"]) if report else None
    active = [f for f in findings if not f.get("ignored")]
    sim_summary = None
    if report and any(f.get("severity") in ("critical", "warning") for f in active):
        sim_summary = simulate.run(active, campaigns=200, horizon="7d", seed=report["id"], with_fixes=True)
    md = mainline.build_incident_brief(server["name"], report, facts, findings, outside_result, sim_summary)
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", server["name"]).strip("-") or "server"
    return Response(md, status=200, mimetype="text/markdown; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="servershield-{slug}-brief.md"',
                             "Cache-Control": "no-store"})


@app.post("/servers/<int:server_id>/whatif")
@login_required
def server_whatif(server_id):
    """Non-destructive interactive What-If score simulator for a server."""
    server = get_server_or_404(server_id)
    report = latest_report(server_id)
    if report is None:
        return jsonify(error="No report yet."), 404
    data = json_body()
    fixed = data.get("fixed") if isinstance(data.get("fixed"), list) else []
    simulated_fixed = [str(x)[:80] for x in fixed[:100]]
    ignored = set(load_ignored(db(), server_id)) | set(simulated_fixed)
    facts = json.loads(report["facts_json"])
    outside_result = outside_for(db(), server_id, report["source_ip"])
    baseline = json.loads(server["baseline_json"]) if server["baseline_json"] else None
    eval_findings = rules.evaluate(facts, outside=outside_result, baseline=baseline,
                                   ignored=ignored, prefs=user_prefs(db(), uid()))
    new_score, new_grade = rules.score(eval_findings)
    return jsonify(score=new_score, grade=new_grade, counts=severity_counts(eval_findings),
                   compliance=rules.compliance_summary(eval_findings))


@app.post("/servers/<int:server_id>/ignore")
@login_required
def ignore_finding(server_id):
    """Accept risk permanently or snooze a finding for N days, or restore it, then re-grade."""
    get_server_or_404(server_id)
    fid = (request.form.get("finding_id") or "").strip()[:80]
    action = request.form.get("action", "ignore")
    if not fid or action not in ("ignore", "snooze", "restore"):
        abort(400)
    row = db().execute("SELECT ignored_json, snoozed_findings_json FROM servers WHERE id = ?", (server_id,)).fetchone()
    try:
        perm = set(json.loads(row["ignored_json"]) if row and row["ignored_json"] else [])
    except ValueError:
        perm = set()
    snoozed = load_snoozed(db(), server_id)
    if action == "ignore":
        perm.add(fid)
        snoozed.pop(fid, None)
    elif action == "snooze":
        days = _bounded_int(request.form.get("days"), 7, 1, 90)
        snoozed[fid] = (datetime.now(timezone.utc) + timedelta(days=days)).isoformat(timespec="seconds")
        perm.discard(fid)
    else:
        perm.discard(fid)
        snoozed.pop(fid, None)
    db().execute("UPDATE servers SET ignored_json = ?, snoozed_findings_json = ? WHERE id = ?",
                 (json.dumps(sorted(perm)), json.dumps(snoozed), server_id))
    db().commit()
    rescore_latest(db(), server_id)
    _fix_cache.pop(server_id, None)
    return redirect(url_for("server_report", server_id=server_id) + "#fix-heading")


@app.post("/servers/<int:server_id>/baseline")
@login_required
def set_golden_baseline(server_id):
    """Set or clear this server as the fleet's Golden Baseline for drift comparison."""
    server = get_server_or_404(server_id)
    if request.form.get("action") == "clear":
        set_user_setting("baseline_server_id", None)
    else:
        set_user_setting("baseline_server_id", str(server_id))
        accounts.log_audit(db(), uid(), "baseline_set", server["name"], request.remote_addr)
    db().commit()
    return redirect(local_path(request.form.get("next"), url_for("servers")))


@app.post("/servers/<int:server_id>/verify")
@login_required
def verify_fixes(server_id):
    """Trigger immediate outside re-scan + rescore loop to verify remediation changes."""
    server = get_server_or_404(server_id)
    report = latest_report(server_id)
    if report is None:
        return redirect(url_for("server_report", server_id=server_id))
    rescore_latest(db(), server_id)
    last = latest_scan(db(), server_id)
    if not DEMO_DATA and (last is None or (seconds_since(last["started_at"]) or 0) >= RESCAN_WAIT):
        start_scan(db(), server_id, report["source_ip"], server["domain"], json.loads(report["facts_json"]),
                   url_for("server_report", server_id=server_id, _external=True))
    accounts.log_audit(db(), uid(), "verify_fixes", server["name"], request.remote_addr)
    db().commit()
    return redirect(url_for("server_report", server_id=server_id, scan="verified"))


@app.post("/servers/<int:server_id>/notes")
@login_required
def save_notes(server_id):
    get_server_or_404(server_id)
    notes = (request.form.get("notes") or "").strip()[:500]
    db().execute("UPDATE servers SET notes = ? WHERE id = ?", (notes or None, server_id))
    db().commit()
    return redirect(url_for("server_report", server_id=server_id, manage="notes") + "#manage")


@app.post("/servers/<int:server_id>/confirm")
@login_required
def confirm_changes(server_id):
    """'These changes were mine': remember the latest report's SSH keys (or accounts, ports, jobs) as normal."""
    get_server_or_404(server_id)
    kinds = rules.CONFIRM_KINDS.get(request.form.get("kind", ""))
    report = latest_report(server_id)
    if kinds is None or report is None:
        abort(400)
    current = rules.watched(json.loads(report["facts_json"]))
    baseline = load_baseline(db(), server_id)
    baseline.update({kind: current[kind] for kind in kinds if kind in current})
    db().execute("UPDATE servers SET baseline_json = ? WHERE id = ?", (json.dumps(baseline), server_id))
    db().commit()
    rescore_latest(db(), server_id)
    return redirect(url_for("server_report", server_id=server_id) + "#fix-heading")


@app.get("/servers/<int:server_id>/status")
@login_required
def server_status(server_id):
    """Polled by the install page, so it can say when the first report arrives."""
    get_server_or_404(server_id)
    report = latest_report(server_id)
    scan = latest_scan(db(), server_id)
    scan_status = scan["status"] if scan else None
    if scan_status == "running" and (seconds_since(scan["started_at"]) or 0) > 180:
        scan_status = "error"                      # same rule as the report page: a cut-off check isn't running
    return jsonify(has_report=report is not None, scan_status=scan_status,
                   grade=report["grade"] if report else None, score=report["score"] if report else None,
                   report_id=report["id"] if report else None,
                   signature=findings_signature(report["findings_json"]) if report else None)


def findings_signature(findings_json):
    """A short fingerprint of which problems a report has: the report page compares it to spot real changes."""
    found = sorted(f"{f['id']}:{f['severity']}" for f in json.loads(findings_json or "[]"))
    return hashlib.sha256(" ".join(found).encode()).hexdigest()[:12]


BADGE_COLORS = {"A": "#0f7b3f", "B": "#0f7b3f", "C": "#9a4f00", "D": "#b3141a", "F": "#b3141a"}


@app.get("/r/<slug>/badge.svg")
def badge(slug):
    """A README badge for a shared report: 'server security | A 92'."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", slug):
        abort(404)
    server = db().execute("SELECT id FROM servers WHERE share_slug = ?", (slug,)).fetchone()
    report = latest_report(server["id"]) if server else None
    if report is None:
        abort(404)
    left, right = "server security", f"{report['grade']} {report['score']}/100"
    lw, rw = 8 + 6.4 * len(left), 10 + 7 * len(right)
    svg = f"""<svg xmlns="http://www.w3.org/2000/svg" width="{lw + rw:.0f}" height="20" role="img" aria-label="{left}: {right}">
<title>{left}: {right}</title>
<rect width="{lw:.0f}" height="20" fill="#1c2127"/><rect x="{lw:.0f}" width="{rw:.0f}" height="20" fill="{BADGE_COLORS.get(report['grade'], '#56606b')}"/>
<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">
<text x="{lw / 2:.0f}" y="14" text-anchor="middle">{left}</text>
<text x="{lw + rw / 2:.0f}" y="14" text-anchor="middle" font-weight="bold">{right}</text></g></svg>"""
    return svg, 200, {"Content-Type": "image/svg+xml", "Cache-Control": "max-age=300"}


@app.post("/servers/<int:server_id>/share")
@login_required
def toggle_share(server_id):
    server = get_server_or_404(server_id)
    slug = None if server["share_slug"] else secrets.token_urlsafe(12)
    db().execute("UPDATE servers SET share_slug = ? WHERE id = ?", (slug, server_id))
    db().commit()
    return redirect(url_for("server_report", server_id=server_id) + "#share")


@app.get("/r/<slug>")
def public_report(slug):
    if rate_limited(API_RATE, f"pub:{request.remote_addr}", 60, 60):
        return plain_text("Too many requests. Wait a moment.\n", 429)
    return render_template("report.html", **report_context(shared_server(slug), public=True))


def shared_server(slug):
    if not re.fullmatch(r"[A-Za-z0-9_-]{8,64}", slug):
        abort(404)
    server = db().execute("SELECT * FROM servers WHERE share_slug = ?", (slug,)).fetchone()
    if server is None:
        abort(404)
    return server


def iso_utc(text):
    dt = parse_time(text)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


@app.get("/r/<slug>/report.json")
def public_report_json(slug):
    """The shared report for scripts: what the public page shows (grade and problems), nothing more."""
    if rate_limited(API_RATE, f"pub:{request.remote_addr}", 60, 60):
        return jsonify(error="Too many requests."), 429
    server = shared_server(slug)
    report = latest_report(server["id"])
    findings = [f for f in (json.loads(report["findings_json"]) if report else []) if not f.get("ignored")]
    response = jsonify(
        server=server["name"], grade=report["grade"] if report else None,
        score=report["score"] if report else None, checked_at=iso_utc(report["received_at"]) if report else None,
        counts=severity_counts(findings),
        findings=[{"id": f["id"], "severity": f["severity"], "title": public_title(f)} for f in findings],
        complete=not any(f["id"] == "report-incomplete" for f in findings),
        report_url=url_for("public_report", slug=slug, _external=True))
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/r/<slug>/gate")
def public_gate(slug):
    """A security gate for CI pipelines. 200 'PASS' when the latest grade is at least ?min= (default B),
    otherwise 412 'FAIL' with the reason, so  curl -f  fails the step. Optional: ?max_dangers=0 and
    ?max_age_hours=2 (fail if the agent has gone quiet). An incomplete report always fails, unless
    ?allow_incomplete=1."""
    if rate_limited(API_RATE, f"pub:{request.remote_addr}", 60, 60):
        return plain_text("FAIL: rate limit exceeded.\n", 429)
    server = shared_server(slug)
    minimum = (request.args.get("min") or "B").strip().upper()
    if len(minimum) != 1 or minimum not in GRADE_ORDER:
        return plain_text("min must be one of A, B, C, D or F.\n", 400)
    max_dangers = request.args.get("max_dangers", type=int)
    max_age = request.args.get("max_age_hours", type=float)
    report = latest_report(server["id"])
    link = url_for("public_report", slug=slug, _external=True)
    if report is None:
        return plain_text(f"FAIL: {server['name']} hasn't sent a report yet. {link}\n", 412)
    findings = json.loads(report["findings_json"])
    dangers = severity_counts(findings)["critical"]
    age = seconds_since(report["received_at"])
    problems = []
    if any(f["id"] == "report-incomplete" for f in findings) and request.args.get("allow_incomplete") != "1":
        problems.append("the latest report is incomplete, so its grade can't be trusted")
    if GRADE_ORDER.index(report["grade"]) > GRADE_ORDER.index(minimum):
        problems.append(f"grade {report['grade']} ({report['score']}/100) is below {minimum}")
    if max_dangers is not None and dangers > max_dangers:
        problems.append(f"{dangers} danger{'s' if dangers != 1 else ''} (the limit is {max_dangers})")
    if max_age is not None and age is not None and age > max_age * 3600:
        problems.append(f"the last report is {duration(age)} old")
    if problems:
        return plain_text(f"FAIL: {server['name']}: {'; '.join(problems)}.\nWhat to fix: {link}\n", 412)
    return plain_text(f"PASS: {server['name']} has grade {report['grade']} ({report['score']}/100). "
                      f"The minimum is {minimum}.\n", 200)


def plain_text(text, status):
    return Response(text, status=status, mimetype="text/plain", headers={"Cache-Control": "no-store"})


@app.get("/agent/servershield_agent.py")
def download_agent():
    """Public on purpose: anyone should be able to read the agent before running it."""
    return send_from_directory(AGENT_DIR, "servershield_agent.py", mimetype="text/plain")


@app.errorhandler(404)
def not_found(_error):
    return render_template("404.html"), 404


# ---------------------------------------------------------------- outside check (runs in the background)

DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def normalize_ip(ip):
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return str(ip)
    return str(addr.ipv4_mapped) if addr.version == 6 and addr.ipv4_mapped else str(addr)


def ports_to_check(facts, extra=()):
    """Every port the agent saw listening beyond this server, plus Docker-published and user-chosen ports."""
    ports = {p.get("port") for p in rules.get(facts, "ports", "listening", default=[]) or []
             if p.get("reach") not in ("local", "link-local") and str(p.get("proto", "tcp")).startswith("tcp")}
    ports |= {p.get("host_port") for p in rules.get(facts, "docker", "published", default=[]) or []
              if p.get("reach") not in ("local", "link-local")}
    ports |= {p for p in extra if isinstance(p, int) and 1 <= p <= 65535}
    return sorted(p for p in ports if isinstance(p, int))


def outside_row(conn, server_id, source_ip):
    """(scan id, result) of the latest finished outside check of this server's current address, if it's
    recent enough to count; (None, None) otherwise."""
    row = conn.execute("""SELECT id, result_json, finished_at FROM scans
                          WHERE server_id = ? AND status = 'done' AND target_ip = ?
                          ORDER BY id DESC LIMIT 1""", (server_id, normalize_ip(source_ip))).fetchone()
    if row is None:
        return None, None
    age = seconds_since(row[2])
    return (row[0], json.loads(row[1])) if age is not None and age <= OUTSIDE_MAX_AGE else (None, None)


def outside_for(conn, server_id, source_ip):
    return outside_row(conn, server_id, source_ip)[1]


def load_baseline(conn, server_id):
    row = conn.execute("SELECT baseline_json FROM servers WHERE id = ?", (server_id,)).fetchone()
    try:
        baseline = json.loads(row[0]) if row and row[0] else {}
    except ValueError:
        baseline = {}
    return baseline if isinstance(baseline, dict) else {}


def load_snoozed(conn, server_id):
    """Active {fid: iso_until} snooze windows (expired entries dropped automatically)."""
    row = conn.execute("SELECT snoozed_findings_json FROM servers WHERE id = ?", (server_id,)).fetchone()
    try:
        raw = json.loads(row[0]) if row and row[0] else {}
    except ValueError:
        raw = {}
    if not isinstance(raw, dict):
        return {}
    now = datetime.now(timezone.utc)
    active = {}
    for k, until in raw.items():
        dt = parse_time(str(until))
        if dt and dt > now:
            active[str(k)] = str(until)
    return active


def load_ignored(conn, server_id):
    row = conn.execute("SELECT ignored_json FROM servers WHERE id = ?", (server_id,)).fetchone()
    try:
        items = json.loads(row[0]) if row and row[0] else []
    except ValueError:
        items = []
    perm = {str(x) for x in items} if isinstance(items, list) else set()
    return sorted(perm | set(load_snoozed(conn, server_id).keys()))


def remember_new_kinds(conn, server_id, facts):
    """Trust on first use: the first report that can see SSH keys (or accounts, ports, jobs) sets what is normal."""
    baseline = load_baseline(conn, server_id)
    added = {kind: items for kind, items in rules.watched(facts).items() if kind not in baseline}
    if added:
        baseline.update(added)
        conn.execute("UPDATE servers SET baseline_json = ? WHERE id = ?", (json.dumps(baseline), server_id))
    return baseline


def rescore_latest(conn, server_id):
    """Re-grade the newest report, now that we know what the internet can see (or what the owner confirmed)."""
    report = conn.execute("SELECT id, facts_json, source_ip FROM reports WHERE server_id = ? ORDER BY id DESC LIMIT 1",
                          (server_id,)).fetchone()
    if report is None:
        return
    owner = conn.execute("SELECT owner_id FROM servers WHERE id = ?", (server_id,)).fetchone()
    owner_id = owner[0] if owner else None
    scan_id, outside_result = outside_row(conn, server_id, report[2])
    findings = rules.evaluate(json.loads(report[1]), outside_result, load_baseline(conn, server_id),
                              load_ignored(conn, server_id), user_prefs(conn, owner_id))
    score, grade = rules.score(findings)
    conn.execute("UPDATE reports SET findings_json = ?, score = ?, grade = ?, scan_id = ? WHERE id = ?",
                 (json.dumps(findings), score, grade, scan_id, report[0]))
    conn.commit()


def run_scan_job(scan_id, server_id, ip, domain, extra_ports, report_url=None):
    try:
        result, status = outside.scan(ip, domain, extra_ports, allow_private=ALLOW_PRIVATE_SCAN), "done"
    except outside.ScanRefused as exc:
        result, status = {"refused": str(exc)}, "refused"
    except Exception as exc:  # noqa: BLE001 - report the failure instead of dying silently in a thread
        result, status = {"error": f"The check stopped with an error ({type(exc).__name__})."}, "error"
    with sqlite3.connect(DB_PATH, timeout=10) as conn:
        _configure_sqlite(conn)
        conn.execute("UPDATE scans SET status = ?, finished_at = ?, result_json = ? WHERE id = ?",
                     (status, now_iso(), json.dumps(result), scan_id))
        conn.commit()
        if status == "done":
            rescore_latest(conn, server_id)
            if report_url:
                check_alerts(conn, server_id, report_url)


def start_scan(conn, server_id, source_ip, domain, facts, report_url=None):
    """Record a scan and run it in a background thread (or record why it can't run)."""
    target = normalize_ip(source_ip)
    try:
        if DEMO_DATA:
            raise outside.ScanRefused("Outside checks are switched off while ServerShield shows sample data.")
        outside.check_target(target, ALLOW_PRIVATE_SCAN)
    except outside.ScanRefused as exc:
        conn.execute("""INSERT INTO scans (server_id, target_ip, started_at, finished_at, status, result_json)
                        VALUES (?, ?, ?, ?, 'refused', ?)""",
                     (server_id, target, now_iso(), now_iso(), json.dumps({"refused": str(exc)})))
        conn.commit()
        return
    cur = conn.execute("INSERT INTO scans (server_id, target_ip, started_at, status) VALUES (?, ?, ?, 'running')",
                       (server_id, target, now_iso()))
    conn.commit()
    owner_row = conn.execute("SELECT owner_id FROM servers WHERE id = ?", (server_id,)).fetchone()
    extra = user_prefs(conn, owner_row[0] if owner_row else None)["extra_scan_ports"]
    threading.Thread(target=run_scan_job,
                     args=(cur.lastrowid, server_id, target, domain, ports_to_check(facts, extra), report_url),
                     daemon=True).start()


def latest_scan(conn, server_id):
    return conn.execute("SELECT * FROM scans WHERE server_id = ? ORDER BY id DESC LIMIT 1", (server_id,)).fetchone()


BEHIND_ROUTER = ("This server has no public address of its own, so its report came through a router: a home or "
                 "office connection, or a cloud VM that uses NAT. ServerShield doesn't scan a router's address by "
                 "itself, because a home connection can be shared with other people. On a cloud VPS (AWS, Azure, "
                 "Oracle), press \"Check again from outside\". On a laptop VM, leave it: the outside check can't "
                 "reach it anyway.")


def behind_router(facts):
    """True when the agent listed its own addresses and none of them is public."""
    network = facts.get("network") if isinstance(facts, dict) else None
    return isinstance(network, dict) and network.get("has_public") is False


def maybe_auto_scan(conn, server_id, source_ip, domain, facts, report_url=None, owner_id=None):
    hours = user_prefs(conn, owner_id)["auto_scan_hours"] if owner_id is not None else AUTO_SCAN_EVERY // 3600
    if hours == 0:
        return
    last = latest_scan(conn, server_id)
    if (last is None or last["target_ip"] != normalize_ip(source_ip)
            or (seconds_since(last["started_at"]) or 0) > hours * 3600):
        if behind_router(facts) and outside.is_public_target(source_ip):
            conn.execute("""INSERT INTO scans (server_id, target_ip, started_at, finished_at, status, result_json)
                            VALUES (?, ?, ?, ?, 'refused', ?)""",
                         (server_id, normalize_ip(source_ip), now_iso(), now_iso(), json.dumps({"refused": BEHIND_ROUTER})))
            conn.commit()
            return
        start_scan(conn, server_id, source_ip, domain, facts, report_url)


@app.post("/servers/<int:server_id>/scan")
@login_required
def scan_now(server_id):
    server = get_server_or_404(server_id)
    report = latest_report(server_id)
    if report is None:
        return redirect(url_for("server_report", server_id=server_id))
    last = latest_scan(db(), server_id)
    if last is not None and (seconds_since(last["started_at"]) or 0) < RESCAN_WAIT:
        return redirect(url_for("server_report", server_id=server_id, scan="wait") + "#outside")
    start_scan(db(), server_id, report["source_ip"], server["domain"], json.loads(report["facts_json"]),
               url_for("server_report", server_id=server_id, _external=True))
    return redirect(url_for("server_report", server_id=server_id) + "#outside")


@app.post("/servers/<int:server_id>/domain")
@login_required
def set_domain(server_id):
    get_server_or_404(server_id)
    domain = re.sub(r"^https?://", "", (request.form.get("domain") or "").strip().lower()).rstrip("/")
    if domain and not DOMAIN_RE.match(domain):
        return redirect(url_for("server_report", server_id=server_id, domain="bad") + "#outside")
    db().execute("UPDATE servers SET domain = ? WHERE id = ?", (domain or None, server_id))
    db().commit()
    return redirect(url_for("server_report", server_id=server_id) + "#outside")


VERDICT = {  # how a port looks from the internet -> (label, marker class, sort order)
    "exposed": ("Open", "open", 0), "expected": ("Open, expected", "expected", 1),
    "blocked": ("Blocked", "local", 2), "unknown": ("Not checked", "unknown", 3),
}


def outside_context(server, report, facts, public):
    row = latest_scan(db(), server["id"])
    if row is None:
        return None
    result = json.loads(row["result_json"]) if row["result_json"] else {}
    status = row["status"]
    if status == "running" and (seconds_since(row["started_at"]) or 0) > 180:
        # The background job was cut off (for example by a restart): don't show "Checking..." forever.
        status, result = "error", {"error": "The last outside check didn't finish."}
    ctx = {"status": status, "started_at": row["started_at"], "finished_at": row["finished_at"],
           "target": mask_ip(row["target_ip"]) if public else row["target_ip"],
           "message": result.get("refused") or result.get("error"),
           "can_rescan": (seconds_since(row["started_at"]) or 0) >= RESCAN_WAIT,
           "old_address": report is not None and row["target_ip"] != normalize_ip(report["source_ip"]),
           "domain": None if public else result.get("domain")}
    if status != "done":
        return ctx

    states = {r["port"]: r["state"] for r in result.get("ports", [])}
    inside = {p.get("port"): p for p in merge_ports(rules.get(facts, "ports", "listening", default=[]))
              if p.get("reach") not in ("local", "link-local")}
    rows = []
    for port in sorted(set(inside) | set(result.get("open_ports", []))):
        state = states.get(port)
        verdict = ("unknown" if state is None else "blocked" if state != "open"
                   else "expected" if port in rules.EXPECTED_PORTS else "exposed")
        label, marker, order = VERDICT[verdict]
        names = (inside.get(port) or {}).get("processes") or []
        rows.append({"port": port, "what": ", ".join(names) or outside.COMMON_PORTS.get(port) or "Unknown",
                     "inside": "Listening" if port in inside else "Not seen", "label": label,
                     "marker": marker, "order": order})
    rows.sort(key=lambda r: (r["order"], r["port"]))
    shown = {r["port"] for r in rows}
    web = result.get("web") or {}
    sites = web.get("sites") or []
    redis = result.get("redis") or {}
    checks = []
    if sites:
        env = next((s["env"] for s in sites if (s.get("env") or {}).get("exposed")), None)
        checks.append(("bad", ".env file", f"Anyone can download it ({env['count']} settings)") if env
                      else ("good", ".env file", "Not downloadable"))
        git = any((s.get("git") or {}).get("exposed") for s in sites)
        checks.append(("bad", ".git folder", "Anyone can download it") if git else ("good", ".git folder", "Not downloadable"))
        if all("listing" in s for s in sites):                 # checks added in v1.0: older scans lack them
            if any(s.get("debugger") for s in sites):
                checks.append(("bad", "Debug mode", "Flask debugger console is open"))
            elif any(s.get("django_debug") for s in sites):
                checks.append(("bad", "Debug mode", "Django shows its debug pages"))
            else:
                checks.append(("good", "Debug mode", "No debug pages"))
            checks.append(("bad", "File listing", "Shows all your files") if any(s.get("listing") for s in sites)
                          else ("good", "File listing", "Off"))
        if all("leaks" in s for s in sites):                   # added in v1.1
            found = {kind: hit for s in sites for kind, hit in (s.get("leaks") or {}).items()}
            files = [hit["path"] for kind, hit in found.items() if kind != "db_admin"]
            checks.append(("bad", "Backups and settings files", "Downloadable: " + ", ".join(sorted(set(files))))
                          if files else ("good", "Backups and settings files", "None found"))
            admin = found.get("db_admin")
            checks.append(("bad", "Database admin page", f"{admin['name']} at {admin['path']}") if admin
                          else ("good", "Database admin page", "None found"))
    https = web.get("https")
    if https is None and any(s["port"] == 80 for s in sites):
        checks.append(("bad", "HTTPS", "Not set up"))
    elif https and https.get("valid") is True:
        checks.append(("good" if https["days_left"] > 14 else "warn", "HTTPS certificate",
                       f"Valid until {https['expires']} ({https['days_left']} days)"))
    elif https and https.get("valid") is False:
        checks.append(("bad", "HTTPS certificate", f"Not trusted: {https.get('error')}"))
    elif https is not None:
        checks.append(("unknown", "HTTPS certificate", "Add your website's domain below to check it"))
    if web.get("redirects_to_https") is not None:
        checks.append(("good", "HTTP to HTTPS", "Redirects") if web["redirects_to_https"]
                      else ("warn", "HTTP to HTTPS", "Doesn't redirect"))
    services = result.get("services") or {}
    for key, name in (("memcached", "Memcached"), ("elasticsearch", "Elasticsearch"), ("docker", "Docker API")):
        service = services.get(key)
        if service:
            auth = service.get("auth")
            checks.append(("bad", name, "Answers anyone, with no password") if auth == "none"
                          else ("good", name, "Asks for a password") if auth == "required"
                          else ("unknown", name, "Reachable; couldn't tell if it asks for a password"))
    if redis:
        checks.append(("bad", "Redis", "Answers without a password") if redis.get("auth") == "none"
                      else ("good", "Redis", "Asks for a password") if redis.get("auth") in ("required", "protected")
                      else ("unknown", "Redis", "Couldn't tell if it needs a password"))
    if public:      # the kind of check and its verdict only: no ports, file paths or admin page addresses
        rows = []
        checks = [(state, name, PUBLIC_CHECK_TEXT.get(state, "")) for state, name, _ in checks]
    ctx.update(rows=rows, checks=checks, no_website=not sites, duration=result.get("duration_s"),
               quiet_ports=len([p for p in states if p not in shown and states[p] != "open"]),
               skipped_ports=[] if public else (result.get("skipped_ports") or []))
    return ctx


# ---------------------------------------------------------------- alerts (Discord or Slack)

ALERT_HOSTS = {"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com", "hooks.slack.com"}
GRADE_ORDER = "ABCDF"


def valid_webhook(url, allow_custom=False):
    """Validate Discord, Slack, Telegram, Teams (or explicit HTTPS custom) webhooks safely."""
    return mainline.validate_webhook(url, allow_custom=allow_custom)


def post_webhook(url, text, fmt="auto", severity="critical"):
    if mainline.detect_channel_format(url) == "webhook" and not mainline.public_host(urlsplit(url).hostname):
        raise ValueError("Custom webhook no longer points to a public address.")   # checked again at send time
    body = mainline.format_alert_payload(url, text, preferred=fmt, severity=severity)
    request_ = urllib.request.Request(mainline.webhook_post_url(url), data=json.dumps(body).encode(), method="POST",
                                      headers={"Content-Type": "application/json",
                                               "User-Agent": "ServerShield-Alerts/0.5"})
    with mainline._HTTP_OPENER.open(request_, timeout=8) as response:
        return response.status


def send_alert_async(url, text):
    def job():
        try:
            post_webhook(url, text)
        except Exception as exc:  # noqa: BLE001 - an alert failing must never break a report
            app.logger.warning("Alert failed: %s", type(exc).__name__)
    threading.Thread(target=job, daemon=True).start()


def send_email_if_configured(conn, owner_id, subject, body):
    if owner_id is None:
        return
    cfg_raw = _setting_for(conn, owner_id, "smtp_config")
    if not cfg_raw:
        return
    try:
        cfg = json.loads(cfg_raw)
    except ValueError:
        return
    if not cfg.get("enabled") or not cfg.get("smtp_host") or not cfg.get("smtp_to"):
        return
    cfg["smtp_pass"] = vault.unseal(cfg.get("smtp_pass") or "")

    def job():
        try:
            mainline.send_smtp_alert(cfg, subject, body)
        except Exception as exc:  # noqa: BLE001
            app.logger.warning("Email alert failed: %s", type(exc).__name__)
    threading.Thread(target=job, daemon=True).start()


def alert_message(name, grade, score, new_dangers, worse, first, report_url):
    if first:
        lines = [f"ServerShield: {name} is connected. Grade {grade} ({score}/100)."]
    elif worse:
        lines = [f"ServerShield alert: {name} dropped to grade {grade} ({score}/100)."]
    else:
        lines = [f"ServerShield alert: {name} has a new danger. Grade {grade} ({score}/100)."]
    lines += [f"Danger: {title}" for title in new_dangers[:5]]
    lines.append(f"Open the report: {report_url}")
    return "\n".join(lines)


def check_alerts(conn, server_id, report_url):
    """Alert when a server gets a new danger or a worse grade. Never lets an alert problem break a report."""
    try:
        _check_alerts(conn, server_id, report_url)
    except Exception as exc:  # noqa: BLE001
        app.logger.warning("Alert check failed: %s", type(exc).__name__)


def _check_alerts(conn, server_id, report_url):
    row = conn.execute(
        "SELECT name, alert_webhook, alert_state, snooze_until, alert_routing, owner_id FROM servers WHERE id = ?",
        (server_id,)).fetchone()
    report = conn.execute("SELECT grade, score, findings_json FROM reports WHERE server_id = ? ORDER BY id DESC LIMIT 1",
                          (server_id,)).fetchone()
    if row is None or report is None:
        return
    findings = json.loads(report[2])
    dangers = {f["id"]: f["title"] for f in findings if f["severity"] == "critical" and f.get("scored", True)}
    previous = json.loads(row[2]) if row[2] else None
    state = {"grade": report[0], "dangers": sorted(dangers)}
    conn.execute("UPDATE servers SET alert_state = ? WHERE id = ?", (json.dumps(state), server_id))
    conn.commit()
    if mainline.is_snoozed(row[3]):
        return
    routing = row[4] or "all"
    first = previous is None
    new_ids = [i for i in dangers if first or i not in previous.get("dangers", [])]
    worse = not first and GRADE_ORDER.find(report[0]) > GRADE_ORDER.find(previous.get("grade", "A"))
    if routing == "critical_only" and not new_ids:
        worse = False
    msg = None
    if previous is not None and previous.get("silent"):
        recovered = (f"ServerShield: {row[0]} is reporting again. Grade {report[0]} ({report[1]}/100).\n"
                     f"Open the report: {report_url}")
        if row[1]:
            send_alert_async(row[1], recovered)
        send_email_if_configured(conn, row[5], f"ServerShield: {row[0]} recovered", recovered)
    if first or new_ids or worse:
        msg = alert_message(row[0], report[0], report[1], [dangers[i] for i in new_ids], worse, first, report_url)
        if row[1]:
            send_alert_async(row[1], msg)
        send_email_if_configured(conn, row[5], f"ServerShield alert: {row[0]} Grade {report[0]}", msg)


# ---------------------------------------------------------------- alerts & scheduled sweeps
# A server that stops reporting may be down, or someone may have stopped the agent to hide what they're doing.
# A background thread in each worker looks every few minutes; the database decides which worker sends the alert.

SILENT_AFTER = STALE_AFTER_SECONDS
WATCH_EVERY = 300
_base_url = {"value": None}            # this dashboard's address, learnt from requests, for links in alerts
_watchdog = {"started": False}
_watchdog_lock = threading.Lock()


def check_silent_agents(conn):
    """Send one alert for each server with alerts on whose agent has gone quiet. Returns how many were sent."""
    sent = 0
    rows = conn.execute("""SELECT id, name, alert_webhook, alert_state, last_seen_at, owner_id, snooze_until FROM servers
                           WHERE alert_webhook IS NOT NULL AND last_seen_at IS NOT NULL""").fetchall()
    for server_id, name, webhook, raw_state, last_seen, owner_id, snooze_until in rows:
        if mainline.is_snoozed(snooze_until):
            continue
        age = seconds_since(last_seen)
        stale_after = user_prefs(conn, owner_id)["stale_minutes"] * 60
        if age is None or age <= stale_after:
            continue
        try:
            state = json.loads(raw_state) if raw_state else {}
        except ValueError:
            state = {}
        if not isinstance(state, dict) or state.get("silent"):
            continue
        claimed = conn.execute("UPDATE servers SET alert_state = ? WHERE id = ? AND alert_state IS ?",
                               (json.dumps({**state, "silent": now_iso()}), server_id, raw_state))
        conn.commit()
        if claimed.rowcount != 1:      # another worker got there first
            continue
        lines = [f"ServerShield alert: {name} has stopped reporting. Its last report was {duration(age)} ago.",
                 "The server may be down or offline, the agent's cron job may be gone, or someone may have "
                 "stopped the agent. If you didn't, log in and check."]
        if _base_url["value"]:
            lines.append(f"Open the report: {_base_url['value']}servers/{server_id}")
        text = "\n".join(lines)
        send_alert_async(webhook, text)
        send_email_if_configured(conn, owner_id, f"ServerShield alert: {name} stopped reporting", text)
        sent += 1
    return sent


def scheduled_outside_sweep(conn, owner_id=None, force=False):
    """Run due external scans for servers that have a last_ip and non-zero auto_scan_hours."""
    if owner_id is None:
        rows = conn.execute("""SELECT id, domain, last_ip, owner_id FROM servers WHERE last_ip IS NOT NULL AND (owner_id IS NULL
                               OR owner_id NOT IN (SELECT id FROM users WHERE role = 'demo'))""").fetchall()
    else:
        rows = conn.execute("SELECT id, domain, last_ip, owner_id FROM servers WHERE owner_id = ? AND last_ip IS NOT NULL",
                            (owner_id,)).fetchall()
    started = 0
    for server_id, domain, last_ip, row_owner in rows:
        hours = user_prefs(conn, row_owner)["auto_scan_hours"]
        if hours == 0 and not force:
            continue
        last = latest_scan(conn, server_id)
        if not force and last is not None and (seconds_since(last["started_at"]) or 0) <= max(hours, 1) * 3600:
            continue
        if force and last is not None and (seconds_since(last["started_at"]) or 0) < RESCAN_WAIT:
            continue
        report = conn.execute("SELECT facts_json FROM reports WHERE server_id = ? ORDER BY id DESC LIMIT 1",
                              (server_id,)).fetchone()
        facts = json.loads(report[0]) if report else {}
        if behind_router(facts) and outside.is_public_target(last_ip):
            continue
        report_url = f"{_base_url['value']}servers/{server_id}" if _base_url["value"] else ""
        start_scan(conn, server_id, last_ip, domain, facts, report_url)
        started += 1
    return started


def watchdog_loop():
    while True:
        time.sleep(WATCH_EVERY)
        try:
            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                _configure_sqlite(conn)
                conn.row_factory = sqlite3.Row
                check_silent_agents(conn)
                scheduled_outside_sweep(conn)
        except Exception as exc:  # noqa: BLE001 - the watchdog must keep running
            app.logger.warning("Quiet-agent check failed: %s", type(exc).__name__)


@app.before_request
def remember_base_url_and_start_watchdog():
    if request.path.startswith("/static/"):
        return
    _base_url["value"] = request.url_root
    if _watchdog["started"] or app.config.get("TESTING") or DEMO_DATA:
        return
    with _watchdog_lock:
        if not _watchdog["started"]:
            _watchdog["started"] = True
            threading.Thread(target=watchdog_loop, daemon=True, name="servershield-watchdog").start()


@app.post("/servers/<int:server_id>/alerts")
@login_required
def save_alerts(server_id):
    get_server_or_404(server_id)
    url = (request.form.get("webhook") or "").strip()
    if request.form.get("action") == "remove":
        url = ""
    elif not valid_webhook(url):
        return redirect(url_for("server_report", server_id=server_id, alerts="bad") + "#alerts")
    db().execute("UPDATE servers SET alert_webhook = ? WHERE id = ?", (url or None, server_id))
    db().commit()
    return redirect(url_for("server_report", server_id=server_id, alerts="saved" if url else "removed") + "#alerts")


@app.post("/servers/<int:server_id>/alerts/test")
@login_required
def test_alert(server_id):
    server = get_server_or_404(server_id)
    if not server["alert_webhook"]:
        return redirect(url_for("server_report", server_id=server_id) + "#alerts")
    try:
        post_webhook(server["alert_webhook"], f"ServerShield: test alert for {server['name']}. Alerts are working.")
        result = "sent"
    except Exception:  # noqa: BLE001
        result = "failed"
    return redirect(url_for("server_report", server_id=server_id, alerts=result) + "#alerts")


def mask_webhook(url):
    if not url:
        return None
    parts = urlsplit(url)
    service = mainline.detect_channel_format(url).title()
    return f"{service} webhook ending in …{parts.path[-6:]}"


# ---------------------------------------------------------------- Simulation Lab

MAX_SIMULATIONS = 300                         # keep the newest runs
HORIZON_CHOICES = [("24h", "24 hours"), ("7d", "7 days"), ("30d", "30 days")]
PASSWORD_CHOICES = [("strong", "Long random passwords"), ("typical", "Typical passwords"),
                    ("weak", "Weak passwords")]
CAMPAIGN_CHOICES = [200, 1000, 5000]


def sim_options(form, defaults=None):
    defaults = defaults or user_prefs()
    horizon = form.get("horizon") if form.get("horizon") in simulate.HORIZONS else defaults["sim_horizon"]
    passwords = form.get("passwords") if form.get("passwords") in simulate.PASSWORDS else defaults["sim_passwords"]
    try:
        campaigns = int(form.get("campaigns", defaults["sim_campaigns"]))
    except ValueError:
        campaigns = defaults["sim_campaigns"]
    return {"horizon": horizon, "passwords": passwords,
            "campaigns": campaigns if campaigns in CAMPAIGN_CHOICES else defaults["sim_campaigns"]}


def server_inputs(server):
    """What a simulation of a real server starts from: its latest findings and what we measured."""
    report = latest_report(server["id"])
    if report is None:
        return None
    facts = json.loads(report["facts_json"])
    findings = json.loads(report["findings_json"])
    first = rules.get(facts, "ssh_activity", "first_attack", "seconds_after_boot")
    outside_result = outside_for(db(), server["id"], report["source_ip"])
    ids = {f["id"] for f in findings}
    return {"findings": findings, "switches": [], "score": report["score"], "grade": report["grade"],
            "ssh_first_attack_h": first / 3600 if isinstance(first, (int, float)) and first > 0 else None,
            "defenses": scenarios.defenses(facts, outside_result, ids)}


def scenario_inputs(switches):
    facts, outside_result, chosen = scenarios.build(switches)
    findings = rules.evaluate(facts, outside_result)
    score, grade = rules.score(findings)
    return {"findings": findings, "switches": chosen, "score": score, "grade": grade, "ssh_first_attack_h": None,
            "defenses": scenarios.defenses(facts, outside_result, {f["id"] for f in findings})}


def run_simulation(inputs, options, seed=None):
    return simulate.run(inputs["findings"], campaigns=options["campaigns"], horizon=options["horizon"],
                        passwords=options["passwords"], seed=seed, ssh_first_attack_h=inputs["ssh_first_attack_h"],
                        defenses=inputs["defenses"])


def save_simulation(title, source, inputs, options, result, parent_id=None):
    conn = db()
    cur = conn.execute("""INSERT INTO simulations (created_at, title, source, inputs_json, options_json, score, grade,
                                                   result_json, parent_id, owner_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                       (now_iso(), title[:120], source, json.dumps(inputs), json.dumps(options), inputs["score"],
                        inputs["grade"], json.dumps(result), parent_id, uid()))
    conn.execute("""DELETE FROM simulations WHERE owner_id = ? AND id NOT IN
                    (SELECT id FROM simulations WHERE owner_id = ? ORDER BY id DESC LIMIT ?)""",
                 (uid(), uid(), MAX_SIMULATIONS))
    conn.commit()
    return cur.lastrowid


def simulation_or_404(sim_id):
    row = db().execute("SELECT * FROM simulations WHERE id = ? AND owner_id = ?", (sim_id, uid())).fetchone()
    if row is None:
        abort(404)
    return row


def simulation_context(title, source, inputs, options, result, row=None, parent=None):
    findings = sorted(inputs["findings"], key=lambda f: rules.SEVERITY_ORDER.index(f["severity"]))
    explained = [{**f, "explain": catalog.explain(f["id"])} for f in findings if f.get("scored", True)]
    graph_data = result.get("attack_graph") or simulate.attack_graph(inputs["findings"], result)
    return {
        "title": title, "source": source, "inputs": inputs, "options": options, "result": result, "run": row,
        "parent": parent, "findings": explained, "counts": severity_counts(findings),
        "curve": charts.risk_curve(result["curve"], result["horizon_hours"]),
        "attack_graph": charts.attack_graph_svg(graph_data),
        "choke_points": graph_data.get("choke_points", []),
        "entry_bars": [{**e, "bar": charts.share_bar(e["share"])} for e in result["entry"]],
        "outcome_bars": [{**o, "bar": charts.share_bar(o["share"])} for o in result["outcomes"]],
        "plan_bars": [{**step, "bar": charts.share_bar(step["p_serious"])} for step in (result.get("plan") or {}).get("steps", [])],
        "start_bar": charts.share_bar((result.get("plan") or {}).get("start", {}).get("p_serious", 0)),
        "switch_labels": [scenarios.SWITCH[k][1] for k in inputs.get("switches", []) if k in scenarios.SWITCH],
    }


def source_label(source):
    kind, _, key = source.partition(":")
    if kind == "preset":
        return f"Common setup: {scenarios.PRESET.get(key, (key,))[0]}"
    if kind == "server":
        return "Your server's latest report"
    return "A server you built"


@app.get("/lab")
@login_required
def lab():
    servers_list = db().execute("""SELECT s.id, s.name, r.grade, r.score FROM servers s
                                   JOIN reports r ON r.id = (SELECT MAX(id) FROM reports WHERE server_id = s.id)
                                   WHERE s.owner_id = ? ORDER BY s.name""", (uid(),)).fetchall()
    history = []
    for row in db().execute("SELECT id, created_at, title, source, grade, score, result_json, options_json, parent_id "
                            "FROM simulations WHERE owner_id = ? ORDER BY id DESC LIMIT 25", (uid(),)).fetchall():
        result = json.loads(row["result_json"])
        history.append({"id": row["id"], "created_at": row["created_at"], "title": row["title"],
                        "grade": row["grade"], "risk": result["p_serious"], "control": result["p_control"],
                        "horizon": result["horizon_label"], "campaigns": result["campaigns"],
                        "after_fixes": row["parent_id"] is not None})
    groups = {}
    for key, group, label, _, _ in scenarios.SWITCHES:
        groups.setdefault(group, []).append((key, label))
    return render_template("lab.html", presets=scenarios.PRESETS, servers=servers_list, history=history,
                           switch_groups=list(groups.items()), horizons=HORIZON_CHOICES, passwords=PASSWORD_CHOICES,
                           campaign_choices=CAMPAIGN_CHOICES, chosen=request.args.getlist("switch"),
                           prefs=user_prefs())


@app.post("/lab/run")
@login_required
def lab_run():
    source = request.form.get("source", "")
    options = sim_options(request.form)
    kind, _, key = source.partition(":")
    if kind == "preset" and key in scenarios.PRESET:
        name, _, switches = scenarios.PRESET[key]
        title, inputs = name, scenario_inputs(switches)
    elif kind == "server" and key.isascii() and key.isdecimal():
        server = get_server_or_404(int(key))
        inputs = server_inputs(server)
        if inputs is None:
            return redirect(url_for("lab", error="no-report"))
        title = server["name"]
    elif kind == "custom":
        switches = [k for k in request.form.getlist("switch") if k in scenarios.SWITCH]
        title = (request.form.get("title") or "").strip()[:80] or "My simulated server"
        inputs, source = scenario_inputs(switches), "custom"
    else:
        abort(400)
    sim_id = save_simulation(title, source, inputs, options, run_simulation(inputs, options))
    return redirect(url_for("lab_report", sim_id=sim_id))


@app.get("/lab/<int:sim_id>")
@login_required
def lab_report(sim_id):
    row = simulation_or_404(sim_id)
    parent = None
    if row["parent_id"]:
        parent_row = db().execute("SELECT id, title, result_json, grade, score FROM simulations WHERE id = ? AND owner_id = ?",
                                  (row["parent_id"], uid())).fetchone()
        if parent_row:
            parent = {"id": parent_row["id"], "title": parent_row["title"], "grade": parent_row["grade"],
                      "score": parent_row["score"], "result": json.loads(parent_row["result_json"])}
    ctx = simulation_context(row["title"], row["source"], json.loads(row["inputs_json"]), json.loads(row["options_json"]),
                             json.loads(row["result_json"]), row=row, parent=parent)
    return render_template("simulation.html", stored=True, source_label=source_label(row["source"]), **ctx)


@app.post("/lab/<int:sim_id>/again")
@login_required
def lab_again(sim_id):
    """Run the same simulation again: new random timing, same server and assumptions."""
    row = simulation_or_404(sim_id)
    inputs, options = json.loads(row["inputs_json"]), json.loads(row["options_json"])
    new_id = save_simulation(row["title"], row["source"], inputs, options, run_simulation(inputs, options),
                             parent_id=row["parent_id"])
    return redirect(url_for("lab_report", sim_id=new_id))


@app.post("/lab/<int:sim_id>/fixed")
@login_required
def lab_fixed(sim_id):
    """Simulate the same server after the fix plan: those problems gone, everything else the same."""
    row = simulation_or_404(sim_id)
    inputs, options = json.loads(row["inputs_json"]), json.loads(row["options_json"])
    fixed = {step["id"] for step in (json.loads(row["result_json"]).get("plan") or {}).get("steps", [])}
    if not fixed:
        return redirect(url_for("lab_report", sim_id=sim_id))
    remaining = [f for f in inputs["findings"] if f["id"] not in fixed]
    score, grade = rules.score(remaining)
    after = {**inputs, "findings": remaining, "score": score, "grade": grade,
             "defenses": inputs.get("defenses", []), "fixed": sorted(fixed)}
    new_id = save_simulation(f"{row['title']}, after the fix plan", row["source"], after, options,
                             run_simulation(after, options), parent_id=row["id"])
    return redirect(url_for("lab_report", sim_id=new_id))


@app.get("/lab/<int:sim_id>/report.md")
@login_required
def lab_markdown(sim_id):
    row = simulation_or_404(sim_id)
    ctx = simulation_context(row["title"], row["source"], json.loads(row["inputs_json"]),
                             json.loads(row["options_json"]), json.loads(row["result_json"]), row=row)
    text = render_template("simulation.md", source_label=source_label(row["source"]), **ctx)
    name = re.sub(r"[^a-z0-9]+", "-", row["title"].lower()).strip("-") or "simulation"
    return Response(text, mimetype="text/markdown",
                    headers={"Content-Disposition": f'attachment; filename="servershield-{name}-{sim_id}.md"'})


@app.get("/try/<preset>")
def try_simulation(preset):
    """A public example: one of the common setups, simulated on the spot (nothing is stored)."""
    if preset not in scenarios.PRESET:
        abort(404)
    name, _, switches = scenarios.PRESET[preset]
    seed = request.args.get("seed", type=int) or 2026
    options = {"horizon": "7d", "passwords": "typical", "campaigns": 1000}
    inputs = scenario_inputs(switches)
    result = run_simulation(inputs, options, seed=max(1, min(seed, 10**9)))
    return render_template("simulation.html", stored=False, preset=preset, source_label=f"Common setup: {name}",
                           next_seed=secrets.randbelow(10**6) + 1,
                           **simulation_context(name, f"preset:{preset}", inputs, options, result))


# ---------------------------------------------------------------- Learn: every check explained

@app.get("/learn")
def learn():
    return render_template("learn.html", library=catalog.library(), total=sum(len(i) for _, i in catalog.library()))


@app.get("/learn/<fid>")
def learn_item(fid):
    entry = catalog.E.get(fid)
    if entry is None or fid.endswith("-"):
        abort(404)
    attack = simulate.TECHNIQUES.get(fid)
    model = None
    if attack:
        rows = simulate.assumptions(simulate.plan([{"id": fid, "severity": "critical", "why": "",
                                                    "evidence": {}}]))
        model = rows[0] if rows else None
    related = [e for e in catalog.E.values() if e["category"] == entry["category"] and e["id"] != fid
               and not e["id"].endswith("-")][:6]
    presets = [(key, name) for key, name, _, switches in scenarios.PRESETS
               if any(fid in scenarios.SWITCH[s][3] for s in switches)]
    switch = next((k for k, *_, expected in scenarios.SWITCHES if fid in expected), None)
    return render_template("learn_item.html", entry=entry, model=model, related=related, presets=presets,
                           switch=switch, fix_lines=example_fix(fid, switch))


def example_fix(fid, switch):
    """The fix the rules give for this problem on a typical server (the simulated one that has it)."""
    if not switch:
        return []
    facts, outside_result, _ = scenarios.build([switch])
    found = next((f for f in rules.evaluate(facts, outside_result) if f["id"] == fid), None)
    return found["fix"] if found else []


# ---------------------------------------------------------------- the AI assistant

AI_RATE = defaultdict(list)          # account -> times of recent questions (per worker)
AI_PER_MINUTE = 12


def ai_config():
    """The saved provider settings (never sent to the browser)."""
    return {"provider": get_user_setting("ai_provider", "anthropic"), "model": get_user_setting("ai_model", ""),
            "base_url": get_user_setting("ai_base_url", ""),
            "api_key": vault.unseal(get_user_setting("ai_key"))}


@app.route("/settings", methods=["GET", "POST"])
@admin_required
def settings():
    notice = request.args.get("saved")
    error = None
    if request.method == "POST":
        action = request.form.get("action", "save")
        if action == "remove_key":
            set_user_setting("ai_key", None)
            db().commit()
            return redirect(url_for("settings", saved="removed") + "#ai")
        if action == "preferences":
            stale = request.form.get("stale_minutes", type=int)
            auto_h = request.form.get("auto_scan_hours", type=int)
            disk_warn = request.form.get("disk_warn_percent", type=int)
            webhook = (request.form.get("default_webhook") or "").strip()
            extra_ports = parse_extra_ports(request.form.get("extra_scan_ports"))
            if stale is None or not 15 <= stale <= 1440:
                error = "Quiet-agent threshold must be between 15 and 1440 minutes."
            elif auto_h not in {h for h, _ in AUTO_SCAN_CHOICES}:
                error = "Choose one of the outside check intervals."
            elif disk_warn is None or not 50 <= disk_warn <= 95:
                error = "Disk warning threshold must be between 50% and 95%."
            elif extra_ports is None:
                error = "Extra scan ports must be comma-separated port numbers between 1 and 65535."
            elif webhook and not valid_webhook(webhook):
                error = "Default webhook must be a valid Discord or Slack webhook URL."
            if error is None:
                set_user_setting("pref_stale_minutes", str(stale))
                set_user_setting("pref_auto_scan_hours", str(auto_h))
                set_user_setting("pref_disk_warn_percent", str(disk_warn))
                set_user_setting("pref_extra_scan_ports", ",".join(str(p) for p in extra_ports) or None)
                set_user_setting("pref_default_webhook", webhook or None)
                accounts.log_audit(db(), uid(), "settings_updated", "Monitoring preferences", request.remote_addr)
                db().commit()
                return redirect(url_for("settings", saved="prefs") + "#monitoring")
        elif action == "sim_defaults":
            horizon = request.form.get("sim_horizon", "7d")
            passwords = request.form.get("sim_passwords", "typical")
            campaigns = request.form.get("sim_campaigns", type=int)
            if horizon not in simulate.HORIZONS or passwords not in simulate.PASSWORDS or campaigns not in CAMPAIGN_CHOICES:
                error = "Choose valid Simulation Lab defaults."
            if error is None:
                set_user_setting("pref_sim_horizon", horizon)
                set_user_setting("pref_sim_passwords", passwords)
                set_user_setting("pref_sim_campaigns", str(campaigns))
                db().commit()
                return redirect(url_for("settings", saved="sim") + "#simulation")
        else:
            provider = request.form.get("provider", "anthropic")
            model = (request.form.get("model") or "").strip()[:120]
            base_url = (request.form.get("base_url") or "").strip().rstrip("/")[:300]
            key = (request.form.get("api_key") or "").strip()
            if provider not in assistant.PROVIDERS:
                error = "Choose one of the providers in the list."
            elif provider == "custom" and assistant.check_base_url(base_url):
                error = assistant.check_base_url(base_url)
            elif len(key) > 400 or any(c.isspace() for c in key):
                error = "That doesn't look like an API key. Paste it again, without spaces."
            elif not model and not assistant.PROVIDERS[provider][2]:
                error = f"Add the name of the {assistant.PROVIDERS[provider][0]} model to use."
            if error is None:
                set_user_setting("ai_provider", provider)
                set_user_setting("ai_model", model or None)
                set_user_setting("ai_base_url", base_url if provider == "custom" else None)
                if key:
                    set_user_setting("ai_key", vault.seal(key))
                db().commit()
                if action == "test":
                    try:
                        assistant.ask(ai_config(), "Reply with the single word: ready",
                                      [{"role": "user", "content": "Are you there?"}])
                        return redirect(url_for("settings", saved="tested") + "#ai")
                    except assistant.AssistantError as exc:
                        error = f"Saved, but the test failed: {exc}"
                else:
                    return redirect(url_for("settings", saved="saved") + "#ai")
    config = ai_config()
    return render_template("settings.html", providers=assistant.PROVIDERS, config=config, notice=notice, error=error,
                           key_label=assistant.mask_key(config["api_key"]) if config["api_key"] else None,
                           prefs=user_prefs(), auto_scan_choices=AUTO_SCAN_CHOICES,
                           horizons=HORIZON_CHOICES, passwords=PASSWORD_CHOICES,
                           campaign_choices=CAMPAIGN_CHOICES), 400 if error else 200


@app.get("/assistant", endpoint="assistant")
@login_required
def assistant_page():
    servers_list = db().execute("""SELECT s.id, s.name, r.grade, r.score FROM servers s
                                   JOIN reports r ON r.id = (SELECT MAX(id) FROM reports WHERE server_id = s.id)
                                   WHERE s.owner_id = ? ORDER BY s.name""", (uid(),)).fetchall()
    chosen = request.args.get("server", type=int)
    if chosen not in {row["id"] for row in servers_list}:
        chosen = servers_list[0]["id"] if len(servers_list) == 1 else None
    prefill = ""
    finding_id = request.args.get("finding", "")
    if chosen and finding_id:
        report = latest_report(chosen)
        found = next((f for f in json.loads(report["findings_json"]) if f["id"] == finding_id), None) if report else None
        if found:
            prefill = (f"Explain \"{found['title']}\" on this server: how serious is it for me, and walk me through "
                       "the fix step by step without locking myself out.")
    config = ai_config()
    try:
        assistant.resolve(config)
        setup_problem = None
    except assistant.AssistantError as exc:
        setup_problem = str(exc)
    provider = assistant.PROVIDERS.get(config["provider"], assistant.PROVIDERS["anthropic"])
    return render_template("assistant.html", servers=servers_list, chosen=chosen, prefill=prefill,
                           setup_problem=setup_problem, provider_label=provider[0],
                           model=config["model"] or provider[2])


@app.post("/assistant/ask")
@login_required
def assistant_ask():
    if not request.is_json:                    # a JSON body can't be sent by a plain cross-site form
        return jsonify(error="Send the question as JSON."), 415
    who = uid()
    now = time.time()
    AI_RATE[who] = [t for t in AI_RATE[who] if now - t < 60]
    if len(AI_RATE[who]) >= AI_PER_MINUTE:
        return jsonify(error="That's a lot of questions in a minute. Wait a moment, then ask again."), 429
    AI_RATE[who].append(now)
    body = json_body()
    try:
        messages = assistant.clean_messages(body.get("messages"))
        system = assistant.SYSTEM_PROMPT
        server_id = body.get("server_id")
        if isinstance(server_id, int):
            server = db().execute("SELECT * FROM servers WHERE id = ? AND owner_id = ?", (server_id, uid())).fetchone()
            report = latest_report(server_id) if server else None
            if report:
                context = assistant.report_context(
                    server["name"], rules.display_facts(json.loads(report["facts_json"])),
                    json.loads(report["findings_json"]), report["grade"], report["score"])
                system += "\n\nThe owner's question is about this server's latest ServerShield report:\n\n" + context
        reply = assistant.ask(ai_config(), system, messages)
    except assistant.AssistantError as exc:
        return jsonify(error=str(exc)), 400
    return jsonify(reply=reply)


# ---------------------------------------------------------------- agent API

@app.post("/api/report")
def receive_report():
    if any(k in request.args for k in ("token", "api_key", "key")):
        return jsonify(error="send the agent token in the Authorization header only"), 400
    if rate_limited(API_RATE, f"rep:{request.remote_addr}", 120, 60):
        return jsonify(error="rate limit exceeded"), 429, {"Retry-After": "60"}
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return jsonify(error="missing token"), 401
    server = db().execute("SELECT id, domain, owner_id FROM servers WHERE token_hash = ?",
                          (hash_token(auth[len("Bearer "):].strip()),)).fetchone()
    if server is None:
        return jsonify(error="unknown token"), 401

    facts = request.get_json(silent=True)
    if not isinstance(facts, dict):
        return jsonify(error="the report must be a JSON object"), 400
    facts = rules.clean_facts(facts)       # every field the right type before anything reads or stores it

    source_ip = request.remote_addr        # where the report came from = the server's public IP
    scan_id, outside_result = outside_row(db(), server["id"], source_ip)
    baseline = remember_new_kinds(db(), server["id"], facts)
    findings = rules.evaluate(facts, outside_result, baseline, load_ignored(db(), server["id"]),
                              user_prefs(db(), server["owner_id"]))
    score, grade = rules.score(findings)
    received = now_iso()
    db().execute("""INSERT INTO reports (server_id, received_at, source_ip, score, grade, facts_json, findings_json,
                                         scan_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                 (server["id"], received, source_ip, score, grade, json.dumps(facts), json.dumps(findings), scan_id))
    db().execute("UPDATE servers SET last_seen_at = ?, last_ip = ? WHERE id = ?", (received, source_ip, server["id"]))
    # Keep the database small: the newest 1,000 reports (about 10 days) and 100 outside checks per server.
    db().execute("""DELETE FROM reports WHERE server_id = ? AND id NOT IN
                    (SELECT id FROM reports WHERE server_id = ? ORDER BY id DESC LIMIT 1000)""", (server["id"], server["id"]))
    db().execute("""DELETE FROM scans WHERE server_id = ? AND id NOT IN
                    (SELECT id FROM scans WHERE server_id = ? ORDER BY id DESC LIMIT 100)""", (server["id"], server["id"]))
    db().commit()
    report_url = url_for("server_report", server_id=server["id"], _external=True)
    check_alerts(db(), server["id"], report_url)
    maybe_auto_scan(db(), server["id"], source_ip, server["domain"], facts, report_url, server["owner_id"])
    return jsonify(ok=True, score=score, grade=grade, findings=len(findings))


# ---------------------------------------------------------------- mainline sidetab features

def owned_servers_with_reports(conn, owner_id):
    rows = conn.execute("""
        SELECT s.*, r.id AS report_id, r.received_at, r.score, r.grade, r.facts_json, r.findings_json
        FROM servers s
        LEFT JOIN reports r ON r.id = (SELECT MAX(id) FROM reports WHERE server_id = s.id)
        WHERE s.owner_id = ?
        ORDER BY s.name, s.id DESC""", (owner_id,)).fetchall()
    out = []
    for r in rows:
        facts = json.loads(r["facts_json"]) if r["facts_json"] else {}
        findings = json.loads(r["findings_json"]) if r["findings_json"] else []
        ignored = json.loads(r["ignored_json"]) if r["ignored_json"] else []
        out.append({
            "row": r, "id": r["id"], "name": r["name"], "domain": r["domain"],
            "tags": normalize_tags(r["tags"] if "tags" in r.keys() else ""),
            "share_slug": r["share_slug"], "last_seen_at": r["last_seen_at"], "last_ip": r["last_ip"],
            "snooze_until": r["snooze_until"] if "snooze_until" in r.keys() else None,
            "alert_webhook": r["alert_webhook"],
            "alert_format": (r["alert_format"] if "alert_format" in r.keys() else None) or "auto",
            "alert_routing": (r["alert_routing"] if "alert_routing" in r.keys() else None) or "all",
            "report_id": r["report_id"], "received_at": r["received_at"],
            "score": r["score"], "grade": r["grade"],
            "facts": facts, "findings": findings, "ignored": ignored,
        })
    return out


@app.get("/scans")
@login_required
def scans_hub():
    conn = db()
    prefs = user_prefs()
    stale_after = prefs["stale_minutes"] * 60
    scan_secs = max(prefs["auto_scan_hours"], 1) * 3600
    rows = []
    for s in owned_servers_with_reports(conn, uid()):
        scan = latest_scan(conn, s["id"])
        seen_age = seconds_since(s["last_seen_at"])
        scan_age = seconds_since(scan["started_at"]) if scan else None
        due = bool(s["last_ip"]) and (scan is None or (prefs["auto_scan_hours"] > 0 and (scan_age or 0) > scan_secs))
        rows.append({
            **s,
            "scan": scan,
            "stale": seen_age is not None and seen_age > stale_after,
            "due": due,
            "can_rescan": scan is None or (scan_age or 0) >= RESCAN_WAIT,
        })
    return render_template("scans.html", servers=rows, silent_count=sum(1 for r in rows if r["stale"]),
                           prefs=prefs, notice=request.args.get("saved"))


@app.post("/scans/sweep")
@admin_required
def scans_sweep():
    if rate_limited(API_RATE, f"sweep:{uid()}", 20, 60):
        return plain_text("Too many sweep requests. Wait a minute.\n", 429)
    if not DEMO_DATA:
        check_silent_agents(db())
    started = 0 if DEMO_DATA else scheduled_outside_sweep(db(), owner_id=uid(), force=True)
    accounts.log_audit(db(), uid(), "scan_sweep", f"Started {started} external scans", request.remote_addr)
    db().commit()
    return redirect(url_for("scans_hub", saved=f"swept-{started}"))


@app.get("/diff")
@login_required
def diff_view():
    conn = db()
    servers_list = owned_servers_with_reports(conn, uid())
    graded = [s for s in servers_list if s["report_id"]]
    mode = request.args.get("mode", "snapshots")
    baseline_srv, _ = _golden_baseline(conn, uid())
    baseline_active = request.args.get("baseline") == "1" and baseline_srv and any(s["id"] == baseline_srv["id"] for s in graded)
    if baseline_active:
        mode = "servers"
    if mode not in ("snapshots", "servers"):
        mode = "snapshots"

    diff = None
    history = []
    server_id = request.args.get("server_id", type=int) or (graded[0]["id"] if graded else None)
    left_id = request.args.get("left_id", type=int)
    right_id = request.args.get("right_id", type=int)
    left_srv_id = baseline_srv["id"] if baseline_active else (request.args.get("left_server", type=int) or (graded[0]["id"] if graded else None))
    right_srv_id = request.args.get("right_server", type=int) or (graded[1]["id"] if len(graded) > 1 else (graded[0]["id"] if graded else None))

    if mode == "snapshots" and server_id and any(s["id"] == server_id for s in graded):
        history = conn.execute(
            "SELECT * FROM reports WHERE server_id = ? ORDER BY id DESC LIMIT 25", (server_id,)).fetchall()
        if len(history) >= 2:
            r_row = next((r for r in history if r["id"] == right_id), history[0])
            l_row = next((r for r in history if r["id"] == left_id), history[1])
            diff = mainline.compute_diff(l_row, r_row, f"Report #{l_row['id']} ({l_row['received_at'][:16]})",
                                         f"Report #{r_row['id']} ({r_row['received_at'][:16]})")
            left_id, right_id = l_row["id"], r_row["id"]
    elif mode == "servers" and left_srv_id and right_srv_id:
        valid_ids = {s["id"] for s in graded}
        if left_srv_id in valid_ids and right_srv_id in valid_ids:
            l_rep = latest_report(left_srv_id)
            r_rep = latest_report(right_srv_id)
            l_name = next(s["name"] for s in graded if s["id"] == left_srv_id)
            r_name = next(s["name"] for s in graded if s["id"] == right_srv_id)
            diff = mainline.compute_diff(l_rep, r_rep, f"{l_name} ({l_rep['grade']})", f"{r_name} ({r_rep['grade']})")

    all_tags = sorted({t for s in servers_list for t in s["tags"]})
    open_fids = sorted({f["id"]: f["title"] for s in graded for f in s["findings"]}.items())
    return render_template("diff.html", servers=graded, all_servers=servers_list, mode=mode,
                           server_id=server_id, history=history, left_id=left_id, right_id=right_id,
                           left_server=left_srv_id, right_server=right_srv_id, diff=diff,
                           baseline_server=baseline_srv,
                           all_tags=all_tags, open_fids=open_fids, notice=request.args.get("saved"))


@app.get("/surface")
@login_required
def surface_hub():
    conn = db()
    audits = []
    for s in owned_servers_with_reports(conn, uid()):
        row = conn.execute("SELECT * FROM domain_audits WHERE server_id = ? ORDER BY id DESC LIMIT 1",
                           (s["id"],)).fetchone()
        res = json.loads(row["result_json"]) if row and row["result_json"] else None
        audits.append({**s, "audit_row": row, "audit": res})
    return render_template("surface.html", servers=audits, notice=request.args.get("saved"), error=request.args.get("error"))


@app.post("/surface/scan")
@admin_required
def surface_scan():
    if rate_limited(API_RATE, f"surf:{uid()}", 20, 60):
        return plain_text("Too many surface scan requests. Wait a minute.\n", 429)
    server_id = request.form.get("server_id", type=int)
    server = get_server_or_404(server_id)
    domain = re.sub(r"^https?://", "", (request.form.get("domain") or server["domain"] or "").strip().lower()).rstrip("/")
    if not domain or not DOMAIN_RE.match(domain):
        return redirect(url_for("surface_hub", error="bad_domain"))
    db().execute("UPDATE servers SET domain = ? WHERE id = ?", (domain, server_id))
    audit_fn = mainline.audit_domain_surface
    kwargs = {"demo": DEMO_DATA}
    if "server_ip" in inspect.signature(audit_fn).parameters:
        kwargs["server_ip"] = server["last_ip"]
    result = audit_fn(domain, **kwargs)
    status = "error" if result.get("error") else "done"
    db().execute("INSERT INTO domain_audits (server_id, domain, checked_at, status, result_json) VALUES (?, ?, ?, ?, ?)",
                 (server_id, domain, now_iso(), status, json.dumps(result)))
    db().execute("""DELETE FROM domain_audits WHERE server_id = ? AND id NOT IN
                    (SELECT id FROM domain_audits WHERE server_id = ? ORDER BY id DESC LIMIT 20)""", (server_id, server_id))
    accounts.log_audit(db(), uid(), "domain_audit", f"{server['name']} ({domain})", request.remote_addr)
    db().commit()
    return redirect(url_for("surface_hub", saved="audited"))


@app.get("/playbooks")
@login_required
def playbooks_hub():
    conn = db()
    servers_list = [s for s in owned_servers_with_reports(conn, uid()) if s["report_id"]]
    chosen_id = request.args.get("server_id", type=int) or (servers_list[0]["id"] if servers_list else None)
    selected = next((s for s in servers_list if s["id"] == chosen_id), None)
    script, plan = None, None
    if selected:
        script = mainline.build_playbook(selected["name"], selected["facts"], selected["findings"], selected["ignored"])
        plan = mainline.playbook_plan(selected["facts"], selected["findings"], selected["ignored"])
    return render_template("playbooks.html", servers=servers_list, selected=selected, script=script, plan=plan,
                           fixable_count=len(plan["auto"]) if plan else 0,
                           manual_count=len(plan["manual"]) if plan else 0)


@app.get("/servers/<int:server_id>/remediate.sh")
@login_required
def download_playbook(server_id):
    server = get_server_or_404(server_id)
    report = latest_report(server_id)
    facts = json.loads(report["facts_json"]) if report else {}
    findings = json.loads(report["findings_json"]) if report else []
    ignored = load_ignored(db(), server_id)
    dry_run = request.args.get("dry_run") == "1"
    script = mainline.build_playbook(server["name"], facts, findings, ignored, dry_run=dry_run)
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", server["name"]).strip("-") or "server"
    return Response(script, status=200, mimetype="text/x-shellscript",
                    headers={"Content-Disposition": f'attachment; filename="remediate-{slug}.sh"',
                             "Cache-Control": "no-store"})


@app.get("/cves")
@login_required
def cve_radar():
    conn = db()
    servers_list = [s for s in owned_servers_with_reports(conn, uid()) if s["report_id"]]
    kev_cached = intel.load_cache(conn, f"kev:{uid()}", max_age_hours=72)
    epss_cached = intel.load_cache(conn, f"epss:{uid()}", max_age_hours=72)
    osv_cached = intel.load_cache(conn, f"osv:{uid()}", max_age_hours=72)
    kev_set = set(kev_cached.get("cves", [])) if kev_cached else None
    epss_map = dict(epss_cached.get("scores", {})) if epss_cached else {}
    osv_by_server = (osv_cached or {}).get("by_server", {})

    by_server = []
    unique_cves = {}
    kev_hits = 0
    for s in servers_list:
        hits = list(mainline.match_cves(s["facts"]))
        seen_cves = {h["cve"] for h in hits}
        current = s["facts"].get("packages") or {}
        for live_hit in osv_by_server.get(str(s["id"]), []):
            if current.get(live_hit.get("pkg")) != live_hit.get("installed"):
                continue                       # upgraded since the last sync: that OSV answer no longer applies
            if live_hit.get("cve") and live_hit["cve"] not in seen_cves:
                hits.append(live_hit)
                seen_cves.add(live_hit["cve"])
        hits = intel.enrich_advisories(hits, kev_set=kev_set, epss_map=epss_map)
        by_server.append({**s, "cves": hits, "pkg_count": len(s["facts"].get("packages") or {})})
        for h in hits:
            if h["kev"]:
                kev_hits += 1
            entry = unique_cves.setdefault(h["cve"], {**h, "servers": []})
            entry["servers"].append({"id": s["id"], "name": s["name"], "installed": h["installed"]})
    advisories = sorted(unique_cves.values(), key=lambda x: (not x["kev"], -(x.get("epss") or 0.0), -(x.get("cvss") or 0), x["cve"]))
    return render_template(
        "cves.html", servers=by_server, advisories=advisories, kev_hits=kev_hits,
        catalog_count=len(mainline.CVE_ADVISORIES),
        synced_at=(kev_cached or {}).get("synced_at"),
        kev_total=len(kev_set) if kev_set else 0,
        notice=request.args.get("saved"),
    )


@app.post("/cves/sync")
@admin_required
def cve_sync():
    if rate_limited(API_RATE, f"cvesync:{uid()}", 10, 120):
        return plain_text("Too many feed sync requests. Wait two minutes.\n", 429)
    conn = db()
    servers_list = [s for s in owned_servers_with_reports(conn, uid()) if s["report_id"]]
    kev_list = []
    try:
        if not DEMO_DATA:
            kev_list = intel.fetch_cisa_kev()
    except (OSError, ValueError):
        kev_list = []
    by_server_hits, osv_errors = {}, 0
    all_cve_ids = {h["cve"] for s in servers_list for h in mainline.match_cves(s["facts"])}
    for s in servers_list:                     # one OSV query per server: each release has its own fixed versions
        hits = []
        ecosystem = mainline.osv_ecosystem(s["facts"])
        try:
            if ecosystem and not DEMO_DATA:
                for adv_list in intel.query_osv_batch(mainline.osv_queries(s["facts"]), ecosystem).values():
                    hits.extend(adv_list)
        except (OSError, ValueError):
            osv_errors += 1
        all_cve_ids.update(h["cve"] for h in hits)
        by_server_hits[str(s["id"])] = hits
    epss_scores = {}
    try:
        if all_cve_ids and not DEMO_DATA:
            epss_scores = intel.fetch_epss_scores(sorted(all_cve_ids))
    except (OSError, ValueError):
        epss_scores = {}

    synced_at = now_iso()
    intel.save_cache(conn, f"kev:{uid()}", {"cves": kev_list, "synced_at": synced_at})
    intel.save_cache(conn, f"osv:{uid()}", {"by_server": by_server_hits, "synced_at": synced_at})
    intel.save_cache(conn, f"epss:{uid()}", {"scores": epss_scores, "synced_at": synced_at})
    accounts.log_audit(conn, uid(), "cve_sync", f"KEV={len(kev_list)} EPSS={len(epss_scores)} OSV errors={osv_errors}",
                       request.remote_addr)
    conn.commit()
    return redirect(url_for("cve_radar", saved="synced" if not osv_errors and (kev_list or DEMO_DATA) else "partial"))


@app.get("/compliance")
@login_required
def compliance_hub():
    conn = db()
    servers_list = [s for s in owned_servers_with_reports(conn, uid()) if s["report_id"]]
    matrix = mainline.evaluate_compliance(servers_list)
    return render_template("compliance.html", matrix=matrix, server_count=len(servers_list),
                           mitre_map=mainline.MITRE_MAP)


@app.get("/compliance/export.json")
@login_required
def compliance_json():
    conn = db()
    servers_list = [s for s in owned_servers_with_reports(conn, uid()) if s["report_id"]]
    matrix = mainline.evaluate_compliance(servers_list)
    bundle = {
        "generated_at": now_iso(),
        "owner": current_user()["email"],
        "frameworks": matrix["frameworks"],
        "servers": [{
            "id": s["id"], "name": s["name"], "tags": s["tags"], "grade": s["grade"],
            "score": s["score"], "checked_at": s["received_at"],
            "accepted_risks": s["ignored"], "notes": s["row"]["notes"],
        } for s in servers_list],
    }
    resp = jsonify(bundle)
    resp.headers["Content-Disposition"] = 'attachment; filename="servershield-compliance-evidence.json"'
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.get("/compliance/report.html")
@login_required
def compliance_report():
    conn = db()
    servers_list = [s for s in owned_servers_with_reports(conn, uid()) if s["report_id"]]
    matrix = mainline.evaluate_compliance(servers_list)
    return render_template("compliance_report.html", matrix=matrix, servers=servers_list, generated_at=now_iso())


@app.route("/alerts", methods=["GET", "POST"])
@admin_required
def alerts_hub():
    conn = db()
    notice, error = request.args.get("saved"), None
    if request.method == "POST":
        action = request.form.get("action")
        if action == "channel":
            server_id = request.form.get("server_id", type=int)
            get_server_or_404(server_id)
            webhook = (request.form.get("webhook") or "").strip()
            fmt = request.form.get("alert_format", "auto")
            routing = request.form.get("alert_routing", "all")
            if fmt not in ("auto", "slack", "discord", "teams", "telegram", "webhook"):
                fmt = "auto"
            if routing not in ("all", "critical_only"):
                routing = "all"
            if webhook and not valid_webhook(webhook, allow_custom=(fmt == "webhook")):
                error = ("Enter a valid Slack, Discord, Microsoft Teams, Telegram or HTTPS webhook URL. Telegram needs the "
                         f"chat too: {mainline.TELEGRAM_HELP}")
            else:
                conn.execute("UPDATE servers SET alert_webhook = COALESCE(NULLIF(?, ''), alert_webhook), "
                             "alert_format = ?, alert_routing = ? WHERE id = ?",
                             (webhook, fmt, routing, server_id))
                if request.form.get("clear_webhook") == "1":
                    conn.execute("UPDATE servers SET alert_webhook = NULL WHERE id = ?", (server_id,))
                conn.commit()
                return redirect(url_for("alerts_hub", saved="channel"))
        elif action == "snooze":
            server_id = request.form.get("server_id", type=int)
            get_server_or_404(server_id)
            hours = request.form.get("hours", type=int) or 0
            until = (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat(timespec="seconds") if hours > 0 else None
            conn.execute("UPDATE servers SET snooze_until = ? WHERE id = ?", (until, server_id))
            accounts.log_audit(conn, uid(), "alerts_snooze", f"server={server_id} hours={hours}", request.remote_addr)
            conn.commit()
            return redirect(url_for("alerts_hub", saved="snoozed" if until else "unsnoozed"))
        elif action in ("smtp_save", "smtp_test"):
            cfg = {
                "enabled": request.form.get("smtp_enabled") == "1",
                "smtp_host": (request.form.get("smtp_host") or "").strip()[:120],
                "smtp_port": request.form.get("smtp_port", type=int) or 587,
                "smtp_from": (request.form.get("smtp_from") or "").strip()[:160],
                "smtp_to": (request.form.get("smtp_to") or "").strip()[:160],
                "smtp_user": (request.form.get("smtp_user") or "").strip()[:120],
                "smtp_pass": request.form.get("smtp_pass") or "",
                "smtp_tls": True,
            }
            smtp_problem = None
            if cfg["smtp_host"] and cfg["smtp_port"] not in (25, 465, 587, 2525):
                smtp_problem = "Use a mail port: 587 (most providers), 465 or 25."
            elif cfg["smtp_host"] and not mainline.public_host(cfg["smtp_host"]):
                smtp_problem = "That mail server isn't a public internet address (for example smtp.gmail.com)."
            if smtp_problem:
                error = smtp_problem
            elif not cfg["smtp_pass"]:
                prev = get_user_setting("smtp_config")
                if prev:
                    try:
                        cfg["smtp_pass"] = json.loads(prev).get("smtp_pass", "")
                    except ValueError:
                        pass
            else:
                cfg["smtp_pass"] = vault.seal(cfg["smtp_pass"])
            if smtp_problem:
                pass
            elif action == "smtp_test":
                set_user_setting("smtp_config", json.dumps(cfg))
                conn.commit()
                try:
                    test_cfg = {**cfg, "smtp_pass": vault.unseal(cfg.get("smtp_pass") or "")}
                    mainline.send_smtp_alert(test_cfg, "ServerShield SMTP Test", "Email alerts are configured and working.")
                    return redirect(url_for("alerts_hub", saved="smtp_sent"))
                except Exception as exc:  # noqa: BLE001
                    error = f"SMTP saved, but test email failed: {type(exc).__name__}"
            else:
                set_user_setting("smtp_config", json.dumps(cfg))
                conn.commit()
                return redirect(url_for("alerts_hub", saved="smtp_saved"))

    servers_list = owned_servers_with_reports(conn, uid())
    for s in servers_list:
        s["webhook_masked"] = mask_webhook(s["alert_webhook"])
        s["snoozed"] = mainline.is_snoozed(s["snooze_until"])
    smtp_raw = get_user_setting("smtp_config")
    try:
        smtp_cfg = json.loads(smtp_raw) if smtp_raw else {}
    except ValueError:
        smtp_cfg = {}
    return render_template("alerts.html", servers=servers_list, smtp=smtp_cfg, notice=notice, error=error), (400 if error else 200)


def api_key_user(required_scope=None):
    if any(k in request.args for k in ("api_key", "key", "token")):
        return "query_forbidden"
    raw = (request.headers.get("X-API-Key") or "").strip()
    if not raw:
        return None
    if rate_limited(API_RATE, f"api:{request.remote_addr}:{raw[:7]}", 60, 60):
        return "rate_limited"
    row = db().execute("SELECT id, user_id, scope FROM api_keys WHERE key_hash = ?", (hash_token(raw),)).fetchone()
    if row is None:
        return None
    if required_scope == "read" and row["scope"] not in ("read", "admin"):
        return None
    db().execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (now_iso(), row["id"]))
    db().commit()
    return row["user_id"]


@app.route("/gates", methods=["GET", "POST"])
@admin_required
def gates_hub():
    conn = db()
    notice, error, new_key = request.args.get("saved"), None, None
    if request.method == "POST":
        action = request.form.get("action")
        if action == "create_key":
            name = (request.form.get("name") or "").strip()[:60] or "CI Pipeline"
            scope = request.form.get("scope", "gate")
            if scope not in ("gate", "read"):
                scope = "gate"
            raw_key = "ssk_" + secrets.token_urlsafe(24)
            conn.execute("""INSERT INTO api_keys (user_id, name, key_prefix, key_hash, scope, created_at)
                            VALUES (?, ?, ?, ?, ?, ?)""",
                         (uid(), name, raw_key[:7], hash_token(raw_key), scope, now_iso()))
            accounts.log_audit(conn, uid(), "api_key_created", f"{name} ({scope})", request.remote_addr)
            conn.commit()
            new_key = {"name": name, "scope": scope, "key": raw_key}
        elif action == "revoke_key":
            key_id = request.form.get("key_id", type=int)
            conn.execute("DELETE FROM api_keys WHERE id = ? AND user_id = ?", (key_id, uid()))
            accounts.log_audit(conn, uid(), "api_key_revoked", f"id={key_id}", request.remote_addr)
            conn.commit()
            return redirect(url_for("gates_hub", saved="revoked"))
    keys = conn.execute("SELECT id, name, key_prefix, scope, created_at, last_used_at FROM api_keys WHERE user_id = ? ORDER BY id DESC",
                        (uid(),)).fetchall()
    servers_list = owned_servers_with_reports(conn, uid())
    sample_slug = next((s["share_slug"] for s in servers_list if s["share_slug"]), None)
    snippets = mainline.ci_snippets(request.host_url.rstrip("/"), sample_slug or "YOUR_SHARE_SLUG")
    return render_template("gates.html", keys=keys, servers=servers_list, new_key=new_key,
                           snippets=snippets, notice=notice, error=error)


@app.get("/api/gate/<slug>")
def api_gate_json(slug):
    owner = api_key_user()
    if owner == "query_forbidden":
        return jsonify(error="Send API keys in the X-API-Key header, never in the URL."), 400
    if owner == "rate_limited":
        return jsonify(error="Rate limit exceeded."), 429, {"Retry-After": "60"}
    if owner is None:
        return jsonify(error="Valid X-API-Key header required."), 401
    server = shared_server(slug)
    if server["owner_id"] != owner:
        return jsonify(error="API key does not have access to this server."), 403
    raw_min = request.args.get("min_score", type=int)
    min_score = 80 if raw_min is None else max(0, min(100, raw_min))
    report = latest_report(server["id"])
    if report is None:
        return jsonify(passed=False, reason="No reports received yet.", server=server["name"]), 412
    findings = json.loads(report["findings_json"])
    dangers = severity_counts(findings)["critical"]
    passed = report["score"] >= min_score and dangers == 0
    return jsonify(passed=passed, server=server["name"], grade=report["grade"], score=report["score"],
                   min_score=min_score, dangers=dangers, checked_at=iso_utc(report["received_at"])), (200 if passed else 412)


@app.get("/api/v1/servers")
def api_v1_servers():
    owner = api_key_user(required_scope="read")
    if owner == "query_forbidden":
        return jsonify(error="Send API keys in the X-API-Key header, never in the URL."), 400
    if owner == "rate_limited":
        return jsonify(error="Rate limit exceeded."), 429, {"Retry-After": "60"}
    if owner is None:
        return jsonify(error="Valid read-scoped X-API-Key header required."), 401
    items = [{
        "id": s["id"], "name": s["name"], "tags": s["tags"], "domain": s["domain"],
        "grade": s["grade"], "score": s["score"], "last_seen_at": s["last_seen_at"],
    } for s in owned_servers_with_reports(db(), owner)]
    return jsonify(servers=items)


@app.get("/api/v1/servers/<int:server_id>/report")
def api_v1_server_report(server_id):
    owner = api_key_user(required_scope="read")
    if owner == "query_forbidden":
        return jsonify(error="Send API keys in the X-API-Key header, never in the URL."), 400
    if owner == "rate_limited":
        return jsonify(error="Rate limit exceeded."), 429, {"Retry-After": "60"}
    if owner is None:
        return jsonify(error="Valid read-scoped X-API-Key header required."), 401
    srv = db().execute("SELECT * FROM servers WHERE id = ? AND owner_id = ?", (server_id, owner)).fetchone()
    if srv is None:
        return jsonify(error="Not found"), 404
    rep = latest_report(server_id)
    findings = json.loads(rep["findings_json"]) if rep else []
    return jsonify(server=srv["name"], grade=rep["grade"] if rep else None, score=rep["score"] if rep else None,
                   findings=[{"id": f["id"], "severity": f["severity"], "title": f["title"]} for f in findings])


@app.get("/api/v1/fleet/summary")
def api_v1_fleet_summary():
    """Executive fleet posture summary for SIEM, CI/CD, and dashboards (session or read API key)."""
    owner = uid()
    if owner is None:
        key_owner = api_key_user(required_scope="read")
        if key_owner == "query_forbidden":
            return jsonify(error="Send API keys in the X-API-Key header, never in the URL."), 400
        if key_owner == "rate_limited":
            return jsonify(error="Rate limit exceeded."), 429, {"Retry-After": "60"}
        if key_owner is None:
            return jsonify(error="Authentication or read-scoped X-API-Key header required."), 401
        owner = key_owner
    conn = db()
    rows = owned_servers_with_reports(conn, owner)
    graded = [s for s in rows if s["score"] is not None]
    avg_score = round(sum(s["score"] for s in graded) / len(graded), 1) if graded else None
    grades = dict(Counter(s["grade"] for s in graded if s["grade"]))
    totals = {"critical": 0, "warning": 0, "info": 0}
    kev_hits = 0
    kev_cached = intel.load_cache(conn, f"kev:{owner}", max_age_hours=72)
    kev_set = set(kev_cached.get("cves", [])) if kev_cached else None
    for s in graded:
        for f in s["findings"]:
            if not f.get("ignored") and f.get("severity") in totals:
                totals[f["severity"]] += 1
        hits = intel.enrich_advisories(mainline.match_cves(s["facts"]), kev_set=kev_set)
        kev_hits += sum(1 for h in hits if h["kev"])
    comp = mainline.evaluate_compliance(graded)
    return jsonify(
        total_servers=len(rows),
        graded_servers=len(graded),
        silent_servers=sum(1 for s in rows if s["last_seen_at"] and (seconds_since(s["last_seen_at"]) or 0) > user_prefs(db(), owner)["stale_minutes"] * 60),
        average_score=avg_score,
        grades=grades,
        open_findings=totals,
        kev_hits=kev_hits,
        frameworks=comp["frameworks"],
        servers=[{
            "id": s["id"], "name": s["name"], "grade": s["grade"], "score": s["score"],
            "tags": s["tags"], "domain": s["domain"], "last_seen_at": s["last_seen_at"],
        } for s in rows],
    )


@app.get("/metrics")
def prometheus_metrics_endpoint():
    """Prometheus scrape endpoint, gated by signed-in user or read-scoped X-API-Key header."""
    owner = uid()
    if owner is None:
        key_owner = api_key_user(required_scope="read")
        if key_owner == "query_forbidden":
            return plain_text("Send API keys in X-API-Key header, never query parameters.\n", 400)
        if key_owner == "rate_limited":
            return plain_text("Rate limit exceeded.\n", 429)
        if key_owner is None:
            return plain_text("Authentication or read-scoped X-API-Key header required.\n", 401)
        owner = key_owner
    rows = owned_servers_with_reports(db(), owner)
    kev_cached = intel.load_cache(db(), f"kev:{owner}", max_age_hours=72)
    kev_count = len((kev_cached or {}).get("cves", []))
    text = mainline.prometheus_metrics(rows, kev_count=kev_count)
    return Response(text, status=200, mimetype="text/plain; version=0.0.4; charset=utf-8",
                    headers={"Cache-Control": "no-store"})


@app.get("/search")
def search_hub():
    """Unified Search Hub across platform features, servers, active findings, 103 security checks, and compliance."""
    q = (request.args.get("q") or "").strip()[:120]
    kind = request.args.get("kind", "all")
    if kind not in ("all", "features", "checks", "findings", "servers", "compliance"):
        kind = "all"
    ql = q.lower()

    def matches(*fields):
        if not ql:
            return True
        return any(ql in str(val).lower() for val in fields if val)

    user_servers = owned_servers_with_reports(db(), uid()) if signed_in() else []
    matched_features = [
        {**f, "url": url_for("feature_page", slug=f["slug"]), "workspace_url": url_for(f["endpoint"])}
        for f in mainline.PLATFORM_FEATURES
        if matches(f["title"], f["category"], f["desc"], f["slug"], " ".join(f.get("rules", [])))
    ]
    matched_checks = [
        {**entry, "url": url_for("learn_item", fid=entry["id"])}
        for _, group in catalog.library()
        for entry in group
        if matches(entry["name"], entry["id"], entry["category"], entry["what"])
    ]
    matched_servers = [
        {**s, "url": url_for("server_report", server_id=s["id"])}
        for s in user_servers
        if matches(s["name"], s["domain"], s["last_ip"], " ".join(s["tags"]))
    ]
    matched_findings = []
    for s in user_servers:
        for f in s["findings"]:
            if not f.get("ignored") and matches(f["title"], f["id"], f.get("why"), s["name"]):
                matched_findings.append({
                    "server_id": s["id"], "server_name": s["name"],
                    "id": f["id"], "title": f["title"], "severity": f["severity"],
                    "url": url_for("server_report", server_id=s["id"]) + "#fix-heading",
                })
    matched_compliance = [
        {**ctrl, "url": url_for("compliance_hub")}
        for ctrl in mainline.COMPLIANCE_CONTROLS
        if matches(ctrl["id"], ctrl["framework"], ctrl["title"], " ".join(ctrl["match"]))
    ]

    checks_total = sum(len(group) for _, group in catalog.library())
    counts = {
        "features": len(mainline.PLATFORM_FEATURES),
        "checks": checks_total,
        "techniques": len(simulate.TECHNIQUES),
        "modifiers": len(simulate.MODIFIERS),
        "compliance": len(mainline.COMPLIANCE_CONTROLS),
        "outside": len(rules.OUTSIDE_IDS),
    }
    return render_template(
        "search.html", q=q, kind=kind, counts=counts,
        features=matched_features, checks=matched_checks,
        servers=matched_servers, findings=matched_findings,
        compliance=matched_compliance,
    )


@app.get("/api/palette")
@login_required
def palette_index():
    """Search index for the Ctrl+K / Cmd+K global command palette."""
    owned = owned_servers_with_reports(db(), uid())
    srv_items = [
        {"title": s["name"], "sub": f"Grade {s['grade']} ({s['score']}/100)" if s["grade"] else "Waiting for report",
         "kind": "Server", "url": url_for("server_report", server_id=s["id"])}
        for s in owned
    ]
    finding_items = []
    seen_f = set()
    for s in owned:
        for f in s["findings"]:
            if not f.get("ignored") and (s["id"], f["id"]) not in seen_f:
                seen_f.add((s["id"], f["id"]))
                finding_items.append({
                    "title": f["title"], "sub": f"{s['name']} · {f['severity'].title()}",
                    "kind": "Finding", "url": url_for("server_report", server_id=s["id"]) + "#fix-heading",
                })
    nav_items = [
        {"title": title, "sub": sub, "kind": "Page", "url": url}
        for title, sub, url in (
            ("Search & Features", "All features, checks & fleet search", url_for("search_hub")),
            ("Servers", "Fleet overview & drift", url_for("servers")),
            ("Auto-Scans", "External sweep schedules", url_for("scans_hub")),
            ("Compare & Diff", "Snapshot and baseline diff", url_for("diff_view")),
            ("Surface & DNS", "SPF, DMARC, CT subdomains & headers", url_for("surface_hub")),
            ("Playbooks", "Downloadable remediate.sh scripts", url_for("playbooks_hub")),
            ("CVE Radar", "CISA KEV & package CVEs", url_for("cve_radar")),
            ("Compliance", "CIS, SOC 2 & PCI-DSS readiness", url_for("compliance_hub")),
            ("Simulation Lab", "Monte Carlo attack paths", url_for("lab")),
            ("Alert Channels", "Webhooks, SMTP & snooze", url_for("alerts_hub")),
            ("Deploy Gates", "CI/CD YAML & scoped API keys", url_for("gates_hub")),
            ("Settings", "Theme, hex animation & preferences", url_for("settings")),
        )
    ]
    rule_items = [
        {"title": entry["name"], "sub": entry["category"], "kind": "Check", "url": url_for("learn_item", fid=entry["id"])}
        for _, group in catalog.library() for entry in group
    ]
    feature_items = [
        {"title": feat["title"], "sub": feat["category"], "kind": "Feature", "url": url_for("feature_page", slug=feat["slug"])}
        for feat in mainline.PLATFORM_FEATURES
    ]
    return jsonify(items=nav_items + srv_items + finding_items[:40] + feature_items + rule_items)


@app.get("/features")
def features_hub():
    """Public SEO/GEO directory of all 46 ServerShield feature pages grouped by domain."""
    groups = {}
    for feat in mainline.PLATFORM_FEATURES:
        groups.setdefault(feat["category"], []).append({
            **feat,
            "url": url_for("feature_page", slug=feat["slug"]),
            "workspace_url": url_for(feat["endpoint"]),
        })
    return render_template("features.html", groups=list(groups.items()), total=len(mainline.PLATFORM_FEATURES))


@app.get("/features/<slug>")
def feature_page(slug):
    """Dedicated interactive detail page for a single platform feature (+ live fleet status when signed in)."""
    idx, feat = mainline.feature_by_slug(slug)
    if feat is None:
        abort(404)
    total = len(mainline.PLATFORM_FEATURES)
    prev_feat = mainline.PLATFORM_FEATURES[(idx - 1) % total]
    next_feat = mainline.PLATFORM_FEATURES[(idx + 1) % total]
    rule_ids = set(feat.get("rules") or [])
    related_checks = [
        {**entry, "url": url_for("learn_item", fid=entry["id"])}
        for fid in feat.get("rules", [])
        if (entry := catalog.explain(fid)) is not None
    ]
    owned = owned_servers_with_reports(db(), uid()) if signed_in() else []
    fleet_rows = []
    affected_count = 0
    for s in owned:
        hits = [f for f in s["findings"] if f["id"] in rule_ids and not f.get("ignored")]
        if hits:
            affected_count += 1
        fleet_rows.append({
            "id": s["id"],
            "name": s["name"],
            "grade": s["grade"],
            "score": s["score"],
            "hits": hits,
            "url": url_for("server_report", server_id=s["id"]),
        })
    return render_template(
        "feature.html",
        feat=feat,
        index=idx + 1,
        total=total,
        prev_feat=prev_feat,
        next_feat=next_feat,
        workspace_url=url_for(feat["endpoint"]),
        related_checks=related_checks,
        fleet_rows=fleet_rows,
        affected_count=affected_count,
    )


@app.get("/sitemap.xml")
def sitemap_xml():
    """Standard XML sitemap listing all public ServerShield SEO/GEO URLs."""
    lastmod = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    entries = [
        (url_for("landing", _external=True), "weekly", "1.0"),
        (url_for("features_hub", _external=True), "weekly", "0.9"),
        (url_for("learn", _external=True), "weekly", "0.9"),
    ]
    for feat in mainline.PLATFORM_FEATURES:
        entries.append((url_for("feature_page", slug=feat["slug"], _external=True), "weekly", "0.8"))
    for fid in sorted(k for k in catalog.E if not k.endswith("-")):
        entries.append((url_for("learn_item", fid=fid, _external=True), "monthly", "0.7"))
    for preset in sorted(scenarios.PRESET):
        entries.append((url_for("try_simulation", preset=preset, _external=True), "monthly", "0.8"))
    xml_lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
    ]
    for loc, freq, prio in entries:
        xml_lines.append(
            f"  <url><loc>{xml_escape(loc)}</loc><lastmod>{lastmod}</lastmod>"
            f"<changefreq>{freq}</changefreq><priority>{prio}</priority></url>"
        )
    xml_lines.append("</urlset>\n")
    return Response("\n".join(xml_lines), mimetype="application/xml; charset=utf-8")


@app.get("/robots.txt")
def robots_txt():
    """Search and AI crawler policy pointing crawlers to public docs and sitemap.xml."""
    disallow_private = [
        "Disallow: /servers", "Disallow: /account", "Disallow: /settings",
        "Disallow: /users", "Disallow: /alerts", "Disallow: /gates",
        "Disallow: /scans", "Disallow: /diff", "Disallow: /surface",
        "Disallow: /playbooks", "Disallow: /cves", "Disallow: /compliance",
        "Disallow: /lab", "Disallow: /assistant", "Disallow: /api/",
        "Disallow: /metrics", "Disallow: /r/", "Disallow: /login", "Disallow: /signup",
    ]
    lines = ["User-agent: *", "Allow: /", "Allow: /features", "Allow: /learn", "Allow: /try/",
             "Allow: /llms.txt", "Allow: /schema.json", "Allow: /sitemap.xml"]
    lines.extend(disallow_private)
    for ai_bot in ("Googlebot", "Bingbot", "OAI-SearchBot", "ChatGPT-User",
                   "PerplexityBot", "ClaudeBot", "Google-Extended", "Applebot-Extended"):
        lines.extend(["", f"User-agent: {ai_bot}", "Allow: /", "Allow: /features",
                      "Allow: /learn", "Allow: /try/", "Allow: /llms.txt", "Allow: /schema.json"])
        lines.extend(disallow_private)
    lines.extend(["", f"Sitemap: {url_for('sitemap_xml', _external=True)}", ""])
    return Response("\n".join(lines), mimetype="text/plain; charset=utf-8")


@app.get("/llms.txt")
def llms_txt():
    """GEO (Generative Engine Optimization) llms.txt specification for AI answer engines."""
    checks_total = sum(len(group) for _, group in catalog.library())
    lines = [
        "# ServerShield",
        "",
        f"> Self-hosted, read-only Linux server security auditor with outside-in exposure scanning, Monte Carlo attack simulation ({len(simulate.TECHNIQUES)} techniques), {checks_total} inside+outside security checks, {len(mainline.PLATFORM_FEATURES)} platform features, and copyable bash remediation.",
        "",
        "## Key Facts",
        f"- Checks: {checks_total} deterministic Linux, SSH, firewall, Docker, PostgreSQL/MySQL, TLS, header, DNS, and secret-leak checks",
        "- Safety Model: Single-file zero-dependency read-only Python agent; never auto-modifies your host configs",
        f"- Simulation Engine: Common Random Numbers Monte Carlo simulator across {len(simulate.TECHNIQUES)} ATT&CK techniques and {len(simulate.MODIFIERS)} network modifiers",
        "- Compliance Frameworks: CIS Linux Benchmark Level 1, SOC 2 CC6/CC7, PCI-DSS v4.0",
        "- Machine Exports: SARIF 2.1.0, OpenMetrics/Prometheus (/metrics), JSON API v1, Markdown Executive Briefs, and --dry-run/--rollback bash playbooks",
        "",
        "## Core Public Pages",
        f"- [Home & Live Attack Sample]({url_for('landing', _external=True)}): Overview and interactive security score dial",
        f"- [All {len(mainline.PLATFORM_FEATURES)} Features Directory]({url_for('features_hub', _external=True)}): Complete catalog of platform capabilities",
        f"- [Security Check Encyclopedia ({checks_total} checks)]({url_for('learn', _external=True)}): Plain-English explanations and fix commands",
        f"- [XML Sitemap]({url_for('sitemap_xml', _external=True)}): Complete crawlable URL index",
        f"- [Schema.org JSON-LD]({url_for('schema_json', _external=True)}): Structured SoftwareApplication, WebSite, and FAQ data",
        "",
        "## All Platform Features",
    ]
    for feat in mainline.PLATFORM_FEATURES:
        lines.append(f"- [{feat['title']}]({url_for('feature_page', slug=feat['slug'], _external=True)}): {feat['desc']}")
    lines.extend(["", "## Interactive Attack Simulations"])
    for preset, (pname, pdesc, _) in sorted(scenarios.PRESET.items()):
        lines.append(f"- [{pname}]({url_for('try_simulation', preset=preset, _external=True)}): {pdesc}")
    lines.append("")
    return Response("\n".join(lines), mimetype="text/plain; charset=utf-8")


@app.get("/schema.json")
def schema_json():
    """Structured Schema.org JSON-LD graph for search engines and AI/GEO answer engines."""
    base_url = url_for("landing", _external=True)
    checks_total = sum(len(group) for _, group in catalog.library())
    graph = [
        {
            "@type": "WebSite",
            "@id": f"{base_url}#website",
            "name": "ServerShield",
            "url": base_url,
            "potentialAction": {
                "@type": "SearchAction",
                "target": f"{url_for('search_hub', _external=True)}?q={{search_term_string}}",
                "query-input": "required name=search_term_string",
            },
        },
        {
            "@type": "SoftwareApplication",
            "@id": f"{base_url}#app",
            "name": "ServerShield",
            "applicationCategory": "SecurityApplication",
            "operatingSystem": "Linux",
            "url": base_url,
            "image": url_for("static", filename="share.jpg", _external=True),
            "description": (
                f"Read-only Linux security inspection dashboard combining {checks_total} inside and external checks, "
                f"Monte Carlo attack simulation ({len(simulate.TECHNIQUES)} techniques), and auditable bash remediation playbooks."
            ),
            "featureList": [feat["title"] for feat in mainline.PLATFORM_FEATURES],
            "offers": {"@type": "Offer", "price": "0", "priceCurrency": "USD"},
        },
        {
            "@type": "FAQPage",
            "@id": f"{base_url}#faq",
            "mainEntity": [
                {
                    "@type": "Question",
                    "name": "What does ServerShield check on a Linux server?",
                    "acceptedAnswer": {
                        "@type": "Answer",
                        "text": f"ServerShield evaluates {checks_total} checks from both inside the OS (SSH, firewall, kernel sysctls, Docker, databases, systemd, SUID/permissions, backups, runtime processes) and from the public internet (open ports, TLS ciphers/expiry, security headers, CORS, SPF/DMARC/CAA, and 31 secret-leak probes).",
                    },
                },
                {
                    "@type": "Question",
                    "name": "Does ServerShield automatically alter my server?",
                    "acceptedAnswer": {
                        "@type": "Answer",
                        "text": "No. The push agent is single-file, zero-dependency, and strictly read-only. Remediation commands are presented as copyable steps or downloadable remediate.sh playbooks with --dry-run, backups, and --rollback.",
                    },
                },
                {
                    "@type": "Question",
                    "name": "How does the Monte Carlo attack simulation work?",
                    "acceptedAnswer": {
                        "@type": "Answer",
                        "text": f"ServerShield models {len(simulate.TECHNIQUES)} MITRE ATT&CK techniques across 200 to 5,000 simulated campaigns using Common Random Numbers to measure serious breach probability, full control odds, median time to compromise, and ranked choke-point fixes.",
                    },
                },
                {
                    "@type": "Question",
                    "name": "Which compliance frameworks and exports are supported?",
                    "acceptedAnswer": {
                        "@type": "Answer",
                        "text": "ServerShield maps findings across CIS Linux Benchmark Level 1, SOC 2, and PCI-DSS v4.0, and exports SARIF 2.1.0, OpenMetrics Prometheus (/metrics), JSON reports, HTML audit evidence packs, and Markdown executive briefs.",
                    },
                },
            ],
        },
    ]
    return Response(json.dumps({"@context": "https://schema.org", "@graph": graph}, indent=2),
                    mimetype="application/ld+json; charset=utf-8")


@app.errorhandler(500)
def handle_500(_exc):
    if request.path.startswith("/api/"):
        return jsonify(error="Internal server error."), 500
    return plain_text("Internal server error.\n", 500)


init_db()
if PUBLIC_DEMO:
    with sqlite3.connect(DB_PATH, timeout=30) as _conn:
        ensure_public_demo(_conn)


def announce_setup():
    """On a fresh install, warn about open signup or permissive env flags."""
    if ALLOW_PRIVATE_SCAN and not DEMO_DATA:
        app.logger.warning("ALLOW_PRIVATE_SCAN=1 is enabled: private network scans are permitted.")
    if BEHIND_PROXY and not SECURE_COOKIES:
        app.logger.warning("TRUST_PROXY=1 is set without secure cookies.")
    with sqlite3.connect(DB_PATH) as conn:
        real = conn.execute("SELECT COUNT(*) FROM users WHERE role IS NULL OR role != 'demo'").fetchone()[0]
        if real == 0 and not DEMO_DATA:
            app.logger.warning("No accounts yet. Open /signup to create the admin account%s.",
                               " (it asks for SETUP_CODE from your environment settings)" if SETUP_CODE else
                               ". Anyone who opens /signup first becomes the admin: do it now, or set SETUP_CODE")


announce_setup()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)), debug=False)
