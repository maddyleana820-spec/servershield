"""User accounts: password hashing, validation, server-side sessions and account operations.

Passwords are hashed with scrypt (Werkzeug's default): slow and memory-hard, so a stolen database
can't be cracked quickly. Sessions are random tokens stored as SHA-256 hashes in SQLite, so changing a
password or clicking "Sign out everywhere" revokes other browsers at once.
"""

import base64
import hashlib
import hmac
import re
import secrets
import struct
import time
from datetime import datetime, timezone

from werkzeug.security import check_password_hash, generate_password_hash

MIN_PASSWORD = 10
MAX_PASSWORD = 200
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s.]{2,}$")

# Checked against when an email isn't known, so a wrong email takes as long as a wrong password
# (otherwise the response time would tell an attacker which emails have accounts).
_DUMMY_HASH = generate_password_hash(secrets.token_hex(16), method="scrypt:32768:8:1", salt_length=16)

COMMON = {"password12", "password123", "1234567890", "qwertyuiop", "letmein123", "iloveyou12", "administrator",
          "password1234", "qwerty12345", "123456789a", "changeme123", "welcome123", "servershield"}

USERS_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    email          TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name           TEXT NOT NULL,
    password_hash  TEXT NOT NULL,
    is_admin       INTEGER NOT NULL DEFAULT 1,
    role           TEXT NOT NULL DEFAULT 'admin',
    session_epoch  INTEGER NOT NULL DEFAULT 0,
    totp_secret    TEXT,
    created_at     TEXT NOT NULL,
    last_login_at  TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions (user_id);
CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    event      TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT '',
    ip         TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log (user_id, id);
CREATE TABLE IF NOT EXISTS passkeys (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id),
    credential_id   TEXT NOT NULL UNIQUE,
    public_key_json TEXT NOT NULL,
    sign_count      INTEGER NOT NULL DEFAULT 0,
    label           TEXT NOT NULL DEFAULT 'Passkey',
    created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys (user_id);
"""


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def clean_email(text):
    return (text or "").strip().lower()[:254]


def clean_name(text):
    return " ".join((text or "").split())[:60]


def email_problem(email):
    if not EMAIL_RE.match(email):
        return "Enter an email address like name@example.com."
    return None


def password_problem(password, email=""):
    if len(password) < MIN_PASSWORD:
        return f"Use at least {MIN_PASSWORD} characters for the password."
    if len(password) > MAX_PASSWORD:
        return f"Use at most {MAX_PASSWORD} characters for the password."
    lowered = password.lower()
    if lowered in COMMON or len(set(password)) < 4 or (email and lowered == email.split("@")[0]) or lowered == email:
        return "That password is too easy to guess. Try a few unrelated words together."
    return None


def hash_password(password):
    return generate_password_hash(password, method="scrypt:32768:8:1", salt_length=16)


def verify(user, password):
    """True if the password matches. Runs the same slow check whether or not the account exists."""
    if user is None or is_demo(user):           # the public demo account never signs in with a password
        check_password_hash(_DUMMY_HASH, password)
        return False
    return check_password_hash(user["password_hash"], password)


# Roles. "admin": the site's administrators (the first account, and anyone an admin promotes); they can manage
# other people's accounts. "user": everyone else who signs up; full use of their own servers, nothing more.
# "auditor": an account an admin made read-only. "demo": the built-in public demo account (PUBLIC_DEMO=1).
DEMO_EMAIL = "judge-demo@servershield.invalid"


def role_of(user):
    keys = user.keys() if hasattr(user, "keys") else ()
    return (user["role"] if "role" in keys else None) or "admin"


def is_demo(user):
    return user is not None and role_of(user) == "demo"


def count(conn):
    """Real accounts: the built-in demo account doesn't count (a fresh install still asks for its first admin)."""
    return conn.execute("SELECT COUNT(*) FROM users WHERE role IS NULL OR role != 'demo'").fetchone()[0]


def by_email(conn, email):
    return conn.execute("SELECT * FROM users WHERE email = ?", (clean_email(email),)).fetchone()


def by_id(conn, user_id):
    return conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def create(conn, email, name, password):
    """Add an account. The very first account is the site's admin and also takes over anything that was made
    before accounts existed (servers, simulations and AI settings from an older version). Later accounts get full
    use of their own servers (role "user") but can't manage anyone else's account.
    Returns the new user's row. Raises ValueError("exists") if the email is taken."""
    conn.commit()                                 # close any transaction Python opened on its own
    conn.execute("BEGIN IMMEDIATE")               # two people signing up at once can't both be first
    try:
        if by_email(conn, email) is not None:
            raise ValueError("exists")
        first = count(conn) == 0
        cur = conn.execute("""INSERT INTO users (email, name, password_hash, is_admin, created_at, role)
                              VALUES (?, ?, ?, ?, ?, ?)""",
                           (clean_email(email), clean_name(name) or clean_email(email).split("@")[0],
                            hash_password(password), 1, now_iso(), "admin" if first else "user"))
        user_id = cur.lastrowid
        if first:
            conn.execute("UPDATE servers SET owner_id = ? WHERE owner_id IS NULL", (user_id,))
            conn.execute("UPDATE simulations SET owner_id = ? WHERE owner_id IS NULL", (user_id,))
            for (key,) in conn.execute("SELECT key FROM settings WHERE key LIKE 'ai\\_%' ESCAPE '\\'").fetchall():
                conn.execute("UPDATE settings SET key = ? WHERE key = ?", (f"user:{user_id}:{key}", key))
        conn.execute("COMMIT")
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    return by_id(conn, user_id)


def set_password(conn, user_id, password):
    """New password, and every other browser signed in to this account is signed out."""
    conn.execute("UPDATE users SET password_hash = ?, session_epoch = session_epoch + 1 WHERE id = ?",
                 (hash_password(password), user_id))
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.commit()


def sign_out_everywhere(conn, user_id):
    conn.execute("UPDATE users SET session_epoch = session_epoch + 1 WHERE id = ?", (user_id,))
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.commit()


def admins(conn):
    return conn.execute("SELECT COUNT(*) FROM users WHERE is_admin = 1 AND (role IS NULL OR role = 'admin')").fetchone()[0]


def delete(conn, user_id):
    """Remove an account and everything it owns: servers (with their reports and outside checks),
    simulations and settings."""
    server_ids = [r[0] for r in conn.execute("SELECT id FROM servers WHERE owner_id = ?", (user_id,)).fetchall()]
    for server_id in server_ids:
        conn.execute("DELETE FROM reports WHERE server_id = ?", (server_id,))
        conn.execute("DELETE FROM scans WHERE server_id = ?", (server_id,))
        conn.execute("DELETE FROM domain_audits WHERE server_id = ?", (server_id,))
    conn.execute("DELETE FROM servers WHERE owner_id = ?", (user_id,))
    conn.execute("DELETE FROM simulations WHERE owner_id = ?", (user_id,))
    conn.execute("DELETE FROM settings WHERE key LIKE ?", (f"user:{user_id}:%",))
    conn.execute("DELETE FROM api_keys WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM passkeys WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM login_challenges WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM audit_log WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    if admins(conn) == 0:                        # never leave the site without an admin: the oldest account takes over
        conn.execute("""UPDATE users SET role = 'admin', is_admin = 1 WHERE id = (SELECT MIN(id) FROM users
                        WHERE role IS NULL OR role NOT IN ('demo', 'auditor'))""")
    conn.commit()
    return server_ids


def generate_totp_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def totp_uri(email, secret, issuer="ServerShield"):
    from urllib.parse import quote
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&digits=6&period=30"


def _totp_code(secret, counter):
    padded = secret.strip().upper().replace(" ", "")
    padded += "=" * (-len(padded) % 8)
    key = base64.b32decode(padded, casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    num = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{num % 1_000_000:06d}"


def verify_totp(secret, code, window=1, now=None):
    cleaned = re.sub(r"\s+", "", str(code or ""))
    if not secret or not re.fullmatch(r"\d{6}", cleaned):
        return False
    step = int((time.time() if now is None else now) // 30)
    try:
        return any(hmac.compare_digest(cleaned, _totp_code(secret, step + delta)) for delta in range(-window, window + 1))
    except Exception:
        return False


def log_audit(conn, user_id, event, detail="", ip=None):
    if user_id is None:
        return
    conn.execute("INSERT INTO audit_log (user_id, created_at, event, detail, ip) VALUES (?, ?, ?, ?, ?)",
                 (user_id, now_iso(), str(event)[:60], str(detail)[:240], str(ip)[:64] if ip else None))
    conn.execute("""DELETE FROM audit_log WHERE user_id = ? AND id NOT IN
                    (SELECT id FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT 500)""", (user_id, user_id))


def temporary_password():
    """For accounts an admin creates: easy to read out, hard to guess (about 80 bits)."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    return "-".join("".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(4))
