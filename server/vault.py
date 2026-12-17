"""
Optional at-rest encryption wrapper for stored dashboard secrets (AI key, SMTP password).
Uses SERVERSHIELD_VAULT_KEY when configured via Python's stdlib HMAC-SHA256 CTR + tag,
and passes values through unchanged on zero-config installs without SERVERSHIELD_VAULT_KEY.
"""

import base64
import hashlib
import hmac
import os
import secrets

PREFIX = "v1:"


def _key_bytes():
    raw = (os.environ.get("SERVERSHIELD_VAULT_KEY") or "").encode("utf-8")
    return hashlib.sha256(b"servershield-vault:" + raw).digest() if raw else None


def _keystream(key, nonce, length):
    blocks = []
    counter = 0
    while sum(len(b) for b in blocks) < length:
        blocks.append(hmac.new(key, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest())
        counter += 1
    return b"".join(blocks)[:length]


def seal(plaintext):
    if not plaintext:
        return plaintext
    key = _key_bytes()
    if key is None or str(plaintext).startswith(PREFIX):
        return plaintext
    raw = str(plaintext).encode("utf-8")
    nonce = secrets.token_bytes(16)
    enc = bytes(a ^ b for a, b in zip(raw, _keystream(key, nonce, len(raw))))
    mac = hmac.new(key, nonce + enc, hashlib.sha256).digest()[:16]
    return PREFIX + base64.urlsafe_b64encode(nonce + mac + enc).decode("ascii")


def unseal(stored):
    if not stored or not str(stored).startswith(PREFIX):
        return stored
    key = _key_bytes()
    if key is None:
        return None
    blob = base64.urlsafe_b64decode(str(stored)[len(PREFIX):].encode("ascii"))
    if len(blob) < 32:
        return None
    nonce, mac, enc = blob[:16], blob[16:32], blob[32:]
    expected = hmac.new(key, nonce + enc, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(mac, expected):
        return None
    dec = bytes(a ^ b for a, b in zip(enc, _keystream(key, nonce, len(enc))))
    return dec.decode("utf-8", errors="replace")
