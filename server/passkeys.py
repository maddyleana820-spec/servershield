"""
Pure-Python WebAuthn Passkeys support (NIST P-256 ES256 verification + CBOR decoder).
Zero external dependencies required beyond Python's standard library.
"""

import base64
import hashlib
import json
import secrets
import struct


def b64u_encode(data):
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64u_decode(text):
    s = str(text or "").strip()
    s += "=" * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


# ---------------------------------------------------------------- minimal CBOR decoder (RFC 8949)

def _cbor_read(buf, pos):
    if pos >= len(buf):
        raise ValueError("Truncated CBOR")
    initial = buf[pos]
    pos += 1
    major = initial >> 5
    info = initial & 0x1F

    def _uint(ai, p):
        if ai < 24:
            return ai, p
        if ai == 24:
            return buf[p], p + 1
        if ai == 25:
            return struct.unpack(">H", buf[p:p + 2])[0], p + 2
        if ai == 26:
            return struct.unpack(">I", buf[p:p + 4])[0], p + 4
        if ai == 27:
            return struct.unpack(">Q", buf[p:p + 8])[0], p + 8
        raise ValueError("Unsupported CBOR length")

    if major == 0:
        return _uint(info, pos)
    if major == 1:
        val, pos = _uint(info, pos)
        return -1 - val, pos
    if major == 2:
        n, pos = _uint(info, pos)
        return bytes(buf[pos:pos + n]), pos + n
    if major == 3:
        n, pos = _uint(info, pos)
        return buf[pos:pos + n].decode("utf-8"), pos + n
    if major == 4:
        n, pos = _uint(info, pos)
        arr = []
        for _ in range(n):
            item, pos = _cbor_read(buf, pos)
            arr.append(item)
        return arr, pos
    if major == 5:
        n, pos = _uint(info, pos)
        mp = {}
        for _ in range(n):
            k, pos = _cbor_read(buf, pos)
            v, pos = _cbor_read(buf, pos)
            mp[k] = v
        return mp, pos
    if major == 7:
        if info == 20:
            return False, pos
        if info == 21:
            return True, pos
        if info in (22, 23):
            return None, pos
    raise ValueError(f"Unsupported CBOR major type {major}")


def decode_cbor(data):
    val, _ = _cbor_read(bytes(data), 0)
    return val


# ---------------------------------------------------------------- pure-Python NIST P-256 ECDSA verify

_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
_A = (_P - 3)
_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def _p_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _P == 0:
            return None
        lam = ((3 * x1 * x1 + _A) * pow(2 * y1, _P - 2, _P)) % _P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _P - 2, _P)) % _P
    x3 = (lam * lam - x1 - x2) % _P
    y3 = (lam * (x1 - x3) - y1) % _P
    return (x3, y3)


def _p_mul(k, pt):
    res, cur = None, pt
    while k:
        if k & 1:
            res = _p_add(res, cur)
        cur = _p_add(cur, cur)
        k >>= 1
    return res


def _parse_der_sig(sig):
    if len(sig) < 8 or sig[0] != 0x30:
        raise ValueError("Invalid DER signature")
    idx = 2 if sig[1] < 0x80 else 3
    if sig[idx] != 0x02:
        raise ValueError("Invalid DER R")
    r_len = sig[idx + 1]
    r = int.from_bytes(sig[idx + 2:idx + 2 + r_len], "big")
    idx += 2 + r_len
    if sig[idx] != 0x02:
        raise ValueError("Invalid DER S")
    s_len = sig[idx + 1]
    s = int.from_bytes(sig[idx + 2:idx + 2 + s_len], "big")
    return r, s


def verify_es256(pub_x, pub_y, message, der_sig):
    """Verify an ES256 (ECDSA P-256 + SHA-256) WebAuthn signature."""
    if not (0 < pub_x < _P and 0 < pub_y < _P):
        return False
    if (pub_y * pub_y - (pub_x * pub_x * pub_x + _A * pub_x + _B)) % _P != 0:
        return False
    try:
        r, s = _parse_der_sig(der_sig)
    except Exception:  # noqa: BLE001
        return False
    if not (1 <= r < _N and 1 <= s < _N):
        return False
    z = int.from_bytes(hashlib.sha256(message).digest(), "big")
    w = pow(s, _N - 2, _N)
    u1 = (z * w) % _N
    u2 = (r * w) % _N
    pt = _p_add(_p_mul(u1, (_GX, _GY)), _p_mul(u2, (pub_x, pub_y)))
    return pt is not None and (pt[0] % _N) == r


# ---------------------------------------------------------------- WebAuthn ceremonies

def _parse_auth_data(raw):
    if len(raw) < 37:
        raise ValueError("authenticatorData too short")
    rp_hash = raw[:32]
    flags = raw[32]
    sign_count = struct.unpack(">I", raw[33:37])[0]
    rest = raw[37:]
    cred_id = None
    cose_key = None
    if flags & 0x40:  # AT flag present (registration)
        if len(rest) < 18:
            raise ValueError("Missing attested credential data")
        id_len = struct.unpack(">H", rest[16:18])[0]
        cred_id = rest[18:18 + id_len]
        cose_key = decode_cbor(rest[18 + id_len:])
    return {"rp_hash": rp_hash, "flags": flags, "sign_count": sign_count, "cred_id": cred_id, "cose_key": cose_key}


def _check_client_data(client_data_b64, expected_type, expected_challenge, expected_origin):
    raw = b64u_decode(client_data_b64)
    obj = json.loads(raw.decode("utf-8"))
    if obj.get("type") != expected_type:
        raise ValueError("Unexpected WebAuthn ceremony type.")
    if not isinstance(obj, dict) or not isinstance(obj.get("challenge"), str) \
            or not secrets.compare_digest(obj["challenge"].encode(), str(expected_challenge).encode()):
        raise ValueError("WebAuthn challenge mismatch.")
    if obj.get("origin") != expected_origin:
        raise ValueError("WebAuthn origin mismatch.")
    return raw


def registration_options(user_id, email, name, rp_id, rp_name="ServerShield", exclude_ids=()):
    challenge = b64u_encode(secrets.token_bytes(32))
    return {
        "challenge": challenge,
        "rp": {"id": rp_id, "name": rp_name},
        "user": {"id": b64u_encode(str(user_id).encode("utf-8")), "name": email, "displayName": name or email},
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
        "timeout": 60000,
        "attestation": "none",
        "excludeCredentials": [{"type": "public-key", "id": cid} for cid in exclude_ids],
        "authenticatorSelection": {"residentKey": "preferred", "userVerification": "preferred"},
    }


def _verify_registration(credential, expected_challenge, rp_id, expected_origin):
    resp = (credential or {}).get("response") or {}
    _check_client_data(resp.get("clientDataJSON"), "webauthn.create", expected_challenge, expected_origin)
    att = decode_cbor(b64u_decode(resp.get("attestationObject")))
    auth_raw = att.get("authData")
    if not isinstance(auth_raw, (bytes, bytearray)):
        raise ValueError("Missing authData")
    parsed = _parse_auth_data(bytes(auth_raw))
    if parsed["rp_hash"] != hashlib.sha256(rp_id.encode("utf-8")).digest():
        raise ValueError("RP ID hash mismatch.")
    if not (parsed["flags"] & 0x01):
        raise ValueError("User presence flag missing.")
    cose = parsed["cose_key"] or {}
    if cose.get(1) != 2 or cose.get(3) != -7 or cose.get(-1) != 1:
        raise ValueError("Passkey must use ES256 (P-256) algorithm.")
    if not parsed["cred_id"] or not isinstance(cose.get(-2), (bytes, bytearray)) or not isinstance(cose.get(-3), (bytes, bytearray)):
        raise ValueError("The passkey didn't include its public key.")
    return {
        "credential_id": b64u_encode(parsed["cred_id"]),
        "public_key_json": json.dumps({"x": b64u_encode(cose[-2]), "y": b64u_encode(cose[-3])}),
        "sign_count": parsed["sign_count"],
    }


def authentication_options(rp_id, credential_ids):
    challenge = b64u_encode(secrets.token_bytes(32))
    return {
        "challenge": challenge,
        "rpId": rp_id,
        "timeout": 60000,
        "userVerification": "preferred",
        "allowCredentials": [{"type": "public-key", "id": cid} for cid in credential_ids],
    }


def _verify_authentication(credential, stored_pub_json, current_sign_count, expected_challenge, rp_id, expected_origin):
    resp = (credential or {}).get("response") or {}
    client_raw = _check_client_data(resp.get("clientDataJSON"), "webauthn.get", expected_challenge, expected_origin)
    auth_raw = b64u_decode(resp.get("authenticatorData"))
    sig = b64u_decode(resp.get("signature"))
    parsed = _parse_auth_data(auth_raw)
    if parsed["rp_hash"] != hashlib.sha256(rp_id.encode("utf-8")).digest():
        raise ValueError("RP ID hash mismatch.")
    if not (parsed["flags"] & 0x01):
        raise ValueError("User presence flag missing.")
    pub = json.loads(stored_pub_json)
    x = int.from_bytes(b64u_decode(pub["x"]), "big")
    y = int.from_bytes(b64u_decode(pub["y"]), "big")
    signed_bytes = auth_raw + hashlib.sha256(client_raw).digest()
    if not verify_es256(x, y, signed_bytes, sig):
        raise ValueError("Invalid passkey signature.")
    new_count = parsed["sign_count"]
    if current_sign_count and new_count and new_count <= current_sign_count:
        raise ValueError("Passkey sign count anomaly detected.")
    return new_count


def _clean_errors(fn, *args):
    """Malformed input from a browser (wrong types, bad base64/JSON/CBOR, missing fields) is a failed passkey check
    (ValueError, a 400 answer), never a crash."""
    import binascii
    try:
        return fn(*args)
    except ValueError:
        raise
    except (TypeError, KeyError, IndexError, AttributeError, UnicodeDecodeError, binascii.Error, struct.error,
            RecursionError) as exc:
        raise ValueError("That passkey response isn't valid.") from exc


def verify_registration(credential, expected_challenge, rp_id, expected_origin):
    result = _clean_errors(_verify_registration, credential, expected_challenge, rp_id, expected_origin)
    if not result.get("credential_id"):
        raise ValueError("That passkey response has no credential.")
    return result


def verify_authentication(credential, stored_pub_json, current_sign_count, expected_challenge, rp_id, expected_origin):
    return _clean_errors(_verify_authentication, credential, stored_pub_json, current_sign_count,
                         expected_challenge, rp_id, expected_origin)
