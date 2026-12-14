"""
Cryptographic primitives implemented from the specifications, using only
hashlib/hmac from the standard library.

  * PBKDF2-HMAC-SHA256 password hashing with per-user salt and a versioned,
    self-describing encoding (so the work factor can be raised over time)
  * HOTP  (RFC 4226) and TOTP (RFC 6238) with a clock-skew window
  * JWT   (RFC 7519) HS256 sign / verify with full claim validation
  * Base32 / base64url codecs
  * Constant-time comparison everywhere a secret is involved

Note: PBKDF2 is used because it is in the standard library. Argon2id is the
current recommendation for new systems; the encoding below is versioned
precisely so an algorithm migration is a data change, not a rewrite.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time

PBKDF2_ITERATIONS = 600_000        # OWASP 2023 guidance for PBKDF2-HMAC-SHA256
SALT_BYTES = 16
KEY_BYTES = 32


# --------------------------------------------------------------- encoding -- #
def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


# --------------------------------------------------------------- passwords - #
def hash_password(password: str, iterations: int = PBKDF2_ITERATIONS,
                  salt: bytes | None = None) -> str:
    """Returns `pbkdf2_sha256$<iters>$<salt_b64>$<hash_b64>`."""
    salt = salt or os.urandom(SALT_BYTES)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt,
                             iterations, dklen=KEY_BYTES)
    return f"pbkdf2_sha256${iterations}${b64url_encode(salt)}${b64url_encode(dk)}"


def verify_password(password: str, encoded: str) -> tuple[bool, bool]:
    """Returns (is_valid, needs_rehash).

    `needs_rehash` lets the service transparently upgrade the work factor on
    the next successful login instead of forcing a password reset.
    """
    try:
        algo, iters, salt_b64, hash_b64 = encoded.split("$")
    except ValueError:
        return False, False
    if algo != "pbkdf2_sha256":
        return False, True
    iters = int(iters)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(),
                             b64url_decode(salt_b64), iters, dklen=KEY_BYTES)
    ok = hmac.compare_digest(dk, b64url_decode(hash_b64))
    return ok, (iters < PBKDF2_ITERATIONS)


# ------------------------------------------------------------------- TOTP -- #
def b32_secret(nbytes: int = 20) -> str:
    return base64.b32encode(secrets.token_bytes(nbytes)).decode().rstrip("=")


def hotp(secret_b32: str, counter: int, digits: int = 6) -> str:
    """RFC 4226 HMAC-based one-time password."""
    key = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F                           # dynamic truncation
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp(secret_b32: str, at: float | None = None, step: int = 30,
         digits: int = 6) -> str:
    """RFC 6238 time-based OTP."""
    return hotp(secret_b32, int((at if at is not None else time.time()) // step),
                digits)


def verify_totp(secret_b32: str, code: str, at: float | None = None,
                step: int = 30, window: int = 1) -> bool:
    """Accepts +/- `window` steps to tolerate clock skew, compared in
    constant time so a timing oracle cannot leak the correct digits."""
    now = int((at if at is not None else time.time()) // step)
    ok = False
    for drift in range(-window, window + 1):
        ok |= hmac.compare_digest(hotp(secret_b32, now + drift), code)
    return ok


# -------------------------------------------------------------------- JWT -- #
class JWTError(Exception):
    pass


def jwt_sign(payload: dict, key: bytes, ttl: int = 900,
             issuer: str = "zta-auth", audience: str = "api") -> str:
    now = int(time.time())
    claims = {"iat": now, "nbf": now, "exp": now + ttl,
              "iss": issuer, "aud": audience,
              "jti": secrets.token_urlsafe(12), **payload}
    header = {"alg": "HS256", "typ": "JWT"}
    seg = (b64url_encode(json.dumps(header, separators=(",", ":")).encode())
           + "." +
           b64url_encode(json.dumps(claims, separators=(",", ":")).encode()))
    sig = hmac.new(key, seg.encode(), hashlib.sha256).digest()
    return f"{seg}.{b64url_encode(sig)}"


def jwt_verify(token: str, key: bytes, issuer: str = "zta-auth",
               audience: str = "api", leeway: int = 0,
               revoked: set[str] | None = None) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise JWTError("malformed token")
    h_b64, p_b64, s_b64 = parts

    try:
        header = json.loads(b64url_decode(h_b64))
    except Exception:
        raise JWTError("malformed header")

    # CVE-2015-9235 class: never trust the algorithm declared in the token
    if header.get("alg") != "HS256":
        raise JWTError(f"unexpected algorithm {header.get('alg')!r} "
                       "(alg-confusion / alg=none attack)")

    expected = hmac.new(key, f"{h_b64}.{p_b64}".encode(),
                        hashlib.sha256).digest()
    if not hmac.compare_digest(expected, b64url_decode(s_b64)):
        raise JWTError("signature verification failed")

    claims = json.loads(b64url_decode(p_b64))
    now = int(time.time())
    if claims.get("exp", 0) + leeway < now:
        raise JWTError("token expired")
    if claims.get("nbf", 0) - leeway > now:
        raise JWTError("token not yet valid")
    if claims.get("iss") != issuer:
        raise JWTError("issuer mismatch")
    if claims.get("aud") != audience:
        raise JWTError("audience mismatch")
    if revoked and claims.get("jti") in revoked:
        raise JWTError("token revoked")
    return claims
