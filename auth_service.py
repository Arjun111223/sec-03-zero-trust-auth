"""
Zero-trust authentication service.

Zero trust means no request is trusted because of where it came from. Every
authentication is scored on continuous signals and the *required assurance
level* is raised or the session is denied based on that score.

  * Adaptive risk engine  - new device, impossible travel, Tor/datacentre ASN,
                            off-hours, failed-attempt history, credential
                            stuffing fingerprint
  * Step-up authentication - risk decides password-only / TOTP / deny
  * Token-bucket rate limiting per identity AND per source IP
  * Account lockout with exponential backoff
  * Short-lived access tokens + rotating refresh tokens with reuse detection
  * Tamper-evident audit log (hash chain, each entry commits to the previous)
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from enum import Enum

from crypto_primitives import (JWTError, b32_secret, hash_password, jwt_sign,
                               jwt_verify, verify_password, verify_totp)


class Decision(str, Enum):
    ALLOW = "allow"
    STEP_UP = "step_up_required"
    DENY = "deny"


@dataclass
class Device:
    device_id: str
    first_seen: float
    last_seen: float
    trusted: bool = False


@dataclass
class User:
    username: str
    password_hash: str
    totp_secret: str
    roles: list[str] = field(default_factory=list)
    devices: dict[str, Device] = field(default_factory=dict)
    failed_attempts: int = 0
    locked_until: float = 0.0
    last_location: tuple[float, float] | None = None
    last_login_ts: float = 0.0


@dataclass
class AuthContext:
    username: str
    password: str
    device_id: str
    ip: str
    lat: float
    lon: float
    asn_type: str = "residential"        # residential | corporate | datacentre | tor
    hour: int = 12
    totp_code: str | None = None
    at: float | None = None

    @property
    def now(self) -> float:
        return self.at if self.at is not None else time.time()


# --------------------------------------------------------------------------- #
class TokenBucket:
    def __init__(self, capacity: int, refill_per_sec: float):
        self.capacity = capacity
        self.rate = refill_per_sec
        self.state: dict[str, tuple[float, float]] = {}

    def allow(self, key: str, now: float, cost: float = 1.0) -> bool:
        tokens, last = self.state.get(key, (float(self.capacity), now))
        tokens = min(self.capacity, tokens + (now - last) * self.rate)
        if tokens < cost:
            self.state[key] = (tokens, now)
            return False
        self.state[key] = (tokens - cost, now)
        return True

    def remaining(self, key: str, now: float) -> float:
        tokens, last = self.state.get(key, (float(self.capacity), now))
        return min(self.capacity, tokens + (now - last) * self.rate)


class AuditLog:
    """Append-only hash chain: altering entry i invalidates every entry after it."""

    def __init__(self):
        self.entries: list[dict] = []

    def append(self, event: str, **fields) -> dict:
        prev = self.entries[-1]["hash"] if self.entries else "0" * 64
        body = {"seq": len(self.entries), "ts": round(time.time(), 3),
                "event": event, **fields, "prev": prev}
        body["hash"] = hashlib.sha256(
            json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()
        self.entries.append(body)
        return body

    def verify(self) -> tuple[bool, int | None]:
        prev = "0" * 64
        for e in self.entries:
            body = {k: v for k, v in e.items() if k != "hash"}
            if body["prev"] != prev:
                return False, e["seq"]
            h = hashlib.sha256(
                json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()
            if h != e["hash"]:
                return False, e["seq"]
            prev = h
        return True, None


def haversine_km(a, b) -> float:
    import math
    lat1, lon1, lat2, lon2 = map(math.radians, (*a, *b))
    dlat, dlon = lat2 - lat1, lon2 - lon1
    h = math.sin(dlat / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2
    return 6371.0 * 2 * math.asin(math.sqrt(h))


# --------------------------------------------------------------------------- #
class RiskEngine:
    """Additive risk score in [0, 100] with an explicit reason for every point.

    Explainability matters here: a security team has to be able to tell a user
    why they were challenged, and tune the policy without reading code.
    """

    WEIGHTS = {
        "new_device": 25,
        "impossible_travel": 40,
        "tor_exit": 35,
        "datacentre_asn": 20,
        "off_hours": 10,
        "recent_failures": 15,
        "dormant_account": 12,
        "credential_stuffing": 30,
    }

    def __init__(self, ip_failure_counts: dict[str, int]):
        self.ip_failures = ip_failure_counts

    def score(self, user: User, ctx: AuthContext) -> tuple[int, list[str]]:
        risk, reasons = 0, []

        dev = user.devices.get(ctx.device_id)
        if dev is None:
            risk += self.WEIGHTS["new_device"]
            reasons.append("unrecognised device")
        elif dev.trusted:
            risk -= 10
            reasons.append("device previously attested (-10)")

        if user.last_location and user.last_login_ts:
            km = haversine_km(user.last_location, (ctx.lat, ctx.lon))
            hours = max(1e-3, (ctx.now - user.last_login_ts) / 3600)
            if km / hours > 900:          # faster than a commercial flight
                risk += self.WEIGHTS["impossible_travel"]
                reasons.append(f"impossible travel: {km:.0f} km in "
                               f"{hours:.1f} h ({km/hours:.0f} km/h)")

        if ctx.asn_type == "tor":
            risk += self.WEIGHTS["tor_exit"]
            reasons.append("connection from a Tor exit node")
        elif ctx.asn_type == "datacentre":
            risk += self.WEIGHTS["datacentre_asn"]
            reasons.append("connection from a datacentre ASN")
        elif ctx.asn_type == "corporate":
            risk -= 5
            reasons.append("corporate network (-5)")

        if ctx.hour < 6 or ctx.hour >= 23:
            risk += self.WEIGHTS["off_hours"]
            reasons.append(f"login at {ctx.hour:02d}:00, outside normal hours")

        if user.failed_attempts >= 3:
            risk += self.WEIGHTS["recent_failures"]
            reasons.append(f"{user.failed_attempts} recent failed attempts")

        if user.last_login_ts and (ctx.now - user.last_login_ts) > 90 * 86400:
            risk += self.WEIGHTS["dormant_account"]
            reasons.append("account dormant for over 90 days")

        if self.ip_failures.get(ctx.ip, 0) >= 10:
            risk += self.WEIGHTS["credential_stuffing"]
            reasons.append(f"source IP has {self.ip_failures[ctx.ip]} failures "
                           "across multiple accounts")

        return max(0, min(100, risk)), reasons


# --------------------------------------------------------------------------- #
class AuthService:
    def __init__(self, signing_key: bytes | None = None):
        self.key = signing_key or secrets.token_bytes(32)
        self.users: dict[str, User] = {}
        self.audit = AuditLog()
        self.ip_failures: dict[str, int] = {}
        self.user_bucket = TokenBucket(capacity=5, refill_per_sec=1 / 12)
        self.ip_bucket = TokenBucket(capacity=20, refill_per_sec=1 / 3)
        self.revoked_jti: set[str] = set()
        self.refresh_tokens: dict[str, dict] = {}

    # ------------------------------------------------------------ users -- #
    def register(self, username: str, password: str, roles: list[str]) -> str:
        secret = b32_secret()
        self.users[username] = User(username, hash_password(password, 200_000),
                                    secret, roles)
        self.audit.append("user_registered", user=username, roles=roles)
        return secret

    # ------------------------------------------------------------- auth -- #
    def authenticate(self, ctx: AuthContext) -> dict:
        now = ctx.now
        user = self.users.get(ctx.username)

        if not self.ip_bucket.allow(ctx.ip, now):
            self.audit.append("rate_limited", scope="ip", ip=ctx.ip)
            return self._result(Decision.DENY, 100, ["IP rate limit exceeded"])
        if not self.user_bucket.allow(ctx.username, now):
            self.audit.append("rate_limited", scope="user", user=ctx.username)
            return self._result(Decision.DENY, 100, ["account rate limit exceeded"])

        # uniform handling of unknown users: no username enumeration oracle
        if user is None:
            hash_password(ctx.password, 200_000)      # equalise timing
            self.ip_failures[ctx.ip] = self.ip_failures.get(ctx.ip, 0) + 1
            self.audit.append("auth_failed", user=ctx.username, reason="unknown",
                              ip=ctx.ip)
            return self._result(Decision.DENY, 100, ["invalid credentials"])

        if user.locked_until > now:
            self.audit.append("auth_blocked", user=ctx.username, reason="locked")
            return self._result(Decision.DENY, 100,
                                [f"account locked for "
                                 f"{user.locked_until - now:.0f}s"])

        ok, needs_rehash = verify_password(ctx.password, user.password_hash)
        if not ok:
            user.failed_attempts += 1
            self.ip_failures[ctx.ip] = self.ip_failures.get(ctx.ip, 0) + 1
            if user.failed_attempts >= 5:
                backoff = min(3600, 30 * 2 ** (user.failed_attempts - 5))
                user.locked_until = now + backoff
                self.audit.append("account_locked", user=ctx.username,
                                  seconds=backoff)
            self.audit.append("auth_failed", user=ctx.username,
                              reason="bad_password", ip=ctx.ip,
                              attempts=user.failed_attempts)
            return self._result(Decision.DENY, 100, ["invalid credentials"])

        if needs_rehash:
            user.password_hash = hash_password(ctx.password)
            self.audit.append("password_rehashed", user=ctx.username)

        risk, reasons = RiskEngine(self.ip_failures).score(user, ctx)

        if risk >= 70:
            self.audit.append("auth_denied_risk", user=ctx.username, risk=risk,
                              reasons=reasons)
            return self._result(Decision.DENY, risk, reasons)

        if risk >= 30:
            if not ctx.totp_code:
                self.audit.append("step_up_required", user=ctx.username, risk=risk)
                return self._result(Decision.STEP_UP, risk, reasons)
            if not verify_totp(user.totp_secret, ctx.totp_code, at=now):
                user.failed_attempts += 1
                self.audit.append("mfa_failed", user=ctx.username, ip=ctx.ip)
                return self._result(Decision.DENY, risk,
                                    reasons + ["invalid TOTP code"])
            reasons.append("TOTP verified")

        # success
        user.failed_attempts = 0
        user.locked_until = 0.0
        user.last_location = (ctx.lat, ctx.lon)
        user.last_login_ts = now
        dev = user.devices.get(ctx.device_id)
        if dev is None:
            user.devices[ctx.device_id] = Device(ctx.device_id, now, now)
        else:
            dev.last_seen = now
            if now - dev.first_seen > 7 * 86400:
                dev.trusted = True

        ttl = 900 if risk < 30 else 300          # riskier session, shorter token
        access = jwt_sign({"sub": ctx.username, "roles": user.roles,
                           "risk": risk, "dev": ctx.device_id},
                          self.key, ttl=ttl)
        refresh = secrets.token_urlsafe(32)
        self.refresh_tokens[refresh] = {"user": ctx.username, "used": False,
                                        "family": secrets.token_hex(8),
                                        "exp": now + 7 * 86400}
        self.audit.append("auth_success", user=ctx.username, risk=risk,
                          ttl=ttl, device=ctx.device_id)
        return self._result(Decision.ALLOW, risk, reasons,
                            access_token=access, refresh_token=refresh,
                            expires_in=ttl)

    # --------------------------------------------------------- refresh --- #
    def refresh(self, token: str) -> dict:
        rec = self.refresh_tokens.get(token)
        if rec is None:
            self.audit.append("refresh_unknown")
            return {"decision": Decision.DENY, "reasons": ["unknown refresh token"]}
        if rec["used"]:
            # reuse of a rotated token means the token was stolen: kill the family
            killed = [t for t, r in self.refresh_tokens.items()
                      if r["family"] == rec["family"]]
            for t in killed:
                self.refresh_tokens.pop(t, None)
            self.audit.append("refresh_reuse_detected", user=rec["user"],
                              revoked_family=len(killed))
            return {"decision": Decision.DENY,
                    "reasons": ["refresh token reuse detected; "
                                f"{len(killed)} tokens in the family revoked"]}
        rec["used"] = True
        user = self.users[rec["user"]]
        new_refresh = secrets.token_urlsafe(32)
        self.refresh_tokens[new_refresh] = {"user": rec["user"], "used": False,
                                            "family": rec["family"],
                                            "exp": rec["exp"]}
        access = jwt_sign({"sub": user.username, "roles": user.roles},
                          self.key, ttl=900)
        self.audit.append("refresh_rotated", user=user.username)
        return {"decision": Decision.ALLOW, "access_token": access,
                "refresh_token": new_refresh, "reasons": ["rotated"]}

    # --------------------------------------------------------- authorise - #
    def authorise(self, token: str, required_role: str) -> tuple[bool, str]:
        try:
            claims = jwt_verify(token, self.key, revoked=self.revoked_jti)
        except JWTError as exc:
            return False, str(exc)
        if required_role not in claims.get("roles", []):
            return False, (f"role {required_role!r} not in "
                           f"{claims.get('roles')}")
        return True, f"authorised as {claims['sub']}"

    def revoke(self, token: str) -> None:
        import json as _j
        from crypto_primitives import b64url_decode
        jti = _j.loads(b64url_decode(token.split(".")[1]))["jti"]
        self.revoked_jti.add(jti)
        self.audit.append("token_revoked", jti=jti)

    @staticmethod
    def _result(decision, risk, reasons, **extra) -> dict:
        return {"decision": decision, "risk": risk, "reasons": reasons, **extra}
