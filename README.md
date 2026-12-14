# Zero-Trust Authentication Service

Adaptive, risk-based authentication with every cryptographic primitive
implemented from its specification using only `hashlib`/`hmac`.

## Cryptography (verified against official test vectors)
| Primitive | Spec | Status |
|---|---|---|
| HOTP | RFC 4226 | counters 0–5 match the published vectors exactly |
| TOTP | RFC 6238 | T=59, 1111111109, 1234567890, 2000000000 all **PASS** |
| PBKDF2-HMAC-SHA256 | OWASP 600k iterations | versioned encoding, transparent rehash on login |
| JWT HS256 | RFC 7519 | full `exp`/`nbf`/`iss`/`aud`/`jti` validation |

## Adaptive risk engine
Explainable additive scoring — new device (+25), impossible travel (+40), Tor
exit (+35), datacentre ASN (+20), off-hours (+10), recent failures (+15),
dormant account (+12), credential-stuffing source IP (+30); trusted device and
corporate network subtract. Risk decides the outcome: **< 30 allow**,
**30–69 step-up to TOTP**, **≥ 70 deny**. A riskier session also gets a shorter
token TTL (300 s vs 900 s).

## Demonstrated behaviour
| Scenario | Risk | Outcome |
|---|---|---|
| Corporate network, known user | 20 | ALLOW |
| New device + datacentre ASN | 45 | STEP-UP required |
| …same request with valid TOTP | 45 | ALLOW, 300 s token |
| Pune → London in 10 min via Tor at 03:00 | 85 | DENY (48,800 km/h) |
| Correct password from a credential-stuffing IP | 85 | DENY |
| 7 bad passwords | 100 | DENY — account locked, exponential backoff |

## JWT attack resistance — all 6 rejected, legitimate token accepted
`alg=none` downgrade · stripped signature · tampered payload (`roles → admin`) ·
wrong signing key · expired · wrong audience.

## Also implemented
Token-bucket rate limiting per identity **and** per source IP · username-enumeration
resistance (equalised timing on unknown users) · **refresh-token rotation with
reuse detection** (replay revokes the whole token family) · RBAC authorisation ·
JTI revocation list.

**Tamper-evident audit log** — SHA-256 hash chain where each entry commits to the
previous. Rewriting entry #3 is detected immediately and pinpointed; restoring it
makes the chain valid again.

## Run
```
python main.py
```
