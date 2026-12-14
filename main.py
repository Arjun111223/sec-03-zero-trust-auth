"""Exercise the zero-trust auth service across realistic and adversarial flows."""
from __future__ import annotations

import base64
import time

from auth_service import AuthContext, AuthService, Decision
from crypto_primitives import (JWTError, b64url_encode, hotp, jwt_sign,
                               jwt_verify, totp)

NOW = time.time()


def show(title, res):
    d = res["decision"]
    mark = {"allow": "ALLOW   ", "step_up_required": "STEP-UP ",
            "deny": "DENY    "}[d.value]
    print(f"  {mark} risk={res.get('risk', '-'):>3}  {title}")
    for r in res["reasons"]:
        print(f"            - {r}")


def main() -> None:
    print("RFC CONFORMANCE")
    s = base64.b32encode(b"12345678901234567890").decode()
    hotp_vals = [hotp(s, i) for i in range(6)]
    print(f"  HOTP RFC 4226 counters 0-5 : {hotp_vals}")
    print(f"  expected                   : "
          f"['755224', '287082', '359152', '969429', '338314', '254676']")
    for t, exp in ((59, "94287082"), (1111111109, "07081804"),
                   (1234567890, "89005924"), (2000000000, "69279037")):
        got = totp(s, at=t, digits=8)
        print(f"  TOTP RFC 6238 T={t:<11} {got}  expected {exp}  "
              f"{'PASS' if got == exp else 'FAIL'}")

    svc = AuthService()
    secret = svc.register("arjun", "C0rrect-Horse-Battery!", ["engineer", "admin"])
    svc.register("priya", "An0ther-Str0ng-Pass!", ["analyst"])
    print(f"\n2 users registered; TOTP secret provisioned ({len(secret)} chars)")

    base = dict(device_id="laptop-01", ip="49.36.10.5", lat=18.52, lon=73.86,
                asn_type="corporate", hour=10, at=NOW)

    print("\nSCENARIO 1 - known user, corporate network, first login")
    show("baseline", svc.authenticate(AuthContext(
        "arjun", "C0rrect-Horse-Battery!", **base)))

    print("\nSCENARIO 2 - same user, brand-new device from a datacentre ASN")
    r = svc.authenticate(AuthContext("arjun", "C0rrect-Horse-Battery!",
                                     **{**base, "device_id": "unknown-vm",
                                        "asn_type": "datacentre",
                                        "at": NOW + 60}))
    show("no second factor supplied", r)

    print("\nSCENARIO 3 - the same request, now with a valid TOTP code")
    code = totp(secret, at=NOW + 61)
    r = svc.authenticate(AuthContext("arjun", "C0rrect-Horse-Battery!",
                                     totp_code=code,
                                     **{**base, "device_id": "unknown-vm",
                                        "asn_type": "datacentre",
                                        "at": NOW + 61}))
    show(f"TOTP {code}", r)
    token = r.get("access_token")
    print(f"            access token TTL {r.get('expires_in')}s "
          "(shortened because the session is riskier)")

    print("\nSCENARIO 4 - impossible travel: Pune -> London 10 minutes later")
    r = svc.authenticate(AuthContext("arjun", "C0rrect-Horse-Battery!",
                                     device_id="laptop-01", ip="51.15.2.9",
                                     lat=51.51, lon=-0.13, asn_type="tor",
                                     hour=3, at=NOW + 600))
    show("Tor exit + off-hours + impossible travel", r)

    print("\nSCENARIO 5 - credential stuffing from one IP against many accounts")
    for i in range(12):
        svc.authenticate(AuthContext(f"victim{i}", "Password123!",
                                     device_id="bot", ip="185.220.101.7",
                                     lat=52.5, lon=13.4, asn_type="datacentre",
                                     hour=4, at=NOW + 700 + i))
    r = svc.authenticate(AuthContext("priya", "An0ther-Str0ng-Pass!",
                                     device_id="bot", ip="185.220.101.7",
                                     lat=52.5, lon=13.4, asn_type="datacentre",
                                     hour=4, at=NOW + 800))
    show("correct password, but the source IP is burned", r)

    print("\nSCENARIO 6 - brute force against one account triggers lockout")
    for i in range(7):
        res = svc.authenticate(AuthContext("priya", f"guess{i}",
                                           device_id="laptop-02",
                                           ip="103.21.44.9", lat=18.5, lon=73.8,
                                           at=NOW + 900 + i * 5))
    show("7th attempt", res)

    print("\nAUTHORISATION")
    ok, msg = svc.authorise(token, "admin")
    print(f"  admin route   : {'ALLOW' if ok else 'DENY'} - {msg}")
    ok, msg = svc.authorise(token, "superuser")
    print(f"  superuser     : {'ALLOW' if ok else 'DENY'} - {msg}")
    svc.revoke(token)
    ok, msg = svc.authorise(token, "admin")
    print(f"  after revoke  : {'ALLOW' if ok else 'DENY'} - {msg}")

    print("\nJWT ATTACK RESISTANCE")
    good = jwt_sign({"sub": "arjun", "roles": ["engineer"]}, svc.key)
    attacks = {
        "alg=none downgrade":
            b64url_encode(b'{"alg":"none","typ":"JWT"}') + "." +
            good.split(".")[1] + ".",
        "signature stripped": good.rsplit(".", 1)[0] + ".",
        "payload tampered (roles -> admin)":
            good.split(".")[0] + "." +
            b64url_encode(b'{"sub":"arjun","roles":["admin"],"iss":"zta-auth",'
                          b'"aud":"api","exp":9999999999,"nbf":0,"jti":"x"}')
            + "." + good.split(".")[2],
        "signed with the wrong key":
            jwt_sign({"sub": "mallory", "roles": ["admin"]}, b"attacker-key"),
        "expired token":
            jwt_sign({"sub": "arjun", "roles": ["admin"]}, svc.key, ttl=-10),
        "wrong audience":
            jwt_sign({"sub": "arjun"}, svc.key, audience="other-api"),
    }
    for name, tok in attacks.items():
        try:
            jwt_verify(tok, svc.key)
            print(f"  {name:36s} ACCEPTED  <-- VULNERABILITY")
        except JWTError as exc:
            print(f"  {name:36s} rejected: {exc}")
    try:
        jwt_verify(good, svc.key)
        print(f"  {'legitimate token':36s} accepted (correct)")
    except JWTError as exc:
        print(f"  {'legitimate token':36s} WRONGLY REJECTED: {exc}")

    print("\nREFRESH TOKEN ROTATION")
    login = svc.authenticate(AuthContext("arjun", "C0rrect-Horse-Battery!",
                                         device_id="laptop-01", ip="49.36.10.5",
                                         lat=51.51, lon=-0.13, hour=11,
                                         at=NOW + 10 * 86400))
    rt = login.get("refresh_token")
    if rt:
        r1 = svc.refresh(rt)
        print(f"  first use    : {r1['decision'].value} - {r1['reasons'][0]}")
        r2 = svc.refresh(rt)
        print(f"  replayed     : {r2['decision'].value} - {r2['reasons'][0]}")
    else:
        print(f"  login was {login['decision'].value}; no refresh token issued")

    print("\nTAMPER-EVIDENT AUDIT LOG")
    ok, bad = svc.audit.verify()
    print(f"  {len(svc.audit.entries)} entries, chain valid: {ok}")
    original = svc.audit.entries[3]["event"]
    svc.audit.entries[3]["event"] = "FORGED_auth_success"   # tamper with history
    ok, bad = svc.audit.verify()
    print(f"  entry #3 '{original}' rewritten to 'FORGED_auth_success'")
    print(f"  -> chain valid: {ok}, first invalid entry: #{bad}")
    svc.audit.entries[3]["event"] = original
    ok, _ = svc.audit.verify()
    print(f"  restored original value -> chain valid again: {ok}")


if __name__ == "__main__":
    main()
