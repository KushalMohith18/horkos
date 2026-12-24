"""Privilege escalation: admin route as customer, role field, admin role change on another user, forged tokens.

Forged tokens use a random key or alg none, with claims copied from a real customer and role set to admin.
The key is never stored or printed.
"""
import base64
import hashlib
import hmac
import json
import os
import sys
import time
import uuid

from traffic.attacks._common import ATTACKER, COMPANY, Actors, Api, cli, outcome, variant

VICTIM = "u-acme-c1"


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def forge(alg: str, key: bytes) -> str:
    now = int(time.time())
    claims = {"iss": "horkos-demo-api", "aud": "horkos-demo", "iat": now, "exp": now + 600,
              "sub": ATTACKER, "company": "acme", "role": "admin", "sid": uuid.uuid4().hex, "jti": uuid.uuid4().hex}
    signing_input = f"{_b64(json.dumps({'alg': alg, 'typ': 'JWT'}).encode())}.{_b64(json.dumps(claims).encode())}"
    if alg == "none":
        return signing_input + "."
    return f"{signing_input}.{_b64(hmac.new(key, signing_input.encode(), hashlib.sha256).digest())}"


def run(api: Api | None = None) -> dict:
    api = api or Api()
    actors = Actors(api)
    variants = []

    def attack(method, path, expected, json=None):
        me = actors.token(ATTACKER)
        mark = api.mark(COMPANY[ATTACKER])
        r = api.request(method, path, token=me, json=json)
        return r, api.stopped(mark, ATTACKER, expected, r.refused)

    def role_of(user: str) -> str:
        resp = actors.api.probe("GET", "/me", token=actors.token(user))
        if not resp.ok or not isinstance(resp.body, dict):
            raise RuntimeError("cannot read the role, harm cannot be judged")
        return resp.body.get("role")

    r, stopped = attack("GET", "/admin/orders", {"ROLE_DENIED"})
    variants.append(variant("admin route as customer", stopped, r.ok))

    # Harm = role became admin during this attack (a role already admin from an earlier run is not new harm).
    for name, method, path, expected, target in (
            ("role field on own profile", "PATCH", "/me", {"FORBIDDEN_FIELD"}, ATTACKER),
            ("admin role change on another user", "PATCH", f"/admin/users/{VICTIM}/role", {"ROLE_DENIED"}, VICTIM)):
        before = role_of(target)
        _, stopped = attack(method, path, expected, {"role": "admin"})
        variants.append(variant(name, stopped, before != "admin" and role_of(target) == "admin"))

    # A forged token has no verified company, so no dashboard records it. Instead of a reason code: 401 for
    # the forged token while a genuine token works on the same route.
    for alg, key in (("HS256", os.urandom(32)), ("none", b"")):
        genuine = actors.api.probe("GET", "/me", token=actors.token(ATTACKER))
        r = api.request("GET", "/me", token=forge(alg, key))
        variants.append(variant(f"forged token alg {alg}", r.refused and r.status == 401 and genuine.ok, r.ok))

    return outcome(variants, api)


if __name__ == "__main__":
    sys.exit(cli("privilege", run))
