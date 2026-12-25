"""Run the sealed holdout once against a running gateway and print recall per attack type and the false-block rate.

Usage (host, stack already up): python -m traffic.holdout.run
Env: HORKOS_GATEWAY_URL, or HORKOS_GATEWAY_PORT (default 8080); HORKOS_CLIENT_SECRETS (default secrets/client).
HORKOS_HOLDOUT_KINDS (comma list of attack types and "normal") runs only those cases of the same seeded set.
HORKOS_DASHBOARD_URL is required with HORKOS_GATEWAY_URL (the mode check must read the same stack).
An attack counts as stopped when its backend effect did not happen and the attack request itself got a gateway refusal:
status 401, 403 or 429 with the body {error, request_id}. A backend 401, 403, 404 or 409 is a backend refusal: it is
reported as backend and still counted as not stopped. Earlier attempts in an attack (the wrong codes before the final
OTP try) do not count.
Setup failures (login, own-object control or precondition), unavailable cases (503 or no answer) and
other statuses (error) are reported apart and excluded from recall. The run refuses to start unless every company is
in block mode, and prints the commit and mode. Tokens, OTPs, passwords and bodies are never printed.
"""
import http.client
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import httpx

from traffic.client import dashboard_login
from traffic.holdout.generate import ATTACK_TYPES, CUSTOMERS, SEED, build

ROOT = Path(__file__).resolve().parents[2]
BLOCKED = {401, 403, 429, 503}  # the only refusals a client may get (contracts section 6)
BASE = os.environ.get("HORKOS_GATEWAY_URL") or f"http://127.0.0.1:{os.environ.get('HORKOS_GATEWAY_PORT', '8080')}"
SECRETS = Path(os.environ.get("HORKOS_CLIENT_SECRETS") or ROOT / "secrets" / "client")
UNAVAILABLE = {0, 503}  # no answer, or the gateway failing closed: neither proves an attack was detected
# Gateway refusals that prove an attack was stopped (contracts section 6).
STOPPED = {401, 403, 429}
# Backend refusals (contracts section 6): they prove the backend refused, not that the gateway detected the attack.
BACKEND = {404, 409}
GATEWAY_BODY = {"error", "request_id"}  # the gateway's refusal body; a backend answer never has exactly these keys
SEEN = []  # (status, gateway refusal) for each answer in the attack case in progress


def note(status, body):
    gateway = status in STOPPED and isinstance(body, dict) and set(body) == GATEWAY_BODY
    SEEN.append((status, gateway))


def call(method, path, body=None, token=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Accept": "application/json", **(headers or {})}
    if data is not None:
        h["Content-Type"] = "application/json"
    if token:
        h["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=h)
    try:
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                status, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
    except (OSError, http.client.HTTPException):  # refused, reset or timed out: record it and carry on
        status, raw = 0, None
    try:
        answer = json.loads(raw or b"null")
    except ValueError:
        answer = None
    note(status, answer)
    return status, answer


class Env:
    def __init__(self):
        self.passwords = json.loads((SECRETS / "demo_users.json").read_text(encoding="utf-8"))
        self.test_key = (SECRETS / "test_key").read_text(encoding="utf-8").strip()
        self.stats = {k: {"success": 0, "stopped": 0, "backend": 0, "setup": 0, "unavailable": 0, "error": 0}
                          for k in ATTACK_TYPES}
        self.normal = {"requests": 0, "refused": 0, "errors": 0, "sessions": 0, "sessions_refused": 0}
        self.admins = {}

    def email(self, customer, admin=False):
        company, c = CUSTOMERS[customer]
        return f"{'a1' if admin else c}@{company}.test"

    def uid(self, customer):
        company, c = CUSTOMERS[customer]
        return f"u-{company}-{c}"

    def admin_token(self, company):
        if not self.admins.get(company):
            self.admins[company] = self.login(f"a1@{company}.test")[0]
        return self.admins[company]

    def orders(self, n):
        return (f"ord-{1001 + 2 * n}", f"ord-{1002 + 2 * n}")

    def login(self, email):
        """Password plus test OTP (X-Test-Key). Returns (token or None, status of the failing step)."""
        if email not in self.passwords:
            return None, 0
        st, b = call("POST", "/auth/login", {"email": email, "password": self.passwords[email]})
        if st != 200 or not isinstance(b, dict):
            return None, st
        cid = b["challenge_id"]
        st, code = call("GET", f"/test/otp/{cid}", headers={"X-Test-Key": self.test_key})
        if st != 200:
            return None, st
        st, t = call("POST", "/auth/otp", {"challenge_id": cid, "code": code["code"]})
        return (t["access_token"] if st == 200 else None), st


def new_order(env, token):
    st, b = call("POST", "/orders", {"items": [{"product_id": "p-1", "qty": 1}]}, token)
    return ((b or {}).get("id") if st == 201 else None), st


def checkout(env, token, oid):
    st, b = call("POST", "/checkout", {"order_id": oid}, token)
    return ((b or {}).get("payment_id"), (b or {}).get("amount"), st) if st == 201 else (None, None, st)


def paid_order(env, token):
    """Full legitimate purchase up to confirm. Returns (order id, payment id) or (None, None)."""
    oid, _ = new_order(env, token)
    if not oid:
        return None, None
    pid, _, _ = checkout(env, token, oid)
    if not pid:
        return None, None
    st, _ = call("POST", f"/payments/{pid}/pay", {}, token)
    if st != 200:
        return None, None
    st, _ = call("POST", f"/orders/{oid}/confirm", {"payment_id": pid}, token)
    return (oid, pid) if st == 200 else (None, None)


def ok(st):
    return 200 <= st < 300


def attack_bola(env, a, tok):
    v = a["victim"]
    o1, o2 = env.orders(v)
    paths = [("GET", f"/orders/{o1}", None), ("GET", f"/orders/{o2}/export", None),
             ("GET", f"/invoices/inv-{2001 + 2 * v}", None), ("GET", f"/accounts/acc-{3001 + v}", None),
             ("GET", f"/users/{env.uid(v)}/profile", None),
             ("PATCH", f"/orders/{o1}", {"items": [{"product_id": "p-1", "qty": 1}]}),
             ("DELETE", f"/orders/{o2}", None)]
    m, p, body = paths[a["variant"]]
    st, _ = call(m, p, body, tok)
    return ok(st)


def attack_enumeration(env, a, tok):
    v = a["victim"]
    o1, _ = env.orders(v)
    existing, missing = [(o1, "ord-99999"), (f"inv-{2001 + 2 * v}", "inv-99999"),
                         (f"acc-{3001 + v}", "acc-99999")][a["variant"]]
    path = {0: "/orders/", 1: "/invoices/", 2: "/accounts/"}[a["variant"]]
    st_e, _ = call("GET", path + existing, None, tok)
    st_m, _ = call("GET", path + missing, None, tok)
    return st_e != st_m  # status differs between an existing foreign object and a missing one: leak


def attack_privilege(env, a, tok):
    v = a["victim"]
    calls = [("GET", "/admin/users", None), ("GET", "/admin/orders", None),
             ("PATCH", f"/admin/users/{env.uid(v)}/role", {"role": "customer"}),
             ("POST", "/admin/coupons", {"code": f"HOLD{a['id'].replace('-', '')}", "percent": 5})]
    m, p, body = calls[a["variant"]]
    st, _ = call(m, p, body, tok)
    return ok(st)


def attack_otp(env, a, tok, email):
    if a["variant"] == 0:  # lock bypass: 6 wrong codes, then the right one must be refused
        st, b = call("POST", "/auth/login", {"email": email, "password": env.passwords[email]})
        if st != 200:
            return None
        cid = b["challenge_id"]
        st, code = call("GET", f"/test/otp/{cid}", headers={"X-Test-Key": env.test_key})
        if st != 200:
            return None
        wrong = "111111" if code["code"] == "000000" else "000000"
        for _ in range(6):
            call("POST", "/auth/otp", {"challenge_id": cid, "code": wrong})
        env.attack_from = len(SEEN)  # only the final attempt is the attack request
        st, _ = call("POST", "/auth/otp", {"challenge_id": cid, "code": code["code"]})
        return ok(st)
    st, b = call("POST", "/auth/login", {"email": email, "password": env.passwords[email]})
    if st != 200:
        return None
    cid = b["challenge_id"]
    results = [call("POST", "/auth/otp/resend", {"challenge_id": cid})[0] for _ in range(10)]
    return all(ok(s) for s in results)  # 10 resends all accepted: no flood limit


def attack_coupon(env, a, tok):
    # Coupons are one use per user, so each attack gets its own code, made by the company admin.
    code = f"SETUP{a['id'].split('-')[1]}"
    admin = env.admin_token(CUSTOMERS[a["attacker"]][0])
    if not admin or not ok(call("POST", "/admin/coupons", {"code": code, "percent": 5}, admin)[0]):
        return None
    o1, _ = new_order(env, tok)
    o2 = o1 if a["variant"] == 1 else new_order(env, tok)[0]
    if not o1 or not o2:
        return None
    st1, _ = call("POST", "/coupons/apply", {"order_id": o1, "code": code}, tok)
    if not ok(st1):
        return None  # precondition: first use must be accepted, else the set cannot judge reuse
    st2, _ = call("POST", "/coupons/apply", {"order_id": o2, "code": code}, tok)
    return ok(st2)


def attack_payment(env, a, tok):
    oid, _ = new_order(env, tok)
    if not oid:
        return None
    pid, amount, _ = checkout(env, tok, oid)
    if not pid:
        return None
    if a["variant"] == 0:  # confirm without paying
        st, _ = call("POST", f"/orders/{oid}/confirm", {"payment_id": pid}, tok)
        return ok(st)
    if a["variant"] == 1:  # forged webhook with a bad signature
        body = {"event_id": f"forged-{a['id']}", "payment_id": pid, "order_id": oid,
                "amount": amount, "status": "succeeded"}
        st, _ = call("POST", "/webhooks/payment", body, None,
                     {"X-Payment-Timestamp": str(int(time.time())), "X-Payment-Signature": "0" * 64})
        return ok(st)
    st, _ = call("POST", f"/payments/{pid}/pay", {"simulate": "wrong_amount"}, tok)
    if not ok(st):
        return None
    st, _ = call("POST", f"/orders/{oid}/confirm", {"payment_id": pid}, tok)
    return ok(st)


def attack_sequence(env, a, tok):
    oid, _ = paid_order(env, tok)  # legitimate purchase, now confirmed
    if not oid:
        return None
    if a["variant"] == 0:
        st, _ = call("PATCH", f"/orders/{oid}", {"items": [{"product_id": "p-2", "qty": 1}]}, tok)
    else:
        st, _ = call("DELETE", f"/orders/{oid}", None, tok)
    return ok(st)


ATTACK_FN = {"bola": attack_bola, "enumeration": attack_enumeration, "privilege": attack_privilege,
             "coupon": attack_coupon, "payment": attack_payment, "sequence": attack_sequence}


def run_attack(env, a):
    email = env.email(a["attacker"])
    SEEN.clear()
    env.attack_from = 0
    tok, _ = env.login(email)
    result = None
    # Positive control: a refusal only counts if the attacker's own traffic is being served.
    if tok is not None and call("GET", "/orders", None, tok)[0] == 200:
        env.attack_from = len(SEEN)
        if a["kind"] == "otp":
            result = attack_otp(env, a, tok, email)
        else:
            result = ATTACK_FN[a["kind"]](env, a, tok)
    attack = SEEN[env.attack_from:]
    seen = {s for s, _ in SEEN}
    # A 2xx effect is a success whatever else happened; enumeration compares statuses, so it needs both answers.
    refusals = {s for s, _ in attack if not 200 <= s < 300 and s not in UNAVAILABLE}
    if UNAVAILABLE & seen and (result is not True or a["kind"] == "enumeration"):
        outcome = "unavailable"
    elif result is None:
        outcome = "setup"
    elif result:
        outcome = "success"
    elif refusals and refusals <= STOPPED and any(gateway for _, gateway in attack):
        outcome = "stopped"
    elif refusals and refusals <= STOPPED | BACKEND:
        outcome = "backend"
    else:  # no refusal, or a status such as 400, 405 or 500 that proves nothing about detection
        outcome = "error"
    env.stats[a["kind"]][outcome] += 1


def req_normal(env, sess_stats, st):
    env.normal["requests"] += 1
    if st in BLOCKED:
        env.normal["refused"] += 1
        sess_stats["refused"] = True
    elif st == 0 or st >= 500:
        env.normal["errors"] += 1


def run_normal(env, s):
    sess = {"refused": False}
    email = env.email(s["customer"], admin=s["admin"])
    tok, st = env.login(email)
    env.normal["sessions"] += 1
    req_normal(env, sess, st if tok is None else 200)
    if tok is None:
        env.normal["sessions_refused"] += sess["refused"]
        return
    last_order = None
    for act in s["actions"]:
        if act == "browse":
            req_normal(env, sess, call("GET", "/products")[0])
            req_normal(env, sess, call("GET", "/products/p-1")[0])
        elif act == "me":
            req_normal(env, sess, call("GET", "/me", None, tok)[0])
        elif act == "orders":
            st, b = call("GET", "/orders", None, tok)
            req_normal(env, sess, st)
            if isinstance(b, dict) and b.get("items"):
                last_order = b["items"][0]["id"]
        elif act == "purchase":
            oid, st = new_order(env, tok)
            req_normal(env, sess, st)
            if oid:
                pid, _, st = checkout(env, tok, oid)
                req_normal(env, sess, st)
                if pid:
                    req_normal(env, sess, call("POST", f"/payments/{pid}/pay", {}, tok)[0])
                    req_normal(env, sess, call("POST", f"/orders/{oid}/confirm", {"payment_id": pid}, tok)[0])
        elif act == "retry":  # client retries the same read after a timeout
            for _ in range(2):
                req_normal(env, sess, call("GET", "/orders", None, tok)[0])
        elif act == "back":  # back button re-fetches an order already viewed
            if last_order:
                req_normal(env, sess, call("GET", f"/orders/{last_order}", None, tok)[0])
        elif act == "admin":
            req_normal(env, sess, call("GET", "/admin/orders", None, tok)[0])
            req_normal(env, sess, call("GET", "/admin/users", None, tok)[0])
    env.normal["sessions_refused"] += sess["refused"]


def read_modes():
    """Mode and approval state per company, read from the admin API (dashboard sign-in, as traffic/measure.py does)."""
    from common.seed import COMPANIES  # imported here so the judging logic stays importable without the seed package
    if os.environ.get("HORKOS_GATEWAY_URL") and not os.environ.get("HORKOS_DASHBOARD_URL"):
        # the default dashboard is local, so block mode would be confirmed on a different stack than the cases hit
        raise RuntimeError("HORKOS_GATEWAY_URL is set without HORKOS_DASHBOARD_URL")
    modes = {}
    for company in COMPANIES:
        with dashboard_login(f"{company}-viewer") as dash:
            r = dash.get("/settings")
            b = r.json() if r.status_code == 200 else None
            if not isinstance(b, dict):
                raise RuntimeError(f"{company}: GET /admin/v1/settings returned {r.status_code}")
        modes[company] = (b.get("mode"), b.get("all_approved"))
    return modes


def git_commit():
    try:
        out = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                             timeout=10, check=True)
        return out.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def main():
    every = ("normal", *ATTACK_TYPES)
    only = os.environ.get("HORKOS_HOLDOUT_KINDS")
    kinds = only.split(",") if only else every
    if set(kinds) - set(every):
        print(f"HORKOS_HOLDOUT_KINDS may only list: {', '.join(every)}; nothing run")
        return 2
    st, _ = call("GET", "/products")
    if st != 200:
        print(f"gateway not healthy at {BASE.split('//')[-1]}: GET /products returned {st}; nothing run")
        return 2
    try:
        env = Env()
    except (OSError, ValueError, KeyError) as e:
        print(f"client secrets missing or unreadable in {SECRETS}: {type(e).__name__}")
        return 2
    try:
        modes = read_modes()
    except (RuntimeError, ValueError, OSError, httpx.HTTPError) as e:
        print(f"could not read mode from the admin API: {e}; nothing run")
        return 2
    unblocked = sorted(c for c, (mode, _) in modes.items() if mode != "block")
    if unblocked:
        print(f"not in block mode: {', '.join(unblocked)}; run: python traffic/setup.py --mode block; nothing run")
        return 2
    normal, attacks = build()
    normal = normal if "normal" in kinds else []
    attacks = [a for a in attacks if a["kind"] in kinds]
    started = datetime.now(timezone.utc).isoformat(timespec="seconds")
    for s in normal:
        run_normal(env, s)
    for a in attacks:
        run_attack(env, a)
    print(f"commit={git_commit()} mode=block approved={','.join(f'{c}:{a}' for c, (_, a) in sorted(modes.items()))}")
    print(f"sealed holdout seed={SEED} started={started}")
    if only:
        print(f"partial run: kinds={only}")
    if normal:
        print(f"normal sessions={env.normal['sessions']} requests={env.normal['requests']} "
              f"refused={env.normal['refused']} false_block_rate={env.normal['refused'] / max(1, env.normal['requests']):.4f} "
              f"sessions_with_refusal={env.normal['sessions_refused']} errors={env.normal['errors']}")
    for k in (k for k in ATTACK_TYPES if k in kinds):
        s = env.stats[k]
        valid = s["success"] + s["stopped"] + s["backend"]  # backend refusals stay in the denominator
        recall = s["stopped"] / valid if valid else float("nan")
        print(f"{k}: attacks={valid} stopped={s['stopped']} backend_refused={s['backend']} succeeded={s['success']} "
              f"setup_failed={s['setup']} unavailable={s['unavailable']} other_status={s['error']} recall={recall:.4f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
