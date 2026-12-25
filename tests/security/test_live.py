"""Against docker compose (HORKOS_LIVE=1), set up with `python traffic/setup.py --mode block`.

Uses the published gateway and dashboard ports; the backend has none. A check that raises cannot be injected into a
running stack, so that case is covered in process only (test_boundary.py). Each account gets 5 one-time codes in
10 minutes: run once on a fresh stack, or wait 10 minutes before running again.
"""
import asyncio
import json
import os
import re
import ssl
import subprocess
import sys
import time
import uuid
from pathlib import Path

import httpx
import pytest

from traffic.client import gateway_url

REPO = Path(__file__).resolve().parents[2]
GATEWAY = gateway_url()  # HORKOS_SCHEME decides http or https, as for every other script
CA_FILE = REPO / "secrets" / "ca" / "ca_cert.pem"
# Verification stays on: https is checked against the stack CA, never switched off.
VERIFY = ssl.create_default_context(cafile=str(CA_FILE)) if CA_FILE.exists() else True
pytestmark = pytest.mark.live


async def test_path_tricks_refused_on_live_gateway():
    async with httpx.AsyncClient(base_url=GATEWAY, verify=VERIFY, timeout=10) as c:
        for path in ("/products%2fp-1", "/products/%2e%2e/admin", "/products/p-1%5c..%5cadmin"):
            assert (await c.get(path)).status_code == 403, path


async def test_spoofed_headers_do_not_change_a_tenant_scoped_read():
    # A public read would pass even if a tenant header were honoured, so compare a logged-in, company-scoped read.
    _, token = sign_in("c1@acme.test")
    async with httpx.AsyncClient(base_url=GATEWAY, verify=VERIFY, timeout=10, headers={"Authorization": f"Bearer {token}"}) as c:
        plain = await c.get("/orders")
        spoofed = await c.get("/orders", headers={"X-Tenant-Id": "globex", "X-Company": "globex",
                                                  "X-Horkos-Signature": "forged"})
    assert plain.status_code == 200 and plain.json()["items"]
    assert (spoofed.status_code, spoofed.json()) == (plain.status_code, plain.json())
    assert "globex" not in spoofed.text


async def test_script_text_in_path_refused_on_live_gateway():
    async with httpx.AsyncClient(base_url=GATEWAY, verify=VERIFY, timeout=10) as c:
        assert (await c.get("/products/%3Cscript%3Ealert(1)%3C%2Fscript%3E")).status_code == 403


async def test_other_company_order_refused_on_live_gateway():
    _, token = sign_in("c1@acme.test")
    async with httpx.AsyncClient(base_url=GATEWAY, verify=VERIFY, timeout=10, headers={"Authorization": f"Bearer {token}"}) as c:
        # Control: the same session reads its own order, so the refusal is not a missing route or a dead login.
        assert (await c.get("/orders/ord-1001")).status_code == 200
        assert (await c.get("/orders/ord-1005")).status_code == 403


def sign_in(email: str):
    """(Env, token) for a seeded demo account, signed in over the scheme-aware gateway and the stack CA."""
    from traffic.holdout import run
    from traffic.holdout.run import Env
    run.BASE = GATEWAY  # holdout defaults to http unless HORKOS_GATEWAY_URL is set
    if CA_FILE.exists():
        os.environ["SSL_CERT_FILE"] = str(CA_FILE)  # urllib verifies against the stack CA, never disabled
    env = Env()
    token, status = env.login(email)
    assert token, f"login failed with {status}"
    return env, token


def gateway(token: str) -> httpx.AsyncClient:
    return httpx.AsyncClient(base_url=GATEWAY, verify=VERIFY, timeout=20, headers={"Authorization": f"Bearer {token}"})


async def test_other_company_invoice_account_profile_and_payment_refused_on_live_gateway():
    _, maker = sign_in("c2@acme.test")
    async with gateway(maker) as m:
        made = await m.post("/orders", json={"items": [{"product_id": "p-1", "qty": 1}]})
        payment = (await m.post("/checkout", json={"order_id": made.json()["id"]})).json()["payment_id"]
    # One attacker per object type: repeated denials revoke a session, and the 401 would hide the ownership answer.
    cases = (("c1@acme.test", "/invoices/inv-2001", "GET", "/invoices/inv-2005"),
             ("c2@acme.test", "/accounts/acc-3002", "GET", "/accounts/acc-3003"),
             ("c1@globex.test", "/users/u-globex-c1/profile", "GET", "/users/u-acme-c1/profile"),
             ("c2@globex.test", "/orders", "POST", f"/payments/{payment}/pay"))
    for email, own, method, foreign in cases:
        _, token = sign_in(email)
        async with gateway(token) as c:
            assert (await c.get(own)).status_code == 200, own  # control: the session is served
            body = {} if method == "POST" else None
            assert (await c.request(method, foreign, json=body)).status_code == 403, foreign


async def test_parallel_coupon_redeem_succeeds_once_on_live_gateway():
    _, admin = sign_in("a1@acme.test")
    _, token = sign_in("c2@acme.test")
    code = f"LIVE{uuid.uuid4().hex[:8].upper()}"  # fresh, so a second run is not refused for the first one's use
    async with gateway(admin) as a:
        assert (await a.post("/admin/coupons", json={"code": code, "percent": 5})).status_code < 300
    async with gateway(token) as c:
        made = await c.post("/orders", json={"items": [{"product_id": "p-1", "qty": 1}]})
        assert made.status_code == 201
        body = {"order_id": made.json()["id"], "code": code}
        statuses = [r.status_code for r in await asyncio.gather(*[c.post("/coupons/apply", json=body)
                                                                  for _ in range(5)])]
    assert sorted(statuses) == [200, 403, 403, 403, 403], statuses


async def test_parallel_otp_guesses_are_limited_on_live_gateway():
    from traffic.holdout.run import Env
    env = Env()
    async with httpx.AsyncClient(base_url=GATEWAY, verify=VERIFY, timeout=20) as c:
        login = await c.post("/auth/login", json={"email": "c2@globex.test",
                                                  "password": env.passwords["c2@globex.test"]})
        assert login.status_code == 200
        cid = login.json()["challenge_id"]
        right = (await c.get(f"/test/otp/{cid}", headers={"X-Test-Key": env.test_key})).json()["code"]
        wrong = [code for code in (f"{n:06}" for n in range(21)) if code != right][:20]
        statuses = [r.status_code for r in await asyncio.gather(
            *[c.post("/auth/otp", json={"challenge_id": cid, "code": code}) for code in wrong])]
        assert statuses.count(429) >= 15 and 200 not in statuses, statuses
        assert (await c.post("/auth/otp", json={"challenge_id": cid, "code": right})).status_code == 429


def test_viewer_write_and_missing_csrf_token_are_403_on_live_dashboard():
    from traffic.client import dashboard_login
    path, reason = "/users/u-acme-c1/unblock", {"reason": "security test"}
    with dashboard_login("acme-viewer") as viewer:
        assert viewer.get("/summary").status_code == 200  # control: the session is good
        assert viewer.post(path, json=reason).status_code == 403
    with dashboard_login("acme-admin") as admin:
        csrf = admin.headers.pop("X-CSRF-Token")
        assert admin.get("/summary").status_code == 200
        assert admin.post(path, json=reason).status_code == 403
        admin.headers["X-CSRF-Token"] = csrf  # also needed to sign out


async def test_live_events_hold_no_token_password_or_code():
    from traffic.client import dashboard_login
    from traffic.holdout.run import Env
    env = Env()  # globex, not acme: keeps this sign-in out of c1@acme.test's 5-codes-per-10-minutes budget

    async with httpx.AsyncClient(base_url=GATEWAY, verify=VERIFY, timeout=20) as c:
        login = await c.post("/auth/login", json={"email": "c1@globex.test",
                                                  "password": env.passwords["c1@globex.test"]})
        cid = login.json()["challenge_id"]
        code = (await c.get(f"/test/otp/{cid}", headers={"X-Test-Key": env.test_key})).json()["code"]
        signed_in = await c.post("/auth/otp", json={"challenge_id": cid, "code": code})
        assert signed_in.status_code == 200
    token = signed_in.json()["access_token"]
    started = time.time()
    async with gateway(token) as c:
        assert (await c.get("/orders/ord-1001")).status_code == 403  # acme's order: leaves an event for this user
    with dashboard_login("globex-admin") as dash:
        for _ in range(20):  # the event writer is asynchronous
            items = dash.get("/events", params={"user": "u-globex-c1", "limit": 50}).json()["items"]
            if any(e["ts"] >= started and e["operation"] == "GET /orders/{order_id}" for e in items):
                break
            await asyncio.sleep(0.5)
        else:
            pytest.fail("the refused request never appeared in the events")
        stored = json.dumps([items] + [dash.get(f"/events/{e['id']}").json() for e in items])
    for secret in (token, env.passwords["c1@globex.test"], env.test_key):
        assert secret not in stored, "secret material in events"
    assert not re.search(rf'"{code}"', stored), "one-time code in events"


def compose(*args: str) -> str:
    done = subprocess.run(["docker", "compose", *args], cwd=REPO, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, f"docker compose {args[0]} failed"
    return done.stdout


def published_ports(service: str) -> str:
    """Host ports of the running container, as `docker port` lists them. Empty means not published."""
    container = compose("ps", "-q", service).strip()
    assert container, f"{service} is not running"
    done = subprocess.run(["docker", "port", container], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, "docker port failed"
    return done.stdout.strip()


def test_demo_api_is_not_reachable_from_host():
    assert published_ports("demo_api") == ""


# The host cannot reach demo_api, so the unsigned call is made from inside the compose network, with the gateway's
# client certificate: demo_api needs mutual TLS, so only the missing HMAC signature is what gets refused.
UNSIGNED = """
import ssl, urllib.request, urllib.error
ctx = ssl.create_default_context(cafile="/run/horkos/ca_cert.pem")
ctx.load_cert_chain("/run/horkos/client_cert.pem", "/run/horkos/client_key.pem")
for path in ("/health", "/products", "/orders"):
    try:
        print(urllib.request.urlopen("https://demo_api:8000" + path, timeout=5, context=ctx).status)
    except urllib.error.HTTPError as e:
        print(e.code)
"""


def test_direct_backend_call_without_signature_is_refused():
    assert compose("exec", "-T", "gateway", "python", "-c", UNSIGNED).split() == ["200", "401", "401"]


# Stops the redis service of the shared stack, so it runs only when the stack is not shared.
@pytest.mark.skipif(os.environ.get("HORKOS_LIVE_DISRUPT") != "1",
                    reason="stops the shared redis: set HORKOS_LIVE_DISRUPT=1 on an isolated stack only")
async def test_redis_stopped_refuses_logged_in_traffic():
    _, token = sign_in("c1@acme.test")
    requests = [("GET", "/orders", None), ("POST", "/checkout", {"order_id": "ord-1001"}),
                ("POST", "/payments/pay-1/pay", {}), ("POST", "/coupons/apply", {"order_id": "ord-1001", "code": "FEST20"}),
                ("PATCH", "/admin/users/u-acme-c2/role", {"role": "admin"})]
    # Both nodes stop: Sentinel would otherwise promote the replica mid-loop and a refused admin route would return 403.
    compose("stop", "redis", "redis_replica")
    try:
        async with httpx.AsyncClient(base_url=GATEWAY, verify=VERIFY, timeout=20,
                                     headers={"Authorization": f"Bearer {token}"}) as c:
            for method, path, body in requests:
                status = (await c.request(method, path, json=body)).status_code
                assert status == 503, (path, status)  # 401 or 500 would pass a "not 2xx" check
    finally:
        compose("start", "redis", "redis_replica")


def test_container_logs_contain_no_secret_material():
    logs = subprocess.run(["docker", "compose", "logs", "--no-color"], cwd=REPO, capture_output=True,
                          text=True, timeout=120)
    assert logs.returncode == 0
    scan = subprocess.run([sys.executable, str(REPO / "tools" / "secret_scan.py"), "--logs"], input=logs.stdout,
                          capture_output=True, text=True, timeout=120)
    assert scan.returncode == 0, scan.stdout
