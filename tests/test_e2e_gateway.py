"""Payment flow and explicit sharing through the real gateway and back, in process."""
import asyncio
import json
import shutil
import time

import httpx

from admin.auth import User
from admin.routes_shares import GrantIn, _create, _withdraw
from admin.store import Store
from common import init_secrets, keys, seed
from common.rules import Creates, ObjectRef, Rule
from demo_api.app import create_app as demo_app
from gateway import pipeline
from gateway.app import create_app as gateway_app
from gateway.checks import ownership, revocation, risk, role
from payment_fake.app import create_app as payment_app


def rule(method, path, **kw):
    return Rule(operation=f"{method} {path}", method=method, path=path, approved=True, **kw)


RULES = [
    rule("POST", "/auth/login", public=True, flow="login"),
    rule("POST", "/auth/otp", public=True, flow="otp"),
    rule("GET", "/test/otp/{challenge_id}", public=True),
    rule("POST", "/webhooks/payment", public=True, flow="payment_webhook"),
    rule("POST", "/orders", roles=["customer"]),
    rule("POST", "/checkout", roles=["customer"], flow="checkout"),
    rule("POST", "/payments/{payment_id}/pay", roles=["customer"]),
    rule("POST", "/orders/{order_id}/confirm", roles=["customer"], flow="confirm"),
]


async def test_payment_flow_through_the_gateway(tmp_path, monkeypatch, redis, publish):
    base, merged = tmp_path / "secrets", tmp_path / "merged"
    init_secrets.main(base)
    merged.mkdir()
    for part in ("demo_api", "payment_fake", "gateway", "client"):
        for f in (base / part).iterdir():
            shutil.copy(f, merged / f.name)
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(merged))
    monkeypatch.setenv("DEMO_TEST_ENDPOINTS", "1")
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    # Proves proxying, signing and header forwarding. The flow checks have their own tests.
    monkeypatch.setattr(pipeline, "PIPELINE", [revocation, role])
    await publish(RULES, company=seed.USERS[0]["company"], mode="block")

    webhook = httpx.ASGITransport(app=None)        # pointed at the gateway once it exists
    demo = demo_app(payment_transport=httpx.ASGITransport(app=payment_app(webhook_transport=webhook)))
    upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=demo), base_url="http://demo_api")
    webhook.app = gateway_app(redis=redis, upstream=upstream)

    async with httpx.AsyncClient(transport=webhook, base_url="http://gateway") as c:
        password = json.loads((merged / "demo_users.json").read_text())["c1@acme.test"]
        r = await c.post("/auth/login", json={"email": "c1@acme.test", "password": password})
        assert r.status_code == 200, r.text
        cid = r.json()["challenge_id"]
        r = await c.get(f"/test/otp/{cid}", headers={"X-Test-Key": (merged / "test_key").read_text()})
        r = await c.post("/auth/otp", json={"challenge_id": cid, "code": r.json()["code"]})
        auth = {"Authorization": f"Bearer {r.json()['access_token']}"}

        r = await c.post("/orders", json={"items": [{"product_id": "p-1", "qty": 1}]}, headers=auth)
        order_id = r.json()["id"]
        r = await c.post("/checkout", json={"order_id": order_id}, headers=auth)
        payment_id = r.json()["payment_id"]
        r = await c.post(f"/payments/{payment_id}/pay", json={}, headers=auth)
        assert r.json() == {"payment_id": payment_id, "webhook_statuses": [200]}
        r = await c.post(f"/orders/{order_id}/confirm", json={"payment_id": payment_id}, headers=auth)
        assert r.status_code == 200 and r.json()["status"] == "confirmed"
    await upstream.aclose()


async def test_shared_record_through_gateway_and_demo_api(tmp_path, monkeypatch, redis, publish):
    base, merged = tmp_path / "secrets", tmp_path / "merged"
    init_secrets.main(base)
    merged.mkdir()
    for part in ("demo_api", "gateway", "client"):
        for f in (base / part).iterdir():
            shutil.copy(f, merged / f.name)
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(merged))
    monkeypatch.setenv("DEMO_TEST_ENDPOINTS", "1")
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    # The grantee makes about eight denied requests here; the risk revocation (REVOKE_AFTER) has its own tests in
    # tests/test_risk.py. Raised so the sharing path, not the per-user denial budget, is what this test checks.
    monkeypatch.setattr(risk, "REVOKE_AFTER", 1000)
    ref = [ObjectRef(type="order", location="path", name="order_id")]
    records = [rule(m, "/orders/{order_id}" + tail, roles=["customer"], object_refs=ref)
               for m, tail in (("GET", ""), ("PATCH", ""), ("DELETE", ""), ("GET", "/export"), ("POST", "/share"))]
    creates = rule("POST", "/orders", roles=["customer"], creates=Creates(type="order", response_field="id"))
    company = seed.USERS[0]["company"]
    for name in (company, "globex"):
        await publish([r for r in RULES if r.path != "/orders"] + [creates] + records, company=name, mode="block")

    upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=demo_app()), base_url="http://demo_api")
    transport = httpx.ASGITransport(app=gateway_app(redis=redis, upstream=upstream))
    passwords = json.loads((merged / "demo_users.json").read_text())

    async with httpx.AsyncClient(transport=transport, base_url="http://gateway") as c:
        async def login(email):
            r = await c.post("/auth/login", json={"email": email, "password": passwords[email]})
            cid = r.json()["challenge_id"]
            r = await c.get(f"/test/otp/{cid}", headers={"X-Test-Key": (merged / "test_key").read_text()})
            r = await c.post("/auth/otp", json={"challenge_id": cid, "code": r.json()["code"]})
            return {"Authorization": f"Bearer {r.json()['access_token']}"}

        owner, other = await login("c1@acme.test"), await login("c2@acme.test")
        outsider = await login("c1@globex.test")
        items = {"items": [{"product_id": "p-2", "qty": 2}]}
        r = await c.post("/orders", json={"items": [{"product_id": "p-1", "qty": 1}]}, headers=owner)
        path = f"/orders/{r.json()['id']}"
        order_id = r.json()["id"]
        r = await c.post("/orders", json={"items": [{"product_id": "p-1", "qty": 1}]}, headers=owner)
        unshared = f"/orders/{r.json()['id']}"
        # The grant goes through the admin share writer (the same code the admin API calls), not a hand-set Redis key.
        await redis.hset(keys.account("c2@acme.test"), mapping={"company": company, "user_id": "u-acme-c2"})
        store = Store(str(tmp_path / "shares.db"))
        admin = User(username="acme-admin", company=company, role="admin")

        async def share(level, ttl=600):
            body = GrantIn(type="order", id=order_id, email="c2@acme.test", level=level, reason="test",
                           expires_at=int(time.time()) + ttl)
            return (await _create(redis, store, admin, body))["id"]

        async def withdraw(grant_id):
            await _withdraw(redis, store, admin, grant_id)

        assert (await c.get(path, headers=other)).status_code == 403
        grant_id = await share("read")
        r = await c.get(path, headers=other)
        assert r.status_code == 200 and r.json()["id"] == order_id
        assert (await c.patch(path, json=items, headers=other)).status_code == 403
        assert (await c.get(unshared, headers=other)).status_code == 403
        assert (await c.get(path, headers=outsider)).status_code == 403

        await withdraw(grant_id)
        grant_id = await share("update")
        assert (await c.patch(path, json=items, headers=other)).status_code == 200
        assert (await c.get(path, headers=owner)).json()["items"] == items["items"]
        assert (await c.delete(path, headers=other)).status_code == 403
        assert (await c.get(path + "/export", headers=other)).status_code == 403
        assert (await c.post(path + "/share", json={"email": "c2@acme.test"}, headers=other)).status_code == 403

        await withdraw(grant_id)                     # withdrawn through the admin API path
        assert (await c.get(path, headers=other)).status_code == 403
        await share("update", ttl=1)                 # expires on its own
        await asyncio.sleep(1.5)
        assert (await c.get(path, headers=other)).status_code == 403
    await upstream.aclose()
