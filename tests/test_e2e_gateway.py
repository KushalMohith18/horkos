"""Login, checkout, pay, webhook and confirm through the real gateway and back, in process."""
import json
import shutil

import httpx

from common import init_secrets, seed
from common.rules import Rule
from demo_api.app import create_app as demo_app
from gateway import pipeline
from gateway.app import create_app as gateway_app
from gateway.checks import revocation, role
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
