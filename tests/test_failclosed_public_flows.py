"""Public auth and payment flows fail closed when company data is missing (issue #28, finding 3).

OTP verify, OTP resend and the payment webhook are public routes, so they skip the token check. They must still
get 503 and never reach the backend when the company's rules or settings are missing. In process, fakeredis.
"""
import json
import time
import uuid

import httpx
import pytest

from common import keys, signing
from common.rules import Rule
from gateway.app import create_app as gateway_app
from gateway.checks import payment

SECRET = b"test-webhook-secret-not-real"
EMAIL = "buyer@example.com"
OTP = Rule(operation="POST /auth/otp", method="POST", path="/auth/otp", public=True, flow="otp",
           sensitivity="sensitive", approved=True)
RESEND = Rule(operation="POST /auth/otp/resend", method="POST", path="/auth/otp/resend", public=True,
              flow="otp_resend", sensitivity="sensitive", approved=True)
HOOK = Rule(operation="POST /webhooks/payment", method="POST", path="/webhooks/payment", public=True,
            flow="payment_webhook", sensitivity="sensitive", approved=True)


@pytest.fixture
async def gw(redis, keypair, publish, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    monkeypatch.setattr(payment, "_webhook_secret", lambda: SECRET)
    hits = []

    def backend(request: httpx.Request) -> httpx.Response:
        hits.append(request.url.path)
        return httpx.Response(200, json={"challenge_id": "c-new"})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1],
                      hmac_key=uuid.uuid4().hex.encode())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
        yield client, hits
    await upstream.aclose()


async def post_flow(client, redis, flow):
    if flow == "payment_webhook":
        await redis.set(keys.payment_company("pay-1"), "acme")     # checkout recorded the payment's company
        await redis.hset(keys.payment("acme", "pay-1"),
                         mapping={"state": "created", "order_id": "ord-1", "amount": "500"})
        raw = json.dumps({"event_id": "e1", "payment_id": "pay-1", "order_id": "ord-1", "amount": 500,
                          "status": "succeeded"}).encode()
        ts = str(int(time.time()))
        headers = {"content-type": "application/json", signing.PAY_TS_HEADER: ts,
                   signing.PAY_SIG_HEADER: signing.webhook_signature(SECRET, ts, raw)}
        return await client.post("/webhooks/payment", content=raw, headers=headers)
    await redis.hset(keys.account(EMAIL), mapping={"company": "acme", "user_id": "u-acme-c1"})
    await redis.set(keys.challenge("c-1"), keys.digest(EMAIL), ex=600)
    path = "/auth/otp" if flow == "otp" else "/auth/otp/resend"
    return await client.post(path, json={"challenge_id": "c-1", "code": "000000"})


@pytest.mark.parametrize("flow", ["otp", "otp_resend", "payment_webhook"])
@pytest.mark.parametrize("lost", ["settings", "rules"])
async def test_public_flow_refuses_when_company_data_is_missing(gw, redis, publish, flow, lost):
    client, hits = gw
    rule = {"otp": OTP, "otp_resend": RESEND, "payment_webhook": HOOK}[flow]
    await publish([rule], company="acme", mode="block")
    await redis.delete(keys.settings("acme") if lost == "settings" else keys.rules("acme"))

    r = await post_flow(client, redis, flow)

    assert r.status_code == 503
    assert hits == []


@pytest.mark.parametrize("flow", ["otp", "otp_resend", "payment_webhook"])
async def test_public_flow_is_forwarded_when_company_data_is_present(gw, redis, publish, flow):
    """Control: proves the 503 above comes from the missing data, not from the request itself."""
    client, hits = gw
    rule = {"otp": OTP, "otp_resend": RESEND, "payment_webhook": HOOK}[flow]
    await publish([rule], company="acme", mode="block")

    r = await post_flow(client, redis, flow)

    assert r.status_code == 200
    assert len(hits) == 1
