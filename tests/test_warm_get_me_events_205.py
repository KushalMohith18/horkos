"""#235 success criterion: a decision and its outcome both appear in the events for a protected request.

In process with fakeredis, no Docker. A warm protected GET /me goes through the gateway in front of the demo API.
The outcome is written after the response is sent (#205), so it must still be stored once the request returns.
"""
import json

import httpx

from common import keys
from common.rules import Rule
from demo_api.app import create_app as demo_app
from gateway.app import create_app as gateway_app

HMAC_KEY = b"h" * 32
ME = Rule(operation="GET /me", method="GET", path="/me", public=False, roles=["customer"], sensitivity="normal",
          approved=True, rate_limit_per_min=100_000)


async def _events(redis) -> list[dict]:
    entries = await redis.xrange(keys.EVENTS)
    return [json.loads(fields["e"]) for _, fields in entries]


async def test_warm_protected_get_me_stores_decision_and_outcome_with_the_same_id(redis, keypair, token, publish,
                                                                                  monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    await publish([ME], company="acme", mode="block")
    await redis.hset(keys.owner("order", "o-1"), mapping={"company": "acme", "owner": "u-acme-c1"})
    backend = demo_app(public_key=keypair[1], hmac_key=HMAC_KEY)
    upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC_KEY)
    headers = {"Authorization": f"Bearer {token(user='u-acme-c1')}"}

    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as c:
            await c.get("/me", headers=headers)  # warm-up, so the measured request is the warm path
            await redis.delete(keys.EVENTS)
            response = await c.get("/me", headers=headers)
    await upstream.aclose()

    assert response.status_code == 200
    events = await _events(redis)
    decisions = [e for e in events if e["kind"] == "decision" and e["operation"] == "GET /me"]
    outcomes = [e for e in events if e["kind"] == "outcome" and e["request_id"] == response.headers["x-request-id"]]
    assert len(decisions) == 1, f"expected one decision event, got {len(decisions)}"
    assert decisions[0]["decision"] == "allow"
    assert len(outcomes) == 1, f"expected one outcome event for this request, got {len(outcomes)}"
    assert outcomes[0]["id"] == decisions[0]["id"], "the outcome must update the decision with the same id"
    assert outcomes[0]["status"] == 200
