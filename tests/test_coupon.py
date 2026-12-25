"""Coupon replay (FR-10): one use per company, code and user, in process with fakeredis."""
import asyncio
import uuid

import httpx
import pytest

from common.rules import Rule
from gateway import rebuild
from gateway.app import create_app as gateway_app
from gateway.checks import coupon
from gateway.context import Claims, Ctx, Upstream

HMAC_KEY = uuid.uuid4().hex.encode()
APPLY = Rule(operation="POST /coupons/apply", method="POST", path="/coupons/apply", roles=["customer"],
             flow="coupon", sensitivity="sensitive", approved=True)
CLAIM = ("acme", "coupon", rebuild.coupon_reference("u-acme-c1", "WELCOME10"))   # PostgreSQL decides the use (#32)


@pytest.fixture
async def gw(redis, keypair, publish, monkeypatch):
    """Gateway in front of a scripted backend. state['outcome'] is a status code, or an exception to raise."""
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    state = {"outcome": 200, "hits": 0}

    def backend(request: httpx.Request) -> httpx.Response:
        state["hits"] += 1
        if isinstance(state["outcome"], Exception):
            raise state["outcome"]
        return httpx.Response(state["outcome"], json={"order_id": "o-1", "total": 90, "discount": 10})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC_KEY)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
        yield client, state
    await upstream.aclose()


async def apply(client, token, code="welcome10"):
    return await client.post("/coupons/apply", json={"order_id": "o-1", "code": code},
                             headers={"Authorization": f"Bearer {token}"})


async def test_second_use_in_series_is_refused_and_not_forwarded(gw, publish, token):
    client, state = gw
    await publish([APPLY], company="acme", mode="block")
    assert (await apply(client, token())).status_code == 200
    second = await apply(client, token())
    assert second.status_code == 403 and state["hits"] == 1


async def test_parallel_requests_succeed_exactly_once(gw, publish, token):
    client, state = gw
    await publish([APPLY], company="acme", mode="block")
    tokens = [token() for _ in range(20)]               # distinct sid per request, same user
    responses = await asyncio.gather(*[apply(client, t) for t in tokens])
    assert sorted(r.status_code for r in responses) == [200] + [403] * 19
    assert state["hits"] == 1


async def test_committed_after_success(gw, publish, fake_pg, token):
    client, _ = gw
    await publish([APPLY], company="acme", mode="block")
    await apply(client, token())
    assert fake_pg.claims[CLAIM] == "settled"


async def test_reservation_released_on_client_error(gw, publish, fake_pg, token):
    client, state = gw
    await publish([APPLY], company="acme", mode="block")
    state["outcome"] = 400
    assert (await apply(client, token())).status_code == 400
    assert fake_pg.claims[CLAIM] == "released"
    state["outcome"] = 200
    assert (await apply(client, token())).status_code == 200


async def test_reservation_held_on_server_error(gw, publish, fake_pg, token):
    client, state = gw
    await publish([APPLY], company="acme", mode="block")
    state["outcome"] = 500
    await apply(client, token())
    assert fake_pg.claims[CLAIM] == "claimed"
    state["outcome"] = 200
    assert (await apply(client, token())).status_code == 403


async def test_reservation_held_on_timeout(gw, publish, fake_pg, token):
    client, state = gw
    await publish([APPLY], company="acme", mode="block")
    state["outcome"] = httpx.ReadTimeout("slow")
    await apply(client, token())
    assert fake_pg.claims[CLAIM] == "claimed"


async def test_reservation_released_when_not_forwarded(gw, publish, redis, fake_pg, token, monkeypatch):
    client, state = gw
    await publish([APPLY], company="acme", mode="block")

    async def down(*args, **kwargs):
        raise ConnectionError("event store down")

    monkeypatch.setattr(redis, "xadd", down)            # refused after the coupon was reserved
    assert (await apply(client, token())).status_code == 503
    assert state["hits"] == 0 and fake_pg.claims[CLAIM] == "released"


async def test_refused_request_does_not_release_or_settle_another_requests_claim(redis, fake_pg):
    """Only the request that owns the PostgreSQL claim may settle or release it."""
    a, b = (Ctx(request_id=r, method="POST", path="/coupons/apply", query={}, headers={}, body=b"",
                json={"code": "welcome10"}, client_ip="127.0.0.1", redis=redis, rule=APPLY,
                claims=Claims(sub="u-acme-c1", company="acme", role="customer", sid="s", jti=r, exp=0),
                company="acme", mode="alert") for r in ("a", "b"))
    await coupon.check(a)
    assert (await coupon.check(b)).action == "block"
    await coupon.after(b, Upstream("response", 400))
    await coupon.after(b, Upstream("response", 200))
    assert fake_pg.claims[CLAIM] == "claimed"


async def test_alert_mode_still_refuses_second_use(gw, publish, token):
    client, state = gw
    await publish([APPLY], company="acme", mode="alert")
    await apply(client, token())
    assert (await apply(client, token())).status_code == 403 and state["hits"] == 1
