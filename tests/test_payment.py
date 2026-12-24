"""Payment proof checks through the real check pipeline, in process with fakeredis."""
import asyncio
import json
import time

import httpx
import pytest

from common import keys, signing
from common.reasons import Reason
from common.rules import Rule
from gateway import identity, pipeline
from gateway.app import create_app as gateway_app
from gateway.checks import payment, risk
from gateway.context import Claims, Ctx, Upstream

SECRET = b"test-webhook-secret-not-real"
CUSTOMER = Claims(sub="u-acme-c1", company="acme", role="customer", sid="s1", jti="j1", exp=0)
OTHER_USER = Claims(sub="u-acme-c2", company="acme", role="customer", sid="s2", jti="j2", exp=0)


@pytest.fixture(autouse=True)
def webhook_key(monkeypatch):
    monkeypatch.setattr(payment, "_webhook_secret", lambda: SECRET)


def make_ctx(redis, flow, *, mode="block", claims=None, body=None, headers=None, path_params=None, company=None):
    rule = Rule(operation=f"op {flow}", method="POST", path="/x", flow=flow, public=flow == "payment_webhook")
    raw = json.dumps(body, separators=(",", ":")).encode() if body is not None else b""
    return Ctx(request_id="r1", method="POST", path="/x", query={}, headers=headers or {}, body=raw,
               json=body, client_ip="127.0.0.1", redis=redis, rule=rule, path_params=path_params or {},
               claims=claims, company=company or (claims.company if claims else None), mode=mode)


async def run(ctx):
    return await pipeline.run_checks(ctx, 2.0, [payment])


async def finish(ctx, ran, up):
    return await pipeline.run_after(ctx, ran, up, 2.0)


async def checkout(redis, claims=CUSTOMER, order="ord-1", amount=500, payment_id="pay-1"):
    ctx = make_ctx(redis, "checkout", claims=claims, body={"order_id": order, "items": []})
    ran, blocked = await run(ctx)
    assert blocked is None
    await finish(ctx, ran, Upstream("response", 201, {"payment_id": payment_id, "order_id": order, "amount": amount}))
    return payment_id


async def webhook(redis, payment_id, order="ord-1", amount=500, *, status="succeeded", mode="block",
                  secret=SECRET, sig=None, ts=None):
    body = {"event_id": "e1", "payment_id": payment_id, "order_id": order, "amount": amount, "status": status}
    raw = json.dumps(body, separators=(",", ":")).encode()
    ts = ts or str(int(time.time()))
    headers = {signing.PAY_TS_HEADER: ts,
               signing.PAY_SIG_HEADER: sig if sig is not None else signing.webhook_signature(secret, ts, raw)}
    ctx = make_ctx(redis, "payment_webhook", mode=mode, body=body, headers=headers)
    ctx.company = await identity.public_company(ctx)
    ran, blocked = await run(ctx)
    if blocked is None:
        await finish(ctx, ran, Upstream("response", 200, {}))
    return ctx, blocked


async def confirm(redis, payment_id, order="ord-1", claims=CUSTOMER, mode="block"):
    ctx = make_ctx(redis, "confirm", mode=mode, claims=claims, body={"payment_id": payment_id},
                   path_params={"order_id": order})
    ran, blocked = await run(ctx)
    return ctx, ran, blocked


async def paid_payment(redis, payment_id="pay-1", order="ord-1", amount=500):
    pid = await checkout(redis, order=order, amount=amount, payment_id=payment_id)
    ctx, blocked = await webhook(redis, pid, order=order, amount=amount)
    assert blocked is None
    return pid


async def state(redis, payment_id):
    return await redis.hget(keys.payment("acme", payment_id), "state")


async def test_happy_path_checkout_webhook_confirm(redis):
    pid = await paid_payment(redis)
    assert await state(redis, pid) == "paid"
    ctx, ran, blocked = await confirm(redis, pid)
    assert blocked is None
    await finish(ctx, ran, Upstream("response", 200, {"id": "ord-1", "status": "confirmed"}))
    assert await state(redis, pid) == "used"


async def test_checkout_records_backend_amount_and_owner(redis):
    await checkout(redis, amount=750, payment_id="pay-9")
    record = await redis.hgetall(keys.payment("acme", "pay-9"))
    assert record == {"state": "created", "order_id": "ord-1", "amount": "750", "user": "u-acme-c1"}
    assert await redis.get(keys.payment_company("pay-9")) == "acme"
    assert await redis.hget(keys.owner("payment", "pay-9"), "company") == "acme"


async def test_checkout_never_overwrites_existing_payment(redis):
    await checkout(redis, amount=500, payment_id="pay-x")
    await checkout(redis, amount=1, payment_id="pay-x")
    assert await redis.hget(keys.payment("acme", "pay-x"), "amount") == "500"


async def test_checkout_record_is_one_atomic_write(redis, monkeypatch):
    sent, real = [], redis.execute_command

    async def spy(*args, **options):
        sent.append(args[0])
        return await real(*args, **options)

    monkeypatch.setattr(redis, "execute_command", spy)
    await checkout(redis)
    assert sent == ["EVAL"]


async def test_checkout_never_remaps_a_payment_to_another_company(redis):
    await checkout(redis, payment_id="pay-x")
    other = Claims(sub="u-globex-c1", company="globex", role="customer", sid="s3", jti="j3", exp=0)
    await checkout(redis, claims=other, payment_id="pay-x")
    assert await redis.get(keys.payment_company("pay-x")) == "acme"
    assert await redis.hget(keys.owner("payment", "pay-x"), "company") == "acme"


@pytest.mark.parametrize("mode", ["alert", "block"])
async def test_webhook_over_http_through_the_gateway(redis, keypair, publish, mode):
    hits = []

    def backend(request: httpx.Request) -> httpx.Response:
        hits.append(request.url.path)
        return httpx.Response(200, json={})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=b"test-gateway-key-not-real")
    hook = Rule(operation="POST /webhooks/payment", method="POST", path="/webhooks/payment", public=True,
                flow="payment_webhook", sensitivity="sensitive", approved=True)
    await publish([hook], company="acme", mode=mode)
    await checkout(redis)
    raw = json.dumps({"event_id": "e1", "payment_id": "pay-1", "order_id": "ord-1", "amount": 500,
                      "status": "succeeded"}).encode()
    ts = str(int(time.time()))
    good = signing.webhook_signature(SECRET, ts, raw)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
        async def post(signature):
            headers = {"content-type": "application/json", signing.PAY_TS_HEADER: ts}
            if signature is not None:
                headers[signing.PAY_SIG_HEADER] = signature
            return await client.post("/webhooks/payment", content=raw, headers=headers)

        for bad in (None, signing.webhook_signature(b"forged-key", ts, raw)):
            assert (await post(bad)).status_code == 401
        assert hits == [] and await state(redis, "pay-1") == "created"
        assert (await post(good)).status_code == 200
        assert hits == ["/webhooks/payment"] and await state(redis, "pay-1") == "paid"
        assert (await post(good)).status_code == 403 and len(hits) == 1      # replay refused in both modes
    await upstream.aclose()


async def test_confirm_without_verified_payment_is_refused_in_both_modes(redis):
    pid = await checkout(redis)
    for mode in ("block", "alert"):
        ctx, ran, blocked = await confirm(redis, pid, mode=mode)
        assert blocked is not None and blocked.reasons == [Reason.PAYMENT_MISSING]
    assert await state(redis, pid) == "created"


async def test_confirm_unknown_payment_is_missing(redis):
    ctx, ran, blocked = await confirm(redis, "pay-nope")
    assert blocked is not None and blocked.reasons == [Reason.PAYMENT_MISSING]


async def test_bad_signature_refused_in_both_modes(redis):
    pid = await checkout(redis)
    for mode in ("block", "alert"):
        ctx, blocked = await webhook(redis, pid, mode=mode, secret=b"forged-key")
        assert blocked is not None and blocked.status == 401
        assert blocked.reasons == [Reason.WEBHOOK_BAD_SIGNATURE]
    ctx, blocked = await webhook(redis, pid, sig="")
    assert blocked is not None and blocked.reasons == [Reason.WEBHOOK_BAD_SIGNATURE]
    assert await state(redis, pid) == "created"


async def test_stale_timestamp_refused(redis):
    pid = await checkout(redis)
    ctx, blocked = await webhook(redis, pid, ts=str(int(time.time()) - 3600))
    assert blocked is not None and blocked.reasons == [Reason.WEBHOOK_BAD_SIGNATURE]


async def test_wrong_amount_never_marks_paid_in_alert_mode(redis):
    pid = await checkout(redis, amount=500)
    ctx, blocked = await webhook(redis, pid, amount=501, mode="alert")
    assert blocked is not None and ctx.decision == "block"
    assert ctx.reasons == [Reason.PAYMENT_INVALID]
    assert await state(redis, pid) == "created"


async def test_wrong_order_refused_in_block_mode(redis):
    pid = await checkout(redis, order="ord-1")
    ctx, blocked = await webhook(redis, pid, order="ord-2")
    assert blocked is not None and blocked.reasons == [Reason.PAYMENT_INVALID]
    assert await state(redis, pid) == "created"


async def test_failed_status_refused(redis):
    pid = await checkout(redis)
    ctx, blocked = await webhook(redis, pid, status="failed")
    assert blocked is not None and blocked.reasons == [Reason.PAYMENT_INVALID]
    assert await state(redis, pid) == "created"


async def test_repeat_webhook_is_replay(redis):
    pid = await checkout(redis)
    ctx, blocked = await webhook(redis, pid)
    assert blocked is None
    ctx, blocked = await webhook(redis, pid)
    assert blocked is not None and blocked.reasons == [Reason.WEBHOOK_REPLAY]
    assert await state(redis, pid) == "paid"


async def test_confirm_twice_is_refused_second_time(redis):
    pid = await paid_payment(redis)
    ctx, ran, blocked = await confirm(redis, pid)
    assert blocked is None
    await finish(ctx, ran, Upstream("response", 200, {}))
    ctx, ran, blocked = await confirm(redis, pid)
    assert blocked is not None and blocked.reasons == [Reason.PAYMENT_INVALID]


async def test_parallel_confirm_succeeds_exactly_once(redis):
    pid = await paid_payment(redis)
    results = await asyncio.gather(*(confirm(redis, pid) for _ in range(20)))
    assert sum(1 for _, _, blocked in results if blocked is None) == 1
    assert await state(redis, pid) == "used"


async def test_one_payment_confirms_one_order(redis):
    pid = await paid_payment(redis, order="ord-1", amount=500)
    ctx, ran, blocked = await confirm(redis, pid, order="ord-2")
    assert blocked is not None and blocked.reasons == [Reason.PAYMENT_INVALID]
    assert await state(redis, pid) == "paid"
    ctx, ran, blocked = await confirm(redis, pid, order="ord-1")
    assert blocked is None


async def test_confirm_by_another_user_is_refused(redis):
    pid = await paid_payment(redis)
    ctx, ran, blocked = await confirm(redis, pid, claims=OTHER_USER)
    assert blocked is not None and blocked.reasons == [Reason.PAYMENT_INVALID]
    assert await state(redis, pid) == "paid"


async def test_reservation_released_on_4xx_and_not_forwarded(redis):
    pid = await paid_payment(redis)
    ctx, ran, blocked = await confirm(redis, pid)
    assert blocked is None
    await finish(ctx, ran, Upstream("response", 409, {"error": "x"}))
    assert await state(redis, pid) == "paid"

    ctx, ran, blocked = await confirm(redis, pid)
    assert blocked is None
    await finish(ctx, ran, Upstream("not_forwarded"))
    assert await state(redis, pid) == "paid"


async def test_reservation_held_on_5xx_and_unknown(redis):
    pid = await paid_payment(redis)
    ctx, ran, blocked = await confirm(redis, pid)
    await finish(ctx, ran, Upstream("response", 500, {}))
    assert await state(redis, pid) == "used"

    pid2 = await paid_payment(redis, payment_id="pay-2")
    ctx, ran, blocked = await confirm(redis, pid2)
    await finish(ctx, ran, Upstream("unknown"))
    assert await state(redis, pid2) == "used"


async def test_own_unpaid_or_repeated_confirm_is_low_severity_and_never_revokes(redis):
    pid = await checkout(redis)
    for _ in range(3):   # the third high denial revokes the session, so three own retries must not count
        ctx, ran, blocked = await confirm(redis, pid)
        assert blocked is not None and blocked.status == 403 and blocked.reasons == [Reason.PAYMENT_MISSING]
        assert ctx.severity == "low"
        await finish(ctx, [risk, *ran], Upstream("not_forwarded"))
    assert await redis.get(keys.risk("acme", "u-acme-c1")) is None
    assert await state(redis, pid) == "created"

    pid = await paid_payment(redis, payment_id="pay-3", order="ord-3")
    ctx, ran, blocked = await confirm(redis, pid, order="ord-3")
    await finish(ctx, [risk, *ran], Upstream("response", 200, {}))
    for _ in range(3):
        ctx, ran, blocked = await confirm(redis, pid, order="ord-3")
        assert blocked is not None and blocked.status == 403 and blocked.reasons == [Reason.PAYMENT_INVALID]
        assert ctx.severity == "low"
        await finish(ctx, [risk, *ran], Upstream("not_forwarded"))
    assert await redis.get(keys.risk("acme", "u-acme-c1")) is None


async def test_confirm_with_another_orders_or_users_payment_stays_high_severity(redis):
    pid = await paid_payment(redis)
    ctx, ran, blocked = await confirm(redis, pid, order="ord-2")
    assert blocked is not None and ctx.severity == "high"
    await finish(ctx, [risk, *ran], Upstream("not_forwarded"))
    assert await redis.get(keys.risk("acme", "u-acme-c1")) == "1"
    ctx, ran, blocked = await confirm(redis, pid, claims=OTHER_USER)
    assert blocked is not None and ctx.severity == "high"
    await finish(ctx, [risk, *ran], Upstream("not_forwarded"))
    assert await redis.get(keys.risk("acme", "u-acme-c2")) == "1"
