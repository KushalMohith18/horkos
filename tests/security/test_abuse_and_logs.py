"""Double coupon use, OTP lock, and no token, password or OTP in events or logs."""
import asyncio
import logging
import uuid

from common import keys
from common.rules import Creates, ObjectRef, Rule

COUPON = Rule(operation="POST /coupons/apply", method="POST", path="/coupons/apply", roles=["customer"],
              flow="coupon", object_refs=[ObjectRef(type="order", location="body", name="order_id")], approved=True)
OTP = Rule(operation="POST /auth/otp", method="POST", path="/auth/otp", public=True, flow="otp",
           sensitivity="sensitive", approved=True)
LOGIN = Rule(operation="POST /auth/login", method="POST", path="/auth/login", public=True, flow="login",
             sensitivity="sensitive", approved=True)
ORDER_CREATE = Rule(operation="POST /orders", method="POST", path="/orders", roles=["customer"],
                    creates=Creates(type="order"), approved=True)
PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)


async def test_parallel_coupon_redeem_succeeds_once(client, publish, token, seed_ownership):
    await publish([ORDER_CREATE, COUPON], company="acme", mode="block")
    auth = {"Authorization": f"Bearer {token(user='u-acme-c1')}"}
    # Seed orders are already confirmed and take no coupon, so the order is made through the gateway.
    made = await client.post("/orders", json={"items": [{"product_id": "p-1", "qty": 1}]}, headers=auth)
    assert made.status_code == 201, made.status_code
    body = {"order_id": made.json()["id"], "code": "WELCOME10"}
    responses = await asyncio.gather(*[client.post("/coupons/apply", json=body, headers=auth) for _ in range(5)])
    statuses = sorted(r.status_code for r in responses)
    assert statuses == [200, 403, 403, 403, 403], statuses


async def test_parallel_otp_guesses_cannot_pass_the_limit(upstream_log, publish, redis, seed_ownership):
    client, seen = upstream_log
    await publish([OTP], company="acme", mode="block")
    challenge = uuid.uuid4().hex[:16]
    await redis.set(keys.challenge(challenge), keys.digest("c1@acme.test"))
    responses = await asyncio.gather(*[
        client.post("/auth/otp", json={"challenge_id": challenge, "code": f"{n:06}"}) for n in range(20)])
    statuses = sorted(r.status_code for r in responses)
    assert statuses == [200] * 5 + [429] * 15 and len(seen) == 5, statuses


async def test_otp_is_locked_on_the_sixth_attempt(upstream_log, publish):
    client, _ = upstream_log
    await publish([OTP])
    challenge = uuid.uuid4().hex[:16]
    statuses = []
    for _ in range(6):
        response = await client.post("/auth/otp", json={"challenge_id": challenge, "code": "000000"})
        statuses.append(response.status_code)
    assert statuses[5] == 429, statuses


async def test_tokens_passwords_and_otp_codes_stay_out_of_events_and_logs(upstream_log, publish, redis, token,
                                                                           caplog):
    client, _ = upstream_log
    await publish([LOGIN, OTP, PRODUCTS])
    caplog.set_level(logging.DEBUG)
    password = f"Pw-{uuid.uuid4().hex}"
    email = "c1-" + uuid.uuid4().hex[:8] + "@acme.test"
    access = token()
    await client.post("/auth/login", json={"email": email, "password": password})
    await client.post("/auth/otp", json={"challenge_id": "abc123", "code": "424242"})
    await client.get("/products", headers={"Authorization": f"Bearer {access}"})
    stored = "\n".join(f["e"] for _, f in await redis.xrange(keys.EVENTS))
    log_text = caplog.text + stored
    for secret in (password, email, "424242", access):
        assert secret not in log_text
