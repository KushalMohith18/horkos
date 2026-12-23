"""Double coupon use, OTP lock, and no token, password or OTP in events or logs."""
import asyncio
import logging
import uuid

from common import keys
from common.rules import ObjectRef, Rule

COUPON = Rule(operation="POST /coupons/apply", method="POST", path="/coupons/apply", roles=["customer"],
              flow="coupon", object_refs=[ObjectRef(type="order", location="body", name="order_id")], approved=True)
OTP = Rule(operation="POST /auth/otp", method="POST", path="/auth/otp", public=True, flow="otp",
           sensitivity="sensitive", approved=True)
LOGIN = Rule(operation="POST /auth/login", method="POST", path="/auth/login", public=True, flow="login",
             sensitivity="sensitive", approved=True)
PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)


async def test_parallel_coupon_redeem_succeeds_once(client, publish, token):
    await publish([COUPON], company="acme", mode="block")
    auth = {"Authorization": f"Bearer {token(user='u-acme-c1')}"}
    body = {"order_id": "ord-1001", "code": "WELCOME10"}
    responses = await asyncio.gather(*[client.post("/coupons/apply", json=body, headers=auth) for _ in range(5)])
    statuses = [r.status_code for r in responses]
    assert statuses.count(200) == 1, statuses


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
