"""OTP attempt lock, code request flood and challenge bookkeeping (FR-09), in process with fakeredis."""
import asyncio
import uuid

import httpx
import pytest

from common import keys
from common.rules import Rule
from gateway.app import create_app as gateway_app

HMAC_KEY = uuid.uuid4().hex.encode()
EMAIL = "buyer@example.com"
OTP = Rule(operation="POST /auth/otp", method="POST", path="/auth/otp", public=True, flow="otp",
           sensitivity="sensitive", approved=True)
LOGIN = Rule(operation="POST /auth/login", method="POST", path="/auth/login", public=True, flow="login",
             sensitivity="sensitive", approved=True)
RESEND = Rule(operation="POST /auth/otp/resend", method="POST", path="/auth/otp/resend", public=True,
              flow="otp_resend", sensitivity="sensitive", approved=True)
RULES = [OTP, LOGIN, RESEND]


@pytest.fixture
async def gw(redis, keypair, publish, monkeypatch):
    """Gateway in front of a scripted backend. state['status'] and state['body'] are what the backend returns."""
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    state = {"status": 401, "body": {}, "hits": 0}

    def backend(request: httpx.Request) -> httpx.Response:
        state["hits"] += 1
        return httpx.Response(state["status"], json=state["body"])

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC_KEY)
    state["app"] = app
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as client:
        yield client, state
    await upstream.aclose()


async def seed(redis, challenge_id: str, email: str = EMAIL, company: str = "acme"):
    """Account record and an open challenge, as login would have written them."""
    await redis.hset(keys.account(email), mapping={"company": company, "user_id": "u-acme-c1"})
    await redis.set(keys.challenge(challenge_id), keys.digest(email), ex=600)


async def try_code(client, challenge_id: str):
    return await client.post("/auth/otp", json={"challenge_id": challenge_id, "code": "000000"})


@pytest.mark.parametrize("mode", ["alert", "block"])
async def test_sixth_try_is_locked_and_not_forwarded(gw, publish, redis, mode):
    client, state = gw
    await publish(RULES, company="acme", mode=mode)
    await seed(redis, "c-1")
    statuses = [(await try_code(client, "c-1")).status_code for _ in range(6)]
    assert statuses[:5] == [401] * 5
    assert statuses[5] == 429 and state["hits"] == 5          # enforced in both modes


async def test_parallel_tries_forward_exactly_five(gw, publish, redis):
    client, state = gw
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    responses = await asyncio.gather(*[try_code(client, "c-1") for _ in range(20)])
    assert sorted(r.status_code for r in responses) == [401] * 5 + [429] * 15
    assert state["hits"] == 5


async def test_new_code_does_not_reset_account_count(gw, publish, redis):
    client, state = gw
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    await seed(redis, "c-2")
    for _ in range(3):
        await try_code(client, "c-1")
    for _ in range(2):
        await try_code(client, "c-2")
    assert (await try_code(client, "c-2")).status_code == 429
    assert state["hits"] == 5


async def test_unknown_challenge_is_counted_per_challenge_and_ip(gw, publish, redis, monkeypatch):
    client, state = gw
    monkeypatch.setenv("HORKOS_OTP_IP_TRIES", "3")
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-known")                                  # gives the company for the route table only
    statuses = [(await try_code(client, f"unknown-{i}")).status_code for i in range(4)]
    assert statuses == [401, 401, 401, 429] and state["hits"] == 3


async def test_login_request_flood_is_limited_per_account(gw, publish, redis, monkeypatch):
    client, state = gw
    monkeypatch.setenv("HORKOS_OTP_ACCOUNT_REQUESTS", "2")
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    state["status"] = 200                                   # correct password: each one sends a code
    statuses = [(await client.post("/auth/login", json={"email": EMAIL, "password": "x"})).status_code
                for _ in range(3)]
    assert statuses == [200, 200, 429] and state["hits"] == 2


async def login(client, email: str = EMAIL, headers: dict | None = None):
    return await client.post("/auth/login", json={"email": email, "password": "x"}, headers=headers)


async def test_wrong_passwords_from_one_address_do_not_lock_the_account_for_another(gw, publish, redis):
    client, state = gw
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    assert [(await login(client)).status_code for _ in range(6)] == [401] * 5 + [429]   # the attacker's address
    other = httpx.AsyncClient(transport=httpx.ASGITransport(app=state["app"], client=("10.0.0.2", 1234)),
                              base_url="http://gateway")
    state["status"] = 200
    assert (await login(other)).status_code == 200          # the owner, from another address
    await other.aclose()


async def test_wrong_passwords_from_many_addresses_hit_the_account_total(gw, publish, redis, monkeypatch):
    monkeypatch.setenv("HORKOS_OTP_ACCOUNT_FAILS", "3")
    client, state = gw
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    statuses = []
    for i in range(4):
        addr = httpx.AsyncClient(transport=httpx.ASGITransport(app=state["app"], client=(f"10.0.1.{i}", 1)),
                                 base_url="http://gateway")
        statuses.append((await login(addr)).status_code)
        await addr.aclose()
    assert statuses == [401, 401, 401, 429] and state["hits"] == 3


@pytest.mark.parametrize("status, forwarded", [(401, 5), (200, 5)])
async def test_parallel_logins_cannot_pass_a_limit(gw, publish, redis, status, forwarded):
    client, state = gw
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    state["status"] = status                                # wrong passwords, then code flooding
    responses = await asyncio.gather(*[login(client) for _ in range(20)])
    assert sorted(r.status_code for r in responses) == [status] * forwarded + [429] * 15
    assert state["hits"] == forwarded


async def test_backend_error_on_login_keeps_the_failure_counts(gw, publish, redis):
    client, state = gw
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    state["status"] = 500                                   # may be a wrong password: it must not reset the count
    assert [(await login(client)).status_code for _ in range(8)] == [500] * 5 + [429] * 3
    account = keys.digest(EMAIL)
    assert await redis.get(keys.otp("login", f"{account}|127.0.0.1")) == "5"
    assert await redis.get(keys.otp("login", account)) == "5"
    sent = keys.otp("resend", account)                      # no code was sent, so the request is not counted
    assert await redis.get(sent) is None
    assert await redis.get(keys.otp("resend", f"pending:{account}")) == "0"


async def test_trusted_proxy_hop_makes_the_client_address_the_proxy_appended_one(gw, publish, redis, monkeypatch):
    monkeypatch.setenv("HORKOS_TRUSTED_PROXY_HOPS", "1")
    client, state = gw
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    attacker = {"x-forwarded-for": "10.0.2.2, 10.0.1.1"}   # the left entry is client-supplied: owner's address spoofed
    assert [(await login(client, headers=attacker)).status_code for _ in range(6)] == [401] * 5 + [429]
    state["status"] = 200
    owner = {"x-forwarded-for": "10.0.2.2"}                 # the proxy appended the owner's own address
    assert (await login(client, headers=owner)).status_code == 200


async def test_request_flood_is_a_fixed_window(gw, publish, redis, monkeypatch):
    client, state = gw
    monkeypatch.setenv("HORKOS_OTP_ACCOUNT_REQUESTS", "2")
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    state["status"] = 200
    for _ in range(2):
        await login(client)
    account, ip = keys.otp("resend", keys.digest(EMAIL)), keys.otp("resend", "ip:127.0.0.1")
    await redis.expire(account, 30)                 # as if most of the window had passed
    await redis.expire(ip, 30)
    assert (await login(client)).status_code == 429
    assert 0 < await redis.ttl(account) <= 30 and 0 < await redis.ttl(ip) <= 30


async def test_blocked_ip_does_not_count_against_the_account(gw, publish, redis, monkeypatch):
    client, state = gw
    monkeypatch.setenv("HORKOS_OTP_IP_REQUESTS", "2")
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    state["status"] = 200
    assert [(await login(client)).status_code for _ in range(8)] == [200] * 2 + [429] * 6
    assert state["hits"] == 2
    assert await redis.get(keys.otp("resend", keys.digest(EMAIL))) == "2"


async def test_resend_flood_is_limited_per_account(gw, publish, redis, monkeypatch):
    client, state = gw
    monkeypatch.setenv("HORKOS_OTP_ACCOUNT_REQUESTS", "2")
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    statuses = [(await client.post("/auth/otp/resend", json={"challenge_id": "c-1"})).status_code for _ in range(3)]
    assert statuses == [401, 401, 429] and state["hits"] == 2


async def test_locked_code_counter_lasts_ten_minutes_after_the_last_try(gw, publish, redis):
    client, _ = gw
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    for _ in range(6):
        await try_code(client, "c-1")
    for key in (keys.otp("challenge", "c-1"), keys.otp("account", keys.digest(EMAIL))):
        assert 590 < await redis.ttl(key) <= 600
        await redis.expire(key, 30)
    assert (await try_code(client, "c-1")).status_code == 429
    assert 590 < await redis.ttl(keys.otp("challenge", "c-1")) <= 600


async def test_login_stores_challenge_and_resend_keeps_the_account(gw, publish, redis):
    client, state = gw
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-old")
    state["status"], state["body"] = 200, {"challenge_id": "c-new"}
    await client.post("/auth/login", json={"email": EMAIL, "password": "x"})
    assert await redis.get(keys.challenge("c-new")) == keys.digest(EMAIL)
    assert 0 < await redis.ttl(keys.challenge("c-new")) <= 600

    state["body"] = {"challenge_id": "c-resent"}
    response = await client.post("/auth/otp/resend", json={"challenge_id": "c-new"})
    assert response.status_code == 200
    assert await redis.get(keys.challenge("c-resent")) == keys.digest(EMAIL)


async def test_failed_login_stores_no_challenge(gw, publish, redis):
    client, state = gw
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-old")
    state["status"], state["body"] = 401, {"error": "bad"}
    await client.post("/auth/login", json={"email": EMAIL, "password": "x"})
    assert await redis.get(keys.challenge("c-new")) is None


async def test_correct_codes_do_not_add_up_to_a_lock(gw, publish, redis):
    client, state = gw
    await publish(RULES, company="acme", mode="block")
    for i in range(8):                                      # one real user signing in again and again
        await seed(redis, f"c-{i}")
        state["status"] = 200
        assert (await try_code(client, f"c-{i}")).status_code == 200
    state["status"] = 401
    await seed(redis, "c-bad")
    assert [(await try_code(client, "c-bad")).status_code for _ in range(6)] == [401] * 5 + [429]


async def test_owner_is_not_blocked_while_a_wrong_password_burst_is_in_flight(redis, keypair, publish, monkeypatch):
    monkeypatch.setenv("HORKOS_CHECK_TIMEOUT_MS", "2000")
    release = asyncio.Event()

    async def backend(request: httpx.Request) -> httpx.Response:
        if b"wrong" in request.content:
            await release.wait()                            # the backend has not answered yet
            return httpx.Response(401, json={})
        return httpx.Response(200, json={})

    upstream = httpx.AsyncClient(transport=httpx.MockTransport(backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=keypair[1], hmac_key=HMAC_KEY)
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    attacker_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("10.0.1.1", 1)),
                                        base_url="http://gateway")
    owner_client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app, client=("10.0.0.2", 1234)),
                                     base_url="http://gateway")
    try:
        attacks = [asyncio.create_task(attacker_client.post("/auth/login", json={"email": EMAIL, "password": "wrong"}))
                   for _ in range(5)]
        await asyncio.sleep(0.2)
        owner_resp = await owner_client.post("/auth/login", json={"email": EMAIL, "password": "right"})
        release.set()
        await asyncio.gather(*attacks)
    finally:
        await attacker_client.aclose()
        await owner_client.aclose()
        await upstream.aclose()
    assert owner_resp.status_code == 200


async def test_parallel_correct_logins_from_many_addresses_stay_within_twice_the_code_limit(gw, publish, redis):
    client, state = gw
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    state["status"] = 200
    clients = [httpx.AsyncClient(transport=httpx.ASGITransport(app=state["app"], client=(f"10.0.3.{i}", 1)),
                                 base_url="http://gateway") for i in range(20)]
    statuses = [r.status_code for r in await asyncio.gather(*[login(c) for c in clients])]
    assert 5 <= statuses.count(200) <= 10 and state["hits"] == statuses.count(200)
    assert (await login(client)).status_code == 429          # the limit holds afterwards
    for c in clients:
        await c.aclose()


async def test_resend_shares_the_room_with_logins_in_flight(gw, publish, redis):
    client, state = gw
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    await redis.set(keys.otp("resend", f"pending:{keys.digest(EMAIL)}"), 10, ex=600)   # ten logins not answered yet
    response = await client.post("/auth/otp/resend", json={"challenge_id": "c-1"})
    assert response.status_code == 429 and state["hits"] == 0
    assert await redis.get(keys.otp("resend", keys.digest(EMAIL))) is None


async def test_lost_in_flight_reservation_frees_itself_within_a_minute(gw, publish, redis, monkeypatch):
    client, state = gw
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    state["status"] = 401
    async def lost_settle(*args):                           # a settle step that never ran (e.g. lost to a Redis error)
        return None
    monkeypatch.setattr("gateway.checks.otp._settle_login", lost_settle)
    await client.post("/auth/login", json={"email": EMAIL, "password": "x"})
    ttl = await redis.ttl(keys.otp("resend", f"pending:{keys.digest(EMAIL)}"))
    assert 0 < ttl <= 60


async def test_each_login_renews_the_in_flight_window(gw, publish, redis):
    client, state = gw
    await publish(RULES, company="acme", mode="block")
    await seed(redis, "c-1")
    state["status"] = 401
    pending = keys.otp("resend", f"pending:{keys.digest(EMAIL)}")
    await redis.set(pending, 1, ex=2)                       # an older login is still waiting, its window nearly over
    await client.post("/auth/login", json={"email": EMAIL, "password": "x"})
    assert await redis.ttl(pending) > 50 and await redis.get(pending) == "1"
