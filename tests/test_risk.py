"""Adaptive rate limit and automatic revocation (gateway/checks/risk.py), in process with fakeredis."""
import asyncio
import json

import jwt

from common import keys
from common.events import session_ref
from common.rules import Rule

ME = Rule(operation="GET /me", method="GET", path="/me", roles=["customer", "admin"], sensitivity="normal",
          approved=True)
ADMIN = Rule(operation="GET /admin/users", method="GET", path="/admin/users", roles=["admin"],
             sensitivity="normal", approved=True)


def limited(limit: int) -> Rule:
    return ME.model_copy(update={"rate_limit_per_min": limit})


async def decisions(redis):
    return [json.loads(f["e"]) for _, f in await redis.xrange(keys.EVENTS)
            if json.loads(f["e"])["kind"] == "decision"]


def auth(token, **extra):
    return {"Authorization": f"Bearer {token(**extra)}"}


def _sid(authorization: str) -> str:
    return jwt.decode(authorization.split()[1], options={"verify_signature": False})["sid"]


async def test_limit_gives_429_and_is_per_user(client, publish, token):
    await publish([limited(3)], company="acme", mode="block")
    c1 = auth(token)
    assert [(await client.get("/me", headers=c1)).status_code for _ in range(3)] == [200, 200, 200]
    assert (await client.get("/me", headers=c1)).status_code == 429
    other = auth(token, user="u-acme-c2")
    assert (await client.get("/me", headers=other)).status_code == 200


async def test_risk_level_one_halves_the_limit(client, publish, token, redis):
    await publish([limited(4)], company="acme", mode="block")
    await redis.set(keys.risk("acme", "u-acme-c1"), 1)
    headers = auth(token)
    assert [(await client.get("/me", headers=headers)).status_code for _ in range(3)] == [200, 200, 429]


async def test_risk_level_two_quarters_the_limit(client, publish, token, redis):
    await publish([limited(8)], company="acme", mode="block")
    await redis.set(keys.risk("acme", "u-acme-c1"), 2)
    headers = auth(token)
    assert [(await client.get("/me", headers=headers)).status_code for _ in range(3)] == [200, 200, 429]


async def test_rate_scale_env_applies(client, publish, token, monkeypatch):
    monkeypatch.setenv("HORKOS_RATE_SCALE", "0.5")
    await publish([limited(4)], company="acme", mode="block")
    headers = auth(token)
    assert [(await client.get("/me", headers=headers)).status_code for _ in range(3)] == [200, 200, 429]


async def test_one_high_denial_counts_once(client, publish, token, redis):
    await publish([ME, ADMIN], company="acme", mode="block")
    assert (await client.get("/admin/users", headers=auth(token))).status_code == 403
    assert await redis.get(keys.risk("acme", "u-acme-c1")) == "1"


async def test_third_high_denial_revokes_the_session(client, publish, token, redis):
    await publish([ME, ADMIN], company="acme", mode="block")
    headers = auth(token)
    for _ in range(2):
        assert (await client.get("/admin/users", headers=headers)).status_code == 403
    third = await client.get("/admin/users", headers=headers)
    assert third.status_code == 403
    assert (await decisions(redis))[-1]["decision"] == "revoke"
    assert await redis.exists(keys.revoked("acme", session_ref(_sid(headers["Authorization"]))))
    assert (await client.get("/me", headers=headers)).status_code == 401


async def test_second_revocation_locks_the_user(client, publish, token, redis):
    await publish([ME, ADMIN], company="acme", mode="block")
    first = auth(token)
    for _ in range(3):
        await client.get("/admin/users", headers=first)
    second = auth(token)                        # new session; the 4th denial revokes it again
    assert (await client.get("/admin/users", headers=second)).status_code == 403
    assert await redis.exists(keys.lock("acme", "u-acme-c1"))
    assert (await client.get("/me", headers=auth(token))).status_code == 403
    assert (await client.get("/me", headers=auth(token, user="u-acme-c2"))).status_code == 200


async def test_alert_mode_never_refuses_because_of_consequences(client, publish, token, redis):
    await publish([ME, ADMIN], company="acme", mode="alert")
    headers = auth(token)
    for _ in range(3):
        await client.get("/admin/users", headers=headers)
    assert (await client.get("/me", headers=headers)).status_code == 200
    assert not await redis.exists(keys.lock("acme", "u-acme-c1"))
    assert await redis.exists(keys.shadow(keys.revoked("acme", session_ref(_sid(headers["Authorization"])))))
    assert not await redis.exists(keys.revoked("acme", session_ref(_sid(headers["Authorization"]))))
    assert await redis.get(keys.shadow(keys.risk("acme", "u-acme-c1"))) == "3"


async def test_alert_mode_limit_is_recorded_as_would_block(client, publish, token, redis):
    await publish([limited(2)], company="acme", mode="alert")
    headers = auth(token)
    statuses = [(await client.get("/me", headers=headers)).status_code for _ in range(3)]
    assert statuses == [200, 200, 200]
    assert (await decisions(redis))[-1]["decision"] == "would_block"


async def test_parallel_denials_from_one_session_are_one_revocation(client, publish, token, redis):
    await publish([ME, ADMIN], company="acme", mode="block")
    headers = auth(token)
    await asyncio.gather(*(client.get("/admin/users", headers=headers) for _ in range(8)))
    assert await redis.exists(keys.revoked("acme", session_ref(_sid(headers["Authorization"]))))
    assert not await redis.exists(keys.lock("acme", "u-acme-c1"))


async def test_clearing_the_revocation_count_prevents_an_immediate_relock(client, publish, token, redis):
    await publish([ME, ADMIN], company="acme", mode="block")
    first = auth(token)
    for _ in range(3):
        await client.get("/admin/users", headers=first)
    user = ("acme", "u-acme-c1")
    assert await redis.get(keys.revocations(*user)) == "1"
    await redis.delete(keys.lock(*user), keys.risk(*user), keys.revocations(*user))     # what unblock must do
    second = auth(token)
    for _ in range(3):
        await client.get("/admin/users", headers=second)
    assert not await redis.exists(keys.lock(*user))
