"""Dry run of a draft access rule (admin/routes_simulate.py, #52). In process, fakeredis.

Assumed endpoint, to be confirmed in docs/contracts.md: POST /admin/v1/simulate
  {user_id, role, operation, record: {type, id}} -> 200 {decision: "allow"|"deny", reasons: [code]}
Company admin with a fresh second factor and a CSRF token only.
"""
import json

import fakeredis
import httpx
import pytest

from admin import auth, routes_rules
from admin.app import create_app
from common import keys
from tests.test_admin_rules import USERS, P, rows

ME = "acme"


@pytest.fixture
async def redis():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
async def app(redis, pg):
    app = create_app(redis=redis, **pg.dsns(), users=USERS)
    await routes_rules.on_startup(app)
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


@pytest.fixture
async def admin(app):
    rec = await auth.create_session(app.state.redis, {"username": "acme-admin", "company": "acme", "role": "admin",
                                                      "acct_version": 0})
    return {"Cookie": f"{auth.COOKIE}={rec['token']}", "X-CSRF-Token": rec["record"]["csrf"]}


@pytest.fixture
async def owners(redis):
    """Records and the user each belongs to, one per company (keys.owner: hash company, owner)."""
    await redis.hset(keys.owner("order", "o-acme-1"), mapping={"company": "acme", "owner": "u-acme-c1"})
    await redis.hset(keys.owner("order", "o-globex-1"), mapping={"company": "globex", "owner": "u-globex-c1"})


async def draft_only_for_admins(client, headers) -> str:
    """Turn the order-read rule's draft roles to admin only. Returns its operation. Nothing is approved."""
    rule = next(i for i in (await rows(client, headers))["items"] if i["path"] == "/orders/{order_id}")
    r = await client.patch(f"{P}/access-rules/{rule['id']}", headers=headers, json={"version": 0, "roles": ["admin"]})
    assert r.status_code == 200
    return rule["operation"]


def simulate(client, headers, body: dict):
    return client.post(P + "/access-rules/simulate", headers=headers, json=body)


async def test_shows_what_the_draft_would_refuse(client, admin, owners):
    op = await draft_only_for_admins(client, admin)
    r = await simulate(client, admin, {"user_id": "u-acme-c1", "role": "customer", "operation": op,
                                        "record": {"type": "order", "id": "o-acme-1"}})
    assert r.status_code == 200
    body = r.json()
    assert body["decision"] == "deny"
    assert "ROLE_DENIED" in body["reasons"]


async def test_dry_run_writes_nothing_to_rules_counters_or_revocations(client, admin, owners, app, redis):
    op = await draft_only_for_admins(client, admin)

    async def state() -> dict:
        out = {}
        for key in await redis.keys("h:acme:*"):
            out[key] = await redis.get(key) if await redis.type(key) == "string" else await redis.hgetall(key)
        return out

    before = await state()
    published_before = await redis.get(keys.rules(ME))
    for role in ("customer", "admin"):
        r = await simulate(client, admin, {"user_id": "u-acme-c1", "role": role, "operation": op,
                                            "record": {"type": "order", "id": "o-acme-1"}})
        assert r.status_code == 200
    assert await redis.get(keys.rules(ME)) == published_before
    assert json.dumps(await state(), sort_keys=True) == json.dumps(before, sort_keys=True)
    assert all(i["approved"] is False for i in (await rows(client, admin))["items"])


async def test_another_companys_user_or_record_is_404(client, admin, owners):
    op = await draft_only_for_admins(client, admin)
    ok = await simulate(client, admin, {"user_id": "u-acme-c1", "role": "customer", "operation": op,
                                         "record": {"type": "order", "id": "o-acme-1"}})
    assert ok.status_code == 200, ok.text  # same-company request works, so the 404s below are not just a missing route
    r = await simulate(client, admin, {"user_id": "u-globex-c1", "role": "customer", "operation": op,
                                        "record": {"type": "order", "id": "o-acme-1"}})
    assert r.status_code == 404
    r = await simulate(client, admin, {"user_id": "u-acme-c1", "role": "customer", "operation": op,
                                        "record": {"type": "order", "id": "o-globex-1"}})
    assert r.status_code == 404
