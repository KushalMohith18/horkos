"""Explicit sharing API, /admin/v1/shares (admin/routes_shares.py). In process, fakeredis."""
import json
import time

import fakeredis
import httpx
import pytest

from admin import auth, routes_rules
from admin.app import create_app
from common import keys

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-acme-viewer-1"},
    {"username": "globex-admin", "company": "globex", "role": "admin", "password": "pw-globex-admin-1"},
]
P = "/admin/v1/shares"
GRANTEE_EMAIL = "bob@acme.test"
GRANTEE = "u-acme-2"


@pytest.fixture
async def redis():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
async def app(redis, tmp_path):
    app = create_app(redis=redis, db_path=str(tmp_path / "shares.db"), users=USERS)
    await routes_rules.on_startup(app)
    await redis.hset(keys.owner("order", "ord-1"), mapping={"company": "acme", "owner": "u-acme-1"})
    await redis.hset(keys.owner("order", "ord-9"), mapping={"company": "globex", "owner": "u-globex-1"})
    await redis.hset(keys.account(GRANTEE_EMAIL), mapping={"company": "acme", "user_id": GRANTEE})
    await redis.hset(keys.account("eve@globex.test"), mapping={"company": "globex", "user_id": "u-globex-1"})
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


async def session(app, username: str, company: str, role: str, fresh: bool = True) -> dict:
    rec = await auth.create_session(app.state.redis, {"username": username, "company": company, "role": role,
                                                      "acct_version": 0})
    if not fresh:
        await app.state.redis.set(auth._key(rec["token"]), json.dumps({**rec["record"], "mfa_at": 0}), keepttl=True)
    return {"Cookie": f"{auth.COOKIE}={rec['token']}", "X-CSRF-Token": rec["record"]["csrf"]}


@pytest.fixture
async def admin(app):
    return await session(app, "acme-admin", "acme", "admin")


def body(**changes) -> dict:
    data = {"type": "order", "id": "ord-1", "email": GRANTEE_EMAIL, "level": "read",
            "reason": "support ticket 17", "expires_at": int(time.time()) + 3600}
    data.update(changes)
    return data


async def test_admin_creates_read_grant_the_gateway_reads(client, redis, admin):
    response = await client.post(P, json=body(), headers=admin)
    assert response.status_code == 201
    grant = await redis.hgetall(keys.grant("acme", "order", "ord-1", GRANTEE))
    assert grant["company"] == "acme" and grant["user"] == GRANTEE and grant["level"] == "read"
    assert grant["grant_id"] == response.json()["id"]
    assert 0 < await redis.ttl(keys.grant("acme", "order", "ord-1", GRANTEE)) <= 3600


async def test_create_and_withdraw_are_audited_and_withdraw_removes_grant(client, redis, app, admin):
    grant_id = (await client.post(P, json=body(level="update"), headers=admin)).json()["id"]
    listed = (await client.get(P, headers=admin)).json()["items"]
    assert [(i["id"], i["level"], i["user_id"]) for i in listed] == [(grant_id, "update", GRANTEE)]
    response = await client.delete(f"{P}/{grant_id}", headers=admin)
    assert response.status_code == 204
    assert await redis.exists(keys.grant("acme", "order", "ord-1", GRANTEE)) == 0
    assert (await client.get(P, headers=admin)).json()["items"] == []
    actions = [row["action"] for row in app.state.store.audit_list("acme", None, 10)]
    assert "share.create" in actions and "share.withdraw" in actions


async def test_record_of_another_company_is_not_found(client, admin, redis):
    response = await client.post(P, json=body(id="ord-9"), headers=admin)
    assert response.status_code == 404
    assert await redis.exists(keys.grant("acme", "order", "ord-9", GRANTEE)) == 0


async def test_grantee_of_another_company_is_not_found(client, app, redis, admin):
    response = await client.post(P, json=body(email="eve@globex.test"), headers=admin)
    assert response.status_code == 404
    assert await redis.keys("h:*:grant:*") == []


async def test_other_company_cannot_withdraw_a_grant(client, app, admin):
    grant_id = (await client.post(P, json=body(), headers=admin)).json()["id"]
    globex = await session(app, "globex-admin", "globex", "admin")
    assert (await client.delete(f"{P}/{grant_id}", headers=globex)).status_code == 404
    assert (await client.get(P, headers=globex)).json()["items"] == []


async def test_viewer_is_refused(client, app):
    viewer = await session(app, "acme-viewer", "acme", "viewer")
    assert (await client.post(P, json=body(), headers=viewer)).status_code == 403
    assert (await client.get(P, headers=viewer)).status_code == 403


async def test_write_without_fresh_second_factor_is_refused(client, app):
    stale = await session(app, "acme-admin", "acme", "admin", fresh=False)
    assert (await client.post(P, json=body(), headers=stale)).status_code == 403


async def test_write_without_csrf_token_is_refused(client, admin):
    headers = {"Cookie": admin["Cookie"]}
    assert (await client.post(P, json=body(), headers=headers)).status_code == 403


@pytest.mark.parametrize("missing", ["reason", "expires_at"])
async def test_reason_and_expiry_are_required(client, admin, missing):
    data = body()
    del data[missing]
    assert (await client.post(P, json=data, headers=admin)).status_code == 422


async def test_blank_reason_is_refused(client, admin):
    assert (await client.post(P, json=body(reason="   "), headers=admin)).status_code == 422


async def test_expiry_in_the_past_is_refused(client, admin):
    assert (await client.post(P, json=body(expires_at=int(time.time()) - 1), headers=admin)).status_code == 422


async def test_delete_level_does_not_exist(client, admin):
    assert (await client.post(P, json=body(level="delete"), headers=admin)).status_code == 422


async def test_unknown_field_is_refused(client, admin):
    assert (await client.post(P, json=body(company="globex"), headers=admin)).status_code == 422
