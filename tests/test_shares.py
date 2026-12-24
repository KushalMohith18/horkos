"""Explicit sharing API, /admin/v1/shares (admin/routes_shares.py). In process, fakeredis."""
import asyncio
import json
import time

import fakeredis
import httpx
import pytest
from redis.exceptions import RedisError

from admin import auth, routes_rules, routes_shares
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


def actions(app) -> list[str]:
    return [row["action"] for row in app.state.store.audit_list("acme", None, 100)]


@pytest.mark.parametrize("expires_at", [10**20, 10**400, "PLUS_ONE_YEAR"])
async def test_expiry_beyond_one_year_is_refused(client, admin, redis, expires_at):
    if expires_at == "PLUS_ONE_YEAR":
        expires_at = int(time.time()) + routes_shares.MAX_GRANT_SECONDS + 60
    response = await client.post(P, json=body(expires_at=expires_at), headers=admin)
    assert response.status_code == 422
    assert await redis.keys("h:*:grant:*") == []
    assert (await client.get(P, headers=admin)).status_code == 200  # the company's list still works


async def test_expiry_at_one_year_is_accepted(client, admin):
    expires_at = int(time.time()) + routes_shares.MAX_GRANT_SECONDS - 60
    assert (await client.post(P, json=body(expires_at=expires_at), headers=admin)).status_code == 201


async def test_second_grant_for_same_record_and_user_is_refused(client, app, redis, admin):
    first = (await client.post(P, json=body(), headers=admin)).json()["id"]
    second = await client.post(P, json=body(level="update"), headers=admin)
    assert second.status_code == 409
    assert (await client.delete(f"{P}/{first}", headers=admin)).status_code == 204  # the first id still works
    assert await redis.exists(keys.grant("acme", "order", "ord-1", GRANTEE)) == 0
    assert "share.create.refused" in actions(app)


async def test_grant_can_be_recreated_after_withdrawal(client, admin):
    first = (await client.post(P, json=body(), headers=admin)).json()["id"]
    await client.delete(f"{P}/{first}", headers=admin)
    assert (await client.post(P, json=body(level="update"), headers=admin)).status_code == 201


async def test_withdraw_of_a_grant_replaced_during_the_request_is_refused_and_not_audited(
        client, app, redis, admin, monkeypatch):
    grant_id = (await client.post(P, json=body(), headers=admin)).json()["id"]
    key = keys.grant("acme", "order", "ord-1", GRANTEE)
    real_find = routes_shares._find

    async def racing_find(r, company, gid):
        found = await real_find(r, company, gid)
        await r.hset(key, "grant_id", "g-newer")  # a concurrent create takes the key
        return found

    monkeypatch.setattr(routes_shares, "_find", racing_find)
    assert (await client.delete(f"{P}/{grant_id}", headers=admin)).status_code == 404
    assert await redis.hget(key, "grant_id") == "g-newer"
    assert "share.withdraw" not in actions(app)


async def test_refused_cross_company_create_is_audited(client, app, admin):
    assert (await client.post(P, json=body(id="ord-9"), headers=admin)).status_code == 404
    assert (await client.post(P, json=body(email="eve@globex.test"), headers=admin)).status_code == 404
    assert actions(app).count("share.create.refused") == 2


async def test_withdraw_of_unknown_id_is_audited(client, app, admin):
    assert (await client.delete(f"{P}/no-such-grant", headers=admin)).status_code == 404
    assert "share.withdraw.refused" in actions(app)


async def test_audit_failure_grants_nothing(client, app, redis, admin, monkeypatch):
    def broken(*_args, **_kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(app.state.store, "audit", broken)
    with pytest.raises(RuntimeError):
        await client.post(P, json=body(), headers=admin)
    assert await redis.keys("h:*:grant:*") == []
    assert app.state.store.conn.execute("SELECT COUNT(*) FROM grants").fetchone()[0] == 0


def break_redis_writes(redis, monkeypatch):
    """Grant-key writes fail; session and other pipelines still work."""
    real_pipeline = redis.pipeline

    def pipeline(*args, **kwargs):
        pipe = real_pipeline(*args, **kwargs)
        real_execute = pipe.execute

        async def execute(*_args, **_kwargs):
            if any(":grant:" in str(args) for args, _ in pipe.command_stack):
                raise RedisError("connection lost")
            return await real_execute()

        pipe.execute = execute
        return pipe

    monkeypatch.setattr(redis, "pipeline", pipeline)


async def test_redis_failure_on_create_is_logged_and_not_granted(client, app, redis, admin, monkeypatch):
    break_redis_writes(redis, monkeypatch)
    assert (await client.post(P, json=body(), headers=admin)).status_code == 503
    assert await redis.keys("h:*:grant:*") == []
    assert "share.create.aborted" in actions(app)
    row = app.state.store.conn.execute("SELECT withdrawn_at FROM grants").fetchone()
    assert row[0] is not None


async def test_redis_failure_on_withdraw_keeps_withdrawal_and_retry_works(client, app, redis, admin, monkeypatch):
    grant_id = (await client.post(P, json=body(), headers=admin)).json()["id"]
    break_redis_writes(redis, monkeypatch)
    assert (await client.delete(f"{P}/{grant_id}", headers=admin)).status_code == 503
    assert "share.withdraw.aborted" in actions(app)
    monkeypatch.undo()
    assert (await client.delete(f"{P}/{grant_id}", headers=admin)).status_code == 204


async def test_reconcile_removes_a_withdrawn_grant_restored_from_a_snapshot(client, app, redis, admin):
    grant_id = (await client.post(P, json=body(), headers=admin)).json()["id"]
    key = keys.grant("acme", "order", "ord-1", GRANTEE)
    snapshot = await redis.hgetall(key)
    await client.delete(f"{P}/{grant_id}", headers=admin)
    await redis.hset(key, mapping=snapshot)  # Redis restored from an older snapshot
    await routes_shares.reconcile(app)
    assert await redis.exists(key) == 0


async def test_reconcile_restores_a_live_grant_lost_from_redis(client, app, redis, admin):
    grant_id = (await client.post(P, json=body(), headers=admin)).json()["id"]
    key = keys.grant("acme", "order", "ord-1", GRANTEE)
    await redis.delete(key)
    await routes_shares.reconcile(app)
    assert await redis.hget(key, "grant_id") == grant_id
    assert 0 < await redis.ttl(key) <= 3600


async def test_viewer_cannot_withdraw(client, app, admin):
    grant_id = (await client.post(P, json=body(), headers=admin)).json()["id"]
    viewer = await session(app, "acme-viewer", "acme", "viewer")
    assert (await client.delete(f"{P}/{grant_id}", headers=viewer)).status_code == 403
    assert (await client.get(P, headers=admin)).json()["items"][0]["id"] == grant_id


async def test_withdraw_without_fresh_second_factor_is_refused(client, app, admin):
    grant_id = (await client.post(P, json=body(), headers=admin)).json()["id"]
    stale = await session(app, "acme-admin", "acme", "admin", fresh=False)
    assert (await client.delete(f"{P}/{grant_id}", headers=stale)).status_code == 403
    assert (await client.get(P, headers=admin)).json()["items"][0]["id"] == grant_id


async def test_withdraw_without_csrf_token_is_refused(client, app, admin):
    grant_id = (await client.post(P, json=body(), headers=admin)).json()["id"]
    assert (await client.delete(f"{P}/{grant_id}", headers={"Cookie": admin["Cookie"]})).status_code == 403
    assert (await client.get(P, headers=admin)).json()["items"][0]["id"] == grant_id


async def test_grant_lost_from_redis_can_still_be_withdrawn(client, app, redis, admin):
    grant_id = (await client.post(P, json=body(), headers=admin)).json()["id"]
    await redis.delete(keys.grant("acme", "order", "ord-1", GRANTEE))
    assert (await client.delete(f"{P}/{grant_id}", headers=admin)).status_code == 204
    await routes_shares.reconcile(app)
    assert await redis.keys("h:*:grant:*") == []


async def test_superseded_grant_is_never_restored(client, app, redis, admin):
    key = keys.grant("acme", "order", "ord-1", GRANTEE)
    await client.post(P, json=body(level="update"), headers=admin)
    await redis.delete(key)  # lost by Redis, then granted again at a lower level
    second = (await client.post(P, json=body(), headers=admin)).json()["id"]
    await client.delete(f"{P}/{second}", headers=admin)
    await routes_shares.reconcile(app)
    assert await redis.exists(key) == 0


async def test_sweep_removes_a_restored_grant_while_running_and_survives_errors(
        client, app, redis, admin, monkeypatch):
    grant_id = (await client.post(P, json=body(), headers=admin)).json()["id"]
    key = keys.grant("acme", "order", "ord-1", GRANTEE)
    snapshot = await redis.hgetall(key)
    await client.delete(f"{P}/{grant_id}", headers=admin)
    await redis.hset(key, mapping=snapshot)
    real, calls = routes_shares.reconcile, []

    async def flaky(app_):
        calls.append(1)
        if len(calls) == 1:
            raise RedisError("connection lost")
        await real(app_)

    monkeypatch.setattr(routes_shares, "SWEEP_SECONDS", 0.01)
    monkeypatch.setattr(routes_shares, "reconcile", flaky)
    task = asyncio.create_task(routes_shares.sweep(app))
    for _ in range(200):
        if not await redis.exists(key):
            break
        await asyncio.sleep(0.01)
    task.cancel()
    assert await redis.exists(key) == 0
    assert "share.reconcile.removed" in actions(app)


async def test_type_without_grant_route_is_refused_and_writes_nothing(app, client, redis, admin):
    for type_ in ("invoice", "payment", "user", "account"):
        response = await client.post(P, json=body(type=type_), headers=admin)
        assert response.status_code == 422, type_
    assert await redis.keys("h:acme:grant:*") == []
    assert actions(app).count("share.create.refused") == 4
