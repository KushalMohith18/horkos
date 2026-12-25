"""#168: automatic session revocations and locks after Redis loss. Admin store and rebuild (routes_rules.repair) on
PostgreSQL from tests/pg.py; gateway risk check and gateway rebuild on tests/pg_fake.py; fakeredis, in process. No Docker.

Revocations and locks written to PostgreSQL (by the gateway or the event writer) must be restored. A failed gateway
write followed by a Redis loss before the event writer stores the event is the accepted risk in README.md; the last
gateway test pins that boundary.
"""
import asyncio
import json
import time
from pathlib import Path

import pytest

from admin import routes_rules
from admin.app import create_app
from common import keys
from common.events import Event, session_ref
from common.rules import Rule
from gateway import rebuild

USERS = [{"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"}]
README = Path(__file__).resolve().parents[1] / "README.md"
ME = Rule(operation="GET /me", method="GET", path="/me", roles=["customer", "admin"], sensitivity="normal",
          approved=True)
ADMIN = Rule(operation="GET /admin/users", method="GET", path="/admin/users", roles=["admin"],
             sensitivity="normal", approved=True)


@pytest.fixture
async def app(redis, pg):
    app = create_app(redis=redis, **pg.dsns(), users=USERS)
    await routes_rules.on_startup(app)
    return app


def revoke_event(sid: str, user: str, ts: float) -> Event:
    # What the gateway emits for an automatic revocation (gateway/checks/risk.py, decision "revoke").
    return Event(request_id=f"r-{sid}", company="acme", user_id=user, role="customer", session_ref=sid,
                 operation="GET /orders/{id}", decision="revoke", ts=ts)


async def test_recorded_automatic_revocation_is_restored_after_redis_loss(app, redis):
    ev = revoke_event("s-168-recorded", "u-168", time.time())
    app.state.store.ingest([ev.model_dump_json()], "1-0", ["1-0"])   # the event writer's path into PostgreSQL
    await redis.flushall()                                            # Redis loss
    await routes_rules.repair(app)                                    # the rebuild before the gateway serves again
    assert 0 < await redis.ttl(keys.revoked("acme", "s-168-recorded")) <= keys.REVOKE_TTL


async def test_recorded_automatic_lock_is_restored_after_redis_loss(app, redis):
    now = time.time()
    store = app.state.store
    for sid, ts in (("s-168-l1", now - 100), ("s-168-l2", now - 50)):   # two revocations within the hour lock the user
        store.ingest([revoke_event(sid, "u-168-locked", ts).model_dump_json()], f"{ts}", [f"{sid}:{ts}"])
    await redis.flushall()
    await routes_rules.repair(app)
    assert 0 < await redis.ttl(keys.lock("acme", "u-168-locked")) <= keys.LOCK_TTL


async def publish_rules(redis):
    """The access table and company rules after a Redis loss, without the ready marker (the rebuild sets it)."""
    data = json.dumps([r.model_dump() for r in [ME, ADMIN]])
    await redis.set(keys.routes(), data)
    await redis.incr(keys.routes_version())
    await redis.set(keys.rules("acme"), data)
    await redis.hset(keys.settings("acme"), mapping={"mode": "block", "config_version": "1"})


async def wait_ready(redis):
    for _ in range(200):
        if await redis.get(rebuild.ready_key("acme")) == await rebuild.run_id(redis):
            return
        await asyncio.sleep(0.01)
    raise AssertionError("rebuild did not set the ready marker")


async def test_gateway_revocation_is_restored_by_rebuild_after_redis_loss(client, publish, token, redis, fake_pg, monkeypatch):
    monkeypatch.setattr(rebuild, "REBUILD_WAIT", 0)
    # Gateway risk check (3rd high denial) writes the revocation to PostgreSQL; the rebuild restores it after the loss.
    await publish([ME, ADMIN], company="acme", mode="block")
    headers = {"Authorization": f"Bearer {token(sid='s-168-gw')}"}
    for _ in range(3):
        assert (await client.get("/admin/users", headers=headers)).status_code == 403
    assert [row[1] for row in fake_pg.revocations] == [session_ref("s-168-gw")]

    await redis.flushall()                                       # Redis loss
    await publish_rules(redis)
    assert (await client.get("/me", headers=headers)).status_code == 503   # refused until the rebuild is done
    await wait_ready(redis)
    assert (await client.get("/me", headers=headers)).status_code == 401


async def test_failed_gateway_write_then_redis_loss_is_the_accepted_risk(client, publish, token, redis, fake_pg, monkeypatch):
    monkeypatch.setattr(rebuild, "REBUILD_WAIT", 0)
    # Accepted risk (README.md, known limits): the gateway's PostgreSQL write fails, Redis is lost before the event
    # writer stores the event, so nothing in PostgreSQL holds the revocation. If this is fixed, flip the last assert
    # and update the README.
    await publish([ME, ADMIN], company="acme", mode="block")
    headers = {"Authorization": f"Bearer {token(sid='s-168-failed')}"}
    fake_pg.down = True
    for _ in range(3):
        await client.get("/admin/users", headers=headers)
    fake_pg.down = False
    assert await redis.exists(keys.revoked("acme", session_ref("s-168-failed")))
    assert fake_pg.revocations == []

    await redis.flushall()                                       # Redis loss
    await publish_rules(redis)
    assert (await client.get("/me", headers=headers)).status_code == 503
    await wait_ready(redis)
    assert (await client.get("/me", headers=headers)).status_code == 200


def test_readme_records_the_failed_write_risk():
    text = " ".join(README.read_text(encoding="utf-8").split())
    assert "Accepted risk: if the gateway's PostgreSQL write of an automatic session revocation or lock fails" in text
    assert "before the event writer stores that event in PostgreSQL" in text

