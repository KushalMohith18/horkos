"""#168: automatic session revocations after Redis loss. Real admin store and rebuild (routes_rules.repair), PostgreSQL
from tests/pg.py, fakeredis, in process. No Docker.

Recorded revocations (written by the event writer to PostgreSQL) must be restored. Revocations still queued in the
Redis stream when Redis is lost are the accepted risk documented in README.md; the last test pins that boundary.
"""
import time
from pathlib import Path

import pytest

from admin import routes_rules
from admin.app import create_app
from common import keys
from common.events import Event

USERS = [{"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"}]
README = Path(__file__).resolve().parents[1] / "README.md"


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


async def test_revocation_queued_in_stream_is_lost_on_redis_loss(app, redis):
    # Accepted risk (README.md, known limits): the gateway wrote the event to the Redis stream, the writer has not
    # read it, then Redis is lost. Nothing in PostgreSQL holds it, so the rebuild cannot restore it.
    # If this is fixed, flip the last assert and update the README.
    ev = revoke_event("s-168-queued", "u-168", time.time())
    await redis.xadd(keys.EVENTS, {"e": ev.model_dump_json()})
    await redis.flushall()
    await routes_rules.repair(app)
    assert not await redis.exists(keys.revoked("acme", "s-168-queued"))


def test_readme_records_the_queued_revocation_risk():
    text = README.read_text(encoding="utf-8")
    assert "Accepted risk: an automatic session revocation or lock that is still in the Redis event stream" in text
    assert "restored from PostgreSQL" in text

