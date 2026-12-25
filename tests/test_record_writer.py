"""Separate record writer (#39): events outlive the admin service, a standby takes over, backlog warning and limit.

In process with fakeredis; the writer's stored side is the real PostgreSQL schema (tests/pg.py). The writer under
test is admin.event_writer.run with its Store, so a "killed" writer is a cancelled task and the standby is a
second Store on the same database.
ASSUMPTION: the backlog warning is a WARNING log line that names the backlog, raised before the limit is reached.
"""
import asyncio
import contextlib
import json
import logging
import time

import pytest

from admin import event_writer
from admin.store import Store
from common import keys
from common.events import Event, session_ref
from common.rules import Rule
from gateway import app as gateway_module

ORDER = {"items": [{"product_id": "p-1", "qty": 1}]}
RULE = Rule(operation="POST /orders", method="POST", path="/orders", roles=["customer"], approved=True)


def ev(event_id: str, company: str = "acme") -> str:
    return Event(kind="decision", id=event_id, ts=time.time(), request_id="r1", company=company,
                 user_id=f"u-{company}-c1", role="customer", session_ref=session_ref("sid-1"),
                 operation="POST /orders", decision="allow", reasons=[]).model_dump_json()


async def run_until(redis, store, done) -> None:
    """Runs one writer until `done()` holds, then cancels it, as a killed service would stop."""
    task = asyncio.create_task(event_writer.run(redis, store))
    try:
        for _ in range(200):
            if done():
                break
            await asyncio.sleep(0.05)
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
    assert done()


def stored_decisions(pg) -> dict[str, int]:
    rows = pg.query("SELECT event_id, count(*) FROM events WHERE kind = 'decision' GROUP BY event_id")
    return {event_id: n for event_id, n in rows}


# Criterion 1: with the admin service stopped, events are still stored and sensitive actions keep working.
async def test_sensitive_action_works_and_its_events_are_stored_while_admin_is_down(
        client, redis, publish, token, pg):
    await publish([RULE], company="acme", mode="block")  # no admin service, no writer task is running
    r = await client.post("/orders", json=ORDER, headers={"Authorization": f"Bearer {token()}"})
    assert r.status_code == 201, r.text

    entries = await redis.xrange(keys.EVENTS)
    assert entries, "the gateway must queue events in the stream while the writer is down"
    assert stored_decisions(pg) == {}  # nothing stored yet: the writer is not running

    store = Store(**pg.dsns())
    last = entries[-1][0]
    await run_until(redis, store, lambda: store.position() == last)
    assert await redis.xlen(keys.EVENTS) == 0  # stored entries are trimmed
    assert sum(stored_decisions(pg).values()) >= 1
    store.close()


# Criterion 2: killing the active writer makes the standby take over with no lost or duplicated event.
async def test_standby_takes_over_without_losing_or_repeating_events(redis, pg):
    first = [await redis.xadd(keys.EVENTS, {"e": ev(f"e{i}")}) for i in range(3)]
    active = Store(**pg.dsns())
    await run_until(redis, active, lambda: active.position() == first[-1])
    active.close()  # the active is killed here, after its last commit

    second = [await redis.xadd(keys.EVENTS, {"e": ev(f"e{i}")}) for i in range(3, 6)]
    standby = Store(**pg.dsns())
    await run_until(redis, standby, lambda: standby.position() == second[-1])

    stored = stored_decisions(pg)
    assert stored == {f"e{i}": 1 for i in range(6)}  # every event exactly once
    standby.close()


async def test_standby_redelivery_of_stored_entries_stores_nothing_twice(redis, pg):
    ids = [await redis.xadd(keys.EVENTS, {"e": ev(f"d{i}")}) for i in range(2)]
    store = Store(**pg.dsns())
    await run_until(redis, store, lambda: store.position() == ids[-1])
    # The consumer position was lost after the commit, so the standby reads the same entries again.
    store.ingest([ev("d0"), ev("d1")], ids[-1], ids)
    assert stored_decisions(pg) == {"d0": 1, "d1": 1}
    store.close()


# Criterion 3: the backlog warning fires before the limit; at the limit, sensitive requests are still refused.
# The gateway does not log a warning yet (#39 follow-up), so only the warning assertion is expected to fail.
@pytest.mark.xfail(strict=True, reason="gateway logs no backlog warning yet; the writer's warning is tested below")
async def test_gateway_warns_before_the_limit(client, redis, publish, token, monkeypatch, caplog):
    monkeypatch.setattr(gateway_module, "MAX_BACKLOG", 10)
    await publish([RULE], company="acme", mode="block")
    headers = {"Authorization": f"Bearer {token()}"}
    for _ in range(8):  # below the limit, above the early warning
        await redis.xadd(keys.EVENTS, {"e": "{}"})

    with caplog.at_level(logging.WARNING):
        r = await client.post("/orders", json=ORDER, headers=headers)
    assert r.status_code == 201, r.text
    assert any(rec.levelno >= logging.WARNING and "backlog" in rec.getMessage().lower() for rec in caplog.records)


async def test_refused_at_the_backlog_limit_with_no_event_queued(client, redis, publish, token, monkeypatch):
    monkeypatch.setattr(gateway_module, "MAX_BACKLOG", 10)
    await publish([RULE], company="acme", mode="block")
    headers = {"Authorization": f"Bearer {token()}"}
    for _ in range(10):  # at the limit
        await redis.xadd(keys.EVENTS, {"e": "{}"})

    r = await client.post("/orders", json=ORDER, headers=headers)
    assert r.status_code == 503, r.text
    assert await redis.xlen(keys.EVENTS) == 10  # the refused request queued nothing
    assert "Traceback" not in r.text and "Bearer" not in r.text
    assert json.loads(r.text).get("error")


# The writer warns from the stream length alone: during a database outage and on a standby.
async def test_writer_warns_during_a_database_outage(redis, monkeypatch, caplog):
    monkeypatch.setattr(event_writer, "WARN_BACKLOG", 3)
    caplog.set_level(logging.WARNING, logger="admin.event_writer")
    for i in range(3):
        await redis.xadd(keys.EVENTS, {"e": ev(f"o{i}")})
    unreachable = "postgresql://nobody:x@127.0.0.1:1/horkos?connect_timeout=1"
    store = Store(dsn=unreachable, writer_dsn=unreachable)  # lead() fails on every pass
    await run_until(redis, store, lambda: any("backlog" in r.getMessage() for r in caplog.records))
    store.close()


async def test_writer_warns_on_a_standby(redis, pg, monkeypatch, caplog):
    monkeypatch.setattr(event_writer, "WARN_BACKLOG", 3)
    caplog.set_level(logging.WARNING, logger="admin.event_writer")
    for i in range(3):
        await redis.xadd(keys.EVENTS, {"e": ev(f"s{i}")})
    active = Store(**pg.dsns())
    assert active.lead()  # holds the lock, so the next copy is standby
    standby = Store(**pg.dsns())
    await run_until(redis, standby, lambda: any("backlog" in r.getMessage() for r in caplog.records))
    assert not standby.lead()
    standby.close()
    active.close()
