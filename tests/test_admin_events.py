"""Admin store, event writer and timeline routes. In process with fakeredis; the session identity is overridden."""
import asyncio
import time

import httpx
import pytest
from fastapi import FastAPI

from admin import event_writer, routes_timeline
from admin.auth import User, require_step_up, require_user
from admin.store import Store
from common import keys
from common.events import session_ref

PREFIX = "/admin/v1"


def ev(id="e1", company="acme", user="u-acme-c1", decision="block", reasons=("ROLE_DENIED",), kind="decision",
       ts=None, **kw) -> str:
    from common.events import Event
    return Event(kind=kind, id=id, ts=ts or time.time(), request_id="r1", company=company, user_id=user,
                 role="customer", session_ref=kw.pop("session_ref", session_ref("sid-1")),
                 operation="GET /orders/{order_id}", decision=decision, reasons=list(reasons), **kw).model_dump_json()


@pytest.fixture
def store(pg):
    return Store(**pg.dsns())


@pytest.fixture
def app(redis, store):
    app = FastAPI()
    app.include_router(routes_timeline.router, prefix=PREFIX)
    app.state.redis = redis
    app.state.store = store
    app.state.rules_lock = asyncio.Lock()  # as create_app sets it: _change takes it
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin") as c:
        yield c


def as_user(app, company="acme", role="admin", username="a1"):
    for dependency in (require_user, require_step_up):  # step-up itself is tested in test_admin_auth.py
        app.dependency_overrides[dependency] = lambda: User(username, company, role)


async def test_decision_is_stored_once_and_outcome_updates_the_same_id(redis, store, pg):
    ids = [await redis.xadd(keys.EVENTS, {"e": ev(id="x", decision="flag")}),
           await redis.xadd(keys.EVENTS, {"e": "{not json"}),
           await redis.xadd(keys.EVENTS, {"e": ev(id="x", kind="outcome", decision="allow", status=200)})]
    last = ids[-1]
    task = asyncio.create_task(event_writer.run(redis, store))
    for _ in range(100):
        if store.position() == last:
            break
        await asyncio.sleep(0.05)
    task.cancel()
    row = store.get_event("acme", "x")
    assert row["kind"] == "outcome" and row["decision"] == "allow" and row["status"] == 200
    assert pg.query("SELECT count(DISTINCT event_id) FROM events") == [(1,)]
    assert store.position() == last
    # survives restart: a new connection sees the same rows and the same position
    restarted = Store(**pg.dsns())
    assert restarted.get_event("acme", "x")["status"] == 200
    assert restarted.position() == last


async def test_company_none_and_foreign_ids_are_invisible(store, app, client):
    store.ingest([ev(id="e1", company="acme"), ev(id="e2", company=None)], "9-0")
    as_user(app, company="globex", role="viewer")
    assert (await client.get(f"{PREFIX}/events/e1")).status_code == 404
    assert (await client.get(f"{PREFIX}/events/e2")).status_code == 404


async def test_denials_of_one_kind_by_one_user_are_grouped(store, app, client):
    now = time.time() // 60 * 60 - 1          # last second of a clock minute
    store.ingest([ev(id="a", ts=now), ev(id="b", ts=now - 10), ev(id="c", ts=now - 20),
                  ev(id="d", user="u-acme-c2", ts=now - 5), ev(id="e", ts=now - 300)], "9-0")
    as_user(app, role="viewer")
    items = (await client.get(f"{PREFIX}/events")).json()["items"]
    grouped = [i for i in items if i["user_id"] == "u-acme-c1"]
    assert [i["count"] for i in grouped] == [3, 1]          # the event 300 s back is outside the window
    assert any(i["user_id"] == "u-acme-c2" and i["count"] == 1 for i in items)


async def test_revoke_sets_key_audits_and_hides_foreign_sessions(store, app, client, redis):
    ref = session_ref("sid-1")
    store.ingest([ev(id="e1", company="acme")], "9-0")
    as_user(app, company="acme", role="admin")
    assert (await client.post(f"{PREFIX}/sessions/{ref}/revoke", json={"reason": "stolen"})).status_code == 204
    assert 0 < await redis.ttl(keys.revoked("acme", ref)) <= 86400
    assert store.audit_list("acme", None, 10)[0]["action"] == "session.revoke"
    as_user(app, company="globex", role="admin")
    assert (await client.post(f"{PREFIX}/sessions/{ref}/revoke", json={"reason": "x"})).status_code == 404


async def test_audit_failure_fails_the_change(store, app, client, redis, monkeypatch):
    ref = session_ref("sid-1")
    store.ingest([ev(id="e1", company="acme")], "9-0")
    as_user(app, role="admin")

    def broken(*args, **kwargs):
        raise RuntimeError("disk full")
    monkeypatch.setattr(store, "audit", broken)
    response = await client.post(f"{PREFIX}/sessions/{ref}/revoke", json={"reason": "x"})
    assert response.status_code == 503
    assert not await redis.exists(keys.revoked("acme", ref))


async def test_viewer_cannot_change_anything(store, app, client, redis):
    ref = session_ref("sid-1")
    store.ingest([ev(id="e1", company="acme")], "9-0")
    as_user(app, role="viewer")
    assert (await client.post(f"{PREFIX}/sessions/{ref}/revoke", json={"reason": "x"})).status_code == 403
    assert (await client.post(f"{PREFIX}/events/e1/feedback", json={"verdict": "confirmed"})).status_code == 403
    assert not await redis.exists(keys.revoked("acme", ref))


async def test_user_unblock_clears_lock_risk_and_misses(store, app, client, redis, monkeypatch):
    monkeypatch.setattr("admin.routes_timeline._lift", lambda *a: None)  # PostgreSQL part: test_unblock_lifted_at.py
    store.ingest([ev(id="e1", company="acme", user="u-acme-c1")], "9-0")
    for key in (keys.lock("acme", "u-acme-c1"), keys.risk("acme", "u-acme-c1"), keys.object_miss("acme", "u-acme-c1")):
        await redis.set(key, "1")
    as_user(app, role="admin")
    assert (await client.post(f"{PREFIX}/users/u-acme-c1/unblock", json={"reason": "reviewed"})).status_code == 204
    assert not await redis.exists(keys.lock("acme", "u-acme-c1"), keys.risk("acme", "u-acme-c1"),
                                  keys.object_miss("acme", "u-acme-c1"))
    assert store.audit_list("acme", None, 1)[0]["action"] == "user.unblock"


async def test_feedback_is_stored_and_audited(store, app, client, pg):
    store.ingest([ev(id="e1", company="acme")], "9-0")
    as_user(app, role="admin")
    assert (await client.post(f"{PREFIX}/events/e1/feedback", json={"verdict": "false_positive"})).status_code == 204
    assert pg.query("SELECT verdict FROM feedback WHERE event_id = 'e1'") == [("false_positive",)]
    assert store.audit_list("acme", None, 1)[0]["action"] == "event.feedback"


async def test_event_detail_lists_messages_and_revocation(store, app, client, redis):
    ref = session_ref("sid-1")
    store.ingest([ev(id="e1", company="acme", reasons=("ROLE_DENIED", "NOT_A_CODE"),
                     snapshot={"recent_ops": ["GET /me"]})], "9-0")
    await redis.set(keys.revoked("acme", ref), "1")
    as_user(app, role="viewer")
    body = (await client.get(f"{PREFIX}/events/e1")).json()
    assert body["messages"] == ["This role may not call this operation."]
    assert body["call_chain"] == ["GET /me"] and body["session_revoked"] is True


async def test_summary_and_timeline_count_by_decision(store, app, client):
    store.ingest([ev(id="a", decision="block"), ev(id="b", decision="allow")], "9-0")
    as_user(app, role="viewer")
    summary = (await client.get(f"{PREFIX}/summary")).json()
    assert summary["totals"]["block"] == 1 and summary["totals"]["allow"] == 1
    assert summary["mode"] is None and summary["learning"] == "not_trained"
    buckets = (await client.get(f"{PREFIX}/timeline?minutes=60&bucket=10")).json()["buckets"]
    assert sum(b["block"] for b in buckets) == 1


@pytest.mark.parametrize("saved, shown", [(None, None), ("off", None), ("alert", "alert"), ("block", "block")])
async def test_summary_never_reports_a_mode_that_is_not_published(app, client, redis, saved, shown):
    as_user(app)
    if saved:
        await redis.hset(keys.settings("acme"), "mode", saved)
    assert (await client.get(f"{PREFIX}/summary")).json()["mode"] == shown


@pytest.mark.parametrize("method, path, store_attr, json_body", [
    ("GET", "/summary", "counts", None),
    ("GET", "/timeline", "counts", None),
    ("GET", "/events", "events", None),
    ("GET", "/events/e1", "get_event", None),
    ("GET", "/audit", "audit_list", None),
    ("POST", "/events/e1/feedback", "get_event", {"verdict": "confirmed"}),
])
async def test_storage_read_failure_is_503_and_logs_only_the_class(store, app, client, monkeypatch, caplog,
                                                                   method, path, store_attr, json_body):
    store.ingest([ev(id="e1", company="acme")], "9-0")
    as_user(app, role="admin")

    def broken(*args, **kwargs):
        raise RuntimeError("secret-detail-do-not-log")
    monkeypatch.setattr(store, store_attr, broken)
    response = await client.request(method, f"{PREFIX}{path}", json=json_body)
    assert response.status_code == 503
    assert "secret-detail-do-not-log" not in caplog.text
    assert "RuntimeError" in caplog.text


async def test_refused_events_carry_reason_message_and_object_and_group_can_be_off(store, app, client):
    now = time.time() // 60 * 60 - 1
    store.ingest([ev(id="a", ts=now, status=403, snapshot={"object_id": "order:o-9"}),
                  ev(id="b", ts=now - 1, decision="would_block", status=200),
                  ev(id="c", ts=now - 2), ev(id="ok", ts=now - 3, decision="allow", reasons=())], "9-0")
    as_user(app, role="viewer")
    items = (await client.get(f"{PREFIX}/events?decision=refused&group=false")).json()["items"]
    assert [i["id"] for i in items] == ["a", "b", "c"]
    assert items[0]["object_id"] == "order:o-9" and items[0]["status"] == 403
    assert items[0]["messages"] == ["This role may not call this operation."]
    assert (await client.get(f"{PREFIX}/events/a")).json()["object_id"] == "order:o-9"
    as_user(app, company="globex", role="viewer")
    assert (await client.get(f"{PREFIX}/events?decision=refused&group=false")).json()["items"] == []


async def test_audit_can_leave_out_gateway_entries_and_block_history_keeps_lifted_rows(store, app, client, pg):
    store.ingest([ev(id="a")], "9-0")
    store.audit("acme", "a1", "settings.mode", "settings", "block")
    pg.query("INSERT INTO locks (company, user_id, reason, created_by, expires_at, lifted_at) "
             "VALUES ('acme', 'u-acme-c1', 'automatic: repeated revocations', 'gateway', now(), now())")
    as_user(app, role="viewer")
    assert [i["action"] for i in (await client.get(f"{PREFIX}/audit?gateway=false")).json()["items"]] == ["settings.mode"]
    assert len((await client.get(f"{PREFIX}/audit")).json()["items"]) == 2
    history = (await client.get(f"{PREFIX}/blocks?history=true")).json()["locked_users"]
    assert history[0]["created_by"] == "gateway" and history[0]["lifted_at"]
    assert (await client.get(f"{PREFIX}/blocks")).json()["locked_users"] == []
    as_user(app, company="globex", role="viewer")
    assert (await client.get(f"{PREFIX}/blocks?history=true")).json()["locked_users"] == []
