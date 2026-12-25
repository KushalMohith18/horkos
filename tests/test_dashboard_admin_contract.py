"""Issue #11 admin API behaviour the dashboard relies on, checked in process with fakeredis (no Docker):
event paging and filters, audit scope, mode gate, session idle and absolute limits, revoke, feedback, spec and
access-row refusals. The live browser run stays with QA."""
import json
import time

import fakeredis
import httpx
import pytest

from admin import auth, routes_rules
from admin.app import create_app
from common.events import Event, session_ref

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-acme-viewer-1"},
    {"username": "globex-admin", "company": "globex", "role": "admin", "password": "pw-globex-admin-1"},
    {"username": "api-owner", "company": None, "role": "api_owner", "password": "pw-api-owner-1"},
]
P = "/admin/v1"


def ev(id: str, company: str, decision: str = "allow", reason: str = "ok", ts: float | None = None) -> str:
    return Event(kind="decision", id=id, ts=ts or time.time(), request_id="r1", company=company, user_id="u-1",
                 role="customer", session_ref=session_ref("sid-1"), operation="GET /orders/{order_id}",
                 decision=decision, reasons=[reason]).model_dump_json()


@pytest.fixture
async def redis():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
async def app(redis, pg):
    app = create_app(redis=redis, **pg.dsns(), users=USERS)
    await routes_rules.on_startup(app)
    now = time.time()
    app.state.store.ingest([ev("a1", "acme", ts=now - 3), ev("a2", "acme", ts=now - 2),
                            ev("a3", "acme", ts=now - 1), ev("b1", "acme", "block", "ACME_BLOCK", ts=now)], "3-0")
    return app


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


async def session(app, username: str, company: str, role: str, mfa_at: int | None = None) -> dict:
    rec = await auth.create_session(app.state.redis, {"username": username, "company": company, "role": role,
                                                      "acct_version": 0})
    token = rec["token"]
    if mfa_at is not None:
        await auth._update_session(app.state.redis, token, mfa_at=mfa_at)
    return {"Cookie": f"{auth.COOKIE}={token}", "X-CSRF-Token": rec["record"]["csrf"], "token": token}


def plain(headers: dict) -> dict:
    return {k: v for k, v in headers.items() if k != "token"}


async def test_events_page_through_every_event_once(client, app):
    admin = await session(app, "acme-admin", "acme", "admin")
    first = await client.get(f"{P}/events", params={"limit": 2}, headers=plain(admin))
    assert first.status_code == 200
    page1 = first.json()
    assert len(page1["items"]) == 2 and page1["next"]
    second = await client.get(f"{P}/events", params={"limit": 3, "before": page1["next"]}, headers=plain(admin))
    page2 = second.json()
    ids = [i["id"] for i in page1["items"] + page2["items"]]
    assert sorted(ids) == ["a1", "a2", "a3", "b1"]        # nothing skipped, nothing repeated
    assert page2["next"] is None


async def test_events_filter_by_decision(client, app):
    admin = await session(app, "acme-admin", "acme", "admin")
    r = await client.get(f"{P}/events", params={"decision": "block"}, headers=plain(admin))
    assert r.status_code == 200
    assert [i["id"] for i in r.json()["items"]] == ["b1"]


async def test_audit_list_is_company_scoped(client, app):
    app.state.store.audit("globex", "globex-admin", "access_rule.edit", "access_rules", "GLOBEX_AUDIT_MARK")
    app.state.store.audit("acme", "acme-admin", "event.feedback", "event:a1", "confirmed")
    acme = await session(app, "acme-admin", "acme", "admin")
    r = await client.get(f"{P}/audit", headers=plain(acme))
    assert r.status_code == 200
    assert "GLOBEX_AUDIT_MARK" not in r.text
    assert "event.feedback" in r.text


async def test_block_mode_refused_while_rows_are_unapproved(client, app):
    # Nothing is published and approved yet, so block must be refused with 409 (block stays unreachable).
    admin = await session(app, "acme-admin", "acme", "admin", mfa_at=int(time.time()))
    r = await client.put(f"{P}/settings/mode", headers=plain(admin), json={"mode": "block"})
    assert r.status_code == 409
    settings = await client.get(f"{P}/settings", headers=plain(admin))
    assert settings.json()["mode"] != "block"


async def test_alert_mode_change_is_audited(client, app):
    admin = await session(app, "acme-admin", "acme", "admin", mfa_at=int(time.time()))
    r = await client.put(f"{P}/settings/mode", headers=plain(admin), json={"mode": "alert"})
    assert r.status_code == 200
    audit = await client.get(f"{P}/audit", headers=plain(admin))
    rows = [row for row in audit.json()["items"] if row["action"] == "settings.mode"]
    assert rows and all(row["actor"] == "acme-admin" for row in rows)


async def test_polling_with_idle_header_does_not_extend_idle_session(client, app):
    admin = await session(app, "acme-admin", "acme", "admin")
    stale = int(time.time()) - 10 * 60                      # idle 10 minutes: still inside the 30 minute limit
    await auth._update_session(app.state.redis, admin["token"], last_seen=stale)
    poll = {**plain(admin), "X-Horkos-Idle": "1"}
    r = await client.get(f"{P}/summary", headers=poll)
    assert r.status_code == 200
    record = json.loads(await app.state.redis.get(auth._key(admin["token"])))
    assert record["last_seen"] == stale


async def test_session_refused_after_eight_hour_absolute_limit(client, app):
    admin = await session(app, "acme-admin", "acme", "admin")
    await auth._update_session(app.state.redis, admin["token"], created=int(time.time()) - 8 * 3600 - 1)
    r = await client.get(f"{P}/summary", headers=plain(admin))
    assert r.status_code == 401


async def test_revoke_then_event_reports_session_revoked(client, app):
    admin = await session(app, "acme-admin", "acme", "admin")
    ref = session_ref("sid-1")
    r = await client.post(f"{P}/sessions/{ref}/revoke", headers=plain(admin), json={"reason": "test"})
    assert r.status_code == 204
    detail = await client.get(f"{P}/events/a1", headers=plain(admin))
    assert detail.json()["session_revoked"] is True


async def test_revoke_unknown_session_is_404(client, app):
    admin = await session(app, "acme-admin", "acme", "admin")
    r = await client.post(f"{P}/sessions/not-a-session/revoke", headers=plain(admin), json={"reason": "test"})
    assert r.status_code == 404


async def test_feedback_is_audited(client, app):
    admin = await session(app, "acme-admin", "acme", "admin")
    r = await client.post(f"{P}/events/a1/feedback", headers=plain(admin), json={"verdict": "false_positive"})
    assert r.status_code == 204
    audit = await client.get(f"{P}/audit", headers=plain(admin))
    assert "event.feedback" in audit.text


async def test_broken_spec_is_refused_and_table_unchanged(client, app):
    admin = await session(app, "acme-admin", "acme", "admin", mfa_at=int(time.time()))
    owner = await session(app, "api-owner", None, "api_owner", mfa_at=int(time.time()))
    before = (await client.get(f"{P}/access-rules", headers=plain(admin))).json()
    files = {"file": ("spec.yaml", b"paths: [unclosed", "application/yaml")}
    r = await client.post(f"{P}/specs", headers=plain(owner), files=files)
    assert r.status_code == 422
    after = (await client.get(f"{P}/access-rules", headers=plain(admin))).json()
    assert after == before


async def test_access_row_stale_version_is_409(client, app):
    admin = await session(app, "acme-admin", "acme", "admin", mfa_at=int(time.time()))
    rows = (await client.get(f"{P}/access-rules", headers=plain(admin))).json()
    rule_id = rows["items"][0]["id"]
    r = await client.patch(f"{P}/access-rules/{rule_id}", headers=plain(admin),
                           json={"version": rows["version"] + 99, "roles": ["admin"]})
    assert r.status_code == 409


async def test_access_row_refuses_fields_outside_the_three_editable(client, app):
    admin = await session(app, "acme-admin", "acme", "admin", mfa_at=int(time.time()))
    rows = (await client.get(f"{P}/access-rules", headers=plain(admin))).json()
    rule_id = rows["items"][0]["id"]
    r = await client.patch(f"{P}/access-rules/{rule_id}", headers=plain(admin),
                           json={"version": rows["version"], "sensitivity": "low"})
    assert r.status_code == 422
