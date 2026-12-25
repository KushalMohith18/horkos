"""Evidence export (admin/routes_compliance.py). In process, fakeredis."""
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
]
P = "/admin/v1"
OVERCLAIMS = ("is compliant", "makes you compliant", "guarantees compliance", "ensures compliance")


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


async def session(app, username: str, company: str, role: str) -> dict:
    rec = await auth.create_session(app.state.redis, {"username": username, "company": company, "role": role,
                                                      "acct_version": 0})
    return {"Cookie": f"{auth.COOKIE}={rec['token']}", "X-CSRF-Token": rec["record"]["csrf"]}


@pytest.fixture
async def admin(app):
    return await session(app, "acme-admin", "acme", "admin")


def audit_actions(app, company: str) -> list[str]:
    return [row["action"] for row in app.state.store.audit_list(company, None, 500)]


# --- export: session company only, audited, states what it does not prove -----------------------

def decision_record(company: str, user: str, event_id: str) -> str:
    return Event(kind="decision", id=event_id, ts=time.time(), request_id="r1", company=company, user_id=user,
                 role="customer", session_ref=session_ref("sid-" + company), operation="GET /orders/{order_id}",
                 decision="block", reasons=["ROLE_DENIED"]).model_dump_json()


async def test_export_holds_only_the_session_companys_data_and_is_audited(client, app, admin):
    store = app.state.store
    store.audit("acme", "acme-admin", "seed.test", "acme", "ACME-AUDIT-MARK")
    store.audit("globex", "globex-admin", "seed.test", "globex", "GLOBEX-AUDIT-MARK")
    store.ingest([decision_record("acme", "u-acme-mark-1", "e-acme"),
                  decision_record("globex", "u-globex-mark-2", "e-globex")], "9-0")
    r = await client.get(P + "/compliance/export", headers=admin)
    assert r.status_code == 200, r.text
    body = r.text
    assert "ACME-AUDIT-MARK" in body and "u-acme-mark-1" in body
    assert "GLOBEX-AUDIT-MARK" not in body and "u-globex-mark-2" not in body
    assert "globex" not in body.lower()
    assert "compliance.export" in audit_actions(app, "acme")


async def test_export_states_what_it_does_not_prove(client, admin):
    r = await client.get(P + "/compliance/export", headers=admin)
    assert r.status_code == 200, r.text
    report = r.json()
    assert report.get("does_not_prove"), "a report must list what it does not prove"
    claims = {key: value for key, value in report.items() if key != "does_not_prove"}   # disclaimers may say "not compliant"
    assert not any(phrase in json.dumps(claims).lower() for phrase in OVERCLAIMS)


async def test_viewer_and_api_owner_cannot_export(client, app, admin):
    viewer = await session(app, "acme-viewer", "acme", "viewer")
    owner = await session(app, "api-owner", None, "api_owner")
    for headers in (viewer, owner):
        r = await client.get(P + "/compliance/export", headers=headers)
        assert r.status_code in (403, 401), r.text
    assert "compliance.export" not in audit_actions(app, "acme")
