"""Issue #11 server rules the dashboard relies on: a viewer cannot change anything, and company B data never
reaches company A. In process with fakeredis; the live browser run stays with QA."""
import json
import time
from pathlib import Path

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


def ev(id: str, company: str, text: str) -> str:
    return Event(kind="decision", id=id, ts=time.time(), request_id="r1", company=company, user_id="u-1",
                 role="customer", session_ref=session_ref("sid-1"), operation="GET /orders/{order_id}",
                 decision="block", reasons=[text], ).model_dump_json()


@pytest.fixture
async def redis():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
async def app(redis, tmp_path):
    app = create_app(redis=redis, db_path=str(tmp_path / "roles.db"), users=USERS)
    await routes_rules.on_startup(app)
    app.state.store.ingest([ev("acme-1", "acme", "ACME_ONLY_MARK"), ev("globex-1", "globex", "GLOBEX_ONLY_MARK")],
                           "2-0")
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
async def viewer(app):
    return await session(app, "acme-viewer", "acme", "viewer")


@pytest.fixture
async def acme_admin(app):
    return await session(app, "acme-admin", "acme", "admin")


async def test_viewer_writes_are_refused_by_the_server(client, viewer):
    # The dashboard disables these controls for viewers; the server must refuse them too.
    writes = [
        ("POST", f"{P}/events/acme-1/feedback", {"verdict": "confirmed"}),
        ("POST", f"{P}/sessions/abc/revoke", None),
        ("POST", f"{P}/sessions/abc/unblock", None),
        ("POST", f"{P}/users/u-1/unblock", None),
        ("PUT", f"{P}/settings/mode", {"mode": "enforce"}),
        ("POST", f"{P}/learning/train", None),
    ]
    for method, path, body in writes:
        r = await client.request(method, path, headers=viewer, json=body)
        assert r.status_code == 403, (method, path, r.status_code)


async def test_viewer_cannot_change_access_rules(client, viewer):
    r = await client.patch(f"{P}/access-rules/r1", headers=viewer, json={"roles": ["admin"]})
    assert r.status_code == 403


async def test_company_admin_list_contains_only_own_company_events(client, acme_admin):
    r = await client.get(f"{P}/events", headers=acme_admin)
    assert r.status_code == 200
    body = r.text
    assert "ACME_ONLY_MARK" in body
    assert "GLOBEX_ONLY_MARK" not in body
    assert "globex-1" not in body


async def test_company_admin_cannot_open_another_companys_event(client, acme_admin):
    r = await client.get(f"{P}/events/globex-1", headers=acme_admin)
    assert r.status_code == 404
    assert "GLOBEX_ONLY_MARK" not in r.text


async def test_company_admin_cannot_feedback_another_companys_event(client, acme_admin):
    r = await client.post(f"{P}/events/globex-1/feedback", headers=acme_admin, json={"verdict": "confirmed"})
    assert r.status_code == 404
