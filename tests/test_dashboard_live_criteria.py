"""Issue #11 criterion 2 checked in process with fakeredis: company B data never appears for company A, including
through the session and user actions. The live browser run stays with QA."""
import time

import fakeredis
import httpx
import pytest

from admin import auth, routes_rules
from admin.app import create_app
from common.events import Event, session_ref

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"},
    {"username": "globex-admin", "company": "globex", "role": "admin", "password": "pw-globex-admin-1"},
]
P = "/admin/v1"
GLOBEX_MARK = "GLOBEX_ONLY_MARK"


def ev(id: str, company: str, sid: str, text: str, user: str) -> str:
    return Event(kind="decision", id=id, ts=time.time(), request_id="r1", company=company, user_id=user,
                 role="customer", session_ref=session_ref(sid), operation="GET /orders/{order_id}",
                 decision="block", reasons=[text]).model_dump_json()


@pytest.fixture
async def redis():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
async def app(redis, tmp_path):
    app = create_app(redis=redis, db_path=str(tmp_path / "criteria.db"), users=USERS)
    await routes_rules.on_startup(app)
    app.state.store.ingest([ev("acme-1", "acme", "sid-a", "ACME_ONLY_MARK", "u-a"),
                            ev("globex-1", "globex", "sid-g", GLOBEX_MARK, "u-g")], "2-0")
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
async def acme_admin(app):
    return await session(app, "acme-admin", "acme", "admin")


@pytest.fixture
async def globex_admin(app):
    return await session(app, "globex-admin", "globex", "admin")


async def test_company_admin_reads_never_include_other_company_data(client, acme_admin):
    for path in ["/events", "/audit"]:
        r = await client.get(P + path, headers=acme_admin)
        assert r.status_code == 200, (path, r.status_code)
        assert GLOBEX_MARK not in r.text, path


async def test_company_admin_counts_include_only_own_company(client, acme_admin):
    s = await client.get(P + "/summary", headers=acme_admin)
    assert s.status_code == 200, s.status_code
    assert s.json()["totals"]["block"] == 1
    t = await client.get(P + "/timeline", headers=acme_admin)
    assert t.status_code == 200, t.status_code
    assert sum(b["block"] for b in t.json()["buckets"]) == 1


async def test_company_admin_cannot_revoke_another_companys_session(client, acme_admin, globex_admin):
    r = await client.post(f"{P}/sessions/{session_ref('sid-g')}/revoke", headers=acme_admin, json={"reason": "test"})
    assert r.status_code == 404, r.status_code
    detail = await client.get(P + "/events/globex-1", headers=globex_admin)
    assert detail.status_code == 200
    assert detail.json()["session_revoked"] is False


async def test_company_admin_cannot_unblock_another_companys_user(client, acme_admin):
    r = await client.post(f"{P}/users/u-g/unblock", headers=acme_admin, json={"reason": "test"})
    assert r.status_code == 404, r.status_code
