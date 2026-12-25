"""API owner role (#40): refused on company reads, audited without a company, sign-in does not 500, load_users checks.

In process with fakeredis; PostgreSQL is the throwaway server of tests/conftest.py (the `pg` fixture).
"""
import time

import fakeredis
import httpx
import pytest
from fastapi import Request

from admin import auth
from admin.app import create_app
from common import keys

P = "/admin/v1"
OWNER = auth.User("owner", None, "api_owner")
ADMIN = auth.User("acme-admin", "acme", "admin")
COMPANY_READS = ["/summary", "/timeline", "/events", "/settings", "/audit", "/access-rules",
                 "/learning", "/rate-limits/missing", "/blocks"]  # /identifiers: owner read is company-scoped (#47)
OWNER_USERS = [{"username": "owner", "company": None, "role": "api_owner", "password": "pw-owner-1",
                "setup_code": "setup-o"}]


def _as(user: auth.User, mfa_at: int = 0):
    async def override(request: Request) -> auth.User:
        request.state.session = {"mfa_at": mfa_at}
        return user
    return override


@pytest.fixture
def redis_store():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
def app(redis_store, tmp_path, monkeypatch, pg):
    monkeypatch.setenv("DASHBOARD_DIR", str(tmp_path / "no-dashboard"))
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    app = create_app(redis=redis_store, **pg.dsns(), users=OWNER_USERS)
    return app


@pytest.fixture
async def owner_client(app):
    app.dependency_overrides[auth.require_user] = _as(OWNER)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


@pytest.fixture
async def admin_client(app):
    app.dependency_overrides[auth.require_user] = _as(ADMIN)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


@pytest.mark.parametrize("path", COMPANY_READS)
async def test_api_owner_is_refused_on_company_reads(owner_client, path):
    r = await owner_client.get(P + path)
    assert r.status_code == 403


@pytest.mark.parametrize("path", ["/access-rules", "/identifiers", "/learning", "/rate-limits/missing", "/blocks"])
async def test_company_admin_still_reads_rules_identifiers_learning_and_missing_limits(admin_client, redis_store, path):
    await redis_store.set(keys.rules("acme"), "[]")  # published (empty) rules; unpublished gives 503 by design
    r = await admin_client.get(P + path)
    assert r.status_code == 200


async def test_wrong_password_for_api_owner_is_401_not_500(owner_client):
    r = await owner_client.post(P + "/auth/login", json={"username": "owner", "password": "wrong-password"})
    assert r.status_code == 401


async def test_unknown_username_and_wrong_api_owner_password_look_the_same(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        wrong = await c.post(P + "/auth/login", json={"username": "owner", "password": "wrong-password"})
        unknown = await c.post(P + "/auth/login", json={"username": "nobody", "password": "wrong-password"})
    assert (wrong.status_code, wrong.json()) == (unknown.status_code, unknown.json())


async def test_store_audit_without_company_is_written_with_no_company(app, pg):
    app.state.store.audit(None, "owner", "auth.login_failed", "user:owner", "")
    assert pg.query("SELECT company, actor, action FROM audit_log WHERE actor = 'owner'") == [(None, "owner", "auth.login_failed")]


def test_load_users_accepts_api_owner_without_company():
    users = auth.load_users([{"username": "owner", "company": None, "role": "api_owner", "password": "pw-owner-1"}])
    assert users["owner"]["company"] is None and users["owner"]["role"] == "api_owner"


@pytest.mark.parametrize("entry", [
    {"username": "owner", "company": "acme", "role": "api_owner", "password": "pw-owner-1"},
    {"username": "acme-admin", "company": None, "role": "admin", "password": "pw-admin-1"},
    {"username": "acme-admin", "role": "viewer", "password": "pw-viewer-1"},
    {"username": "x", "company": "acme", "role": "root", "password": "pw-long-enough"},
])
def test_load_users_refuses_bad_role_company_pairs(entry):
    with pytest.raises(ValueError):
        auth.load_users([entry])


COMPANY_WRITES = [
    ("PUT", "/settings/mode", {"mode": "alert"}),
    ("PATCH", "/access-rules/1", {"version": 1, "rate_limit_per_min": 60}),
    ("POST", "/access-rules/approve", {"version": 1, "ids": [1]}),
]


@pytest.fixture
async def fresh_owner_client(app):
    app.dependency_overrides[auth.require_user] = _as(OWNER, mfa_at=int(time.time()))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


@pytest.mark.parametrize("method, path, body", COMPANY_WRITES)
async def test_api_owner_is_refused_on_company_writes(fresh_owner_client, method, path, body):
    r = await fresh_owner_client.request(method, P + path, json=body)  # fresh code passes, so only the role check can refuse
    assert r.status_code == 403 and "admin role required" in r.text, r.text


async def test_lifespan_starts_with_an_api_owner_present(app):
    # the in-process client never runs the lifespan; startup runs reconcile over every account's company
    async with app.router.lifespan_context(app):
        pass
