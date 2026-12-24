"""Issue #11 write guards the dashboard relies on: viewers and company admins without step-up are refused by the
server for every sensitive write, and a missing CSRF token is refused. In process with fakeredis; no Docker."""
import pytest
import fakeredis
import httpx

from admin import auth, routes_rules
from admin.app import create_app

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-acme-viewer-1"},
]
P = "/admin/v1"


@pytest.fixture
async def redis():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
async def app(redis, tmp_path):
    app = create_app(redis=redis, db_path=str(tmp_path / "guards.db"), users=USERS)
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
async def viewer(app):
    return await session(app, "acme-viewer", "acme", "viewer")


@pytest.fixture
async def acme_admin(app):
    # Signed in, but the last second-factor step-up is long past (mfa_at 0), so sensitive writes must be refused.
    headers = await session(app, "acme-admin", "acme", "admin")
    token = headers["Cookie"].split("=", 1)[1]
    await auth._update_session(app.state.redis, token, mfa_at=0)
    return headers


SENSITIVE_WRITES = [
    ("POST", f"{P}/specs", None),
    ("POST", f"{P}/access-rules/approve", {"version": 0, "ids": [1]}),
    ("PUT", f"{P}/identifiers/customer_ref", {"type": "customer"}),
    ("POST", f"{P}/ownership/import", {"objects": [], "accounts": []}),
    ("POST", f"{P}/shares", {"type": "order", "id": "o1", "email": "a@acme.test", "level": "read",
                             "reason": "test", "expires_at": 4102444800}),
    ("DELETE", f"{P}/shares/s1", None),
    ("PATCH", f"{P}/access-rules/1", {"version": 0, "roles": ["admin"]}),
    ("PUT", f"{P}/settings/mode", {"mode": "alert"}),
]


def request_args(path: str, body: dict | None) -> dict:
    if path.endswith("/specs"):
        return {"files": {"file": ("spec.yaml", b"openapi: 3.0.0", "application/yaml")}}
    return {"json": body}


async def test_viewer_refused_on_every_sensitive_write(client, viewer):
    for method, path, body in SENSITIVE_WRITES:
        r = await client.request(method, path, headers=viewer, **request_args(path, body))
        assert r.status_code == 403, (method, path, r.status_code)


async def test_company_admin_without_step_up_is_refused_on_every_sensitive_write(client, acme_admin):
    # Fail closed: a company admin session without a fresh second-factor step-up cannot change any sensitive write.
    for method, path, body in SENSITIVE_WRITES:
        r = await client.request(method, path, headers=acme_admin, **request_args(path, body))
        assert r.status_code == 403, (method, path, r.status_code)
        assert r.json() == {"error": "fresh code required"}, (method, path, r.json())


async def test_write_without_csrf_token_is_refused(client, app):
    rec = await session(app, "acme-admin", "acme", "admin")
    cookie_only = {"Cookie": rec["Cookie"]}
    for method, path, body in [("PATCH", f"{P}/access-rules/r1", {"roles": ["admin"]}),
                               ("PUT", f"{P}/settings/mode", {"mode": "alert"})]:
        r = await client.request(method, path, headers=cookie_only, json=body)
        assert r.status_code in (401, 403), (method, path, r.status_code)
