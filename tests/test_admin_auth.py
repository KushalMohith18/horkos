"""Dashboard login: 401/403 rules, CSRF, rate limit, cookie flags, server-side logout. In process, fakeredis."""
import fakeredis
import httpx
import pytest
from fastapi import Depends

from admin import auth
from admin.app import create_app

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-admin-1"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-viewer-1"},
]


@pytest.fixture
def redis_store():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
async def admin_client(redis_store, tmp_path, monkeypatch):
    # A built dashboard is mounted at "/" and would shadow the test-only route added below.
    monkeypatch.setenv("DASHBOARD_DIR", str(tmp_path / "no-dashboard"))
    app = create_app(redis=redis_store, db_path=str(tmp_path / "t.db"), users=USERS)

    @app.post("/admin/v1/_test_write")  # test-only write route to exercise require_admin
    async def _write(user: auth.User = Depends(auth.require_admin)):
        return {"ok": user.username}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://admin.test") as c:
        yield c


async def login(client, username, password):
    return await client.post("/admin/v1/auth/login", json={"username": username, "password": password})


async def test_no_session_is_401(admin_client):
    assert (await admin_client.get("/admin/v1/auth/me")).status_code == 401


async def test_login_sets_strict_secure_httponly_cookie_and_returns_csrf(admin_client):
    r = await login(admin_client, "acme-admin", "pw-admin-1")
    assert r.status_code == 200
    assert r.json() == {"username": "acme-admin", "company": "acme", "role": "admin",
                        "csrf_token": r.json()["csrf_token"]}
    cookie = r.headers["set-cookie"].lower()
    assert "horkos_session=" in cookie and "httponly" in cookie and "secure" in cookie
    assert "samesite=strict" in cookie


async def test_me_returns_session_identity(admin_client):
    body = (await login(admin_client, "acme-viewer", "pw-viewer-1")).json()
    me = await admin_client.get("/admin/v1/auth/me")
    assert me.status_code == 200
    assert me.json() == body


async def test_wrong_password_and_unknown_user_look_the_same(admin_client):
    wrong = await login(admin_client, "acme-admin", "nope-nope")
    unknown = await login(admin_client, "nobody", "nope-nope")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"error": "username or password is wrong"}


async def test_passwords_are_stored_as_argon2_hashes(admin_client):
    users = admin_client._transport.app.state.users
    assert users["acme-admin"]["hash"].startswith("$argon2")
    assert "pw-admin-1" not in str(users)


async def test_login_is_rate_limited_per_username(admin_client):
    for _ in range(5):
        assert (await login(admin_client, "acme-viewer", "bad-pass")).status_code == 401
    r = await login(admin_client, "acme-viewer", "pw-viewer-1")  # even the right password is blocked now
    assert r.status_code == 429


async def test_write_without_csrf_is_403(admin_client):
    await login(admin_client, "acme-admin", "pw-admin-1")
    assert (await admin_client.post("/admin/v1/_test_write")).status_code == 403
    assert (await admin_client.post("/admin/v1/_test_write", headers={"X-CSRF-Token": "wrong"})).status_code == 403


async def test_admin_write_with_csrf_succeeds(admin_client):
    csrf = (await login(admin_client, "acme-admin", "pw-admin-1")).json()["csrf_token"]
    r = await admin_client.post("/admin/v1/_test_write", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200


async def test_viewer_write_is_403_even_with_csrf(admin_client):
    csrf = (await login(admin_client, "acme-viewer", "pw-viewer-1")).json()["csrf_token"]
    r = await admin_client.post("/admin/v1/_test_write", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 403


async def test_logout_revokes_session_server_side(admin_client):
    csrf = (await login(admin_client, "acme-admin", "pw-admin-1")).json()["csrf_token"]
    token = admin_client.cookies.get("horkos_session")
    assert (await admin_client.post("/admin/v1/auth/logout")).status_code == 403  # CSRF required
    assert (await admin_client.post("/admin/v1/auth/logout", headers={"X-CSRF-Token": csrf})).status_code == 204
    assert (await admin_client.get("/admin/v1/auth/me")).status_code == 401
    # the old cookie value no longer works even if it is replayed
    admin_client.cookies.set("horkos_session", token)
    assert (await admin_client.get("/admin/v1/auth/me")).status_code == 401


async def test_session_is_stored_hashed_with_8h_expiry(admin_client, redis_store):
    await login(admin_client, "acme-admin", "pw-admin-1")
    token = admin_client.cookies.get("horkos_session")
    keys = [k async for k in redis_store.scan_iter("h:admin:sess:*")]
    assert len(keys) == 1
    assert token not in keys[0]
    assert 8 * 3600 - 5 <= await redis_store.ttl(keys[0]) <= 8 * 3600


def test_invalid_role_fails_closed():
    with pytest.raises(ValueError):
        auth.load_users([{"username": "x", "company": "acme", "role": "root", "password": "pw-long-enough"}])
