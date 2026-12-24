"""Dashboard login: password, TOTP second factor, recovery codes, step-up, expiry, CSRF, roles. In process, fakeredis."""
import asyncio
import json

import fakeredis
import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi import Depends

from admin import auth, mfa
from admin.app import create_app
from common import init_secrets, keys

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-admin-1"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-viewer-1"},
]
P = "/admin/v1"


class Clock:
    def __init__(self, now: int):
        self.now = now

    def time(self) -> float:
        return self.now


@pytest.fixture
def clock(monkeypatch):
    c = Clock(1_900_000_010)
    monkeypatch.setattr(auth, "time", c)  # session age and idle time
    monkeypatch.setattr(mfa, "time", c)  # TOTP steps
    return c


@pytest.fixture
def redis_store():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
async def admin_client(redis_store, tmp_path, monkeypatch, clock):
    # A built dashboard is mounted at "/" and would shadow the test-only routes added below.
    monkeypatch.setenv("DASHBOARD_DIR", str(tmp_path / "no-dashboard"))
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "admin_mfa_key").write_bytes(Fernet.generate_key())
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(secrets_dir))
    app = create_app(redis=redis_store, db_path=str(tmp_path / "t.db"), users=USERS)

    @app.post(P + "/_test_write")  # test-only write route to exercise require_admin
    async def _write(user: auth.User = Depends(auth.require_admin)):
        return {"ok": user.username}

    @app.post(P + "/_test_sensitive")  # test-only route to exercise require_step_up
    async def _sensitive(user: auth.User = Depends(auth.require_step_up)):
        return {"ok": user.username}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://admin.test") as c:
        yield c


def _code(secret: str, clock: Clock, offset: int = 0) -> str:
    return mfa._code(secret, clock.now // mfa.STEP + offset)


async def login(client, username, password):
    return await client.post(P + "/auth/login", json={"username": username, "password": password})


async def enrol(client, clock, username="acme-admin", password=None):
    """First sign-in: password, TOTP enrolment, then a session. Returns (secret, confirm response)."""
    password = password or {"acme-admin": "pw-admin-1", "acme-viewer": "pw-viewer-1"}[username]
    assert (await login(client, username, password)).json() == {"next": "enroll"}
    secret = (await client.post(P + "/auth/mfa/enroll")).json()["secret"]
    r = await client.post(P + "/auth/mfa/enroll/confirm", json={"code": _code(secret, clock)})
    assert r.status_code == 200, r.text
    return secret, r


async def verify_login(client, clock, secret, username, password):
    """Later sign-in: password, then a code from the next time step (replays of old steps are refused)."""
    assert (await login(client, username, password)).json() == {"next": "verify"}
    clock.now += mfa.STEP
    return await client.post(P + "/auth/mfa/verify", json={"code": _code(secret, clock)})


async def test_no_session_is_401(admin_client):
    assert (await admin_client.get(P + "/auth/me")).status_code == 401


async def test_password_alone_gives_no_access(admin_client):
    r = await login(admin_client, "acme-admin", "pw-admin-1")
    assert r.status_code == 202 and r.json() == {"next": "enroll"}
    assert "csrf_token" not in r.text
    assert "__Host-horkos_session" not in str(r.headers.get_list("set-cookie"))
    assert (await admin_client.get(P + "/auth/me")).status_code == 401
    assert (await admin_client.post(P + "/_test_write")).status_code == 401


async def test_pending_cookie_is_not_a_session(admin_client):
    await login(admin_client, "acme-admin", "pw-admin-1")
    assert (await admin_client.post(P + "/auth/mfa/verify", json={"code": "123456"})).status_code == 403
    assert (await admin_client.get(P + "/auth/me")).status_code == 401


async def test_enrolment_sets_host_cookie_and_returns_recovery_codes_once(admin_client, clock):
    _, r = await enrol(admin_client, clock)
    body = r.json()
    assert body["username"] == "acme-admin" and body["role"] == "admin" and body["company"] == "acme"
    assert len(body["recovery_codes"]) == mfa.RECOVERY_COUNT and "csrf_token" in body
    cookie = [c for c in r.headers.get_list("set-cookie") if c.startswith("__Host-horkos_session=")][0].lower()
    assert "httponly" in cookie and "secure" in cookie and "samesite=strict" in cookie and "path=/" in cookie
    assert (await admin_client.get(P + "/auth/me")).json()["username"] == "acme-admin"


async def test_secret_is_encrypted_at_rest_and_not_returned_after_enrolment(admin_client, clock, redis_store):
    secret, r = await enrol(admin_client, clock)
    stored = await redis_store.get(keys.admin_mfa("acme-admin"))
    assert secret not in stored and secret not in r.text
    assert secret not in (await admin_client.get(P + "/auth/me")).text


async def test_password_check_is_argon2_hashed(admin_client):
    users = admin_client._transport.app.state.users
    assert users["acme-admin"]["hash"].startswith("$argon2")
    assert "pw-admin-1" not in str(users)


async def test_wrong_password_and_unknown_user_look_the_same(admin_client):
    wrong = await login(admin_client, "acme-admin", "nope-nope")
    unknown = await login(admin_client, "nobody", "nope-nope")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"error": "username or password is wrong"}


async def test_login_is_rate_limited_per_username(admin_client):
    for _ in range(5):
        assert (await login(admin_client, "acme-viewer", "bad-pass")).status_code == 401
    r = await login(admin_client, "acme-viewer", "pw-viewer-1")  # even the right password is blocked now
    assert r.status_code == 429


async def test_replayed_code_is_refused(admin_client, clock):
    secret, _ = await enrol(admin_client, clock)
    code = _code(secret, clock)  # the step used at enrolment
    assert (await login(admin_client, "acme-admin", "pw-admin-1")).json() == {"next": "verify"}
    assert (await admin_client.post(P + "/auth/mfa/verify", json={"code": code})).status_code == 401


async def test_code_outside_drift_window_is_refused(admin_client, clock):
    secret, _ = await enrol(admin_client, clock)
    assert (await login(admin_client, "acme-admin", "pw-admin-1")).json() == {"next": "verify"}
    clock.now += 5 * mfa.STEP
    assert (await admin_client.post(P + "/auth/mfa/verify",
                                    json={"code": _code(secret, clock, -4)})).status_code == 401


async def test_recovery_code_is_single_use(admin_client, clock):
    _, r = await enrol(admin_client, clock)
    recovery = r.json()["recovery_codes"][0]
    assert (await login(admin_client, "acme-admin", "pw-admin-1")).json() == {"next": "verify"}
    ok = await admin_client.post(P + "/auth/mfa/verify", json={"recovery_code": recovery})
    assert ok.status_code == 200
    assert (await admin_client.post(P + "/auth/logout", headers={"X-CSRF-Token": ok.json()["csrf_token"]})
            ).status_code == 204
    assert (await login(admin_client, "acme-admin", "pw-admin-1")).json() == {"next": "verify"}
    again = await admin_client.post(P + "/auth/mfa/verify", json={"recovery_code": recovery})
    assert again.status_code == 401


async def test_wrong_codes_drop_the_sign_in_and_lock_the_account(admin_client, clock):
    secret, _ = await enrol(admin_client, clock)
    for _ in range(2):
        assert (await login(admin_client, "acme-admin", "pw-admin-1")).json() == {"next": "verify"}
        for _ in range(mfa.MAX_WRONG):
            assert (await admin_client.post(P + "/auth/mfa/verify", json={"code": "000000"})).status_code == 401
    # the sign-in was dropped after MAX_WRONG, and the account is now locked for everyone
    assert (await admin_client.post(P + "/auth/mfa/verify", json={"code": "000000"})).status_code == 401
    assert (await login(admin_client, "acme-admin", "pw-admin-1")).json() == {"next": "verify"}
    clock.now += mfa.STEP
    r = await admin_client.post(P + "/auth/mfa/verify", json={"code": _code(secret, clock)})
    assert r.status_code == 429


async def test_step_up_needs_a_fresh_code(admin_client, clock):
    secret, r = await enrol(admin_client, clock)
    csrf = r.json()["csrf_token"]
    assert (await admin_client.post(P + "/_test_sensitive", headers={"X-CSRF-Token": csrf})).status_code == 200
    clock.now += mfa.FRESH_SECONDS + 1
    denied = await admin_client.post(P + "/_test_sensitive", headers={"X-CSRF-Token": csrf})
    assert denied.status_code == 403 and denied.json() == {"error": "fresh code required"}
    clock.now += mfa.STEP
    up = await admin_client.post(P + "/auth/step-up", json={"code": _code(secret, clock)},
                                 headers={"X-CSRF-Token": csrf})
    assert up.status_code == 204
    assert (await admin_client.post(P + "/_test_sensitive", headers={"X-CSRF-Token": csrf})).status_code == 200


async def test_step_up_without_csrf_is_403(admin_client, clock):
    secret, _ = await enrol(admin_client, clock)
    clock.now += mfa.STEP
    assert (await admin_client.post(P + "/auth/step-up", json={"code": _code(secret, clock)})).status_code == 403


async def test_idle_session_expires_after_30_minutes(admin_client, clock):
    await enrol(admin_client, clock)
    clock.now += auth.IDLE_TTL + 1
    assert (await admin_client.get(P + "/auth/me")).status_code == 401


async def test_session_is_refreshed_by_activity_until_8_hours(admin_client, clock):
    await enrol(admin_client, clock)
    for i in range(1, 26):  # 25 requests, 20 minutes apart: idle never triggers, the 8 h cap does
        clock.now += 1200
        expected = 200 if i * 1200 <= auth.SESSION_TTL else 401
        assert (await admin_client.get(P + "/auth/me")).status_code == expected, i


async def test_bumping_account_session_version_voids_sessions(admin_client, clock, redis_store):
    await enrol(admin_client, clock)
    await auth.bump_session_version(redis_store, "acme-admin")
    assert (await admin_client.get(P + "/auth/me")).status_code == 401


async def test_admin_write_with_csrf_succeeds(admin_client, clock):
    csrf = (await enrol(admin_client, clock))[1].json()["csrf_token"]
    r = await admin_client.post(P + "/_test_write", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 200


async def test_write_without_csrf_is_403(admin_client, clock):
    await enrol(admin_client, clock)
    assert (await admin_client.post(P + "/_test_write")).status_code == 403
    assert (await admin_client.post(P + "/_test_write", headers={"X-CSRF-Token": "wrong"})).status_code == 403


async def test_viewer_write_is_403_even_with_csrf(admin_client, clock):
    csrf = (await enrol(admin_client, clock, username="acme-viewer"))[1].json()["csrf_token"]
    r = await admin_client.post(P + "/_test_write", headers={"X-CSRF-Token": csrf})
    assert r.status_code == 403


async def test_logout_revokes_session_server_side(admin_client, clock):
    csrf = (await enrol(admin_client, clock))[1].json()["csrf_token"]
    token = admin_client.cookies.get("__Host-horkos_session")
    assert (await admin_client.post(P + "/auth/logout")).status_code == 403  # CSRF required
    assert (await admin_client.post(P + "/auth/logout", headers={"X-CSRF-Token": csrf})).status_code == 204
    assert (await admin_client.get(P + "/auth/me")).status_code == 401
    # the old cookie value no longer works even if it is replayed
    admin_client.cookies.set("__Host-horkos_session", token)
    assert (await admin_client.get(P + "/auth/me")).status_code == 401


async def test_session_is_stored_hashed_with_8h_expiry(admin_client, clock, redis_store):
    await enrol(admin_client, clock)
    token = admin_client.cookies.get("__Host-horkos_session")
    stored = [k async for k in redis_store.scan_iter("h:admin:sess:*")]
    assert len(stored) == 1
    assert token not in stored[0]
    assert 8 * 3600 - 5 <= await redis_store.ttl(stored[0]) <= 8 * 3600


def test_invalid_role_fails_closed():
    with pytest.raises(ValueError):
        auth.load_users([{"username": "x", "company": "acme", "role": "root", "password": "pw-long-enough"}])


async def test_concurrent_use_of_one_code_creates_one_session(admin_client, clock):
    secret, _ = await enrol(admin_client, clock)
    await login(admin_client, "acme-admin", "pw-admin-1")
    clock.now += mfa.STEP
    body = {"code": _code(secret, clock)}
    replies = await asyncio.gather(*(admin_client.post(P + "/auth/mfa/verify", json=body) for _ in range(5)))
    assert sorted(r.status_code for r in replies).count(200) == 1


async def test_parallel_guesses_cannot_pass_the_account_limit(admin_client, clock):
    await enrol(admin_client, clock)
    await login(admin_client, "acme-admin", "pw-admin-1")
    replies = await asyncio.gather(*(admin_client.post(P + "/auth/mfa/verify", json={"code": "000000"})
                                     for _ in range(30)))
    assert [r.status_code for r in replies].count(401) <= mfa.LOCK_AFTER


async def test_second_enrolment_cannot_overwrite_the_first(admin_client, clock, redis_store):
    await login(admin_client, "acme-admin", "pw-admin-1")
    secret = (await admin_client.post(P + "/auth/mfa/enroll")).json()["secret"]
    await redis_store.set(keys.admin_mfa("acme-admin"), "enrolled by another sign-in")
    r = await admin_client.post(P + "/auth/mfa/enroll/confirm", json={"code": _code(secret, clock)})
    assert r.status_code == 401
    assert await redis_store.get(keys.admin_mfa("acme-admin")) == "enrolled by another sign-in"


async def test_pending_sign_in_is_void_after_a_restart(admin_client):
    await login(admin_client, "acme-admin", "pw-admin-1")
    admin_client._transport.app.state.boot = "another-process"
    assert (await admin_client.post(P + "/auth/mfa/enroll")).status_code == 401


def test_start_up_secrets_include_a_usable_mfa_key(tmp_path, monkeypatch):
    init_secrets.main(tmp_path)
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path / "admin"))
    assert mfa.open_secret(mfa.seal("abc")) == "abc"


@pytest.mark.parametrize("path", ["/users/u-acme-c1/unblock", "/sessions/abc/unblock"])
async def test_unblock_needs_a_fresh_code(admin_client, clock, path):
    csrf = (await enrol(admin_client, clock))[1].json()["csrf_token"]
    clock.now += mfa.FRESH_SECONDS + 1
    r = await admin_client.post(P + path, json={"reason": "r"}, headers={"X-CSRF-Token": csrf})
    assert r.status_code == 403 and r.json() == {"error": "fresh code required"}
