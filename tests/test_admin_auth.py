"""Dashboard login: password, TOTP second factor, recovery codes, step-up, expiry, CSRF, roles. In process, fakeredis."""
import asyncio
import json
import logging

import fakeredis
import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi import Depends
from fastapi.routing import APIRoute

from admin import accounts, auth, mfa, reset_account
from admin.app import create_app
from common import init_secrets, keys

USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-admin-1", "setup_code": "setup-a"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-viewer-1",
     "setup_code": "setup-v"},
]
SEEDED = {u["username"]: u["password"] for u in USERS}
SETUP = {u["username"]: u["setup_code"] for u in USERS}
PW = {"acme-admin": "admin-password-new-1", "acme-viewer": "viewer-password-new-1"}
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
async def admin_client(redis_store, tmp_path, monkeypatch, clock, pg):
    # A built dashboard is mounted at "/" and would shadow the test-only routes added below.
    monkeypatch.setenv("DASHBOARD_DIR", str(tmp_path / "no-dashboard"))
    secrets_dir = tmp_path / "secrets"
    secrets_dir.mkdir()
    (secrets_dir / "admin_mfa_key").write_bytes(Fernet.generate_key())
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(secrets_dir))
    app = create_app(redis=redis_store, **pg.dsns(), users=USERS)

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


async def first_password(client, username="acme-admin"):
    assert (await login(client, username, SEEDED[username])).json() == {"next": "password"}
    r = await client.post(P + "/auth/password", json={"new_password": PW[username], "setup_code": SETUP[username]})
    assert r.json() == {"next": "enroll"}, r.text


async def enrol(client, clock, username="acme-admin"):
    """First sign-in: seeded password, new password, TOTP enrolment, then a session. Returns (secret, response)."""
    await first_password(client, username)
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
    assert r.status_code == 202 and r.json() == {"next": "password"}
    assert "csrf_token" not in r.text
    assert "__Host-horkos_session" not in str(r.headers.get_list("set-cookie"))
    assert (await admin_client.get(P + "/auth/me")).status_code == 401
    assert (await admin_client.post(P + "/_test_write")).status_code == 401


async def test_pending_cookie_is_not_a_session(admin_client):
    await login(admin_client, "acme-admin", "pw-admin-1")
    assert (await admin_client.post(P + "/auth/mfa/verify", json={"code": "123456"})).status_code == 403
    assert (await admin_client.post(P + "/auth/mfa/enroll")).status_code == 403  # password change comes first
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
    stored = accounts.read(admin_client._transport.app.state.store, admin_client._transport.app.state.users, "acme-admin")["mfa"]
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
    assert (await login(admin_client, "acme-admin", PW["acme-admin"])).json() == {"next": "verify"}
    assert (await admin_client.post(P + "/auth/mfa/verify", json={"code": code})).status_code == 401


async def test_code_outside_drift_window_is_refused(admin_client, clock):
    secret, _ = await enrol(admin_client, clock)
    assert (await login(admin_client, "acme-admin", PW["acme-admin"])).json() == {"next": "verify"}
    clock.now += 5 * mfa.STEP
    assert (await admin_client.post(P + "/auth/mfa/verify",
                                    json={"code": _code(secret, clock, -4)})).status_code == 401


async def test_recovery_code_is_single_use(admin_client, clock):
    _, r = await enrol(admin_client, clock)
    recovery = r.json()["recovery_codes"][0]
    assert (await login(admin_client, "acme-admin", PW["acme-admin"])).json() == {"next": "verify"}
    ok = await admin_client.post(P + "/auth/mfa/verify", json={"recovery_code": recovery})
    assert ok.status_code == 200
    assert (await admin_client.post(P + "/auth/logout", headers={"X-CSRF-Token": ok.json()["csrf_token"]})
            ).status_code == 204
    assert (await login(admin_client, "acme-admin", PW["acme-admin"])).json() == {"next": "verify"}
    again = await admin_client.post(P + "/auth/mfa/verify", json={"recovery_code": recovery})
    assert again.status_code == 401


async def test_wrong_codes_drop_the_sign_in_and_lock_the_account(admin_client, clock):
    secret, _ = await enrol(admin_client, clock)
    for _ in range(2):
        assert (await login(admin_client, "acme-admin", PW["acme-admin"])).json() == {"next": "verify"}
        for _ in range(mfa.MAX_WRONG):
            assert (await admin_client.post(P + "/auth/mfa/verify", json={"code": "000000"})).status_code == 401
    # the sign-in was dropped after MAX_WRONG, and the account is now locked for everyone
    assert (await admin_client.post(P + "/auth/mfa/verify", json={"code": "000000"})).status_code == 401
    assert (await login(admin_client, "acme-admin", PW["acme-admin"])).json() == {"next": "verify"}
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


async def test_polling_with_nobody_at_the_screen_does_not_keep_the_session(admin_client, clock):
    await enrol(admin_client, clock)
    for i in range(1, 5):  # a read every 10 minutes, all marked idle
        clock.now += 600
        r = await admin_client.get(P + "/auth/me", headers={"X-Horkos-Idle": "1"})
        assert r.status_code == (200 if i * 600 <= auth.IDLE_TTL else 401), i


async def test_session_is_refreshed_by_activity_until_8_hours(admin_client, clock):
    await enrol(admin_client, clock)
    for i in range(1, 26):  # 25 requests, 20 minutes apart: idle never triggers, the 8 h cap does
        clock.now += 1200
        expected = 200 if i * 1200 <= auth.SESSION_TTL else 401
        assert (await admin_client.get(P + "/auth/me")).status_code == expected, i


async def test_bumping_account_session_version_voids_sessions(admin_client, clock, redis_store):
    await enrol(admin_client, clock)
    app = admin_client._transport.app
    auth.bump_session_version(app.state.store, app.state.users, "acme-admin")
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
    await login(admin_client, "acme-admin", PW["acme-admin"])
    clock.now += mfa.STEP
    body = {"code": _code(secret, clock)}
    replies = await asyncio.gather(*(admin_client.post(P + "/auth/mfa/verify", json=body) for _ in range(5)))
    assert sorted(r.status_code for r in replies).count(200) == 1


async def test_parallel_guesses_cannot_pass_the_account_limit(admin_client, clock):
    await enrol(admin_client, clock)
    await login(admin_client, "acme-admin", PW["acme-admin"])
    replies = await asyncio.gather(*(admin_client.post(P + "/auth/mfa/verify", json={"code": "000000"})
                                     for _ in range(30)))
    # A request that arrives after the sign-in is dropped gets 401 "sign in again" without its code being checked,
    # so count only the guesses that were checked.
    checked = [r for r in replies if r.status_code == 401 and r.json()["error"] == "code is wrong"]
    assert 0 < len(checked) <= mfa.LOCK_AFTER, [(r.status_code, r.text) for r in replies]


async def test_second_enrolment_cannot_overwrite_the_first(admin_client, clock):
    await first_password(admin_client)
    secret = (await admin_client.post(P + "/auth/mfa/enroll")).json()["secret"]
    store = admin_client._transport.app.state.store
    with store.account_transaction("acme"):  # the account's company login, as in production (#238)
        assert accounts.save_mfa(store, "acme-admin", "enrolled by another sign-in", old=None)
    r = await admin_client.post(P + "/auth/mfa/enroll/confirm", json={"code": _code(secret, clock)})
    assert r.status_code == 401
    assert accounts.read(store, admin_client._transport.app.state.users, "acme-admin")["mfa"] == "enrolled by another sign-in"


async def test_pending_sign_in_is_void_once_the_account_is_removed(admin_client):
    await first_password(admin_client)
    del admin_client._transport.app.state.users["acme-admin"]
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


# Forced password change, setup code, change of password

def actions(client):
    return [r["action"] for r in client._transport.app.state.store.audit_list("acme", None, 200)]


@pytest.mark.parametrize("new", ["short-one", "pw-admin-1", "x" * 11])
async def test_first_password_change_enforces_the_rule(admin_client, new):
    await login(admin_client, "acme-admin", "pw-admin-1")
    r = await admin_client.post(P + "/auth/password", json={"new_password": new, "setup_code": "setup-a"})
    assert r.status_code == 422 and "at least 12" in r.json()["error"]


@pytest.mark.parametrize("code", [None, "setup-v", "wrong"])
async def test_password_alone_cannot_claim_a_new_account(admin_client, code):
    await login(admin_client, "acme-admin", "pw-admin-1")
    r = await admin_client.post(P + "/auth/password",
                                json={"new_password": PW["acme-admin"], "setup_code": code})
    assert r.status_code == 401 and r.json() == {"error": "setup code is wrong"}
    assert (await admin_client.post(P + "/auth/mfa/enroll")).status_code == 403
    assert accounts.read(admin_client._transport.app.state.store, admin_client._transport.app.state.users, "acme-admin")["password_hash"] is None
    assert "auth.mfa_failed" in actions(admin_client)


async def test_account_without_a_setup_code_cannot_be_claimed(admin_client):
    admin_client._transport.app.state.users["acme-admin"]["setup"] = None
    await login(admin_client, "acme-admin", "pw-admin-1")
    r = await admin_client.post(P + "/auth/password", json={"new_password": PW["acme-admin"], "setup_code": ""})
    assert r.status_code == 401


async def test_seeded_password_stops_working_and_only_one_pending_sign_in_can_set_one(admin_client):
    await login(admin_client, "acme-admin", "pw-admin-1")
    stale = admin_client.cookies.get("__Host-horkos_pending")
    await first_password(admin_client)
    admin_client.cookies.set("__Host-horkos_pending", stale)
    r = await admin_client.post(P + "/auth/password", json={"new_password": "another-password", "setup_code": "setup-a"})
    assert r.status_code == 401
    assert (await login(admin_client, "acme-admin", "pw-admin-1")).status_code == 401
    assert (await login(admin_client, "acme-admin", PW["acme-admin"])).status_code == 202


async def test_signed_in_password_change_needs_csrf_a_fresh_code_and_the_current_password(admin_client, clock):
    _, r = await enrol(admin_client, clock)
    csrf = {"X-CSRF-Token": r.json()["csrf_token"]}
    body = {"current_password": PW["acme-admin"], "new_password": "a-third-password"}
    assert (await admin_client.post(P + "/auth/password", json=body)).status_code == 403
    wrong = dict(body, current_password="not-the-password")
    assert (await admin_client.post(P + "/auth/password", json=wrong, headers=csrf)).status_code == 403
    clock.now += mfa.FRESH_SECONDS + 1
    stale = await admin_client.post(P + "/auth/password", json=body, headers=csrf)
    assert stale.json() == {"error": "fresh code required"}
    assert accounts.read(admin_client._transport.app.state.store, admin_client._transport.app.state.users, "acme-admin")["version"] == 1


async def test_password_change_ends_every_session(admin_client, clock):
    _, r = await enrol(admin_client, clock)
    cookie = admin_client.cookies.get("__Host-horkos_session")
    body = {"current_password": PW["acme-admin"], "new_password": "a-third-password"}
    r = await admin_client.post(P + "/auth/password", json=body, headers={"X-CSRF-Token": r.json()["csrf_token"]})
    assert r.status_code == 204
    admin_client.cookies.set("__Host-horkos_session", cookie)
    assert (await admin_client.get(P + "/auth/me")).status_code == 401
    assert (await login(admin_client, "acme-admin", "a-third-password")).json() == {"next": "verify"}


# Reset and durability

async def test_operator_reset_forces_new_password_and_second_factor(admin_client, clock):
    await enrol(admin_client, clock)
    state = admin_client._transport.app.state
    password, setup_code = reset_account.reset(state.store, state.users, "acme-admin")
    assert (await admin_client.get(P + "/auth/me")).status_code == 401
    assert (await login(admin_client, "acme-admin", PW["acme-admin"])).status_code == 401
    assert (await login(admin_client, "acme-admin", password)).json() == {"next": "password"}
    new = {"new_password": "after-the-reset-1", "setup_code": "setup-a"}  # the seeded code is no longer accepted
    assert (await admin_client.post(P + "/auth/password", json=new)).status_code == 401
    r = await admin_client.post(P + "/auth/password", json=dict(new, setup_code=setup_code))
    assert r.json() == {"next": "enroll"}
    assert "account.reset" in actions(admin_client)
    assert password not in str(state.store.audit_list("acme", None, 200))
    with pytest.raises(ValueError):
        reset_account.reset(state.store, state.users, "nobody")


async def test_losing_redis_does_not_reopen_enrolment(admin_client, clock, redis_store):
    await enrol(admin_client, clock)
    await redis_store.flushall()
    assert (await login(admin_client, "acme-admin", "pw-admin-1")).status_code == 401
    assert (await login(admin_client, "acme-admin", PW["acme-admin"])).json() == {"next": "verify"}
    assert (await admin_client.post(P + "/auth/mfa/enroll")).status_code == 403


async def test_reset_during_enrolment_discards_the_old_authenticator(admin_client, clock, monkeypatch):
    await first_password(admin_client)
    secret = (await admin_client.post(P + "/auth/mfa/enroll")).json()["secret"]
    state = admin_client._transport.app.state

    async def reset_meanwhile(*_):
        reset_account.reset(state.store, state.users, "acme-admin")

    monkeypatch.setattr(mfa, "attempt", reset_meanwhile)
    r = await admin_client.post(P + "/auth/mfa/enroll/confirm", json={"code": _code(secret, clock)})
    assert r.status_code == 401
    assert accounts.read(state.store, state.users, "acme-admin")["mfa"] is None


async def test_recovery_code_used_for_step_up_is_audited(admin_client, clock):
    _, r = await enrol(admin_client, clock)
    body = {"recovery_code": r.json()["recovery_codes"][0]}
    headers = {"X-CSRF-Token": r.json()["csrf_token"]}
    assert (await admin_client.post(P + "/auth/step-up", json=body, headers=headers)).status_code == 204
    assert "auth.recovery_code_used" in actions(admin_client)


@pytest.mark.parametrize("body", [rb'{"username":"\ud800","password":"x"}', rb'{"username":"acme-admin","password":"\ud800"}'])
async def test_unencodable_text_is_refused_not_a_server_error(admin_client, body):
    r = await admin_client.post(P + "/auth/login", content=body, headers={"Content-Type": "application/json"})
    assert r.status_code in (401, 422)


# Limits and audit of refusals

def client_from(client, address):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=client._transport.app, client=(address, 1)),
                             base_url="https://admin.test")


async def test_one_address_cannot_lock_an_account_for_others(admin_client, clock):
    secret, _ = await enrol(admin_client, clock)
    async with client_from(admin_client, "10.0.0.9") as attacker:
        statuses = []
        for _ in range(3):
            await login(attacker, "acme-admin", PW["acme-admin"])
            statuses += [(await attacker.post(P + "/auth/mfa/verify", json={"code": "000000"})).status_code
                         for _ in range(mfa.MAX_WRONG)]
        assert 429 in statuses
    r = await verify_login(admin_client, clock, secret, "acme-admin", PW["acme-admin"])
    assert r.status_code == 200
    assert actions(admin_client).count("auth.rate_limited") == 1


async def test_guessing_from_many_addresses_stops_at_the_account_ceiling(admin_client, clock):
    await enrol(admin_client, clock)
    seen = []
    for i in range(8):
        async with client_from(admin_client, f"10.0.1.{i}") as c:
            await login(c, "acme-admin", PW["acme-admin"])
            seen += [(await c.post(P + "/auth/mfa/verify", json={"code": "000000"})).status_code
                     for _ in range(mfa.MAX_WRONG)]
    assert seen.count(401) <= mfa.ACCOUNT_CEILING and seen[-1] == 429


async def test_login_limit_is_per_address_with_a_higher_account_ceiling(admin_client):
    async with client_from(admin_client, "10.0.0.9") as attacker:
        for _ in range(5):
            await login(attacker, "acme-admin", "bad-password")
        assert (await login(attacker, "acme-admin", "bad-password")).status_code == 429
        assert (await login(attacker, "acme-admin", "bad-password")).status_code == 429
    assert (await login(admin_client, "acme-admin", "pw-admin-1")).status_code == 202
    assert actions(admin_client).count("auth.rate_limited") == 1  # once per window, however many refusals
    statuses = []
    for i in range(10):
        async with client_from(admin_client, f"10.0.2.{i}") as c:
            statuses += [(await login(c, "acme-admin", "bad-password")).status_code for _ in range(4)]
    assert statuses[-1] == 429


async def test_refused_step_up_is_audited(admin_client, clock):
    _, r = await enrol(admin_client, clock)
    clock.now += mfa.FRESH_SECONDS + 1
    await admin_client.post(P + "/_test_sensitive", headers={"X-CSRF-Token": r.json()["csrf_token"]})
    row = admin_client._transport.app.state.store.audit_list("acme", None, 1)[0]
    assert (row["actor"], row["action"], row["target"]) == \
        ("acme-admin", "auth.step_up_required", f"path:{P}/_test_sensitive")


# Browser hardening and step-up coverage

async def test_every_response_is_no_store_with_hsts(admin_client, clock):
    for r in (await admin_client.get("/health"), await admin_client.get(P + "/auth/me"),
              (await enrol(admin_client, clock))[1]):
        assert r.headers["cache-control"] == "no-store"
        assert r.headers["strict-transport-security"].startswith("max-age=")


@pytest.mark.parametrize("origin,status", [(None, 202), ("https://admin.test", 202),
                                           ("https://evil.test", 403), ("null", 403)])
async def test_writes_from_another_origin_are_refused(admin_client, origin, status):
    r = await admin_client.post(P + "/auth/login", json={"username": "acme-admin", "password": "pw-admin-1"},
                                headers={"Origin": origin} if origin else {})
    assert r.status_code == status


# Admin writes that decision D13 does not list. A new write route must be added here or use require_step_up.
NO_STEP_UP = {
    "/auth/login", "/auth/mfa/enroll", "/auth/mfa/enroll/confirm", "/auth/mfa/verify", "/auth/step-up", "/auth/logout",
    "/auth/password",  # checks inside, because the first-sign-in form has no session yet (tested above)
    "/sessions/{ref}/revoke",  # ending a session only tightens
    "/events/{event_id}/feedback", "/learning/train",  # the model only flags
}


def test_every_admin_write_needs_step_up_unless_listed(tmp_path, redis_store, pg):
    app = create_app(redis=redis_store, **pg.dsns(), users=USERS)

    def calls(dependant):
        yield dependant.call
        for sub in dependant.dependencies:
            yield from calls(sub)

    def routes(found_routes):
        for route in found_routes:
            if isinstance(route, APIRoute):
                yield route
            elif hasattr(route, "original_router"):  # an included router
                yield from routes(route.original_router.routes)

    found = {r.path.removeprefix(P): auth.require_step_up in set(calls(r.dependant))
             for r in routes(app.routes) if r.methods - {"GET", "HEAD", "OPTIONS"}}
    assert NO_STEP_UP <= set(found), "stale exemption"
    assert {path for path, guarded in found.items() if not guarded} == NO_STEP_UP


async def test_secrets_and_codes_are_never_logged(admin_client, clock, caplog):
    caplog.set_level(logging.DEBUG)
    secret, r = await enrol(admin_client, clock)
    recovery = r.json()["recovery_codes"][0]
    assert (await login(admin_client, "acme-admin", PW["acme-admin"])).json() == {"next": "verify"}
    ok = await admin_client.post(P + "/auth/mfa/verify", json={"recovery_code": recovery})
    assert ok.status_code == 200
    assert (await admin_client.post(P + "/auth/logout", headers={"X-CSRF-Token": ok.json()["csrf_token"]})
            ).status_code == 204
    assert (await login(admin_client, "acme-admin", "wrong-password-1")).status_code == 401
    for value in (secret, recovery, PW["acme-admin"], "wrong-password-1", SETUP["acme-admin"]):
        assert value not in caplog.text


async def test_poll_does_not_undo_a_step_up_made_while_it_was_reading(admin_client, clock, redis_store, monkeypatch):
    secret, r = await enrol(admin_client, clock)
    csrf = {"X-CSRF-Token": r.json()["csrf_token"]}
    clock.now += mfa.FRESH_SECONDS + 1  # the step-up is now needed
    real_get, armed = redis_store.get, [True]

    async def get_then_step_up(key, *args, **kwargs):
        value = await real_get(key, *args, **kwargs)
        if armed[0] and key.startswith("h:admin:sess:"):  # the poll has read the old record; a step-up lands now
            armed[0] = False
            clock.now += mfa.STEP
            assert (await admin_client.post(P + "/auth/step-up", json={"code": _code(secret, clock)},
                                            headers=csrf)).status_code == 204
        return value

    monkeypatch.setattr(redis_store, "get", get_then_step_up)
    assert (await admin_client.get(P + "/auth/me")).status_code == 200
    assert (await admin_client.post(P + "/_test_sensitive", headers=csrf)).status_code == 200


async def test_wrong_step_up_code_ends_the_session(admin_client, clock):
    _, r = await enrol(admin_client, clock)
    csrf = {"X-CSRF-Token": r.json()["csrf_token"]}
    clock.now += mfa.FRESH_SECONDS + 1
    assert (await admin_client.post(P + "/auth/step-up", json={"code": "000000"}, headers=csrf)).status_code == 401
    assert (await admin_client.get(P + "/auth/me")).status_code == 401  # one guess per session
    assert "auth.step_up_failed" in actions(admin_client)


async def test_wrong_recovery_code_for_step_up_also_ends_the_session(admin_client, clock):
    _, r = await enrol(admin_client, clock)
    csrf = {"X-CSRF-Token": r.json()["csrf_token"]}
    bad = {"recovery_code": "aaaaa-bbbbb"}
    assert (await admin_client.post(P + "/auth/step-up", json=bad, headers=csrf)).status_code == 401
    assert (await admin_client.get(P + "/auth/me")).status_code == 401


async def test_refused_foreign_origin_is_logged_once_and_never_written_to_a_company_log(admin_client, caplog):
    caplog.set_level(logging.WARNING, logger="admin.auth")
    r = await admin_client.post(P + "/auth/login", json={"username": "acme-admin", "password": "pw-admin-1"},
                                headers={"Origin": "https://evil.test"})
    assert r.status_code == 403
    assert [rec.getMessage() for rec in caplog.records] == [f"auth.origin_refused path={P}/auth/login"]
    for _ in range(3):  # a flood adds nothing within the window
        r = await admin_client.post(P + "/auth/logout", headers={"Origin": "https://evil.test"})
        assert r.status_code == 403
    assert len(caplog.records) == 1
    store = admin_client._transport.app.state.store
    assert store.audit_list("unknown", None, 5) == []  # no company's log could show it, so no row is written


async def test_parallel_step_up_is_refused_and_ends_the_session(admin_client, clock):
    """A second code check while one is running must not get its own guess: it ends the session."""
    secret, r = await enrol(admin_client, clock)
    csrf = {"X-CSRF-Token": r.json()["csrf_token"]}
    token = admin_client.cookies.get(auth.COOKIE)
    clock.now += mfa.FRESH_SECONDS + 1
    assert await auth.claim_step_up(admin_client._transport.app.state.redis, token)  # first check in progress
    clock.now += mfa.STEP
    r = await admin_client.post(P + "/auth/step-up", json={"code": _code(secret, clock)}, headers=csrf)
    assert r.status_code == 401
    assert (await admin_client.get(P + "/auth/me")).status_code == 401
    assert actions(admin_client).count("auth.step_up_failed") == 1


async def test_step_up_clears_its_mark_so_the_next_one_works(admin_client, clock):
    secret, r = await enrol(admin_client, clock)
    csrf = {"X-CSRF-Token": r.json()["csrf_token"]}
    clock.now += mfa.FRESH_SECONDS + 1
    clock.now += mfa.STEP
    assert (await admin_client.post(P + "/auth/step-up", json={"code": _code(secret, clock)},
                                    headers=csrf)).status_code == 204
    clock.now += mfa.FRESH_SECONDS + 1
    clock.now += mfa.STEP
    assert (await admin_client.post(P + "/auth/step-up", json={"code": _code(secret, clock)},
                                    headers=csrf)).status_code == 204
    assert (await admin_client.get(P + "/auth/me")).status_code == 200


async def test_password_change_and_its_audit_row_commit_together(admin_client, monkeypatch):
    await login(admin_client, "acme-admin", "pw-admin-1")
    state = admin_client._transport.app.state

    def disk_full(*_args, **_kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(state.store, "audit", disk_full)
    with pytest.raises(RuntimeError):
        await admin_client.post(P + "/auth/password", json={"new_password": PW["acme-admin"], "setup_code": "setup-a"})
    account = accounts.read(state.store, state.users, "acme-admin")
    assert account["password_hash"] is None and account["must_change"] == 1  # nothing changed without its row


async def test_enrolment_and_its_audit_row_commit_together(admin_client, clock, monkeypatch):
    await first_password(admin_client)
    secret = (await admin_client.post(P + "/auth/mfa/enroll")).json()["secret"]
    state = admin_client._transport.app.state

    def disk_full(*_args, **_kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(state.store, "audit", disk_full)
    with pytest.raises(RuntimeError):
        await admin_client.post(P + "/auth/mfa/enroll/confirm", json={"code": _code(secret, clock)})
    assert accounts.read(state.store, state.users, "acme-admin")["mfa"] is None  # no authenticator without its audit row


async def test_recovery_code_spend_and_signed_in_change_need_their_audit_rows(admin_client, clock, monkeypatch):
    _, r = await enrol(admin_client, clock)
    csrf = {"X-CSRF-Token": r.json()["csrf_token"]}
    state = admin_client._transport.app.state
    before = accounts.read(state.store, state.users, "acme-admin")

    def disk_full(*_args, **_kwargs):
        raise RuntimeError("disk full")

    monkeypatch.setattr(state.store, "audit", disk_full)
    with pytest.raises(RuntimeError):
        await admin_client.post(P + "/auth/step-up", json={"recovery_code": r.json()["recovery_codes"][0]},
                                headers=csrf)
    with pytest.raises(RuntimeError):
        await admin_client.post(P + "/auth/password", headers=csrf,
                                json={"current_password": PW["acme-admin"], "new_password": "another-password-2"})
    assert accounts.read(state.store, state.users, "acme-admin") == before  # code not spent, password not changed
