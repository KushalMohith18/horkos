"""Login, password, second factor, logout and current session for the dashboard. Mounted under /admin/v1.

Password -> pending sign-in (202 + PENDING_COOKIE). First sign-in or after a reset: new password with the setup
code, then TOTP enrolment. Afterwards: TOTP or recovery code. Only a passed second factor creates a session.
Contract: docs/contracts.md section 11.
"""
import json
import logging
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, model_validator

from admin import accounts, mfa
from admin.auth import (COOKIE, PENDING_COOKIE, PENDING_TTL, SESSION_TTL, User, check_password, claim_step_up,
                        create_pending, create_session, delete_session, drop_pending, load_pending, load_session,
                        new_hash, profile, release_step_up, require_step_up, require_user, save_pending, set_mfa_at)
from common import keys

log = logging.getLogger("admin.auth")
router = APIRouter()
LOGIN_LIMIT = 5  # attempts per username per minute from one address
ACCOUNT_CEILING = 30  # attempts per username per minute from all addresses
ADDRESS_LIMIT = 30  # attempts per client address per minute, whatever the username
MIN_PASSWORD = 12
PASSWORD_RULE = f"password must be at least {MIN_PASSWORD} characters, not your username, and not the old one"


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class NewPassword(BaseModel):
    new_password: str = Field(min_length=1, max_length=256)
    setup_code: Optional[str] = Field(default=None, max_length=64)  # first sign-in
    current_password: Optional[str] = Field(default=None, min_length=1, max_length=256)  # signed in


class Code(BaseModel):
    code: Optional[str] = Field(default=None, min_length=6, max_length=6)
    recovery_code: Optional[str] = Field(default=None, min_length=11, max_length=11)

    @model_validator(mode="after")
    def exactly_one(self):
        if (self.code is None) == (self.recovery_code is None):
            raise ValueError("give a code or a recovery code")
        return self


def _body(record: dict) -> dict:
    return {"username": record["username"], "company": record["company"], "role": record["role"],
            "csrf_token": record["csrf"]}


def _address(request: Request) -> str:
    return request.client.host if request.client else ""  # never a forwarded header: no proxy is trusted


def _too_many(request: Request, username: str, first: bool) -> HTTPException:
    """Audits the first refusal of a window only, so a flood cannot fill the log. No company: unknown username."""
    app = request.app
    user = profile(app.state.store, app.state.users, username)
    if first and user:
        app.state.store.audit(user["company"], "unknown", "auth.rate_limited", f"user:{username}", "")
    elif first:
        log.warning("sign-in rate limit reached")
    return HTTPException(429, "too many attempts")


async def _limit_login(request: Request, username: str) -> None:
    # Address first, then address and username: a blocked address must not use up other people's allowance.
    address = _address(request)
    for key, limit in ((keys.admin_login("ip", address), ADDRESS_LIMIT),
                       (keys.admin_login("userip", f"{username}|{address}"), LOGIN_LIMIT),
                       (keys.admin_login("user", username), ACCOUNT_CEILING)):
        attempts = await request.app.state.redis.incr(key)
        await request.app.state.redis.expire(key, 60, nx=True)
        if attempts > limit:
            raise _too_many(request, username, attempts == limit + 1)


async def _attempt(request: Request, username: str) -> None:
    over = await mfa.attempt(request.app.state.redis, username, _address(request))
    if over:
        raise _too_many(request, username, over == 1)


def _set_cookie(response: Response, name: str, token: str, ttl: int) -> None:
    response.set_cookie(name, token, max_age=ttl, httponly=True, secure=True, samesite="strict", path="/")


async def _check_code(request: Request, username: str, code: Code) -> bool:
    """Checks a TOTP or recovery code and spends it. Callers audit failures."""
    store = request.app.state.store
    await _attempt(request, username)
    raw = accounts.read(store, request.app.state.users, username)["mfa"]
    if raw is None:
        raise HTTPException(403, "second factor not enrolled")
    stored = json.loads(raw)
    if code.code is not None:
        step = mfa.match_step(mfa.open_secret(stored["secret"]), code.code, stored["last_step"])
        if step is None:
            return False
        stored["last_step"] = step
    elif not mfa.take_recovery(stored, code.recovery_code):
        return False
    company = profile(store, request.app.state.users, username)["company"]
    with store.account_transaction(company):  # the spent code and its audit row commit together or not at all
        if not accounts.save_mfa(store, username, json.dumps(stored), old=raw):
            return False
        if code.code is None:
            store.audit(company, username, "auth.recovery_code_used",
                        f"user:{username}", "")
    await mfa.reset(request.app.state.redis, username, _address(request))
    return True


@router.post("/auth/login", status_code=202)
async def login(body: Login, request: Request, response: Response):
    redis, store, users = request.app.state.redis, request.app.state.store, request.app.state.users
    await _limit_login(request, body.username)
    version = accounts.read(store, users, body.username)["version"]  # read before the slow hash check
    user = await check_password(users, store, body.username, body.password)
    if user is None:
        known = profile(store, users, body.username)  # an unknown or disabled username belongs to no company's log
        if known:
            store.audit(known["company"], "unknown", "auth.login_failed", f"user:{body.username}", "")
        raise HTTPException(401, "username or password is wrong")
    account = accounts.read(store, users, body.username)
    state = "password" if account["must_change"] else "verify" if account["mfa"] else "enroll"
    token = await create_pending(redis, body.username, user["company"], user["role"], state, version)
    _set_cookie(response, PENDING_COOKIE, token, PENDING_TTL)
    return {"next": state}


def _check_new_password(username: str, new: str, old_matches: bool) -> None:
    if len(new) < MIN_PASSWORD or new.lower() == username.lower() or old_matches:
        raise HTTPException(422, PASSWORD_RULE)


@router.post("/auth/password")
async def password(body: NewPassword, request: Request):
    """Signed in: {current_password, new_password} after a fresh code. First sign-in: {new_password, setup_code}."""
    if body.current_password is not None:
        return await _change_password(body, request)
    return await _first_password(body, request)


async def _first_password(body: NewPassword, request: Request) -> dict:
    redis, store, users = request.app.state.redis, request.app.state.store, request.app.state.users
    token, pending = await load_pending(request)
    if pending["state"] != "password":
        raise HTTPException(403, "password change not required")
    username = pending["username"]
    await _attempt(request, username)
    # The setup code arrives apart from the password, so a seen password alone cannot claim the account.
    wanted = accounts.read(store, users, username)["setup_hash"] or (users.get(username) or {}).get("setup")
    if not wanted or accounts.hash_code(body.setup_code or "") != wanted:
        return await _wrong(request, token, pending, "setup code is wrong")
    old = await check_password(users, store, username, body.new_password)
    _check_new_password(username, body.new_password, old is not None)
    hashed = await new_hash(body.new_password)
    with store.account_transaction(pending["company"]):  # the password and its audit row commit together or not at all
        if not accounts.set_password(store, username, hashed, pending["acct_version"]):
            raise HTTPException(401, "sign in again")
        store.audit(pending["company"], username, "auth.password_changed", f"user:{username}", "")
    await mfa.reset(redis, username, _address(request))
    pending["acct_version"] += 1
    pending["state"] = "enroll"  # a new or reset account has no second factor
    await save_pending(redis, token, pending)
    return {"next": "enroll"}


async def _change_password(body: NewPassword, request: Request) -> Response:
    store, users = request.app.state.store, request.app.state.users
    user = await require_step_up(request, await require_user(request))
    await _limit_login(request, user.username)  # the current password can be guessed here too
    version = request.state.session["acct_version"]
    if await check_password(users, store, user.username, body.current_password) is None:
        store.audit(user.company, user.username, "auth.password_change_failed", f"user:{user.username}", "")
        raise HTTPException(403, "current password is wrong")
    _check_new_password(user.username, body.new_password, body.new_password == body.current_password)
    hashed = await new_hash(body.new_password)
    with store.account_transaction(user.company):  # the password and its audit row commit together or not at all
        if not accounts.set_password(store, user.username, hashed, version):
            raise HTTPException(401, "unauthorized")
        store.audit(user.company, user.username, "auth.password_changed", f"user:{user.username}", "")
    await delete_session(request.app.state.redis, request.cookies[COOKIE])  # every other session is void too
    response = Response(status_code=204)
    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return response


@router.post("/auth/mfa/enroll")
async def enroll_start(request: Request):
    token, pending = await load_pending(request)
    if pending["state"] != "enroll":
        raise HTTPException(403, "enrolment not required")
    secret = mfa.new_secret()
    pending["secret"] = mfa.seal(secret)  # kept encrypted until the first code is confirmed
    await save_pending(request.app.state.redis, token, pending)
    return {"secret": secret, "otpauth_uri": mfa.otpauth_uri(secret, pending["username"])}


@router.post("/auth/mfa/enroll/confirm")
async def enroll_confirm(body: Code, request: Request, response: Response):
    redis, store = request.app.state.redis, request.app.state.store
    token, pending = await load_pending(request)
    if pending["state"] != "enroll" or "secret" not in pending:
        raise HTTPException(403, "enrolment not started")
    username = pending["username"]
    await _attempt(request, username)
    step = mfa.match_step(mfa.open_secret(pending["secret"]), body.code, last_step=-1)
    if step is None:
        return await _wrong(request, token, pending)
    recovery = mfa.new_recovery_codes()
    record = {"secret": pending["secret"], "last_step": step,
              "recovery": [mfa.hash_recovery(c) for c in recovery]}
    with store.account_transaction(pending["company"]):  # the enrolment and its audit row commit together or not at all
        saved = accounts.save_mfa(store, username, json.dumps(record), old=None, version=pending["acct_version"])
        if saved:
            store.audit(pending["company"], username, "auth.mfa_enrolled", f"user:{username}", "")
    if not saved:
        await drop_pending(redis, token)  # enrolled or reset meanwhile: never overwrite
        raise HTTPException(401, "sign in again")
    await mfa.reset(redis, username, _address(request))
    await drop_pending(redis, token)
    return await _finish(request, response, pending, recovery)


@router.post("/auth/mfa/verify")
async def verify(body: Code, request: Request, response: Response):
    token, pending = await load_pending(request)
    if pending["state"] != "verify":
        raise HTTPException(403, "second factor not required")
    if not await _check_code(request, pending["username"], body):
        return await _wrong(request, token, pending)
    await drop_pending(request.app.state.redis, token)
    return await _finish(request, response, pending, None)


async def _wrong(request: Request, token: str, pending: dict, message: str = "code is wrong"):
    redis = request.app.state.redis
    request.app.state.store.audit(pending["company"], pending["username"], "auth.mfa_failed",
                                  f"user:{pending['username']}", "")
    pending["wrong"] += 1
    if pending["wrong"] >= mfa.MAX_WRONG:
        await drop_pending(redis, token)  # the user must start again from the password
    else:
        await save_pending(redis, token, pending)
    raise HTTPException(401, message)


async def _finish(request: Request, response: Response, pending: dict, recovery: Optional[list[str]]) -> dict:
    redis, store = request.app.state.redis, request.app.state.store
    username = pending["username"]
    session = await create_session(redis, pending)
    store.audit(pending["company"], username, "auth.login", f"user:{username}", "")
    _set_cookie(response, COOKIE, session["token"], SESSION_TTL)
    response.delete_cookie(PENDING_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    body = _body(session["record"])
    if recovery is not None:
        body["recovery_codes"] = recovery  # shown once, never returned again
    return body


@router.post("/auth/step-up", status_code=204)
async def step_up(body: Code, request: Request, user: User = Depends(require_user)):
    redis, store = request.app.state.redis, request.app.state.store
    token = request.cookies[COOKIE]
    if not await claim_step_up(redis, token):
        # A second code check while one is running: one guess per session, so this one ends it too.
        store.audit(user.company, user.username, "auth.step_up_failed", f"user:{user.username}", "")
        await delete_session(redis, token)
        raise HTTPException(401, "code is wrong")
    try:
        passed = await _check_code(request, user.username, body)
    except BaseException:
        await release_step_up(redis, token)
        raise
    if not passed:
        store.audit(user.company, user.username, "auth.step_up_failed", f"user:{user.username}", "")
        # One guess per session: a holder of a stolen session cannot keep trying the second factor.
        await delete_session(redis, token)
        raise HTTPException(401, "code is wrong")
    await set_mfa_at(request)
    store.audit(user.company, user.username, "auth.step_up", f"user:{user.username}", "")
    return Response(status_code=204)


@router.post("/auth/logout", status_code=204)
async def logout(request: Request, user: User = Depends(require_user)):
    await delete_session(request.app.state.redis, request.cookies[COOKIE])
    request.app.state.store.audit(user.company, user.username, "auth.logout", f"user:{user.username}", "")
    response = Response(status_code=204)
    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return response


@router.get("/auth/me")
async def me(request: Request):
    return _body(await load_session(request))
