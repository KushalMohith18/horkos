"""Login, second factor, logout and current session for the dashboard. Mounted under /admin/v1 by admin/app.py.

Password -> pending sign-in (202 + PENDING_COOKIE). Then TOTP enrolment (first sign-in) or TOTP/recovery code.
Only a passed second factor creates a session. Contract: docs/contracts.md section 11.
"""
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field, model_validator

from admin import mfa
from admin.auth import (COOKIE, PENDING_COOKIE, PENDING_TTL, SESSION_TTL, User, check_password, create_session,
                        delete_session, drop_pending, load_pending, load_session, require_user, save_pending,
                        set_mfa_at, create_pending)
from common import keys

router = APIRouter()
LOGIN_LIMIT = 5  # attempts per username per minute
ADDRESS_LIMIT = 30  # attempts per client address per minute, whatever the username


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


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


async def _limit(redis, key: str, limit: int) -> None:
    attempts = await redis.incr(key)
    await redis.expire(key, 60, nx=True)
    if attempts > limit:
        raise HTTPException(429, "too many attempts")


def _set_cookie(response: Response, name: str, token: str, ttl: int) -> None:
    response.set_cookie(name, token, max_age=ttl, httponly=True, secure=True, samesite="strict", path="/")


async def _check_code(request: Request, username: str, code: Code) -> bool:
    """Checks a TOTP or recovery code and saves the record state on success. Callers count failures."""
    redis = request.app.state.redis
    if not await mfa.attempt(redis, username):
        raise HTTPException(429, "too many attempts")
    stored = await mfa.load(redis, username)
    if stored is None:
        raise HTTPException(403, "second factor not enrolled")
    if code.code is not None:
        step = mfa.match_step(mfa.open_secret(stored["secret"]), code.code, stored["last_step"])
        if step is None or not await mfa.claim(redis, username, f"step:{step}", 4 * mfa.STEP):
            return False
        stored["last_step"] = step
    elif not (mfa.take_recovery(stored, code.recovery_code)
              and await mfa.claim(redis, username, "recovery:" + mfa.hash_recovery(code.recovery_code))):
        return False
    await mfa.save(redis, username, stored)
    await mfa.reset(redis, username)
    return True


@router.post("/auth/login", status_code=202)
async def login(body: Login, request: Request, response: Response):
    redis, store, users = request.app.state.redis, request.app.state.store, request.app.state.users
    # Address first: a blocked address must not go on using up other people's username allowance.
    address = request.client.host if request.client else ""
    await _limit(redis, keys.admin_login("ip", address), ADDRESS_LIMIT)
    await _limit(redis, keys.admin_login("user", body.username), LOGIN_LIMIT)
    user = await check_password(users, body.username, body.password)
    if user is None:
        known = users.get(body.username)  # an unknown username belongs to no company's log
        if known:
            store.audit(known["company"], "unknown", "auth.login_failed", f"user:{body.username}", "")
        raise HTTPException(401, "username or password is wrong")
    enrolled = await mfa.load(redis, body.username) is not None
    state = "verify" if enrolled else "enroll"
    token = await create_pending(redis, body.username, user["company"], user["role"], state, request.app.state.boot)
    _set_cookie(response, PENDING_COOKIE, token, PENDING_TTL)
    return {"next": state}


@router.post("/auth/mfa/enroll")
async def enroll_start(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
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
    if not await mfa.attempt(redis, pending["username"]):
        raise HTTPException(429, "too many attempts")
    secret = mfa.open_secret(pending["secret"])
    step = mfa.match_step(secret, body.code, last_step=-1)
    if step is None:
        return await _wrong(request, token, pending)
    recovery = mfa.new_recovery_codes()
    record = {"secret": pending["secret"], "last_step": step,
              "recovery": [mfa.hash_recovery(c) for c in recovery]}
    if not await mfa.save(redis, pending["username"], record, new=True):
        await drop_pending(redis, token)  # another sign-in enrolled first: never overwrite it
        raise HTTPException(401, "sign in again")
    await mfa.reset(redis, pending["username"])
    store.audit(pending["company"], pending["username"], "auth.mfa_enrolled", f"user:{pending['username']}", "")
    await drop_pending(redis, token)
    return await _finish(request, response, pending, recovery)


@router.post("/auth/mfa/verify")
async def verify(body: Code, request: Request, response: Response):
    token, pending = await load_pending(request)
    if pending["state"] != "verify":
        raise HTTPException(403, "second factor not required")
    if not await _check_code(request, pending["username"], body):
        return await _wrong(request, token, pending)
    if body.recovery_code is not None:
        request.app.state.store.audit(pending["company"], pending["username"], "auth.recovery_code_used",
                                      f"user:{pending['username']}", "")
    await drop_pending(request.app.state.redis, token)
    return await _finish(request, response, pending, None)


async def _wrong(request: Request, token: str, pending: dict):
    redis = request.app.state.redis
    request.app.state.store.audit(pending["company"], pending["username"], "auth.mfa_failed",
                                  f"user:{pending['username']}", "")
    pending["wrong"] += 1
    if pending["wrong"] >= mfa.MAX_WRONG:
        await drop_pending(redis, token)  # the user must start again from the password
    else:
        await save_pending(redis, token, pending)
    raise HTTPException(401, "code is wrong")


async def _finish(request: Request, response: Response, pending: dict, recovery: Optional[list[str]]) -> dict:
    redis, store = request.app.state.redis, request.app.state.store
    username = pending["username"]
    session = await create_session(redis, pending, username, request.app.state.boot)
    store.audit(pending["company"], username, "auth.login", f"user:{username}", "")
    _set_cookie(response, COOKIE, session["token"], SESSION_TTL)
    response.delete_cookie(PENDING_COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    response.headers["Cache-Control"] = "no-store"
    body = _body(session["record"])
    if recovery is not None:
        body["recovery_codes"] = recovery  # shown once, never returned again
    return body


@router.post("/auth/step-up", status_code=204)
async def step_up(body: Code, request: Request, user: User = Depends(require_user)):
    redis, store = request.app.state.redis, request.app.state.store
    if not await _check_code(request, user.username, body):
        store.audit(user.company, user.username, "auth.step_up_failed", f"user:{user.username}", "")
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
