"""Login, logout and current session for the dashboard. Mounted under /admin/v1 by admin/app.py."""
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from admin.auth import (COOKIE, SESSION_TTL, User, check_password, create_session, delete_session, load_session,
                        require_user)
from common import keys

router = APIRouter()
LOGIN_LIMIT = 5  # attempts per username per minute
ADDRESS_LIMIT = 30  # attempts per client address per minute, whatever the username


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


def _body(record: dict) -> dict:
    return {"username": record["username"], "company": record["company"], "role": record["role"],
            "csrf_token": record["csrf"]}


async def _limit(redis, key: str, limit: int) -> None:
    attempts = await redis.incr(key)
    await redis.expire(key, 60, nx=True)
    if attempts > limit:
        raise HTTPException(429, "too many attempts")


@router.post("/auth/login")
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
    store.audit(user["company"], body.username, "auth.login", f"user:{body.username}", "")
    session = await create_session(redis, user, body.username, request.app.state.boot)
    response.set_cookie(COOKIE, session["token"], max_age=SESSION_TTL, httponly=True, secure=True,
                        samesite="strict", path="/")
    return _body(session["record"])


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
