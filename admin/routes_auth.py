"""Login, logout and current session for the dashboard. Mounted under /admin/v1 by admin/app.py."""
import hashlib

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from admin.auth import (COOKIE, SESSION_TTL, User, check_password, create_session, delete_session, load_session,
                        require_user)

router = APIRouter()
LOGIN_LIMIT = 5  # attempts per username per minute


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


def _body(record: dict) -> dict:
    return {"username": record["username"], "company": record["company"], "role": record["role"],
            "csrf_token": record["csrf"]}


@router.post("/auth/login")
async def login(body: Login, request: Request, response: Response):
    redis = request.app.state.redis
    key = "h:admin:login:" + hashlib.sha256(body.username.encode()).hexdigest()[:32]
    attempts = await redis.incr(key)
    await redis.expire(key, 60, nx=True)
    if attempts > LOGIN_LIMIT:
        raise HTTPException(429, "too many attempts")
    user = check_password(request.app.state.users, body.username, body.password)
    if user is None:
        raise HTTPException(401, "username or password is wrong")
    session = await create_session(redis, user, body.username)
    response.set_cookie(COOKIE, session["token"], max_age=SESSION_TTL, httponly=True, secure=True,
                        samesite="strict", path="/")
    return _body(session["record"])


@router.post("/auth/logout", status_code=204)
async def logout(request: Request, _user: User = Depends(require_user)):
    await delete_session(request.app.state.redis, request.cookies[COOKIE])
    response = Response(status_code=204)
    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="strict")
    return response


@router.get("/auth/me")
async def me(request: Request):
    return _body(await load_session(request))
