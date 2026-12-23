"""Login with a one-time code. Public routes; the gateway limits attempts per account, challenge and IP."""
import hmac
import json
import secrets
import time
import uuid
from typing import Literal

import jwt
from fastapi import APIRouter, Header, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from common import config

CHALLENGE_TTL_S = 300
TOKEN_TTL_S = 1800

router = APIRouter(tags=["auth"])
testing = APIRouter(prefix="/test", tags=["TEST ONLY"])


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class ChallengeResponse(BaseModel):
    challenge_id: str
    expires_in: int


class OtpRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")
    code: str = Field(pattern=r"^[0-9]{6}$")


class ResendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    challenge_id: str = Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")


class ResendResponse(BaseModel):
    challenge_id: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = TOKEN_TTL_S


class TestOtpResponse(BaseModel):
    code: str


def _new_challenge(request: Request, user_id: str) -> str:
    challenge_id = secrets.token_urlsafe(16)
    code = f"{secrets.randbelow(1_000_000):06d}"
    request.app.state.db["challenges"][challenge_id] = {
        "user_id": user_id, "code": code, "expires_at": time.time() + CHALLENGE_TTL_S}
    return challenge_id


def _live_challenge(request: Request, challenge_id: str) -> dict:
    challenge = request.app.state.db["challenges"].get(challenge_id)
    if challenge is None or time.time() > challenge["expires_at"]:
        request.app.state.db["challenges"].pop(challenge_id, None)
        raise HTTPException(401)
    return challenge


def _issue_token(request: Request, user: dict) -> str:
    now = int(time.time())
    claims = {"iss": config.ISSUER, "aud": config.AUDIENCE, "iat": now, "exp": now + TOKEN_TTL_S,
              "sub": user["id"], "company": user["company"], "role": user["role"],
              "sid": uuid.uuid4().hex, "jti": uuid.uuid4().hex}
    key = request.app.state.private_key or config.secret("jwt_private.pem")
    return jwt.encode(claims, key, algorithm=config.JWT_ALG)


@router.post("/auth/login", response_model=ChallengeResponse)
def login(body: LoginRequest, request: Request):
    passwords = json.loads(config.secret("demo_users.json"))
    expected = passwords.get(body.email, "")
    user = next((u for u in request.app.state.db["users"].values() if u["email"] == body.email), None)
    password_ok = hmac.compare_digest(body.password.encode(), expected.encode())
    if user is None or not expected or not password_ok:
        raise HTTPException(401)
    return {"challenge_id": _new_challenge(request, user["id"]), "expires_in": CHALLENGE_TTL_S}


@router.post("/auth/otp", response_model=TokenResponse)
def verify_otp(body: OtpRequest, request: Request):
    challenge = _live_challenge(request, body.challenge_id)
    if not hmac.compare_digest(challenge["code"].encode(), body.code.encode()):
        raise HTTPException(401)
    # Single use: only the request that removes the challenge may issue a token.
    if request.app.state.db["challenges"].pop(body.challenge_id, None) is None:
        raise HTTPException(401)
    user = request.app.state.db["users"][challenge["user_id"]]
    return {"access_token": _issue_token(request, user), "token_type": "bearer", "expires_in": TOKEN_TTL_S}


@router.post("/auth/otp/resend", response_model=ResendResponse)
def resend_otp(body: ResendRequest, request: Request):
    old = request.app.state.db["challenges"].pop(body.challenge_id, None)
    if old is None or time.time() > old["expires_at"]:
        raise HTTPException(401)
    return {"challenge_id": _new_challenge(request, old["user_id"])}


@testing.get("/otp/{challenge_id}", response_model=TestOtpResponse)
def test_otp(challenge_id: str, request: Request, x_test_key: str | None = Header(default=None)):
    if x_test_key is None or not hmac.compare_digest(x_test_key.encode(), config.secret("test_key")):
        raise HTTPException(401)
    return {"code": _live_challenge(request, challenge_id)["code"]}
