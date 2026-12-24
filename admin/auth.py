"""Dashboard login: argon2 passwords, TOTP second factor, server-side sessions, CSRF on writes, admin/viewer roles.

A password alone gives only a pending sign-in (PENDING_COOKIE), valid on the MFA endpoints and nowhere else.
Session record lives in Redis under a hash of the cookie value, so the raw token is never stored.
Company and role come only from this record; the client never sends them.
"""
import asyncio
import hashlib
import json
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Optional

from argon2 import PasswordHasher
from fastapi import Depends, HTTPException, Request

from admin import mfa
from common import config, keys

COOKIE = "__Host-horkos_session"
PENDING_COOKIE = "__Host-horkos_pending"
SESSION_TTL = 8 * 60 * 60  # absolute
IDLE_TTL = 30 * 60
PENDING_TTL = 5 * 60
ROLES = ("admin", "viewer")

# argon2 takes about 90 ms and 64 MB, so it runs off the event loop and at most two at a time.
_hashing = ThreadPoolExecutor(max_workers=2, thread_name_prefix="argon2")
_hasher = PasswordHasher()
# Checked for unknown usernames so the response time does not reveal which usernames exist.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


@dataclass(frozen=True)
class User:
    username: str
    company: str
    role: str


def load_users(entries: Optional[list[dict]] = None) -> dict[str, dict]:
    """Hashes passwords once at startup. Entries: {username, company, role, password}."""
    if entries is None:
        entries = json.loads(config.secret("dashboard_users.json"))
    users = {}
    for entry in entries:
        if entry["role"] not in ROLES:
            raise ValueError("invalid dashboard role")
        users[entry["username"]] = {
            "hash": _hasher.hash(entry["password"]), "company": entry["company"], "role": entry["role"],
        }
    return users


async def check_password(users: dict[str, dict], username: str, password: str) -> Optional[dict]:
    return await asyncio.get_running_loop().run_in_executor(_hashing, _verify, users, username, password)


def _verify(users: dict[str, dict], username: str, password: str) -> Optional[dict]:
    user = users.get(username)
    try:
        ok = _hasher.verify(user["hash"] if user else _DUMMY_HASH, password)
    except Exception:  # mismatch or a malformed stored hash: deny
        ok = False
    return user if (user and ok) else None


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _key(token: str) -> str:
    return keys.admin_session(_hash(token))


async def create_session(redis, user: dict, username: str, boot: str) -> dict:
    """Only called after the second factor has passed. Sets mfa_at, so the user may act at once."""
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    now = int(time.time())
    version = int(await redis.get(keys.admin_acct_version(username)) or 0)
    record = {"username": username, "company": user["company"], "role": user["role"], "csrf": csrf,
              "boot": boot, "created": now, "last_seen": now, "mfa_at": now, "acct_version": version}
    await redis.set(_key(token), json.dumps(record), ex=SESSION_TTL)
    return {"token": token, "record": record}


async def delete_session(redis, token: str) -> None:
    await redis.delete(_key(token))


async def bump_session_version(redis, username: str) -> None:
    """Voids every session of the account at its next request (password change, lost device)."""
    await redis.incr(keys.admin_acct_version(username))


async def load_session(request: Request) -> dict:
    token = request.cookies.get(COOKIE)
    redis = request.app.state.redis
    raw = await redis.get(_key(token)) if token else None
    record = json.loads(raw) if raw else {}
    # Users only change on restart, so a session from an earlier process (removed, demoted, new password) is void.
    if not record or record.get("boot") != request.app.state.boot:
        raise HTTPException(401, "unauthorized")
    now = int(time.time())
    version = int(await redis.get(keys.admin_acct_version(record["username"])) or 0)
    if now - record["created"] > SESSION_TTL or now - record["last_seen"] > IDLE_TTL \
            or version != record["acct_version"]:
        await delete_session(redis, token)
        raise HTTPException(401, "unauthorized")
    record["last_seen"] = now
    await redis.set(_key(token), json.dumps(record), keepttl=True, xx=True)  # xx: never revive a logged-out session
    request.state.session = record
    return record


async def set_mfa_at(request: Request) -> None:
    """Called after a fresh code passed on an existing session (step-up)."""
    token = request.cookies[COOKIE]
    record = request.state.session
    record["mfa_at"] = int(time.time())
    await request.app.state.redis.set(_key(token), json.dumps(record), keepttl=True, xx=True)


async def require_user(request: Request) -> User:
    record = await load_session(request)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        given = request.headers.get("X-CSRF-Token", "")
        if not secrets.compare_digest(given.encode("utf-8", "surrogatepass"), record["csrf"].encode()):
            raise HTTPException(403, "csrf token missing or wrong")
    return User(record["username"], record["company"], record["role"])


async def require_admin(user: User = Depends(require_user)) -> User:
    if user.role != "admin":
        raise HTTPException(403, "admin role required")
    return user


async def require_step_up(request: Request, user: User = Depends(require_user)) -> User:
    """For mode change, rule approval and unblock: a code from the last FRESH_SECONDS must have passed."""
    if int(time.time()) - request.state.session.get("mfa_at", 0) > mfa.FRESH_SECONDS:
        raise HTTPException(403, "fresh code required")
    return user


# Pending sign-in: password passed, second factor not yet. Only the MFA endpoints in routes_auth read it.

def _pending_key(token: str) -> str:
    return keys.admin_pending(_hash(token))


async def create_pending(redis, username: str, company: str, role: str, state: str, boot: str) -> str:
    token = secrets.token_urlsafe(32)
    record = {"username": username, "company": company, "role": role, "state": state, "wrong": 0, "boot": boot}
    await redis.set(_pending_key(token), json.dumps(record), ex=PENDING_TTL)
    return token


async def load_pending(request: Request) -> tuple[str, dict]:
    token = request.cookies.get(PENDING_COOKIE)
    raw = await request.app.state.redis.get(_pending_key(token)) if token else None
    record = json.loads(raw) if raw else {}
    if not record or record.get("boot") != request.app.state.boot:  # users may have changed on restart
        raise HTTPException(401, "sign in again")
    return token, record


async def save_pending(redis, token: str, record: dict) -> None:
    await redis.set(_pending_key(token), json.dumps(record), keepttl=True, xx=True)


async def drop_pending(redis, token: str) -> None:
    await redis.delete(_pending_key(token))
