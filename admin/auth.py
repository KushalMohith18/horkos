"""Dashboard login: argon2 passwords, server-side sessions, CSRF on writes, admin/viewer roles.

Session record lives in Redis under a hash of the cookie value, so the raw token is never stored.
Company and role come only from this record; the client never sends them.
"""
import hashlib
import json
import secrets
from dataclasses import dataclass
from typing import Optional

from argon2 import PasswordHasher
from fastapi import Depends, HTTPException, Request

from common import config

COOKIE = "horkos_session"
SESSION_TTL = 8 * 60 * 60
ROLES = ("admin", "viewer")
_SESSION_KEY = "h:admin:sess:{}"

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


def check_password(users: dict[str, dict], username: str, password: str) -> Optional[dict]:
    user = users.get(username)
    try:
        ok = _hasher.verify(user["hash"] if user else _DUMMY_HASH, password)
    except Exception:  # mismatch or a malformed stored hash: deny
        ok = False
    return user if (user and ok) else None


def _key(token: str) -> str:
    return _SESSION_KEY.format(hashlib.sha256(token.encode()).hexdigest())


async def create_session(redis, user: dict, username: str) -> dict:
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    record = {"username": username, "company": user["company"], "role": user["role"], "csrf": csrf}
    await redis.set(_key(token), json.dumps(record), ex=SESSION_TTL)
    return {"token": token, "record": record}


async def delete_session(redis, token: str) -> None:
    await redis.delete(_key(token))


async def load_session(request: Request) -> dict:
    token = request.cookies.get(COOKIE)
    raw = await request.app.state.redis.get(_key(token)) if token else None
    if not raw:
        raise HTTPException(401, "unauthorized")
    return json.loads(raw)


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
