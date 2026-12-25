"""Dashboard login: argon2 passwords, TOTP second factor, server-side sessions, CSRF on writes, admin/viewer roles.

A password alone gives only a pending sign-in (PENDING_COOKIE), valid on the MFA endpoints and nowhere else.
Session record lives in Redis under a hash of the cookie value, so the raw token is never stored.
Company and role come only from this record; the client never sends them.
"""
import asyncio
import hashlib
import json
import logging
import secrets
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Optional

from argon2 import PasswordHasher
from fastapi import Depends, HTTPException, Request
from redis.exceptions import WatchError

from admin import accounts, mfa
from common import config, keys

COOKIE = "__Host-horkos_session"
PENDING_COOKIE = "__Host-horkos_pending"
SESSION_TTL = 8 * 60 * 60  # absolute
IDLE_TTL = 30 * 60
PENDING_TTL = 5 * 60
ROLES = ("admin", "viewer", "api_owner")
log = logging.getLogger("admin.auth")

# argon2 takes about 90 ms and 64 MB, so it runs off the event loop and at most two at a time.
_hashing = ThreadPoolExecutor(max_workers=2, thread_name_prefix="argon2")
_hasher = PasswordHasher()
# Checked for unknown usernames so the response time does not reveal which usernames exist.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


@dataclass(frozen=True)
class User:
    username: str
    company: Optional[str]  # None only for the API owner
    role: str


def load_users(entries: Optional[list[dict]] = None) -> dict[str, dict]:
    """Hashes passwords once at startup. Entries: {username, company, role, password, setup_code}.

    An account without a setup code cannot complete its first sign-in.
    """
    if entries is None:
        codes = json.loads(config.secret("dashboard_setup_codes.json"))
        entries = [{**e, "setup_code": codes.get(e["username"])}
                   for e in json.loads(config.secret("dashboard_users.json"))]
    users = {}
    for entry in entries:
        if entry["role"] not in ROLES:
            raise ValueError("invalid dashboard role")
        company = entry.get("company")
        if (entry["role"] == "api_owner") != (company is None):  # the API owner has no company; every other role has one
            raise ValueError("invalid dashboard company for role")
        users[entry["username"]] = {
            "hash": _hasher.hash(entry["password"]), "company": company, "role": entry["role"],
            "setup": accounts.hash_code(entry["setup_code"]) if entry.get("setup_code") else None,
        }
    return users


def hash_password(password: str) -> str:
    return _hasher.hash(password)


async def new_hash(password: str) -> str:
    return await asyncio.get_running_loop().run_in_executor(_hashing, hash_password, password)


def profile(store, users: dict[str, dict], username: str) -> Optional[dict]:
    """Company and role of an account: the database once it owns the account, else the secret file. None if disabled."""
    row = accounts.read(store, users, username)
    if row["role"] is not None:
        return None if row["disabled"] else {"company": row["company"], "role": row["role"], "setup": row["setup_hash"]}
    return users.get(username)


async def check_password(users: dict[str, dict], store, username: str, password: str) -> Optional[dict]:
    """A password set by the user or a reset replaces the seeded one."""
    user = users.get(username)
    stored = accounts.read(store, users, username)["password_hash"] or (user["hash"] if user else _DUMMY_HASH)
    ok = await asyncio.get_running_loop().run_in_executor(_hashing, _verify, stored, password)
    return profile(store, users, username) if ok else None


def _verify(stored: str, password: str) -> bool:
    try:
        return _hasher.verify(stored, password)
    except Exception:  # mismatch or a malformed stored hash: deny
        return False


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _key(token: str) -> str:
    return keys.admin_session(_hash(token))


async def create_session(redis, pending: dict) -> dict:
    """Only called after the second factor has passed. Sets mfa_at, so the user may act at once."""
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(32)
    now = int(time.time())
    # acct_version is the one the password was checked at: a reset during sign-in voids this session.
    record = {"username": pending["username"], "company": pending["company"], "role": pending["role"], "csrf": csrf,
              "created": now, "last_seen": now, "mfa_at": now, "acct_version": pending["acct_version"]}
    await redis.set(_key(token), json.dumps(record), ex=SESSION_TTL)
    return {"token": token, "record": record}


async def delete_session(redis, token: str) -> None:
    await redis.delete(_key(token))


def bump_session_version(store, users: dict[str, dict], username: str) -> None:
    """Voids every session of the account at its next request (password change, lost device)."""
    with store.account_transaction(accounts.scope(store, users, username)):
        accounts.bump_version(store, username)


def _current(request: Request, record: dict) -> bool:
    """The account still exists with the same company and role, and nothing voided it since."""
    user = profile(request.app.state.store, request.app.state.users, record["username"])
    return bool(user) and (user["company"], user["role"]) == (record["company"], record["role"]) \
        and accounts.read(request.app.state.store, request.app.state.users, record["username"])["version"] == record["acct_version"]


async def _update_session(redis, token: str, **fields) -> Optional[dict]:
    """Sets only `fields` on the stored record. Returns None if the session is gone (logged out, voided).

    Watches the key and retries on a clash, so a request that read the record before another request changed
    a field (for example a step-up) cannot write the old value back.
    """
    key = _key(token)
    async with redis.pipeline() as pipe:
        while True:
            try:
                await pipe.watch(key)
                raw = await pipe.get(key)
                if not raw:
                    await pipe.unwatch()
                    return None
                record = json.loads(raw)
                record.update(fields)
                pipe.multi()
                pipe.set(key, json.dumps(record), keepttl=True)  # the key exists: never revives a logged-out session
                await pipe.execute()
                return record
            except WatchError:
                continue


async def load_session(request: Request) -> dict:
    token = request.cookies.get(COOKIE)
    redis = request.app.state.redis
    raw = await redis.get(_key(token)) if token else None
    if not raw:
        raise HTTPException(401, "unauthorized")
    record = json.loads(raw)
    now = int(time.time())
    if now - record["created"] > SESSION_TTL or now - record["last_seen"] > IDLE_TTL or not _current(request, record):
        await delete_session(redis, token)
        raise HTTPException(401, "unauthorized")
    # The dashboard polls, so it marks reads made with nobody at the screen. The header can only shorten a session.
    fields = {} if "x-horkos-idle" in request.headers else {"last_seen": now}
    stored = await _update_session(redis, token, **fields)
    if stored is None:
        raise HTTPException(401, "unauthorized")
    request.state.session = stored
    return stored


async def claim_step_up(redis, token: str) -> bool:
    """Marks a code check as in progress on the session. False if another one already holds the mark.

    Atomic (watch and retry), so parallel step-up requests cannot each check a code before the first wrong one
    ends the session. The mark is cleared by set_mfa_at or release_step_up.
    """
    key = _key(token)
    async with redis.pipeline() as pipe:
        while True:
            try:
                await pipe.watch(key)
                raw = await pipe.get(key)
                record = json.loads(raw) if raw else None
                if record is None or record.get("step_up_inflight"):
                    await pipe.unwatch()
                    return False
                record["step_up_inflight"] = True
                pipe.multi()
                pipe.set(key, json.dumps(record), keepttl=True)
                await pipe.execute()
                return True
            except WatchError:
                continue


async def release_step_up(redis, token: str) -> None:
    await _update_session(redis, token, step_up_inflight=False)


async def set_mfa_at(request: Request) -> None:
    """Called after a fresh code passed on an existing session (step-up). Clears the in-progress mark."""
    stored = await _update_session(request.app.state.redis, request.cookies[COOKIE], mfa_at=int(time.time()),
                                   step_up_inflight=False)
    if stored is None:
        raise HTTPException(401, "unauthorized")
    request.state.session = stored


async def require_user(request: Request) -> User:
    record = await load_session(request)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        given = request.headers.get("X-CSRF-Token", "")
        if not secrets.compare_digest(given.encode("utf-8", "surrogatepass"), record["csrf"].encode()):
            raise HTTPException(403, "csrf token missing or wrong")
    return User(record["username"], record["company"], record["role"])


def refuse(request: Request, user: User, action: str) -> None:
    """Audits a refusal in the company's log. The API owner has no company, so its refusals go to the service log."""
    if user.company:
        request.app.state.store.audit(user.company, user.username, action, f"path:{request.url.path}", "")
    else:
        log.warning("%s path=%s", action, request.url.path[:100])


async def require_admin(request: Request, user: User = Depends(require_user)) -> User:
    if user.role != "admin":
        refuse(request, user, "auth.role_refused")
        raise HTTPException(403, "admin role required")
    return user


async def require_company_user(request: Request, user: User = Depends(require_user)) -> User:
    """Sign-in reads of one company's data (events, timeline, settings). The API owner is refused: it has no company."""
    if user.role == "api_owner":
        refuse(request, user, "auth.role_refused")
        raise HTTPException(403, "company account required")
    return user


async def require_step_up(request: Request, user: User = Depends(require_user)) -> User:
    """For the actions in decision D13: a code from the last FRESH_SECONDS must have passed."""
    if int(time.time()) - request.state.session.get("mfa_at", 0) > mfa.FRESH_SECONDS:
        refuse(request, user, "auth.step_up_required")
        raise HTTPException(403, "fresh code required")
    return user


async def require_owner_step_up(request: Request, user: User = Depends(require_step_up)) -> User:
    """Account changes and publishing: API owner with a fresh second factor (D13)."""
    if user.role != "api_owner":
        refuse(request, user, "auth.role_refused")
        raise HTTPException(403, "API owner role required")
    return user


# Pending sign-in: password passed, second factor not yet. Only the MFA endpoints in routes_auth read it.

def _pending_key(token: str) -> str:
    return keys.admin_pending(_hash(token))


async def create_pending(redis, username: str, company: str, role: str, state: str, version: int) -> str:
    token = secrets.token_urlsafe(32)
    record = {"username": username, "company": company, "role": role, "state": state, "wrong": 0,
              "acct_version": version}
    await redis.set(_pending_key(token), json.dumps(record), ex=PENDING_TTL)
    return token


async def load_pending(request: Request) -> tuple[str, dict]:
    token = request.cookies.get(PENDING_COOKIE)
    raw = await request.app.state.redis.get(_pending_key(token)) if token else None
    record = json.loads(raw) if raw else {}
    if not record or not _current(request, record):
        raise HTTPException(401, "sign in again")
    return token, record


async def save_pending(redis, token: str, record: dict) -> None:
    await redis.set(_pending_key(token), json.dumps(record), keepttl=True, xx=True)


async def drop_pending(redis, token: str) -> None:
    await redis.delete(_pending_key(token))
