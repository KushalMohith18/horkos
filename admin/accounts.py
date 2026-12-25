"""Durable account state in PostgreSQL (table accounts): password, setup code, second factor, session version.

Who exists, and with which company and role, still comes from the secret file. Every change is one conditional
statement, so two requests (or the reset command in another process) cannot overwrite each other.
"""
import hashlib

NEW = {"password_hash": None, "setup_hash": None, "must_change": 1, "mfa": None, "version": 0}


def hash_code(code: str) -> str:
    """For random codes only (setup codes); passwords use argon2."""
    return hashlib.sha256(code.encode()).hexdigest()


def get(store, username: str) -> dict:
    with store.transaction() as c:
        row = c.execute(f"SELECT {', '.join(NEW)} FROM accounts WHERE username = %s", (username,)).fetchone()
    return dict(zip(NEW, row)) if row else dict(NEW)


def _update(store, username: str, assignments: str, where: str, args: tuple) -> bool:
    sql = f"UPDATE accounts SET {assignments} WHERE username = %s{where}"  # fixed text from this module only
    with store.transaction() as c:
        c.execute("INSERT INTO accounts (username) VALUES (%s) ON CONFLICT (username) DO NOTHING", (username,))
        return c.execute(sql, args).rowcount == 1


def set_password(store, username: str, password_hash: str, version: int) -> bool:
    """Voids every session and pending sign-in. False if the account changed since `version` was read."""
    return _update(store, username, "password_hash = %s, setup_hash = NULL, must_change = 0, version = version + 1",
                   " AND version = %s", (password_hash, username, version))


def save_mfa(store, username: str, record: str, old: str | None, version: int | None = None) -> bool:
    """old=None is first enrolment. False if the stored record is no longer `old` (a code is never spent twice),
    or the account was reset since `version` was read."""
    return _update(store, username, "mfa = %s", " AND mfa IS NOT DISTINCT FROM %s AND version = coalesce(%s::integer, version)",
                   (record, username, old, version))


def bump_version(store, username: str) -> None:
    _update(store, username, "version = version + 1", "", (username,))


def reset(store, username: str, password_hash: str, setup_hash: str) -> None:
    """Forces a new password and a new second factor, and voids every session."""
    _update(store, username, "password_hash = %s, setup_hash = %s, must_change = 1, mfa = NULL, version = version + 1",
            "", (password_hash, setup_hash, username))
