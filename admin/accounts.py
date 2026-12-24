"""Durable account state in the admin database: password, setup code, second factor, session version.

Who exists, and with which company and role, still comes from the secret file. Every change is one conditional
statement, so two requests (or the reset command in another process) cannot overwrite each other.
"""
import hashlib

SCHEMA = """CREATE TABLE IF NOT EXISTS accounts (
    username TEXT PRIMARY KEY,
    password_hash TEXT,
    setup_hash TEXT,
    must_change INTEGER NOT NULL DEFAULT 1,
    mfa TEXT,
    version INTEGER NOT NULL DEFAULT 0
)"""
NEW = {"password_hash": None, "setup_hash": None, "must_change": 1, "mfa": None, "version": 0}


def init(store) -> None:
    store.conn.execute(SCHEMA)


def hash_code(code: str) -> str:
    """For random codes only (setup codes); passwords use argon2."""
    return hashlib.sha256(code.encode()).hexdigest()


def get(store, username: str) -> dict:
    cur = store.conn.execute(f"SELECT {', '.join(NEW)} FROM accounts WHERE username = ?", (username,))
    row = cur.fetchone()
    return dict(zip(NEW, row)) if row else dict(NEW)


def _update(store, username: str, assignments: str, where: str, args: tuple) -> bool:
    store.conn.execute("INSERT OR IGNORE INTO accounts (username) VALUES (?)", (username,))
    sql = f"UPDATE accounts SET {assignments} WHERE username = ?{where}"  # fixed text from this module only
    return store.conn.execute(sql, args).rowcount == 1


def set_password(store, username: str, password_hash: str, version: int) -> bool:
    """Voids every session and pending sign-in. False if the account changed since `version` was read."""
    return _update(store, username, "password_hash = ?, setup_hash = NULL, must_change = 0, version = version + 1",
                   " AND version = ?", (password_hash, username, version))


def save_mfa(store, username: str, record: str, old: str | None, version: int | None = None) -> bool:
    """old=None is first enrolment. False if the stored record is no longer `old` (a code is never spent twice),
    or the account was reset since `version` was read."""
    return _update(store, username, "mfa = ?", " AND mfa IS ? AND version = coalesce(?, version)",
                   (record, username, old, version))


def bump_version(store, username: str) -> None:
    _update(store, username, "version = version + 1", "", (username,))


def reset(store, username: str, password_hash: str, setup_hash: str) -> None:
    """Forces a new password and a new second factor, and voids every session."""
    _update(store, username, "password_hash = ?, setup_hash = ?, must_change = 1, mfa = NULL, version = version + 1",
            "", (password_hash, setup_hash, username))
