"""TOTP (RFC 6238), single-use recovery codes and attempt limits for dashboard sign-in.

The TOTP secret is stored in the admin database, encrypted with the Fernet key in the secret file admin_mfa_key,
which is kept outside the database. It is never stored in plain text. Codes, secrets and recovery codes are never logged or returned after enrolment.
"""
import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from typing import Optional
from urllib.parse import quote

from cryptography.fernet import Fernet

from common import config, keys

STEP = 30  # seconds
DIGITS = 6
WINDOW = 1  # steps either side, for clock drift
RECOVERY_COUNT = 10
MAX_WRONG = 5  # wrong codes per sign-in before it is dropped
LOCK_AFTER = 10  # wrong codes per account from one address before it is locked out for LOCK_TTL
ACCOUNT_CEILING = 30  # wrong codes per account from all addresses in LOCK_TTL
LOCK_TTL = 15 * 60
FRESH_SECONDS = 5 * 60  # a code this recent is needed for the actions in step-up


def _fernet() -> Fernet:
    return Fernet(config.secret("admin_mfa_key"))


def seal(secret_b32: str) -> str:
    return _fernet().encrypt(secret_b32.encode()).decode()


def open_secret(token: str) -> str:
    return _fernet().decrypt(token.encode()).decode()


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode()  # 160 bits


def otpauth_uri(secret_b32: str, username: str) -> str:
    label = quote(f"Horkos:{username}")
    return f"otpauth://totp/{label}?secret={secret_b32}&issuer=Horkos&algorithm=SHA1&digits={DIGITS}&period={STEP}"


def _code(secret_b32: str, step: int) -> str:
    digest = hmac.new(base64.b32decode(secret_b32), struct.pack(">Q", step), hashlib.sha1).digest()
    off = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[off:off + 4])[0] & 0x7FFFFFFF
    return f"{value % 10 ** DIGITS:0{DIGITS}d}"


def match_step(secret_b32: str, code: object, last_step: int, now: Optional[int] = None) -> Optional[int]:
    """Returns the time step the code belongs to, or None. Steps at or before last_step are refused (no replay)."""
    if not (isinstance(code, str) and len(code) == DIGITS and code.isascii() and code.isdigit()):
        return None
    current = (int(time.time()) if now is None else now) // STEP
    found = None
    for step in range(current - WINDOW, current + WINDOW + 1):
        if step > last_step and hmac.compare_digest(_code(secret_b32, step), code):
            found = step
    return found


def hash_recovery(code: str) -> str:
    return hashlib.sha256(code.strip().lower().encode()).hexdigest()


def new_recovery_codes() -> list[str]:
    raw = [secrets.token_hex(5) for _ in range(RECOVERY_COUNT)]
    return [f"{c[:5]}-{c[5:]}" for c in raw]


def take_recovery(record: dict, code: object) -> bool:
    """Single use: a matching code is removed from the record. The caller must save the record."""
    if not isinstance(code, str):
        return False
    digest = hash_recovery(code)
    if digest in record["recovery"]:
        record["recovery"].remove(digest)
        return True
    return False


async def attempt(redis, username: str, address: str) -> Optional[int]:
    """Counted before the code is checked, so parallel guesses cannot pass the limit. Success calls reset.

    Returns None if the guess may be checked, otherwise how far over the limit this one is (1 is the first).
    The address limit comes first, so one blocked address cannot use up the account's allowance.
    """
    for key, limit in ((keys.admin_login("mfa_addr", f"{username}|{address}"), LOCK_AFTER),
                       (keys.admin_login("mfa", username), ACCOUNT_CEILING)):
        count = await redis.incr(key)
        await redis.expire(key, LOCK_TTL, nx=True)
        if count > limit:
            return count - limit
    return None


async def reset(redis, username: str, address: str) -> None:
    await redis.delete(keys.admin_login("mfa", username), keys.admin_login("mfa_addr", f"{username}|{address}"))
