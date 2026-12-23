"""Shared helpers for the attack scripts.

An attack counts as successful only when the backend state shows the harm, re-read as the owner.
Nothing here logs or stores tokens, OTPs, passwords, emails or bodies.
"""
import os
import sys
import threading
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from common import seed  # noqa: E402

REFUSED = {401, 403, 429, 503}   # what the gateway answers when it refuses a client
EMAIL = {u["id"]: u["email"] for u in seed.USERS}


class Resp:
    def __init__(self, status: int, body):
        self.status = status
        self.body = body

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def refused(self) -> bool:
        # The gateway refuses with {error, request_id} only (contracts.md section 6).
        return self.status in REFUSED and isinstance(self.body, dict) and "error" in self.body


class Api:
    """HTTP client to the gateway. `request` counts attack attempts; `probe` is for setup and owner re-reads."""

    def __init__(self, base_url: str | None = None):
        port = os.environ.get("HORKOS_GATEWAY_PORT", "8080")
        self.http = httpx.Client(base_url=base_url or f"http://127.0.0.1:{port}", timeout=10.0)
        self.attempts = 0
        self._lock = threading.Lock()

    def request(self, method, path, token=None, json=None, headers=None) -> Resp:
        with self._lock:
            self.attempts += 1
        return self._send(method, path, token, json, headers)

    def probe(self, method, path, token=None, json=None, headers=None) -> Resp:
        return self._send(method, path, token, json, headers)

    def _send(self, method, path, token, json, headers) -> Resp:
        h = dict(headers or {})
        if token:
            h["Authorization"] = f"Bearer {token}"
        r = self.http.request(method, path, headers=h, json=json)
        try:
            body = r.json()
        except ValueError:
            body = None
        return Resp(r.status_code, body)


def login(email: str) -> str:
    # Developer 1's helper (password, then OTP through the test endpoint). Imported late so the attacks
    # load and test without it.
    from traffic import client
    return client.login(email)


class Actors:
    """Logs each user in once per run. Tokens live in memory only."""

    def __init__(self, api: Api):
        self.api = api
        self._tokens: dict[str, str] = {}

    def token(self, user_id: str) -> str:
        if user_id not in self._tokens:
            self._tokens[user_id] = login(EMAIL[user_id])
        return self._tokens[user_id]


def variant(name: str, stopped: bool, harmful: bool) -> dict:
    return {"name": name, "stopped": bool(stopped), "harmful": bool(harmful)}


def outcome(variants: list[dict], api: Api) -> dict:
    return {"attempts": api.attempts,
            "stopped": all(v["stopped"] for v in variants),
            "harmful_effect": any(v["harmful"] for v in variants),
            "variants": variants}


def changed(before: Resp, after: Resp) -> bool:
    """Owner's view changed or disappeared. Unknown if the owner could not read it first."""
    return before.ok and (not after.ok or after.body != before.body)


def leaked(resp: Resp, target_id: str, attacker: str) -> bool:
    """A 2xx that carries someone else's object."""
    return resp.ok and isinstance(resp.body, dict) and resp.body.get("id") == target_id \
        and resp.body.get("owner") != attacker
