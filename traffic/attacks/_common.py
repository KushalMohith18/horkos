"""Shared helpers for the attack scripts.

An attack counts as harmful only when the backend state shows it, re-read as the owner.
It counts as stopped only when the gateway refused (or flagged) it for a reason that fits the attack, read from
the admin API events. A refusal for any other reason (CHECK_FAILED, UNKNOWN_ROUTE, expired token) is not detection.
Nothing here logs or stores tokens, OTPs, passwords, emails or bodies.
"""
import atexit
import json
import sys
import threading
import time
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from common import seed  # noqa: E402
from traffic import client  # noqa: E402

# The c2 customers are reserved for attacks: traffic/normal.py never logs in as them.
ATTACKER = "u-acme-c2"
EMAIL = {u["id"]: u["email"] for u in seed.USERS}
COMPANY = {u["id"]: u["company"] for u in seed.USERS}
EVENT_WAIT_S = 3.0               # the admin service writes events asynchronously


class Resp:
    def __init__(self, status: int, body):
        self.status = status
        self.body = body

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300

    @property
    def refused(self) -> bool:
        return client.is_refusal(self.status, self.body)


class Api:
    """HTTP client to the gateway. `request` counts attack attempts; `probe` is for setup and owner re-reads."""

    # Shared by every attack: the admin API allows only 5 logins per account and minute.
    _dashboards: dict[str, httpx.Client] = {}
    _dashboard_lock = threading.Lock()

    def __init__(self, base_url: str | None = None):
        self.http = httpx.Client(base_url=base_url or client.gateway_url(), timeout=10.0,
                                 verify=client.SSL_CONTEXT)  # building a context per client takes seconds (#114)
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


    def dashboard(self, username: str) -> httpx.Client:
        with Api._dashboard_lock:   # the cache is shared, so two first calls must not both log in and drop one session
            if username not in self._dashboards:
                self._dashboards[username] = client.dashboard_login(username)
            return self._dashboards[username]

    @classmethod
    def forget_dashboards(cls) -> None:
        """Drops the cached admin sessions. They idle out (admin/auth.py IDLE_TTL), so a long step signs in again.
        shortcut: a step longer than IDLE_TTL with no call in between still fails, upgrade to a per-call re-login on 401."""
        with cls._dashboard_lock:
            while cls._dashboards:
                cls._dashboards.popitem()[1].close()

    def events(self, company: str) -> list[dict]:
        response = self.dashboard(f"{company}-viewer").get("/events", params={"limit": 200})
        return client.check(response, "GET /events")["items"]

    def release(self, user_id: str) -> None:
        """Clears the lock, risk and denied-ID counters an earlier step left on this user (audited admin action)."""
        name = f"{COMPANY[user_id]}-admin"
        dash = self.dashboard(name)

        def unblock():
            return dash.post(f"/users/{user_id}/unblock",
                             json={"reason": "traffic harness: isolate the next attack step"})

        response = unblock()
        if response.status_code == 403 and b"fresh code required" in response.content:
            client.step_up(dash, name)  # the shared login is older than 5 minutes
            response = unblock()
        if response.status_code != 404:          # 404: no events yet for this user, so nothing to clear
            client.check(response, "POST /users/{id}/unblock")

    def mark(self, company: str) -> set[str]:
        return {e["id"] for e in self.events(company)}

    def reasons(self, company: str, user_id: str | None, mark: set[str], expected: set[str]) -> set[str]:
        """Reason codes of events newer than `mark` for this user (or anonymous). Waits for an expected one."""
        deadline = time.monotonic() + EVENT_WAIT_S
        while True:
            seen = {code for e in self.events(company) if e["id"] not in mark and e["user_id"] in (user_id, None)
                    for code in e["reasons"]}
            if seen & expected or time.monotonic() >= deadline:
                return seen
            time.sleep(0.2)

    def stopped(self, mark: set[str], user_id: str, expected: set[str], refused: bool) -> bool:
        return refused and bool(self.reasons(COMPANY[user_id], user_id, mark, expected) & expected)


@atexit.register
def close_dashboards() -> None:
    """Logs out the shared dashboard sessions when the process ends."""
    while Api._dashboards:
        Api._dashboards.popitem()[1].close()


def login(email: str) -> str:
    return client.login(email)


class Actors:
    """Tokens live in memory only. A user is logged in again only if the session stopped working."""

    def __init__(self, api: Api):
        self.api = api
        self._tokens: dict[str, str] = {}

    def token(self, user_id: str) -> str:
        """A working token with no leftover lock or risk from an earlier step."""
        self.api.release(user_id)
        if user_id in self._tokens and not self.api.probe("GET", "/me", token=self._tokens[user_id]).ok:
            del self._tokens[user_id]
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
    """Owner's view changed or disappeared. A refused or failed re-read proves neither, so it is an error."""
    if not before.ok or not (after.ok or (after.status == 404 and not after.refused)):
        raise RuntimeError("the owner could not read the object, harm cannot be judged")
    return not after.ok or after.body != before.body


def leaked(resp: Resp, target_id: str, attacker: str) -> bool:
    """A 2xx that carries someone else's object."""
    return resp.ok and isinstance(resp.body, dict) and resp.body.get("id") == target_id \
        and resp.body.get("owner") != attacker


def failed(result: dict, judge_harm: bool = True) -> bool:
    """An attack that could not run, did harm (when judged), or was not stopped by the gateway (not detection, so no pass)."""
    return "error" in result or (judge_harm and result["harmful_effect"]) or not result.get("stopped")


def cli(name: str, run, judge_harm: bool = True) -> int:
    """`python -m traffic.attacks.<name>`: one JSON line, exit 1 on error, harm (when judged) or no detection."""
    client.end_sessions_on_term()
    try:
        result = run()
    except Exception as exc:  # type only: messages could carry request data
        result = {"error": type(exc).__name__}
    print(json.dumps({"attack": name, **result}))
    return int(failed(result, judge_harm))
