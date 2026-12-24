"""Host-side helpers for the traffic scripts. Reads secrets/client/ only.

Never prints or stores tokens, OTP codes, passwords, emails or bodies. Errors name the request, not its data.
"""
import json
import os
import signal
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
CLIENT_SECRETS = ROOT / "secrets" / "client"
TIMEOUT = 10.0


class ApiError(RuntimeError):
    def __init__(self, label: str, status: int, refused: bool = False):
        super().__init__(f"{label} -> {status}")
        self.status = status
        self.refused = refused          # True: the gateway refused the request


REFUSED = {401, 403, 429, 503}


def is_refusal(status: int, body) -> bool:
    """The gateway refuses with {error, request_id} only (contracts.md section 6). The backend does not."""
    return status in REFUSED and isinstance(body, dict) and "error" in body and "request_id" in body


def gateway_url() -> str:
    return f"http://127.0.0.1:{os.environ.get('HORKOS_GATEWAY_PORT', '8080')}"


def dashboard_url() -> str:
    return f"http://127.0.0.1:{os.environ.get('HORKOS_DASHBOARD_PORT', '8081')}"


def _secret(name: str) -> str:
    value = (CLIENT_SECRETS / name).read_text(encoding="utf-8").strip()
    if not value:
        raise RuntimeError(f"empty client secret file: {name}")
    return value


def check(response: httpx.Response, label: str) -> dict | None:
    """Returns the JSON body (None for 204) or raises ApiError. Only the label and status are reported."""
    if response.status_code >= 300:
        try:
            body = response.json()
        except ValueError:
            body = None
        raise ApiError(label, response.status_code, is_refusal(response.status_code, body))
    return response.json() if response.content else None


def login(email: str, *, resend: bool = False) -> str:
    """Password, optional OTP resend (a customer who did not get the code), then OTP. Returns the access token."""
    passwords = json.loads(_secret("demo_users.json"))
    if email not in passwords:
        raise ValueError("no demo account for this email")
    with httpx.Client(base_url=gateway_url(), timeout=TIMEOUT) as c:
        challenge = check(c.post("/auth/login", json={"email": email, "password": passwords[email]}),
                          "POST /auth/login")["challenge_id"]
        if resend:
            challenge = check(c.post("/auth/otp/resend", json={"challenge_id": challenge}),
                              "POST /auth/otp/resend")["challenge_id"]
        code = check(c.get(f"/test/otp/{challenge}", headers={"X-Test-Key": _secret("test_key")}),
                     "GET /test/otp/{id}")["code"]
        return check(c.post("/auth/otp", json={"challenge_id": challenge, "code": code}),
                     "POST /auth/otp")["access_token"]


def gateway_client(token: str | None = None) -> httpx.Client:
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.Client(base_url=gateway_url(), timeout=TIMEOUT, headers=headers)


def session_cookie(response: httpx.Response) -> str:
    """The Secure session cookie as a Cookie header value. Read from Set-Cookie because it is not sent over http."""
    for header in response.headers.get_list("set-cookie"):
        if header.startswith("horkos_session="):
            return header.split(";", 1)[0]
    raise ApiError("dashboard session cookie missing", response.status_code)


class DashboardClient(httpx.Client):
    """Ends its server session on close or at the end of a `with` block, instead of leaving it valid for hours."""

    def _logout(self) -> None:
        if self.is_closed:
            return
        try:   # best effort: a failed logout must not hide the error or result of the run
            check(self.post("/auth/logout"), "POST /auth/logout")
        except (ApiError, httpx.HTTPError) as error:
            print(f"warning: dashboard session not ended ({type(error).__name__})", file=sys.stderr)

    def close(self) -> None:
        self._logout()
        super().close()

    def __exit__(self, *exc) -> None:   # httpx does not route __exit__ through close()
        self._logout()
        super().__exit__(*exc)


def end_sessions_on_term() -> None:
    """A default SIGTERM skips `with` exits and atexit, so dashboard sessions would stay valid until expiry.
    Raising SystemExit runs them. SIGKILL cannot be caught: that case relies on the session expiry."""
    signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(128 + signum))


def dashboard_login(username: str) -> httpx.Client:
    """Client for the admin API (/admin/v1) with the session cookie and CSRF header set. Use as a context manager."""
    account = next((a for a in json.loads(_secret("dashboard_users.json")) if a["username"] == username), None)
    if account is None:
        raise ValueError("no dashboard account with this username")
    base_url = f"{dashboard_url()}/admin/v1"
    # Login runs on its own client, so the returned one is unopened and works in a `with` block.
    with httpx.Client(base_url=base_url, timeout=TIMEOUT) as login:
        response = login.post("/auth/login", json={"username": username, "password": account["password"]})
        body = check(response, "POST /auth/login")
        cookie = session_cookie(response)
    return DashboardClient(base_url=base_url, timeout=TIMEOUT,
                           headers={"Cookie": cookie, "X-CSRF-Token": body["csrf_token"]})
