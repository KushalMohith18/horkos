"""Host-side helpers for the traffic scripts. Uses secrets/client/ only.

Never prints tokens, codes, passwords, emails or bodies. Errors name the request, not its data. The only thing
stored is what a later dashboard sign-in needs: secrets/client/dashboard_state.json (test accounts).
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import signal
import struct
import sys
import time
from pathlib import Path

import httpx
from cryptography.fernet import Fernet, InvalidToken

ROOT = Path(__file__).resolve().parents[1]
CLIENT_SECRETS = Path(os.environ.get("HORKOS_CLIENT_SECRETS") or ROOT / "secrets" / "client")  # same switch as run.py
TIMEOUT = 10.0
CA_FILE = ROOT / "secrets" / "ca" / "ca_cert.pem"  # the stack's local CA; verification stays on (#213)
SSL_CONTEXT = httpx.create_ssl_context(verify=str(CA_FILE)) if CA_FILE.is_file() else httpx.create_ssl_context()  # one shared context: every client verifies the same way (#114)


class ApiError(RuntimeError):
    def __init__(self, label: str, status: int, refused: bool = False):
        super().__init__(f"{label} -> {status}")
        self.status = status
        self.refused = refused          # True: the gateway refused the request


REFUSED = {401, 403, 429, 503}


def is_refusal(status: int, body) -> bool:
    """The gateway refuses with {error, request_id} only (contracts.md section 6). The backend does not."""
    return status in REFUSED and isinstance(body, dict) and "error" in body and "request_id" in body


def _scheme() -> str:
    """One switch for every script (e.g. https once TLS is on, #33). Anything else fails closed."""
    scheme = os.environ.get("HORKOS_SCHEME", "https")
    if scheme not in ("http", "https"):
        raise ValueError("HORKOS_SCHEME must be http or https")
    return scheme


def gateway_url() -> str:
    return f"{_scheme()}://127.0.0.1:{os.environ.get('HORKOS_GATEWAY_PORT', '8080')}"


def dashboard_url() -> str:
    # Set HORKOS_DASHBOARD_URL with HORKOS_GATEWAY_URL: a mode check must read the stack the gateway run measures.
    return os.environ.get("HORKOS_DASHBOARD_URL") or f"{_scheme()}://127.0.0.1:{os.environ.get('HORKOS_DASHBOARD_PORT', '8081')}"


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
    with httpx.Client(base_url=gateway_url(), timeout=TIMEOUT, verify=SSL_CONTEXT) as c:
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
    return httpx.Client(base_url=gateway_url(), timeout=TIMEOUT, headers=headers, verify=SSL_CONTEXT)


def session_cookie(response: httpx.Response, name: str = "__Host-horkos_session") -> str:
    """A Secure cookie as a Cookie header value. Read from Set-Cookie because it is not sent over http."""
    for header in response.headers.get_list("set-cookie"):
        if header.startswith(f"{name}="):
            return header.split(";", 1)[0]
    raise ApiError("dashboard cookie missing", response.status_code)


STATE_FILE = "dashboard_state.json"  # {username: {password, secret, last_step}}, encrypted with STATE_KEY_FILE
STATE_KEY_FILE = "dashboard_state.key"


def _fernet() -> Fernet:
    path = CLIENT_SECRETS / STATE_KEY_FILE
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(Fernet.generate_key())
    return Fernet(path.read_bytes().strip())


def _state() -> dict:
    path = CLIENT_SECRETS / STATE_FILE
    if not path.exists():
        return {}
    raw = path.read_bytes()
    if raw.lstrip().startswith(b"{"):  # written before encryption: read once, rewritten encrypted on next save
        return json.loads(raw)
    try:
        return json.loads(_fernet().decrypt(raw))
    except InvalidToken:
        raise RuntimeError(f"{STATE_FILE} cannot be read with {STATE_KEY_FILE}; delete both to start over")


def _remember(username: str, **values) -> None:
    state = _state()
    state.setdefault(username, {}).update(values)
    (CLIENT_SECRETS / STATE_FILE).write_bytes(_fernet().encrypt(json.dumps(state).encode()))


def totp(secret_b32: str, step: int) -> str:
    digest = hmac.new(base64.b32decode(secret_b32), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 10 ** 6:06d}"


def _next_code(username: str) -> str:
    """The server takes each 30 s step once and accepts one step ahead, so wait only beyond that."""
    saved = _state()[username]
    step = max(int(time.time()) // 30, saved.get("last_step", 0) + 1)
    while step > int(time.time()) // 30 + 1:
        time.sleep(1)
    _remember(username, last_step=step)
    return totp(saved["secret"], step)


def step_up(client: httpx.Client, username: str) -> None:
    """A fresh code for the actions that need one (needed again after 5 minutes)."""
    check(client.post("/auth/step-up", json={"code": _next_code(username)}), "POST /auth/step-up")


RESET_PASSWORD_ENV = "HORKOS_RESET_PASSWORD"  # the temporary password printed by admin.reset_account
RESET_SETUP_ENV = "HORKOS_RESET_SETUP_CODE"  # the setup code printed with it


def _sign_in(client: httpx.Client, username: str, seeded: str) -> dict:
    """Password, then whatever the server asks for next. Sets the session cookie; returns the session body."""
    chosen = _state().get(username, {}).get("password")
    reset_password = os.environ.get(RESET_PASSWORD_ENV) or None
    # Saved password (changed by the script), then the seeded one (database deleted since), then the operator's
    # temporary password after a reset. Only a 401 moves on to the next candidate.
    for password in dict.fromkeys(p for p in (chosen, seeded, reset_password) if p):
        response = client.post("/auth/login", json={"username": username, "password": password})
        if response.status_code != 401:
            break
    if response.status_code == 401 and reset_password is None:
        print(f"hint: if this account was reset, set {RESET_PASSWORD_ENV} and {RESET_SETUP_ENV} to the values "
              "printed by admin.reset_account", file=sys.stderr)
    state = check(response, "POST /auth/login")["next"]
    client.headers["Cookie"] = session_cookie(response, "__Host-horkos_pending")
    if state == "password":
        new = secrets.token_urlsafe(18)
        _remember(username, password=new)  # saved first: a changed password must never be lost
        after_reset = password == reset_password  # the setup code printed with the temporary password, not the seeded one
        code = os.environ.get(RESET_SETUP_ENV) if after_reset else json.loads(
            _secret("dashboard_setup_codes.json")).get(username)
        state = check(client.post("/auth/password", json={"new_password": new, "setup_code": code}),
                      "POST /auth/password")["next"]
    if state == "enroll":
        secret = check(client.post("/auth/mfa/enroll"), "POST /auth/mfa/enroll")["secret"]
        _remember(username, secret=secret, last_step=0)
        path = "/auth/mfa/enroll/confirm"
    else:
        if "secret" not in _state().get(username, {}):
            raise RuntimeError("this account's authenticator was set up elsewhere; see README, dashboard sign-in")
        path = "/auth/mfa/verify"
    response = client.post(path, json={"code": _next_code(username)})
    body = check(response, f"POST {path}")
    client.headers.update({"Cookie": session_cookie(response), "X-CSRF-Token": body["csrf_token"]})
    return body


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
    # Sign-in runs on its own client, so the returned one is unopened and works in a `with` block.
    with httpx.Client(base_url=base_url, timeout=TIMEOUT, verify=SSL_CONTEXT) as signer:
        _sign_in(signer, username, account["password"])
        headers = {name: signer.headers[name] for name in ("Cookie", "X-CSRF-Token")}
    return DashboardClient(base_url=base_url, timeout=TIMEOUT, headers=headers, verify=SSL_CONTEXT)
