"""MFA and sharing release blockers at the admin API (docs/contracts.md section 11, D13):
a used code cannot be replayed at sign-in, the second factor step is needed before the MFA endpoints,
a sharing grant needs a session, CSRF, a fresh second factor, the admin role and a same-company grantee."""
import json
import time

import pytest
from fastapi.testclient import TestClient

from admin import mfa
from common import init_secrets

PASSWORD = "a-new-test-password"
GRANT_ORDER = "ord-1001"


@pytest.fixture
def dashboard(monkeypatch, tmp_path, redis):
    """Admin app with freshly generated dashboard users. Returns (client, {username: password})."""
    init_secrets.main(tmp_path)
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path / "admin"))
    monkeypatch.setenv("HORKOS_DB", str(tmp_path / "horkos.db"))
    monkeypatch.setattr("redis.asyncio.from_url", lambda *args, **kwargs: redis)
    from admin.app import create_app as admin_app
    users = json.loads((tmp_path / "client" / "dashboard_users.json").read_text(encoding="utf-8"))
    client = TestClient(admin_app(), base_url="https://testserver")  # Secure cookie needs https
    client.secrets_dir = tmp_path / "admin"
    return client, {u["username"]: u["password"] for u in users}


def _enrol(dashboard, username: str) -> tuple[TestClient, str, str, str]:
    """Signs in, sets the password, enrols the second factor. Returns (client, csrf token, TOTP secret, enrolment code)."""
    client, passwords = dashboard
    assert client.post("/admin/v1/auth/login", json={"username": username,
                                                     "password": passwords[username]}).status_code == 202
    codes = json.loads((client.secrets_dir / "dashboard_setup_codes.json").read_text(encoding="utf-8"))
    assert client.post("/admin/v1/auth/password", json={"new_password": PASSWORD,
                                                        "setup_code": codes[username]}).status_code == 200
    secret = client.post("/admin/v1/auth/mfa/enroll").json()["secret"]
    code = mfa._code(secret, int(time.time()) // mfa.STEP)
    response = client.post("/admin/v1/auth/mfa/enroll/confirm", json={"code": code})
    assert response.status_code == 200, f"enrolment returned {response.status_code}"
    return client, response.json()["csrf_token"], secret, code


def _grant(expires_in: int = 3600, email: str = "c1@globex.test") -> dict:
    return {"type": "order", "id": GRANT_ORDER, "email": email, "level": "read",
            "reason": "security test", "expires_at": int(time.time()) + expires_in}


# --- second factor -----------------------------------------------------------------------------------------------

def test_enrolment_code_cannot_be_replayed_at_sign_in(dashboard):
    client, _, _, used = _enrol(dashboard, "acme-admin")
    client.cookies.clear()  # end the session; the next sign-in needs the second factor
    assert client.post("/admin/v1/auth/login", json={"username": "acme-admin",
                                                     "password": PASSWORD}).json() == {"next": "verify"}
    assert client.post("/admin/v1/auth/mfa/verify", json={"code": used}).status_code == 401  # the exact enrolment code
    assert client.get("/admin/v1/summary").status_code == 401


def test_second_factor_endpoint_refuses_without_a_pending_sign_in(dashboard):
    client, _ = dashboard
    assert client.post("/admin/v1/auth/mfa/verify", json={"code": "000000"}).status_code in (401, 403)
    assert client.get("/admin/v1/summary").status_code == 401


# --- sharing grants (POST /admin/v1/shares) ----------------------------------------------------------------------

def test_grant_without_a_session_is_401(dashboard):
    client, _ = dashboard
    assert client.post("/admin/v1/shares", json=_grant()).status_code == 401


def test_grant_needs_the_csrf_token(dashboard):
    client, _, _, _ = _enrol(dashboard, "acme-admin")
    assert client.post("/admin/v1/shares", json=_grant()).status_code == 403


def test_grant_needs_a_fresh_second_factor(dashboard, monkeypatch):
    client, csrf, _, _ = _enrol(dashboard, "acme-admin")
    monkeypatch.setattr("admin.mfa.FRESH_SECONDS", -1)  # every second factor is now stale
    response = client.post("/admin/v1/shares", json=_grant(), headers={"X-CSRF-Token": csrf})
    assert response.status_code == 403 and "fresh" in response.json()["error"]


def test_viewer_cannot_grant_even_with_a_fresh_second_factor(dashboard):
    client, csrf, _, _ = _enrol(dashboard, "acme-viewer")
    assert client.post("/admin/v1/shares", json=_grant(), headers={"X-CSRF-Token": csrf}).status_code == 403


def test_grant_to_another_company_is_refused(dashboard, seed_ownership):
    client, csrf, _, _ = _enrol(dashboard, "acme-admin")
    headers = {"X-CSRF-Token": csrf}
    # Record ord-1001 is acme's and the admin is acme, so the only difference from the control below is the grantee.
    assert client.post("/admin/v1/shares", json=_grant(email="c1@globex.test"), headers=headers).status_code == 404
    # Control: a same-company grantee passes every check, so the 404 above comes from the grantee check alone.
    assert client.post("/admin/v1/shares", json=_grant(email="c1@acme.test"), headers=headers).status_code == 201
