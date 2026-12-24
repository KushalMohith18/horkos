"""Missing rate-limit report (admin/routes_reports.py) and the release access test (tools/horkos_test.py).

Report: approved rows that are write or sensitive and still on the default limit (120/min), for the session company only.
Release test: subprocess run, no stack. Without a reachable gateway it must fail (non-zero exit), never pass.
In process, fakeredis, no Docker.
"""
import base64
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import fakeredis
import httpx
import pytest

from admin import auth
from admin.app import create_app
from common import keys
from common.rules import Rule

ROOT = Path(__file__).resolve().parents[1]
P = "/admin/v1"
USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-acme-admin-1"},
    {"username": "globex-admin", "company": "globex", "role": "admin", "password": "pw-globex-admin-1"},
]


def rule(op: str, method: str, path: str, *, approved=True, sensitivity="normal", limit=120) -> dict:
    return Rule(operation=op, method=method, path=path, sensitivity=sensitivity, approved=approved,
                rate_limit_per_min=limit, roles=["customer"]).model_dump()


ACME_RULES = [
    rule("GET /products", "GET", "/products", sensitivity="public_read"),           # read, not sensitive: out
    rule("POST /orders", "POST", "/orders"),                                        # write: in
    rule("GET /orders/{order_id}", "GET", "/orders/{order_id}", sensitivity="sensitive"),  # sensitive read: in
    rule("GET /me", "GET", "/me"),                                                  # read, normal: out
    rule("DELETE /orders/{order_id}", "DELETE", "/orders/{order_id}", limit=60),    # write, custom limit: out
    rule("PATCH /me", "PATCH", "/me", approved=False),                              # not approved: out
]
GLOBEX_RULES = [
    rule("POST /admin/coupons", "POST", "/admin/coupons", sensitivity="sensitive"),  # other company: never in acme
]


@pytest.fixture
async def redis():
    return fakeredis.FakeAsyncRedis(decode_responses=True)


@pytest.fixture
async def app(redis, tmp_path):
    return create_app(redis=redis, db_path=str(tmp_path / "reports.db"), users=USERS)


@pytest.fixture
async def client(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin.test") as c:
        yield c


async def session(app, username: str, company: str, role: str) -> dict:
    rec = await auth.create_session(app.state.redis, {"username": username, "company": company, "role": role,
                                                      "acct_version": 0})
    return {"Cookie": f"{auth.COOKIE}={rec['token']}", "X-CSRF-Token": rec["record"]["csrf"]}


async def test_missing_lists_approved_write_or_sensitive_on_default_limit(app, client, redis):
    await redis.set(keys.rules("acme"), json.dumps(ACME_RULES))
    headers = await session(app, "acme-admin", "acme", "admin")

    r = await client.get(P + "/rate-limits/missing", headers=headers)

    assert r.status_code == 200
    assert sorted(r.json()["items"]) == ["GET /orders/{order_id}", "POST /orders"]


async def test_missing_is_scoped_to_session_company(app, client, redis):
    await redis.set(keys.rules("acme"), json.dumps(ACME_RULES))
    await redis.set(keys.rules("globex"), json.dumps(GLOBEX_RULES))
    headers = await session(app, "globex-admin", "globex", "admin")

    r = await client.get(P + "/rate-limits/missing", headers=headers)

    assert r.status_code == 200
    assert r.json()["items"] == ["POST /admin/coupons"]


async def test_missing_503_when_no_rules_published(app, client):
    # Missing rules are never reported as an empty or default list (contracts.md section 6).
    headers = await session(app, "acme-admin", "acme", "admin")

    r = await client.get(P + "/rate-limits/missing", headers=headers)

    assert r.status_code == 503


async def test_missing_refuses_without_session(client):
    r = await client.get(P + "/rate-limits/missing")

    assert r.status_code == 401


async def test_missing_refuses_tampered_session(client):
    r = await client.get(P + "/rate-limits/missing", headers={"Cookie": f"{auth.COOKIE}=not-a-real-token"})

    assert r.status_code == 401


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _run_release_test(tmp_path) -> subprocess.CompletedProcess:
    # Fake client secrets (test values only) so the run reaches the gateway; nothing listens on that port.
    (tmp_path / "demo_users.json").write_text(json.dumps({"c1@acme.test": "pw-test-customer-1"}))
    (tmp_path / "test_key").write_text("test-key-not-real")
    (tmp_path / "dashboard_users.json").write_text(json.dumps(
        [{"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-test-admin-1"}]))
    env = {**os.environ, "HORKOS_GATEWAY_PORT": str(_free_port()), "HORKOS_CLIENT_SECRETS": str(tmp_path)}
    return subprocess.run([sys.executable, "-m", "tools.horkos_test"], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=120)


def test_release_test_fails_when_gateway_unreachable(tmp_path):
    # Every access rule must be reported FAIL and the run must exit 1: no crash, no PASS.
    proc = _run_release_test(tmp_path)

    assert proc.returncode == 1
    assert "FAIL" in proc.stdout
    assert "PASS" not in proc.stdout
    assert "Traceback" not in proc.stderr


def test_release_test_states_it_requires_block_mode(tmp_path):
    proc = _run_release_test(tmp_path)

    assert "block" in (proc.stdout + proc.stderr).lower()


class _FakeGateway:
    """Answers 401 without a token and 403 with one, in the gateway refusal shape. Records every request."""
    calls: list = []

    def __init__(self, token=None):
        self.token = token

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def request(self, method, path, json=None):
        _FakeGateway.calls.append((self.token, method, path, json))
        status = 403 if self.token else 401
        return httpx.Response(status, json={"error": "refused", "request_id": "r1"})


class _FakeAdmin:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, path):
        if path == "/settings":
            return httpx.Response(200, json={"mode": "block"})
        return httpx.Response(200, json={"items": [{
            "operation": "POST /admin/coupons", "method": "POST", "path": "/admin/coupons",
            "approved": True, "public": False, "roles": ["admin"], "object_refs": []}]})

    def post(self, path, json=None):
        return httpx.Response(204)  # the release test's audited unblock calls


# Built at import time so no token-shaped literal is committed; the sid claim is what the release test reads.
def _b64url(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


_FAKE_TOKEN = f"{_b64url({'alg': 'HS256'})}.{_b64url({'sid': 'sid-1'})}.fake-signature"


def _patch_release(monkeypatch, login_fn=lambda email: _FAKE_TOKEN, admin_fn=lambda username: _FakeAdmin()):
    from tools import horkos_test
    _FakeGateway.calls = []
    monkeypatch.setattr(horkos_test, "end_sessions_on_term", lambda: None)
    monkeypatch.setattr(horkos_test, "login", login_fn)
    monkeypatch.setattr(horkos_test, "dashboard_login", admin_fn)
    monkeypatch.setattr(horkos_test, "gateway_client", lambda token=None: _FakeGateway(token))
    monkeypatch.setattr(sys, "argv", ["horkos_test"])
    return horkos_test


def test_release_test_probes_admin_only_write_as_customer(monkeypatch, capsys):
    horkos_test = _patch_release(monkeypatch)

    assert horkos_test.main() == 0

    # The customer probe for the admin-only write is sent with the probe ID and an empty body.
    assert (_FAKE_TOKEN, "POST", "/admin/coupons", {}) in _FakeGateway.calls


@pytest.mark.parametrize("login_error, expected", [
    (httpx.ConnectError("boom"), "transport ConnectError"),
    (None, "status 500"),
])
def test_release_test_reports_login_transport_and_api_errors_as_fail(monkeypatch, capsys, login_error, expected):
    from traffic.client import ApiError
    error = login_error or ApiError("POST /auth/login", 500)

    def failing_login(email):
        raise error

    horkos_test = _patch_release(monkeypatch, login_fn=failing_login)

    assert horkos_test.main() == 1
    out = capsys.readouterr().out
    assert f"FAIL login [customer sign-in] ({expected})" in out


@pytest.mark.parametrize("admin_error, expected", [
    (httpx.ConnectError("boom"), "transport ConnectError"),
    (None, "status 500"),
])
def test_release_test_reports_dashboard_transport_and_api_errors_as_fail(monkeypatch, capsys, admin_error, expected):
    from traffic.client import ApiError
    error = admin_error or ApiError("POST /auth/login", 500)

    def failing_admin(username):
        raise error

    horkos_test = _patch_release(monkeypatch, admin_fn=failing_admin)

    assert horkos_test.main() == 1
    assert f"FAIL admin service unreachable: {expected}" in capsys.readouterr().out
