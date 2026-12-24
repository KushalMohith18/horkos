"""The admin API endpoints the traffic scripts call must be registered."""
import fakeredis
import pytest

from admin.app import create_app

# (method, path) the traffic scripts use on /admin/v1
CALLED = [
    ("POST", "/auth/login"), ("POST", "/users/{user_id}/unblock"),
    ("POST", "/auth/password"), ("POST", "/auth/mfa/enroll"), ("POST", "/auth/mfa/enroll/confirm"),
    ("POST", "/auth/mfa/verify"), ("POST", "/auth/step-up"), ("POST", "/auth/logout"),
    ("GET", "/learning"), ("POST", "/learning/train"),
    ("GET", "/summary"), ("GET", "/timeline"), ("GET", "/events"), ("GET", "/events/{event_id}"),
    ("GET", "/access-rules"), ("POST", "/access-rules/approve"),
    ("GET", "/settings"), ("PUT", "/settings/mode"),
]


@pytest.fixture
def routes(tmp_path, monkeypatch):
    monkeypatch.setenv("DASHBOARD_DIR", str(tmp_path / "no-dashboard"))
    app = create_app(redis=fakeredis.FakeAsyncRedis(decode_responses=True), db_path=str(tmp_path / "t.db"), users={})
    return {(m.upper(), path.removeprefix("/admin/v1")) for path, ops in app.openapi()["paths"].items()
            if path.startswith("/admin/v1") for m in ops}


@pytest.mark.parametrize("call", CALLED, ids=lambda c: f"{c[0]} {c[1]}")
def test_traffic_scripts_endpoint_is_registered(routes, call):
    assert call in routes
