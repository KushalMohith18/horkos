import json
import random
import signal
import time
from concurrent.futures import ThreadPoolExecutor

import fakeredis
import httpx
import pytest
from fastapi import Depends
from fastapi.testclient import TestClient

from admin import auth
from admin.app import create_app
from traffic import client as traffic_client
from traffic import normal
from traffic.attacks import _common
from traffic.client import ApiError, check, session_cookie
from traffic.normal import ID_LIKE


def test_check_returns_json_and_reports_only_label_and_status():
    assert check(httpx.Response(200, json={"a": 1}), "GET /x") == {"a": 1}
    assert check(httpx.Response(204), "DELETE /x") is None
    with pytest.raises(ApiError) as err:
        check(httpx.Response(401, json={"access_token": "secret-value"}), "POST /auth/otp")
    assert str(err.value) == "POST /auth/otp -> 401"
    assert "secret-value" not in str(err.value)


def test_session_cookie_is_taken_from_set_cookie_without_attributes():
    response = httpx.Response(200, headers=[
        ("set-cookie", "other=1; Path=/"),
        ("set-cookie", "horkos_session=abc123; HttpOnly; Secure; SameSite=Strict; Path=/"),
    ])
    assert session_cookie(response) == "horkos_session=abc123"
    with pytest.raises(ApiError):
        session_cookie(httpx.Response(200))


def test_object_ids_are_replaced_so_counters_stay_bounded():
    path = "/admin/users/u-acme-c1/role"
    assert ID_LIKE.sub("/{id}", path) == "/admin/users/{id}/role"
    assert ID_LIKE.sub("/{id}", "/orders/ord-1001") == "/orders/{id}"
    assert ID_LIKE.sub("/{id}", "/me/address") == "/me/address"


USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-admin-1"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-viewer-1"},
]


class AppTransport(httpx.BaseTransport):
    """Sends sync httpx requests to the in-process admin app."""

    def __init__(self, app):
        self.app = TestClient(app)

    def handle_request(self, request):
        r = self.app.request(request.method, str(request.url), headers=dict(request.headers), content=request.read())
        return httpx.Response(r.status_code, headers=r.headers, content=r.content, request=request)


@pytest.fixture
def admin_app(tmp_path, monkeypatch):
    monkeypatch.setenv("DASHBOARD_DIR", str(tmp_path / "no-dashboard"))
    app = create_app(redis=fakeredis.FakeAsyncRedis(decode_responses=True), db_path=str(tmp_path / "t.db"),
                     users=USERS)

    @app.post("/admin/v1/_test_write")  # test-only write route to exercise require_admin and CSRF
    async def _write(user: auth.User = Depends(auth.require_admin)):
        return {"ok": user.username}

    secrets = tmp_path / "client"
    secrets.mkdir()
    (secrets / "dashboard_users.json").write_text(json.dumps(USERS), encoding="utf-8")
    monkeypatch.setattr(traffic_client, "CLIENT_SECRETS", secrets)
    for owner, name in ((traffic_client.httpx, "Client"), (traffic_client, "DashboardClient")):
        monkeypatch.setattr(owner, name, lambda cls=getattr(owner, name), **kw: cls(transport=AppTransport(app), **kw))
    return app


def test_dashboard_login_client_works_in_a_with_block_against_the_real_admin_app(admin_app):
    with traffic_client.dashboard_login("acme-admin") as dash:
        assert dash.get("/auth/me").json()["username"] == "acme-admin"
        assert dash.post("/_test_write", json={}).json() == {"ok": "acme-admin"}


def test_dashboard_login_viewer_is_refused_by_the_admin_write_route(admin_app):
    with traffic_client.dashboard_login("acme-viewer") as dash:
        refused = dash.post("/_test_write", json={})
    assert (refused.status_code, refused.json()) == (403, {"error": "admin role required"})   # not the CSRF 403


def test_dashboard_login_wrong_password_raises_without_a_session(admin_app, monkeypatch):
    accounts = [{**USERS[0], "password": "wrong-password"}]
    monkeypatch.setattr(traffic_client, "_secret", lambda name: json.dumps(accounts))
    with pytest.raises(ApiError) as err:
        traffic_client.dashboard_login("acme-admin")
    assert str(err.value) == "POST /auth/login -> 401"


def _session_status(dash) -> int:
    """What the server says about this client's cookie, asked on a separate client."""
    with traffic_client.httpx.Client(base_url=dash.base_url) as other:
        return other.get("auth/me", headers={"Cookie": dash.headers["Cookie"]}).status_code


def test_dashboard_session_is_ended_when_the_with_block_exits_even_on_error(admin_app):
    with pytest.raises(RuntimeError, match="boom"):
        with traffic_client.dashboard_login("acme-admin") as dash:
            assert _session_status(dash) == 200
            raise RuntimeError("boom")
    assert _session_status(dash) == 401


def test_shared_attack_dashboard_sessions_are_ended_at_exit(admin_app, monkeypatch):
    monkeypatch.setattr(_common.Api, "_dashboards", {})
    dash = _common.Api().dashboard("acme-viewer")
    _common.close_dashboards()
    assert _session_status(dash) == 401 and not _common.Api._dashboards


def test_a_failed_logout_warns_without_hiding_the_run(capsys):
    def down(request):
        raise httpx.ConnectError("secret-detail", request=request)

    with traffic_client.DashboardClient(transport=httpx.MockTransport(down), base_url="http://admin"):
        pass
    err = capsys.readouterr().err
    assert "dashboard session not ended" in err and "secret-detail" not in err


def test_normal_dashboard_session_succeeds_against_the_real_admin_app(admin_app):
    st = normal.Stats()
    with traffic_client.dashboard_login("acme-viewer") as dash:
        normal.dashboard_session(random.Random(1), st, dash)
    assert st.requests == 3 and not st.unexpected


def test_sigterm_ends_the_dashboard_session_like_a_normal_exit(admin_app):
    previous = signal.getsignal(signal.SIGTERM)
    traffic_client.end_sessions_on_term()
    try:
        with pytest.raises(SystemExit):
            with traffic_client.dashboard_login("acme-admin") as dash:
                signal.raise_signal(signal.SIGTERM)
    finally:
        signal.signal(signal.SIGTERM, previous)
    assert _session_status(dash) == 401


def test_concurrent_first_attack_dashboard_calls_log_in_once(monkeypatch):
    logins = []

    def slow_login(name):
        logins.append(name)
        time.sleep(0.05)
        return httpx.Client(base_url="http://admin")

    monkeypatch.setattr(_common.client, "dashboard_login", slow_login)
    monkeypatch.setattr(_common.Api, "_dashboards", {})
    api = _common.Api()
    with ThreadPoolExecutor(8) as pool:
        clients = list(pool.map(lambda _: api.dashboard("acme-viewer"), range(8)))
    assert len(logins) == 1 and all(c is clients[0] for c in clients)
    _common.close_dashboards()


def test_single_attack_command_ends_the_dashboard_session_on_sigterm(admin_app, monkeypatch):
    monkeypatch.setattr(_common.Api, "_dashboards", {})
    dashboards = []

    def run():
        dashboards.append(_common.Api().dashboard("acme-viewer"))
        signal.raise_signal(signal.SIGTERM)

    previous = signal.signal(signal.SIGTERM, signal.SIG_IGN)   # without the handler the signal is a no-op here
    try:
        with pytest.raises(SystemExit):
            _common.cli("x", run)
    finally:
        signal.signal(signal.SIGTERM, previous)
    _common.close_dashboards()   # what atexit does
    assert _session_status(dashboards[0]) == 401
