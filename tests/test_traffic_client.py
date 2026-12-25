import importlib
import json
import random
import signal
import ssl
import time
from concurrent.futures import ThreadPoolExecutor

import fakeredis
import httpx
import pytest
from fastapi import Depends
from fastapi.testclient import TestClient

from admin import auth, mfa, reset_account
from admin.store import Store
from admin.app import create_app
from common import init_secrets
from traffic import client as traffic_client
from traffic import normal
from traffic.attacks import _common
from traffic.client import ApiError, check, session_cookie
from traffic.holdout import run as holdout_run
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
        ("set-cookie", "__Host-horkos_session=abc123; HttpOnly; Secure; SameSite=Strict; Path=/"),
    ])
    assert session_cookie(response) == "__Host-horkos_session=abc123"
    with pytest.raises(ApiError):
        session_cookie(httpx.Response(200))


def test_clients_share_one_verifying_ssl_context(monkeypatch):
    built = []
    real = httpx.Client
    monkeypatch.setattr(traffic_client.httpx, "Client", lambda **kwargs: built.append(kwargs) or real(**kwargs))
    assert traffic_client.SSL_CONTEXT.verify_mode == ssl.CERT_REQUIRED
    with traffic_client.gateway_client():
        pass
    assert built[0]["verify"] is traffic_client.SSL_CONTEXT


def test_login_and_both_dashboard_clients_use_the_shared_ssl_context(tmp_path, monkeypatch):
    monkeypatch.setattr(traffic_client, "CLIENT_SECRETS", tmp_path)
    (tmp_path / "demo_users.json").write_text(json.dumps({"a@x.test": "pw"}))
    (tmp_path / "dashboard_users.json").write_text(json.dumps([{"username": "acme-admin", "password": "pw"}]))
    built = []
    no_server = httpx.MockTransport(lambda request: httpx.Response(500))  # nothing leaves the process

    def recording(cls):
        def make(**kwargs):
            built.append(kwargs)
            return cls(transport=no_server, **kwargs)
        return make

    monkeypatch.setattr(traffic_client.httpx, "Client", recording(httpx.Client))
    monkeypatch.setattr(traffic_client, "DashboardClient", recording(traffic_client.DashboardClient))
    monkeypatch.setattr(traffic_client, "_sign_in", lambda c, u, p: c.headers.update({"Cookie": "c=1", "X-CSRF-Token": "t"}))
    with pytest.raises(ApiError):
        traffic_client.login("a@x.test")  # the first request gets a 500, which ends the run
    traffic_client.dashboard_login("acme-admin")
    assert len(built) == 3  # login, the dashboard sign-in client, the returned dashboard client
    assert all(kwargs["verify"] is traffic_client.SSL_CONTEXT for kwargs in built)


def test_object_ids_are_replaced_so_counters_stay_bounded():
    path = "/admin/users/u-acme-c1/role"
    assert ID_LIKE.sub("/{id}", path) == "/admin/users/{id}/role"
    assert ID_LIKE.sub("/{id}", "/orders/ord-1001") == "/orders/{id}"
    assert ID_LIKE.sub("/{id}", "/me/address") == "/me/address"


class Clock:
    now = 1_900_000_000.0

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def test_dashboard_login_against_the_real_admin_service(tmp_path, monkeypatch, redis, pg):
    """First run changes the password and enrols; later runs verify; a deleted database starts over."""
    init_secrets.main(tmp_path)
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path / "admin"))
    monkeypatch.setattr(traffic_client, "CLIENT_SECRETS", tmp_path / "client")
    clock = Clock()
    monkeypatch.setattr(mfa, "time", clock)
    monkeypatch.setattr(traffic_client, "time", clock)
    apps = [create_app(redis=redis, **pg.dsns())]
    current = [apps[0]]
    in_process = lambda **kwargs: TestClient(current[0], base_url="http://testserver/admin/v1",
                                             headers=kwargs.get("headers"))
    for owner, name in ((traffic_client.httpx, "Client"), (traffic_client, "DashboardClient")):
        monkeypatch.setattr(owner, name, in_process)

    for _ in range(3):
        dash = traffic_client.dashboard_login("acme-admin")
        assert dash._state.name == "UNOPENED"  # setup.py and normal.py use `with`, which needs an unused client
        assert dash.get("/auth/me").status_code == 200
    traffic_client.step_up(dash, "acme-admin")
    pg.wipe()
    current[0] = create_app(redis=redis, **pg.dsns())  # volumes deleted (traffic/reset.py), secrets and state file kept
    assert traffic_client.dashboard_login("acme-admin").get("/auth/me").status_code == 200
    saved = traffic_client._state()["acme-admin"]
    raw = (tmp_path / "client" / traffic_client.STATE_FILE).read_bytes()
    assert saved["password"] and saved["secret"]
    assert saved["password"].encode() not in raw and saved["secret"].encode() not in raw  # encrypted at rest


def test_reset_command_prints_credentials_once_and_refuses_unknown_names(tmp_path, monkeypatch, capsys, pg):
    init_secrets.main(tmp_path)
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path / "admin"))
    monkeypatch.setattr(reset_account, "Store", lambda: Store(**pg.dsns()))
    reset_account.main(["acme-admin"])
    assert "temporary password: " in capsys.readouterr().out
    for argv in ([], ["nobody"]):
        with pytest.raises(SystemExit):
            reset_account.main(argv)
    seeded = json.loads((tmp_path / "client" / "dashboard_setup_codes.json").read_text(encoding="utf-8"))
    assert len(seeded) == 5  # the five seeded accounts, api-owner included
    assert len(set(seeded.values())) == 5


def test_sign_in_after_operator_reset_uses_the_printed_credentials(tmp_path, monkeypatch, redis, capsys, pg):
    """The seeded password and setup code stop working after reset_account; the printed ones are passed in the env."""
    init_secrets.main(tmp_path)
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path / "admin"))
    monkeypatch.setattr(traffic_client, "CLIENT_SECRETS", tmp_path / "client")
    monkeypatch.setattr(reset_account, "Store", lambda: Store(**pg.dsns()))
    clock = Clock()
    monkeypatch.setattr(mfa, "time", clock)
    monkeypatch.setattr(traffic_client, "time", clock)
    app = create_app(redis=redis, **pg.dsns())
    in_process = lambda **kwargs: TestClient(app, base_url="http://testserver/admin/v1", headers=kwargs.get("headers"))
    for owner, name in ((traffic_client.httpx, "Client"), (traffic_client, "DashboardClient")):
        monkeypatch.setattr(owner, name, in_process)
    with traffic_client.dashboard_login("acme-admin") as dash:
        assert dash.get("/auth/me").status_code == 200

    capsys.readouterr()  # drop the setup output
    reset_account.main(["acme-admin"])
    printed = dict(line.split(": ", 1) for line in capsys.readouterr().out.splitlines())
    monkeypatch.setenv("HORKOS_RESET_PASSWORD", printed["temporary password"])
    monkeypatch.setenv("HORKOS_RESET_SETUP_CODE", printed["setup code"])
    with traffic_client.dashboard_login("acme-admin") as dash:
        assert dash.get("/auth/me").status_code == 200


def test_plain_state_from_before_encryption_is_rewritten_encrypted(tmp_path, monkeypatch):
    monkeypatch.setattr(traffic_client, "CLIENT_SECRETS", tmp_path)
    (tmp_path / traffic_client.STATE_FILE).write_text(json.dumps({"acme-admin": {"secret": "ABCDEF234"}}))
    assert traffic_client._state()["acme-admin"]["secret"] == "ABCDEF234"
    traffic_client._remember("acme-admin", last_step=5)
    assert b"ABCDEF234" not in (tmp_path / traffic_client.STATE_FILE).read_bytes()
    assert traffic_client._state()["acme-admin"] == {"secret": "ABCDEF234", "last_step": 5}


USERS = [
    {"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-admin-1", "setup_code": "setup-admin"},
    {"username": "acme-viewer", "company": "acme", "role": "viewer", "password": "pw-viewer-1", "setup_code": "setup-viewer"},
]


class AppTransport(httpx.BaseTransport):
    """Sends sync httpx requests to the in-process admin app."""

    def __init__(self, app):
        self.app = TestClient(app)

    def handle_request(self, request):
        r = self.app.request(request.method, str(request.url), headers=dict(request.headers), content=request.read())
        return httpx.Response(r.status_code, headers=r.headers, content=r.content, request=request)


@pytest.fixture
def admin_app(tmp_path, monkeypatch, pg):
    monkeypatch.setenv("DASHBOARD_DIR", str(tmp_path / "no-dashboard"))
    init_secrets.main(tmp_path / "server")  # the admin service needs its second factor key
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path / "server" / "admin"))
    app = create_app(redis=fakeredis.FakeAsyncRedis(decode_responses=True), **pg.dsns(),
                     users=USERS)

    @app.post("/admin/v1/_test_write")  # test-only write route to exercise require_admin and CSRF
    async def _write(user: auth.User = Depends(auth.require_admin)):
        return {"ok": user.username}

    secrets = tmp_path / "client"
    secrets.mkdir()
    (secrets / "dashboard_users.json").write_text(json.dumps(USERS), encoding="utf-8")
    codes = {u["username"]: u["setup_code"] for u in USERS}
    (secrets / "dashboard_setup_codes.json").write_text(json.dumps(codes), encoding="utf-8")
    monkeypatch.setattr(traffic_client, "CLIENT_SECRETS", secrets)
    for owner, name in ((traffic_client.httpx, "Client"), (traffic_client, "DashboardClient")):
        monkeypatch.setattr(owner, name, lambda cls=getattr(owner, name), **kw: cls(transport=AppTransport(app), **kw))
    return app


def test_dashboard_login_client_works_in_a_with_block_against_the_real_admin_app(admin_app):
    with traffic_client.dashboard_login("acme-admin") as dash:
        assert dash.get("/auth/me").json()["username"] == "acme-admin"
        assert dash.post("/_test_write", json={}).json() == {"ok": "acme-admin"}


def test_sealed_runner_reads_mode_from_the_real_admin_app(admin_app, monkeypatch):
    monkeypatch.delenv("HORKOS_GATEWAY_URL", raising=False)
    monkeypatch.setattr("common.seed.COMPANIES", ("acme",))  # this app seeds acme accounts only
    assert holdout_run.read_modes() == {"acme": (None, False)}  # nothing published: the run refuses to start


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


def test_one_scheme_setting_moves_every_script_url(monkeypatch):
    monkeypatch.delenv("HORKOS_SCHEME", raising=False)
    assert traffic_client.gateway_url().startswith("https://")
    monkeypatch.setenv("HORKOS_SCHEME", "https")
    assert traffic_client.gateway_url().startswith("https://127.0.0.1:")
    assert traffic_client.dashboard_url().startswith("https://127.0.0.1:")
    monkeypatch.setenv("HORKOS_SCHEME", "ftp")
    with pytest.raises(ValueError):
        traffic_client.gateway_url()


def test_dashboard_and_secrets_follow_the_same_env_as_the_runner(monkeypatch, tmp_path):
    monkeypatch.setenv("HORKOS_DASHBOARD_URL", "https://stack.example.test:9443")
    assert traffic_client.dashboard_url() == "https://stack.example.test:9443"
    monkeypatch.delenv("HORKOS_DASHBOARD_URL")
    monkeypatch.setenv("HORKOS_CLIENT_SECRETS", str(tmp_path))
    try:
        importlib.reload(traffic_client)
        assert traffic_client.CLIENT_SECRETS == tmp_path
    finally:
        monkeypatch.delenv("HORKOS_CLIENT_SECRETS")
        importlib.reload(traffic_client)
