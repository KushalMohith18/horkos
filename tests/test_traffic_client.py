import json

import httpx
import pytest
from fastapi.testclient import TestClient

from admin import mfa, reset_account
from admin.app import create_app
from common import init_secrets
from traffic import client as traffic_client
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
        ("set-cookie", "__Host-horkos_session=abc123; HttpOnly; Secure; SameSite=Strict; Path=/"),
    ])
    assert session_cookie(response) == "__Host-horkos_session=abc123"
    with pytest.raises(ApiError):
        session_cookie(httpx.Response(200))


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


def test_dashboard_login_against_the_real_admin_service(tmp_path, monkeypatch, redis):
    """First run changes the password and enrols; later runs verify; a deleted database starts over."""
    init_secrets.main(tmp_path)
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path / "admin"))
    monkeypatch.setattr(traffic_client, "CLIENT_SECRETS", tmp_path / "client")
    clock = Clock()
    monkeypatch.setattr(mfa, "time", clock)
    monkeypatch.setattr(traffic_client, "time", clock)
    apps = [create_app(redis=redis, db_path=str(tmp_path / f"{n}.db")) for n in ("first", "second")]
    current = [apps[0]]
    monkeypatch.setattr(traffic_client.httpx, "Client",
                        lambda **kwargs: TestClient(current[0], base_url="http://testserver/admin/v1",
                                                    headers=kwargs.get("headers")))

    for _ in range(3):
        dash = traffic_client.dashboard_login("acme-admin")
        assert dash._state.name == "UNOPENED"  # setup.py and normal.py use `with`, which needs an unused client
        assert dash.get("/auth/me").status_code == 200
    traffic_client.step_up(dash, "acme-admin")
    current[0] = apps[1]  # volumes deleted (traffic/reset.py), secrets and state file kept
    assert traffic_client.dashboard_login("acme-admin").get("/auth/me").status_code == 200
    saved = traffic_client._state()["acme-admin"]
    raw = (tmp_path / "client" / traffic_client.STATE_FILE).read_bytes()
    assert saved["password"] and saved["secret"]
    assert saved["password"].encode() not in raw and saved["secret"].encode() not in raw  # encrypted at rest


def test_reset_command_prints_credentials_once_and_refuses_unknown_names(tmp_path, monkeypatch, capsys):
    init_secrets.main(tmp_path)
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path / "admin"))
    monkeypatch.setenv("HORKOS_DB", str(tmp_path / "r.db"))
    reset_account.main(["acme-admin"])
    assert "temporary password: " in capsys.readouterr().out
    for argv in ([], ["nobody"]):
        with pytest.raises(SystemExit):
            reset_account.main(argv)
    seeded = json.loads((tmp_path / "client" / "dashboard_setup_codes.json").read_text(encoding="utf-8"))
    assert len(set(seeded.values())) == 4


def test_plain_state_from_before_encryption_is_rewritten_encrypted(tmp_path, monkeypatch):
    monkeypatch.setattr(traffic_client, "CLIENT_SECRETS", tmp_path)
    (tmp_path / traffic_client.STATE_FILE).write_text(json.dumps({"acme-admin": {"secret": "ABCDEF234"}}))
    assert traffic_client._state()["acme-admin"]["secret"] == "ABCDEF234"
    traffic_client._remember("acme-admin", last_step=5)
    assert b"ABCDEF234" not in (tmp_path / traffic_client.STATE_FILE).read_bytes()
    assert traffic_client._state()["acme-admin"] == {"secret": "ABCDEF234", "last_step": 5}
