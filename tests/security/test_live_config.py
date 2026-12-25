"""Live-check helpers run without docker: the sign-in used by test_live must reach the gateway it checks.

Without HORKOS_GATEWAY_URL, traffic.holdout.run defaults to http, so a live run on https would sign in over the wrong
scheme and fail with 400 before any check runs. These tests need no stack and run in every pytest pass.
"""
import pytest

from traffic.holdout import run


@pytest.fixture
def live_module():
    from . import test_live
    return test_live


def test_sign_in_points_login_at_the_https_gateway(monkeypatch, live_module):
    seen = {}

    def fake_login(self, email):
        seen["base"] = run.BASE
        return "token", 200

    monkeypatch.setattr(run.Env, "__init__", lambda self: None)  # no local secrets needed
    monkeypatch.setattr(run.Env, "login", fake_login)
    monkeypatch.setattr(run, "BASE", "http://127.0.0.1:8080")  # holdout default when HORKOS_GATEWAY_URL is unset
    monkeypatch.setattr(live_module, "GATEWAY", "https://127.0.0.1:8443")
    _, token = live_module.sign_in("c1@acme.test")
    assert token == "token"
    assert seen["base"] == "https://127.0.0.1:8443"


def test_sign_in_fails_loudly_when_login_is_refused(monkeypatch, live_module):
    monkeypatch.setattr(run.Env, "__init__", lambda self: None)  # no local secrets needed
    monkeypatch.setattr(run.Env, "login", lambda self, email: (None, 400))
    with pytest.raises(AssertionError, match="login failed with 400"):
        live_module.sign_in("c1@acme.test")
