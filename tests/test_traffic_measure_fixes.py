"""#176 measure.py run on the real stack: dashboard sessions, model training order, abuse_sequence judging.

Checked in process with httpx mock transports and stubbed measurements. No Docker, no compose ports.
"""
import httpx
import pytest

from traffic import client, measure, normal
from traffic.attacks import NAMES
from traffic.attacks import _common

GOOD = {"variants": [{"name": "a", "stopped": True, "harmful": False}]}
SIDE = {"flagged": False, "rule_reasons": [], "twin_blocked": False, "harmful": True}


@pytest.fixture
def dashboard_logins(monkeypatch):
    """Each dashboard sign-in returns its own session. A session can be marked dead, as the server does after
    its idle lifetime: every later call on it is 401."""
    sessions, logins = [], []

    def login(username):
        logins.append(username)
        state = {"dead": False}
        sessions.append(state)

        def handler(request):
            if state["dead"]:
                return httpx.Response(401, json={"error": "session expired"})
            return httpx.Response(200, json={"mode": "block"})

        return httpx.Client(base_url="http://dashboard.test/admin/v1", transport=httpx.MockTransport(handler))

    monkeypatch.setattr(client, "dashboard_login", login)
    monkeypatch.setattr(_common.Api, "_dashboards", {})
    holder = type("Logins", (), {"sessions": sessions, "logins": logins})
    return holder


def test_expired_dashboard_session_is_replaced_by_a_fresh_sign_in(dashboard_logins):
    # Step after the normal run: the session cached before it has idled out and must be signed in again.
    api = _common.Api(base_url="http://gateway.test")
    assert api.dashboard("acme-viewer").get("/settings").status_code == 200
    dashboard_logins.sessions[0]["dead"] = True          # idle lifetime passed on the server
    _common.Api.forget_dashboards()
    assert api.dashboard("acme-viewer").get("/settings").status_code == 200
    assert dashboard_logins.logins == ["acme-viewer", "acme-viewer"]


def test_healthy_dashboard_session_is_reused_without_a_new_sign_in(dashboard_logins):
    # The admin API allows 5 logins per account and minute, so a live session must not be replaced.
    api = _common.Api(base_url="http://gateway.test")
    for _ in range(3):
        assert api.dashboard("acme-viewer").get("/settings").status_code == 200
    assert dashboard_logins.logins == ["acme-viewer"]


@pytest.fixture
def gate(tmp_path, monkeypatch):
    """Every measurement succeeds and is clean. Order of the steps is recorded in `order`."""
    order = []
    monkeypatch.setattr(measure, "RESULTS", tmp_path / "results.json")
    monkeypatch.setattr(measure, "end_sessions_on_term", lambda: None)
    monkeypatch.setattr(measure, "modes", lambda: {"acme": "block", "globex": "block"})
    monkeypatch.setattr(measure, "run_all", lambda: {name: GOOD for name in NAMES})
    monkeypatch.setattr(measure, "model_pair", lambda *a, **k: order.append("pair") or
                        {"model_off": SIDE, "model_on": {**SIDE, "flagged": True}, "pass": True})
    monkeypatch.setattr(measure, "latency", lambda args: 5.0)
    monkeypatch.setattr(measure, "log_scan", lambda args: [])
    monkeypatch.setattr(measure, "raised_limits", lambda: {})

    def normal_run(sessions, seed):
        order.append("normal")
        return [False] * sessions

    monkeypatch.setattr(normal, "run", normal_run)
    return order


def test_model_pair_runs_after_the_normal_traffic_exists(gate):
    # Training needs traffic. The pair must not run (and train acme) on a fresh stack before the normal run.
    measure.main(["--normal-sessions", "2000", "--compose-latency"])
    assert gate.index("normal") < gate.index("pair")


def test_abuse_sequence_is_judged_on_flagging_and_its_harm_is_reported_separately(gate):
    row = measure.attack_rows({"abuse_sequence": {"variants": [
        {"name": "x", "stopped": True, "harmful": True}]}})[0]
    assert row["pass"] is True and row["harmful"] == 1


def test_abuse_sequence_harm_alone_does_not_make_the_run_exit_nonzero(gate, monkeypatch):
    results = {name: GOOD for name in NAMES}
    results["abuse_sequence"] = {"variants": [{"name": "x", "stopped": True, "harmful": True}]}
    monkeypatch.setattr(measure, "run_all", lambda: results)
    assert measure.main(["--normal-sessions", "2000", "--compose-latency"]) == 0


def test_abuse_sequence_must_still_be_flagged(gate, monkeypatch):
    results = {name: GOOD for name in NAMES}
    results["abuse_sequence"] = {"variants": [{"name": "x", "stopped": False, "harmful": False}]}
    monkeypatch.setattr(measure, "run_all", lambda: results)
    assert measure.main(["--normal-sessions", "2000", "--compose-latency"]) == 1
