"""Normal journeys, measure, setup and reset, in process."""
import argparse
import json
import subprocess
import sys

import httpx
import pytest

from tests.traffic_stack import Stack
from traffic import latency, measure, normal, reset, setup


@pytest.fixture
def world(tmp_path, monkeypatch):
    stack = Stack(tmp_path, monkeypatch)

    def dashboard(request):
        return httpx.Response(200, json={"items": []})

    monkeypatch.setattr(normal, "login", stack.token)
    monkeypatch.setattr(normal, "gateway_client", stack.client)
    monkeypatch.setattr(normal, "dashboard_login",
                        lambda name: httpx.Client(transport=httpx.MockTransport(dashboard), base_url="http://admin"))
    return stack


def test_normal_journeys_succeed_on_the_real_backend_and_apply_fresh_coupons(world):
    st, flags = normal.simulate(sessions=40, seed=1)
    assert not st.unexpected and st.aborted == 0
    assert flags and set(flags) == {False}
    assert any(":N" in c for c in world.db["coupons"]), sorted(world.db["coupons"])
    assert any(o.get("percent") == 10 for o in world.db["orders"].values())


@pytest.mark.parametrize("status,body,flag", [
    (403, {"error": "forbidden", "request_id": "r"}, True),
    (409, {"detail": "order is not open"}, None),
    (401, {"error": "gateway signature required"}, None),
])
def test_only_gateway_refusals_count_as_blocked(world, monkeypatch, status, body, flag):
    reply = httpx.MockTransport(lambda request: httpx.Response(status, json=body))
    monkeypatch.setattr(normal, "gateway_client",
                        lambda token: httpx.Client(transport=reply, base_url="http://gateway"))
    flags = normal.run(sessions=10, seed=1)
    assert flags and set(flags) == {flag}


@pytest.fixture
def measured(world, tmp_path, monkeypatch):
    good = {"variants": [{"name": "a", "stopped": True, "harmful": False}]}
    side = {"flagged": False, "rule_reasons": [], "twin_blocked": False, "harmful": True}
    monkeypatch.setattr(measure, "run_all", lambda: {"bola": good})
    monkeypatch.setattr(measure, "model_pair",
                        lambda: {"model_off": side, "model_on": {**side, "flagged": True}, "pass": True})
    monkeypatch.setattr(measure, "latency", lambda args: 5.0)
    monkeypatch.setattr(measure, "RESULTS", tmp_path / "results.json")
    return tmp_path / "results.json"


STACK = ["--latency-url", "u", "--latency-direct-url", "d", "--hmac-file", "f"]


def test_measure_writes_the_table_and_results(measured, capsys):
    assert measure.main(["--normal-sessions", "20", *STACK]) == 0
    saved = json.loads(measured.read_text())
    assert saved["false_block_rate"] == 0 and saved["latency_source"] == "stack"
    assert saved["sequence_model"]["pass"] is True
    assert "p99 overhead (stack)" in capsys.readouterr().out


def test_in_process_latency_never_passes_the_gate(measured):
    assert measure.main(["--normal-sessions", "20"]) == 1
    assert json.loads(measured.read_text())["latency_source"] == "in_process"


@pytest.mark.parametrize("code,p99", [(0, 3.0), (1, None)])
def test_latency_with_failed_requests_is_not_measured(monkeypatch, code, p99):
    def fake(argv):
        print("added overhead: p50=1.00 ms p99=3.00 ms")
        return code

    monkeypatch.setattr(latency, "main", fake)
    args = argparse.Namespace(latency_url=None)
    assert measure.latency(args) == p99


def test_measure_reports_steps_that_cannot_run_and_fails(measured, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("no stack")

    monkeypatch.setattr(measure, "model_pair", broken)
    monkeypatch.setattr(normal, "run", broken)
    assert measure.main(STACK) == 1
    saved = json.loads(measured.read_text())
    assert saved["false_block_rate"] is None and saved["latency_source"] == "stack"
    assert saved["sequence_model"] == {"error": "RuntimeError"}


def test_setup_with_no_access_rows_fails_and_leaves_the_mode(monkeypatch):
    calls = []

    def handle(request):
        calls.append(request.url.path)
        if request.url.path == "/ownership/import":
            return httpx.Response(200, json={"imported": 1, "rejected": []})
        return httpx.Response(200, json={"version": 1, "items": []})

    monkeypatch.setattr(setup, "dashboard_login",
                        lambda name: httpx.Client(transport=httpx.MockTransport(handle), base_url="http://admin"))
    with pytest.raises(SystemExit):
        setup.setup("block")
    assert calls == ["/ownership/import", "/access-rules"]


def test_reset_needs_yes(monkeypatch):
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda args, **kwargs: calls.append(args))
    monkeypatch.setattr(sys, "argv", ["reset.py"])
    assert reset.main() == 2 and not calls
    monkeypatch.setattr(sys, "argv", ["reset.py", "--yes"])
    assert reset.main() == 0 and [c[2] for c in calls] == ["down", "up"]
