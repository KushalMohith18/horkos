"""Normal journeys, measure, setup and reset, in process."""
import argparse
import json
import subprocess
import sys

import httpx
import pytest
import yaml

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
    monkeypatch.setattr(measure, "modes", lambda: {"acme": "block", "globex": "block"})
    monkeypatch.setattr(normal, "run", lambda sessions, seed: [False] * sessions)
    monkeypatch.setattr(measure, "RESULTS", tmp_path / "results.json")
    return tmp_path / "results.json"


STACK = ["--compose-latency"]


def test_measure_writes_the_table_and_results(measured, capsys):
    assert measure.main(STACK) == 0
    saved = json.loads(measured.read_text())
    assert saved["false_block_rate"] == 0 and saved["latency_source"] == "stack"
    assert saved["sequence_model"]["pass"] is True
    assert "p99 overhead (stack)" in capsys.readouterr().out


def test_in_process_latency_never_passes_the_gate(measured):
    assert measure.main([]) == 1
    assert json.loads(measured.read_text())["latency_source"] == "in_process"


@pytest.mark.parametrize("code,p99", [(0, 3.0), (1, None)])
def test_latency_with_failed_requests_is_not_measured(monkeypatch, code, p99):
    def fake(argv):
        print("added overhead: p50=1.00 ms p99=3.00 ms")
        return code

    monkeypatch.setattr(latency, "main", fake)
    args = argparse.Namespace(compose_latency=False)
    assert measure.latency(args) == p99


@pytest.mark.parametrize("found", [{"acme": "block", "globex": "alert"}, None])
def test_nothing_passes_unless_block_mode_is_verified(measured, monkeypatch, capsys, found):
    def modes():
        if found is None:
            raise RuntimeError("no settings endpoint")
        return found

    monkeypatch.setattr(measure, "modes", modes)
    assert measure.main(STACK) == 1
    line = next(x for x in capsys.readouterr().out.splitlines() if x.startswith("false-block"))
    assert line.endswith("FAIL")


def test_modes_reads_each_company_from_the_admin_api():
    class Api:
        def dashboard(self, username):
            def handle(request):
                assert request.url.path == "/settings"
                return httpx.Response(200, json={"mode": username.split("-")[0], "all_approved": True})

            return httpx.Client(transport=httpx.MockTransport(handle), base_url="http://admin")

    assert measure.modes(Api()) == {"acme": "acme", "globex": "globex"}


def test_a_small_normal_set_cannot_pass(measured):
    assert measure.main(["--normal-sessions", "1999", *STACK]) == 1


@pytest.mark.parametrize("code,p99", [(0, 3.0), (1, None)])
def test_compose_latency_runs_inside_the_stack(monkeypatch, code, p99):
    def fake(command, **kwargs):
        assert command == measure.COMPOSE_LATENCY
        return subprocess.CompletedProcess(command, code, stdout="added overhead: p50=1.00 ms p99=3.00 ms\n")

    monkeypatch.setattr(subprocess, "run", fake)
    assert measure.latency(argparse.Namespace(compose_latency=True)) == p99


def test_latency_container_stays_internal_and_gets_only_the_signing_key():
    service = yaml.safe_load((measure.ROOT / "docker-compose.measure.yml").read_text())["services"]["latency"]
    assert service["networks"] == ["internal"] and "ports" not in service and service["profiles"] == ["latency"]
    assert [v for v in service["volumes"] if "secrets" in v] == [
        "./secrets/gateway/gateway_hmac:/run/horkos/gateway_hmac:ro"]


def test_latency_script_loads_without_test_only_packages():
    code = "import sys; sys.modules['fakeredis'] = sys.modules['demo_api'] = None; import traffic.latency"
    subprocess.run([sys.executable, "-c", code], cwd=measure.ROOT, check=True)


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
