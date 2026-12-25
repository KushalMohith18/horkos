"""Normal journeys, measure, setup and reset, in process."""
import argparse
import asyncio
import base64
import contextlib
import json
import subprocess
import sys

import httpx
import pytest
import yaml

from common import init_secrets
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


def test_first_coupon_logs_the_admin_in_on_a_freshly_booted_host(world, monkeypatch):
    monkeypatch.setattr(normal, "time", argparse.Namespace(monotonic=lambda: 5.0))
    st = normal.Stats()
    normal.new_coupon(st, "acme")
    assert st.admins["acme"][1] and not st.unexpected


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
    monkeypatch.setattr(measure, "run_all", lambda: {name: good for name in measure.NAMES})
    monkeypatch.setattr(measure, "model_pair",
                        lambda: {"model_off": side, "model_on": {**side, "flagged": True}, "pass": True})
    monkeypatch.setattr(measure, "latency", lambda args: 5.0)
    monkeypatch.setattr(measure, "log_scan", lambda args: [])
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
    assert "p99 overhead (stack, GET /products and GET /me)" in capsys.readouterr().out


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


def test_added_overhead_is_the_p99_of_paired_differences(capsys):
    import asyncio
    import httpx
    fast = httpx.MockTransport(lambda request: httpx.Response(200, json=[]))
    slow = httpx.MockTransport(lambda request: httpx.Response(200, json=[]))
    direct = httpx.AsyncClient(transport=fast, base_url="http://d")
    gw = httpx.AsyncClient(transport=slow, base_url="http://g")
    d, g = asyncio.run(latency.run_paired(direct, gw, 20, 1000.0, lambda: {}, lambda: {}))
    assert len(d) == 20 and all(x is not None for x in d) and all(x is not None for x in g)
    assert latency.summarise("d", d, "g", g, 1000.0, 20) == 0
    assert "(paired, n=20)" in capsys.readouterr().out


def test_a_failed_gateway_request_is_an_error_and_drops_only_its_pair(capsys):
    d = [10.0, 11.0, 12.0]
    g = [15.0, None, 14.0]
    assert latency.summarise("d", d, "g", g, 1.0, 3) == 1
    assert "(paired, n=2)" in capsys.readouterr().out


def test_latency_container_stays_internal_and_gets_only_the_signing_key():
    service = yaml.safe_load((measure.ROOT / "docker-compose.measure.yml").read_text())["services"]["latency"]
    assert service["networks"] == ["internal"] and "ports" not in service and service["profiles"] == ["latency"]
    assert sorted(v for v in service["volumes"] if "secrets" in v) == sorted([
        "./secrets/gateway/gateway_hmac:/run/horkos/gateway_hmac:ro",
        "./secrets/client/demo_users.json:/run/horkos/demo_users.json:ro",
        "./secrets/client/test_key:/run/horkos/test_key:ro",
        "./secrets/ca/ca_cert.pem:/run/horkos/ca_cert.pem:ro",
        "./secrets/gateway/client_cert.pem:/run/horkos/client_cert.pem:ro",
        "./secrets/gateway/client_key.pem:/run/horkos/client_key.pem:ro"])
    assert not any("jwt" in v.lower() or "private" in v.lower() for v in service["volumes"])


def test_latency_script_loads_without_test_only_packages():
    code = "import sys; sys.modules['fakeredis'] = sys.modules['demo_api'] = None; import traffic.latency"
    subprocess.run([sys.executable, "-c", code], cwd=measure.ROOT, check=True)


FAST_ME = ("--me-n", "3", "--me-rate", "2")


def _tls_args(tmp_path):
    """Real stack-layout PEM files: the CA certificate and the gateway client certificate and key (never a CA key)."""
    init_secrets.main(tmp_path / "secrets")
    s = tmp_path / "secrets"
    return ["--ca-file", str(s / "ca" / "ca_cert.pem"), "--client-cert", str(s / "gateway" / "client_cert.pem"),
            "--client-key", str(s / "gateway" / "client_key.pem")]


def _stack_latency_run(tmp_path, monkeypatch, *, fail_me: bool = False, me: tuple = FAST_ME):
    """Runs latency.main through the stack path with a fake gateway (sign-in, /products, /me) and a fake demo API
    that verifies the gateway signature, the way the real one does. The gateway limits GET /me like the real stack:
    120 per rolling minute per user and operation, answering 429 past that. Time is a fake clock, so pacing is instant.
    Returns (exit code, demo API verdicts, GET /me statuses through the gateway)."""
    import types
    import time
    from common import signing
    secret = b"gateway-test-secret"
    hmac_file = tmp_path / "gateway_hmac"
    hmac_file.write_bytes(secret + b"\n")
    users = tmp_path / "demo_users.json"
    users.write_text(json.dumps({"c1@acme.test": "seeded-password"}))
    test_key = tmp_path / "test_key"
    test_key.write_text("test-key\n")
    tls = _tls_args(tmp_path)
    real = httpx.AsyncClient
    verified = []
    me_statuses = []
    clock = [0.0]
    hits = []

    async def fake_sleep(seconds):
        clock[0] += seconds
        await asyncio.sleep(0)

    monkeypatch.setattr(latency, "asyncio", types.SimpleNamespace(
        run=asyncio.run, gather=asyncio.gather, create_task=asyncio.create_task, sleep=fake_sleep))
    monkeypatch.setattr(latency, "time", types.SimpleNamespace(perf_counter=lambda: clock[0], time=time.time))

    def limited() -> bool:
        hits[:] = [t for t in hits if clock[0] - t < 60]
        if len(hits) >= 120:
            return False
        hits.append(clock[0])
        return True

    def gateway(request):
        path = request.url.path
        if path == "/auth/login":
            ok = json.loads(request.content)["password"] == "seeded-password"
            return httpx.Response(200 if ok else 401, json={"challenge_id": "ch-1"})
        if path == "/test/otp/ch-1":
            return httpx.Response(200 if request.headers.get("X-Test-Key") == "test-key" else 403, json={"code": "1"})
        if path == "/auth/otp":
            return httpx.Response(200, json={"access_token": "tok-abc"})
        if path == "/me":
            if not limited():
                me_statuses.append(429)
                return httpx.Response(429, json={"error": "RATE_LIMITED"})
            me_statuses.append(200)
            if fail_me or request.headers.get("Authorization") != "Bearer tok-abc":
                return httpx.Response(500)
        return httpx.Response(200)

    def demo_api(request):           # only the demo API checks the HMAC, the bearer token included in the signature
        ok = signing.verify_gateway(secret, request.headers.get(signing.SIG_HEADER, ""),
                                    request.headers.get(signing.TS_HEADER, ""), request.method,
                                    request.url.path, request.url.query.decode(),
                                    request.headers.get("Authorization", ""), b"")
        verified.append(ok)
        return httpx.Response(200 if ok else 401)

    def client(*args, base_url, **kwargs):
        handler = gateway if base_url == "https://gateway" else demo_api
        return real(transport=httpx.MockTransport(handler), base_url=base_url, **kwargs)

    monkeypatch.setattr(latency.httpx, "AsyncClient", client)
    code = latency.main(["--url", "https://gateway", "--direct-url", "https://direct", "--hmac-file", str(hmac_file),
                         "--demo-users-file", str(users), "--test-key-file", str(test_key), *tls,
                         "--n", "3", "--rate", "1000", *me])
    return code, verified, me_statuses


def test_stack_latency_signs_the_direct_baseline_the_demo_api_verifies(tmp_path, monkeypatch, capsys):
    code, verified, _ = _stack_latency_run(tmp_path, monkeypatch)
    out = capsys.readouterr().out
    assert code == 0 and verified == [True] * 6          # GET /products and GET /me, all signed
    assert "direct to demo API: sent=3 ok=3" in out and "protected GET /me direct to demo API: sent=3 ok=3" in out
    assert out.count("added overhead:") == 2             # one line per route
    assert "tok-abc" not in out and "seeded-password" not in out


def test_stack_latency_fails_when_the_protected_route_errors(tmp_path, monkeypatch, capsys):
    code, _, _ = _stack_latency_run(tmp_path, monkeypatch, fail_me=True)
    out = capsys.readouterr().out
    assert code == 1
    assert "protected GET /me through gateway: sent=3 ok=0 errors=3" in out
    assert out.count("added overhead:") == 1             # the public route still reports its own line


def test_protected_run_at_default_settings_stays_under_the_gateway_limit(tmp_path, monkeypatch, capsys):
    # The gateway's default per-user limit is 120 per minute. The default protected run must never reach it.
    assert latency.ME.rate_limit_per_min == 120           # no raised limit on the probe's route
    code, _, statuses = _stack_latency_run(tmp_path, monkeypatch, me=())
    out = capsys.readouterr().out
    assert code == 0 and statuses == [200] * latency.ME_N and 429 not in statuses
    assert f"protected GET /me through gateway: sent={latency.ME_N} ok={latency.ME_N} errors=0" in out


def test_a_protected_run_above_the_gateway_limit_is_refused_by_the_gateway(tmp_path, monkeypatch, capsys):
    # The 50 rps run the gate used before. The CLI cap is lifted here only, so the limiter itself is what refuses:
    # 429 after 120, the run fails as it did on the stack.
    monkeypatch.setattr(latency, "ME_RATE_MAX", 50.0)
    code, _, statuses = _stack_latency_run(tmp_path, monkeypatch, me=("--me-n", "300", "--me-rate", "50"))
    out = capsys.readouterr().out
    assert code == 1 and statuses.count(429) > 0
    assert "protected GET /me through gateway: sent=300 ok=120 errors=180" in out


def test_protected_rate_cannot_be_set_above_the_default_limit(tmp_path, monkeypatch):
    with pytest.raises(SystemExit):
        latency.main(["--url", "http://gateway", "--direct-url", "http://direct", "--hmac-file", str(tmp_path / "h"),
                      "--demo-users-file", str(tmp_path / "u"), "--test-key-file", str(tmp_path / "k"),
                      "--me-rate", "50"])


def test_dashboard_sessions_do_not_count_toward_the_normal_set(measured, monkeypatch, capsys):
    flags = [None] * 60 + [False] * 1940                        # 2000 sessions, 60 with no gateway flag
    monkeypatch.setattr(normal, "run", lambda sessions, seed: flags)
    assert measure.main(STACK) == 1                             # 1940 judged is below the 2000 minimum
    assert "gateway sessions judged: 1940" in capsys.readouterr().out
    assert json.loads(measured.read_text())["gateway_sessions_judged"] == 1940


def test_a_secret_in_the_stack_logs_fails_the_run(measured, monkeypatch):
    monkeypatch.setattr(measure, "log_scan", lambda args: ["stack-logs:3: labelled-otp"])
    assert measure.main(STACK) == 1
    assert json.loads(measured.read_text())["log_scan_hits"] == ["stack-logs:3: labelled-otp"]


def test_log_scan_reads_both_streams_for_known_values_and_labels(monkeypatch):
    seen = {}

    def fake_run(command, **kwargs):
        seen["command"] = command
        return subprocess.CompletedProcess(command, 0, stdout=b"ok\notp=493817\n", stderr=b"x known-value-0123456789\n")

    monkeypatch.setattr(measure.secret_scan, "secret_values", lambda root: ["known-value-0123456789"])

    monkeypatch.setattr(measure.subprocess, "run", fake_run)
    hits = measure.log_scan(argparse.Namespace())
    assert seen["command"] == measure.COMPOSE_LOGS
    assert hits == ["stack-logs:2: labelled-otp", "stack-logs:3: known-secret-value"]


def test_log_scan_catches_script_chosen_passwords_and_totp_secrets(monkeypatch):
    # Only in the encrypted state file, so the plain secrets/ scan cannot see them: they must still be checked.
    chosen = {"a1@acme.test": {"password": "Chosen-Pass-2026-x", "secret": "JBSWY3DPEHPK3PXP", "last_step": 5}}
    monkeypatch.setattr(measure.client, "_state", lambda: chosen)
    monkeypatch.delenv(measure.client.RESET_PASSWORD_ENV, raising=False)
    monkeypatch.delenv(measure.client.RESET_SETUP_ENV, raising=False)
    monkeypatch.setattr(measure.secret_scan, "secret_values", lambda root: ["known-value-0123456789"])
    monkeypatch.setattr(measure.subprocess, "run", lambda command, **kw: subprocess.CompletedProcess(
        command, 0, stdout=b"pw Chosen-Pass-2026-x\n", stderr=b"totp JBSWY3DPEHPK3PXP\nok\n"))
    assert measure.log_scan(argparse.Namespace()) == ["stack-logs:1: known-secret-value",
                                                      "stack-logs:2: known-secret-value"]


def test_log_scan_fails_when_the_state_cannot_be_read(monkeypatch):
    def unreadable():
        raise RuntimeError("cannot be read")
    monkeypatch.setattr(measure.client, "_state", unreadable)
    monkeypatch.setattr(measure.secret_scan, "secret_values", lambda root: ["known-value-0123456789"])
    with pytest.raises(RuntimeError):
        measure.log_scan(argparse.Namespace())


def test_log_scan_without_secret_values_is_not_a_clean_result(monkeypatch):
    monkeypatch.setattr(measure.secret_scan, "secret_values", lambda root: [])
    monkeypatch.setattr(measure, "chosen_values", lambda: ["Chosen-Pass-2026-x"])   # does not replace secrets/
    with pytest.raises(RuntimeError):
        measure.log_scan(argparse.Namespace())


def test_the_log_scan_runs_after_the_attacks_and_latency(measured, monkeypatch):
    order = []
    monkeypatch.setattr(measure, "run_all", lambda: order.append("attacks") or {})
    monkeypatch.setattr(measure, "latency", lambda args: order.append("latency") or 5.0)
    monkeypatch.setattr(measure, "log_scan", lambda args: order.append("logs") or [])
    measure.main(STACK)
    assert order == ["attacks", "latency", "logs"]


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
        return httpx.Response(200, json={"version": 1, "items": []})

    monkeypatch.setattr(setup, "dashboard_login",
                        lambda name: httpx.Client(transport=httpx.MockTransport(handle), base_url="http://admin"))
    with pytest.raises(SystemExit):
        setup.setup("block")
    assert calls == ["/access-rules"]


def test_reset_needs_yes(monkeypatch):
    calls = []
    monkeypatch.setattr(subprocess, "run", lambda args, **kwargs: calls.append(args))
    monkeypatch.setattr(sys, "argv", ["reset.py"])
    assert reset.main() == 2 and not calls
    monkeypatch.setattr(sys, "argv", ["reset.py", "--yes"])
    assert reset.main() == 0 and [c[2] for c in calls] == ["down", "up"]


def _setup_api(monkeypatch, approve_applied=True):
    calls = []

    def handle(request):
        calls.append((request.method, request.url.path))
        if request.url.path == "/access-rules":
            return httpx.Response(200, json={"version": 7, "items": [{"id": "r1"}, {"id": "r2"}]})
        if request.url.path == "/access-rules/approve":
            assert json.loads(request.content) == {"version": 7, "ids": ["r1", "r2"]}
            return httpx.Response(200, json={"applied": approve_applied})
        assert request.url.path == "/settings/mode" and json.loads(request.content) == {"mode": "block"}
        return httpx.Response(204)

    monkeypatch.setattr(setup, "dashboard_login",
                        lambda name: httpx.Client(transport=httpx.MockTransport(handle), base_url="http://admin"))
    return calls


def test_setup_approves_every_row_then_sets_the_mode_for_each_company(monkeypatch):
    calls = _setup_api(monkeypatch)
    setup.setup("block")
    companies = len(setup.COMPANIES)
    assert calls == [("GET", "/access-rules"), ("POST", "/access-rules/approve"), ("PUT", "/settings/mode")] * companies


def test_setup_stops_when_the_approve_is_not_applied(monkeypatch):
    _setup_api(monkeypatch, approve_applied=False)
    with pytest.raises(SystemExit, match="approve not applied"):
        setup.setup("block")


def test_totp_matches_the_rfc_6238_sha1_vector():
    from traffic.client import totp
    # RFC 6238 Appendix B: T = 59 s is step 1; the 8-digit value 94287082 truncates to 6 digits as 287082.
    assert totp(base64.b32encode(b"12345678901234567890").decode(), 1) == "287082"


def test_login_with_resend_uses_the_second_challenge(monkeypatch):
    from traffic import client

    seen = []

    def handle(request):
        seen.append((request.method, request.url.path))
        if request.url.path == "/auth/login":
            return httpx.Response(200, json={"challenge_id": "c1"})
        if request.url.path == "/auth/otp/resend":
            assert json.loads(request.content) == {"challenge_id": "c1"}
            return httpx.Response(200, json={"challenge_id": "c2"})
        if request.url.path == "/test/otp/c2":
            return httpx.Response(200, json={"code": "123456"})
        assert json.loads(request.content) == {"challenge_id": "c2", "code": "123456"}
        return httpx.Response(200, json={"access_token": "tok"})

    real = httpx.Client
    secrets = {"demo_users.json": json.dumps({"c1@acme.test": "pw"}), "test_key": "k"}
    monkeypatch.setattr(client, "_secret", secrets.__getitem__)
    monkeypatch.setattr(client.httpx, "Client", lambda **kw: real(transport=httpx.MockTransport(handle), **kw))
    assert client.login("c1@acme.test", resend=True) == "tok"
    assert seen[-1] == ("POST", "/auth/otp") and ("POST", "/auth/otp/resend") in seen


REAL_NORMAL_RUN = normal.run
REAL_PACER = normal.Pacer


def test_the_default_normal_set_is_large_enough_for_the_false_block_line(measured, monkeypatch):
    monkeypatch.setattr(normal, "run", REAL_NORMAL_RUN)   # dashboard sessions carry no flag
    monkeypatch.setattr(normal, "dashboard_login", lambda name: contextlib.nullcontext())
    for name in ("customer_session", "admin_session", "dashboard_session"):
        monkeypatch.setattr(normal, name, lambda *args: None)
    clock = [0.0]   # the pacer sleeps 60 s per window: run it on a fake clock, not wall time
    monkeypatch.setattr(normal, "Pacer", lambda: REAL_PACER(clock=lambda: clock[0],
                                                            sleep=lambda s: clock.__setitem__(0, clock[0] + s)))
    assert measure.main(STACK) == 0
    assert json.loads(measured.read_text())["gateway_sessions_judged"] >= measure.MIN_NORMAL_SESSIONS


def test_normal_pacer_keeps_each_account_under_the_per_minute_limit():
    now, starts = [0.0], []

    def sleep(seconds):
        now[0] += seconds

    pacer = normal.Pacer(clock=lambda: now[0], sleep=sleep)
    for _ in range(normal.SESSIONS_PER_MINUTE):
        pacer.wait("c1@acme.test")
        starts.append(now[0])
    assert now[0] == 0.0                         # the first window is free
    for _ in range(200):
        pacer.wait("c1@acme.test")
        starts.append(now[0])
    assert all(sum(1 for s in starts if t - 60 < s <= t) <= normal.SESSIONS_PER_MINUTE for t in starts)
    pacer.wait("c2@acme.test")                   # another account has its own window
    assert now[0] == starts[-1]


def test_measure_records_the_limits_the_override_raises():
    limits = measure.raised_limits()
    assert limits["gateway"]["HORKOS_OTP_IP_REQUESTS"] == "100000"
    assert "HORKOS_RATE_SCALE" not in limits["gateway"]     # measurement never raises the per-user rate limits
