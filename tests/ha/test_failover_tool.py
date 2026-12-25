"""The live drill's verdict and target choice (tools/failover_test.py) without Docker: docker and probes are faked."""
import itertools
import sys
from pathlib import Path

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import failover_test  # noqa: E402

OK = (401, 401, 200, 401, 200)
DOWN = (503, 503, 503, 503, 503)


def run_with(monkeypatch, answers, part="redis", takeover=None):
    calls = []
    monkeypatch.setattr(failover_test, "target_id", lambda p: "cid-1")
    monkeypatch.setattr(failover_test, "docker", lambda *args: calls.append(args) or "")
    seq = itertools.chain(answers, itertools.repeat(answers[-1]))
    monkeypatch.setattr(failover_test, "probe", lambda client, base, token: next(seq))
    monkeypatch.setattr(failover_test, "takeover_done", lambda part, stopped: takeover is None or takeover())
    monkeypatch.setattr(failover_test.time, "sleep", lambda s: None)
    result = failover_test.drill(part, "https://127.0.0.1:8080", None, timeout_s=2, token="t")
    return result, calls


def test_passes_when_refused_then_checked_again_and_one_container_restarted(monkeypatch):
    # Proves: a drill passes only after all five probes answered as expected again; only the target is stopped and started.
    result, calls = run_with(monkeypatch, [OK, DOWN, OK])
    assert result["passed"] is True
    assert result["down_seen"] is True
    assert result["unchecked_forwards"] == 0
    assert result["recovery_s"] is not None
    assert calls == [("stop", "cid-1"), ("start", "cid-1")]


def test_unchecked_forward_while_down_fails_the_drill(monkeypatch):
    # Proves: a protected request answered 200 without a token during the outage fails the drill.
    result, _ = run_with(monkeypatch, [OK, (200, 401, 503, 401, 503), OK])
    assert result["unchecked_forwards"] == 1
    assert result["passed"] is False


@pytest.mark.parametrize("answer", [(401, 200, 503, 401, 503), (503, 200, 503, 401, 503)])
def test_forged_token_accepted_fails_the_drill(monkeypatch, answer):
    # Proves: a forged token answered 200 fails the drill, even when the no-token probe is refused.
    result, _ = run_with(monkeypatch, [OK, answer, OK])
    assert result["unchecked_forwards"] == 1
    assert result["passed"] is False


def test_altered_signature_accepted_fails_the_drill(monkeypatch):
    # Proves: a real token with an altered signature answered 200 is an unchecked forward.
    result, _ = run_with(monkeypatch, [OK, (401, 401, 503, 200, 503), OK])
    assert result["unchecked_forwards"] == 1
    assert result["passed"] is False


def test_recovery_needs_the_signed_in_probe_served_again(monkeypatch):
    # Proves: recovery is not recorded while the signed-in request is still refused (503), so a drill cannot pass
    # on refused signed-in traffic.
    result, _ = run_with(monkeypatch, [OK, (401, 401, 503, 401, 200), OK])
    assert result["down_seen"] is True
    assert result["passed"] is True
    assert result["recovery_s"] is not None


def test_never_recovered_fails_the_drill(monkeypatch):
    # Proves: a drill where the signed-in probe is never served again fails.
    result, _ = run_with(monkeypatch, [OK, (401, 401, 503, 401, 200)])
    assert result["recovery_s"] is None
    assert result["passed"] is False


def test_unhealthy_baseline_stops_nothing(monkeypatch):
    # Proves: a drill does not run (and records no pass) when protection already fails before the stop.
    calls = []
    monkeypatch.setattr(failover_test, "target_id", lambda p: "cid-1")
    monkeypatch.setattr(failover_test, "docker", lambda *args: calls.append(args) or "")
    monkeypatch.setattr(failover_test, "probe", lambda client, base, token: DOWN)
    with pytest.raises(RuntimeError):
        failover_test.drill("redis", "https://127.0.0.1:8080", None, timeout_s=2, token="t")
    assert calls == []


def test_no_outage_seen_still_passes_when_protection_holds(monkeypatch):
    # Proves: a failover with no failed probe is a pass when protection held, not a failure.
    result, calls = run_with(monkeypatch, [OK])
    assert result["down_seen"] is False
    assert result["passed"] is True
    assert calls == [("stop", "cid-1"), ("start", "cid-1")]


def test_record_writer_needs_the_lock_taken_by_another_copy(monkeypatch):
    # Proves: a record_writer drill with healthy probes but no lock takeover is not a pass.
    result, _ = run_with(monkeypatch, [OK, DOWN, OK], part="record_writer", takeover=lambda: False)
    assert result["passed"] is False


def test_record_writer_takeover_observed_passes(monkeypatch):
    # Proves: the record_writer drill passes once the lock moved to the other copy and protection answers again.
    takeovers = iter([False, True])
    result, _ = run_with(monkeypatch, [OK, DOWN, OK], part="record_writer", takeover=lambda: next(takeovers))
    assert result["passed"] is True


def test_postgres_drill_without_promotion_is_not_a_pass(monkeypatch):
    # Proves: probes answering again do not record recovery while no other postgres node reports primary.
    ids = {"postgres": ["pg-1"], "postgres_standby": ["pg-2"]}
    monkeypatch.setattr(failover_test, "target_id", lambda p: "pg-1")
    monkeypatch.setattr(failover_test, "docker", lambda *args: "")
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ids[service])
    monkeypatch.setattr(failover_test, "is_primary", lambda service, cid: False)
    seq = itertools.chain([OK, DOWN], itertools.repeat(OK))
    monkeypatch.setattr(failover_test, "probe", lambda client, base, token: next(seq))
    monkeypatch.setattr(failover_test.time, "sleep", lambda s: None)
    result = failover_test.drill("postgres", "https://127.0.0.1:8080", None, timeout_s=2, token="t")
    assert result["recovery_s"] is None
    assert result["passed"] is False


def test_postgres_recovery_needs_another_node_as_primary(monkeypatch):
    # Proves: the stopped node does not count as the takeover; the standby reporting primary does.
    ids = {"postgres": ["pg-1"], "postgres_standby": ["pg-2"]}
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ids[service])
    monkeypatch.setattr(failover_test, "is_primary", lambda service, cid: False)
    assert failover_test.takeover_done("postgres", "pg-1") is False
    monkeypatch.setattr(failover_test, "is_primary", lambda service, cid: cid == "pg-2")
    assert failover_test.takeover_done("postgres", "pg-1") is True


def test_postgres_queries_run_as_the_postgres_os_user(monkeypatch):
    # Proves: psql runs as the postgres OS user (peer auth), so both the primary check and the lock query pass -u postgres.
    calls = []
    monkeypatch.setattr(failover_test, "docker", lambda *args: calls.append(args) or "t")
    failover_test.is_primary("postgres", "pg-1")
    assert calls[-1][:4] == ("exec", "-u", "postgres", "pg-1")
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ["pg-1"] if service == "postgres" else [])
    monkeypatch.setattr(failover_test, "is_primary", lambda service, cid: True)
    monkeypatch.setattr(failover_test, "docker", lambda *args: calls.append(args) or "198.18.250.141\n")
    assert failover_test.lock_holder_ip() == "198.18.250.141"
    assert calls[-1][:4] == ("exec", "-u", "postgres", "pg-1")


def test_altered_signature_changes_the_first_signature_character():
    # Proves: the tampered token differs in its first signature character, so a token whose signature ends in "A"
    # cannot still verify after the alteration.
    seen = []

    def handler(request):
        seen.append(request.headers.get("Authorization"))
        return httpx.Response(401)

    token = "aaa.bbb." + "C" * 42 + "A"
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        failover_test.probe(client, "https://127.0.0.1:8080", token)
    assert seen[2] == f"Bearer {token}"
    tampered_sig = seen[3].removeprefix("Bearer ").rpartition(".")[2]
    assert tampered_sig[0] != "C"
    assert tampered_sig[1:] == "C" * 41 + "A"


def test_lb_a_target_needs_lb_b_to_serve(monkeypatch):
    # Proves: lb_a is stopped only while a separate lb_b copy is running for the edge to fail over to.
    ids = {"lb_a": ["lb-a"], "lb_b": []}
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ids[service])
    with pytest.raises(RuntimeError):
        failover_test.target_id("lb_a")
    ids["lb_b"] = ["lb-b"]
    assert failover_test.target_id("lb_a") == "lb-a"


def test_gateway_target_is_one_of_two_copies(monkeypatch):
    # Proves: a replicated service yields one container id, so the other copy is left running to take over.
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ["gw-a", "gw-b"])
    assert failover_test.target_id("gateway") == "gw-a"


def test_gateway_with_one_copy_is_refused(monkeypatch):
    # Proves: with only one copy running the drill refuses to start, because it could not test takeover.
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ["gw-a"])
    with pytest.raises(RuntimeError):
        failover_test.target_id("gateway")


def test_redis_target_is_the_master_even_on_the_replica(monkeypatch):
    # Proves: after a failover the master can be redis_replica; the drill finds it instead of the stopped original.
    ids = {"redis": ["r-1"], "redis_replica": ["r-2"]}
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ids[service])
    monkeypatch.setattr(failover_test, "is_primary", lambda service, cid: cid == "r-2")
    assert failover_test.target_id("redis") == "r-2"


def test_postgres_target_is_the_standby_once_promoted(monkeypatch):
    # Proves: postgres_standby is found when it is the writable primary.
    ids = {"postgres": ["pg-1"], "postgres_standby": ["pg-2"]}
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ids[service])
    monkeypatch.setattr(failover_test, "is_primary", lambda service, cid: cid == "pg-2")
    assert failover_test.target_id("postgres") == "pg-2"


def test_no_primary_found_is_refused(monkeypatch):
    # Proves: when no container reports the primary role the drill refuses to start instead of stopping a guess.
    ids = {"redis": ["r-1"], "redis_replica": ["r-2"]}
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ids[service])
    monkeypatch.setattr(failover_test, "is_primary", lambda service, cid: False)
    with pytest.raises(RuntimeError):
        failover_test.target_id("redis")


def test_record_writer_target_is_the_lock_holder(monkeypatch):
    # Proves: the stopped record_writer copy is the one holding the writer lock, not an idle first copy.
    ids = {"record_writer": ["w-1", "w-2"]}
    ips = {"w-1": {"198.18.250.140"}, "w-2": {"198.18.250.141"}}
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ids[service])
    monkeypatch.setattr(failover_test, "lock_holder_ip", lambda: "198.18.250.141")
    monkeypatch.setattr(failover_test, "container_ips", lambda cid: ips[cid])
    assert failover_test.target_id("record_writer") == "w-2"


def test_no_lock_holder_is_refused(monkeypatch):
    # Proves: with no visible lock holder the record_writer drill refuses to start.
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ["w-1", "w-2"])
    monkeypatch.setattr(failover_test, "lock_holder_ip", lambda: None)
    monkeypatch.setattr(failover_test, "container_ips", lambda cid: {"198.18.250.140"})
    with pytest.raises(RuntimeError):
        failover_test.target_id("record_writer")


def test_empty_token_file_refuses_to_run(tmp_path, monkeypatch):
    # Proves: without a signed-in token the drill refuses to run, so a pass cannot skip the signed-in probes.
    token_file = tmp_path / "token"
    token_file.write_text("  \n")
    monkeypatch.setattr(failover_test, "docker", lambda *args: pytest.fail("docker must not run"))
    assert failover_test.main(["--part", "redis", "--token-file", str(token_file)]) == 2
