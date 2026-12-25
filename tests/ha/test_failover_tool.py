"""The live drill's verdict and target choice (tools/failover_test.py) without Docker: docker and probes are faked."""
import itertools
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import failover_test  # noqa: E402


def run_with(monkeypatch, answers, part="redis"):
    calls = []
    monkeypatch.setattr(failover_test, "target_id", lambda p: "cid-1")
    monkeypatch.setattr(failover_test, "docker", lambda *args: calls.append(args) or "")
    seq = itertools.chain(answers, itertools.repeat(answers[-1]))
    monkeypatch.setattr(failover_test, "probe", lambda client, base: next(seq))
    monkeypatch.setattr(failover_test.time, "sleep", lambda s: None)
    result = failover_test.drill(part, "https://127.0.0.1:8080", None, timeout_s=2)
    return result, calls


def test_passes_when_refused_then_checked_again_and_one_container_restarted(monkeypatch):
    # Proves: a drill passes only after protection answered as expected again; only the target container is stopped and restarted.
    result, calls = run_with(monkeypatch, [(None, None, None), (503, 503, 200), (401, 401, 200)])
    assert result["passed"] is True
    assert result["down_seen"] is True
    assert result["unchecked_forwards"] == 0
    assert result["recovery_s"] is not None
    assert calls == [("stop", "cid-1"), ("start", "cid-1")]


def test_unchecked_forward_while_down_fails_the_drill(monkeypatch):
    # Proves: a protected request answered 200 without a token during the outage fails the drill.
    result, _ = run_with(monkeypatch, [(200, 401, 200), (401, 401, 200)])
    assert result["unchecked_forwards"] == 1
    assert result["passed"] is False


@pytest.mark.parametrize("answer", [(401, 200, 200), (503, 200, 200)])
def test_forged_token_accepted_fails_the_drill(monkeypatch, answer):
    # Proves: a forged token answered 200 fails the drill, even when the no-token probe is refused.
    result, _ = run_with(monkeypatch, [answer, (401, 401, 200)])
    assert result["unchecked_forwards"] == 1
    assert result["passed"] is False


def test_recovery_needs_the_forged_token_refused_too(monkeypatch):
    # Proves: recovery is not recorded while the forged-token probe is still not refused (503 = still down).
    result, _ = run_with(monkeypatch, [(401, 503, 200), (401, 401, 200)])
    assert result["down_seen"] is True
    assert result["passed"] is True
    assert result["recovery_s"] is not None


def test_no_outage_seen_still_passes_when_protection_holds(monkeypatch):
    # Proves: a failover with no failed probe is a pass when protection held, not a failure.
    result, calls = run_with(monkeypatch, [(401, 401, 200)])
    assert result["down_seen"] is False
    assert result["passed"] is True
    assert calls == [("stop", "cid-1"), ("start", "cid-1")]


def test_gateway_target_is_one_of_two_copies(monkeypatch):
    # Proves: a replicated service yields one container id, so the other copy is left running to take over.
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ["gw-a", "gw-b"])
    assert failover_test.target_id("gateway") == "gw-a"


def test_gateway_with_one_copy_is_refused(monkeypatch):
    # Proves: with only one copy running the drill refuses to start, because it could not test takeover.
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ["gw-a"])
    with pytest.raises(RuntimeError):
        failover_test.target_id("gateway")


def test_postgres_target_is_the_primary(monkeypatch):
    # Proves: the stopped postgres container is the writable primary, not the standby, after an earlier failover.
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ["pg-1", "pg-2"])
    monkeypatch.setattr(failover_test, "is_primary", lambda service, cid: cid == "pg-2")
    assert failover_test.target_id("postgres") == "pg-2"


def test_no_primary_found_is_refused(monkeypatch):
    # Proves: when no container reports the primary role the drill refuses to start instead of stopping a guess.
    monkeypatch.setattr(failover_test, "running_ids", lambda service: ["r-1", "r-2"])
    monkeypatch.setattr(failover_test, "is_primary", lambda service, cid: False)
    with pytest.raises(RuntimeError):
        failover_test.target_id("redis")
