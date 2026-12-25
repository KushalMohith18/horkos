"""The live drill's verdict (tools/failover_test.py) without Docker: the stop and start calls and the probes are faked."""
import itertools
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import failover_test  # noqa: E402


def run_with(monkeypatch, answers):
    calls = []
    monkeypatch.setattr(failover_test, "compose", lambda action, service: calls.append((action, service)))
    seq = itertools.chain(answers, itertools.repeat(answers[-1]))
    monkeypatch.setattr(failover_test, "probe", lambda client, base: next(seq))
    monkeypatch.setattr(failover_test.time, "sleep", lambda s: None)
    result = failover_test.drill("redis", "https://127.0.0.1:8080", None, timeout_s=2)
    return result, calls


def test_passes_when_refused_then_checked_again_and_part_restarted(monkeypatch):
    # Proves: a drill passes only after a real outage was seen and protection answered again; the part is restarted.
    result, calls = run_with(monkeypatch, [(None, None), (503, 200), (401, 200)])
    assert result["passed"] is True
    assert result["down_seen"] is True
    assert result["unchecked_forwards"] == 0
    assert result["recovery_s"] is not None
    assert calls == [("stop", "redis"), ("start", "redis")]


def test_unchecked_forward_while_down_fails_the_drill(monkeypatch):
    # Proves: a protected request answered 200 without a token during the outage fails the drill.
    result, _ = run_with(monkeypatch, [(200, 200), (401, 200)])
    assert result["unchecked_forwards"] == 1
    assert result["passed"] is False


def test_no_outage_seen_does_not_pass(monkeypatch):
    # Proves: a drill where the part never went down is not a pass.
    result, _ = run_with(monkeypatch, [(401, 200)])
    assert result["down_seen"] is False
    assert result["passed"] is False
