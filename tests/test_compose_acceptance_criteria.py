"""#48 success criteria, checked on the measure gate in process (no Docker, no compose ports)."""
import pytest

from traffic import measure, normal
from traffic.attacks import NAMES

GOOD = {"variants": [{"name": "a", "stopped": True, "harmful": False}]}
MISSED = {"variants": [{"name": "a", "stopped": True, "harmful": False},
                       {"name": "b", "stopped": False, "harmful": False}]}
HARMED = {"variants": [{"name": "a", "stopped": True, "harmful": True}]}
SIDE = {"flagged": False, "rule_reasons": [], "twin_blocked": False, "harmful": True}
STACK = ["--compose-latency"]


@pytest.fixture
def gate(tmp_path, monkeypatch):
    monkeypatch.setattr(measure, "RESULTS", tmp_path / "results.json")
    monkeypatch.setattr(measure, "modes", lambda: {"acme": "block", "globex": "block"})
    monkeypatch.setattr(measure, "run_all", lambda: {name: GOOD for name in NAMES})
    monkeypatch.setattr(measure, "model_pair",
                        lambda: {"model_off": SIDE, "model_on": {**SIDE, "flagged": True}, "pass": True})
    monkeypatch.setattr(measure, "latency", lambda args: 5.0)
    monkeypatch.setattr(measure, "log_scan", lambda args: [])
    monkeypatch.setattr(normal, "run", lambda sessions, seed: [False] * sessions)
    return tmp_path


def with_result(monkeypatch, name, result):
    results = {n: GOOD for n in NAMES}
    results[name] = result
    monkeypatch.setattr(measure, "run_all", lambda: results)


def test_gate_passes_when_every_criterion_is_met(gate):
    assert measure.main(STACK) == 0


# Criterion 1: every attack type blocked, no backend effect, a missed target fails the gate
@pytest.mark.parametrize("name", sorted(NAMES))
def test_every_attack_type_needs_full_recall(gate, monkeypatch, name):
    with_result(monkeypatch, name, MISSED)
    assert measure.main(STACK) == 1


# abuse_sequence is FLAG_ONLY (#29, D18): its harm is reported, not judged; see test_traffic_measure_fixes.py
@pytest.mark.parametrize("name", sorted(set(NAMES) - measure.FLAG_ONLY))
def test_every_attack_type_with_backend_harm_fails_the_gate(gate, monkeypatch, name):
    with_result(monkeypatch, name, HARMED)
    assert measure.main(STACK) == 1


def test_an_attack_type_missing_from_the_run_fails_the_gate(gate, monkeypatch):
    results = {n: GOOD for n in NAMES if n != sorted(NAMES)[0]}
    monkeypatch.setattr(measure, "run_all", lambda: results)
    assert measure.main(STACK) == 1


def test_no_attack_type_has_a_lower_recall_target():
    assert measure.RECALL_TARGET == {} and measure.DEFAULT_RECALL == 1.0


# Criterion 2: normal sessions with at least one block under 2 percent, on a full set
@pytest.mark.parametrize("blocked,sessions,expect", [(39, 2000, 0), (40, 2000, 1), (1, 1999, 1)])
def test_false_block_must_stay_under_two_percent_on_a_full_set(gate, monkeypatch, blocked, sessions, expect):
    flags = [True] * blocked + [False] * (sessions - blocked)
    monkeypatch.setattr(normal, "run", lambda sessions, seed: list(flags))
    assert measure.main(STACK + ["--normal-sessions", str(sessions)]) == expect


def test_sessions_failed_for_another_reason_fail_the_false_block_line(gate, monkeypatch):
    flags = [True] * 39 + [False] * 1961 + [None] * 5
    monkeypatch.setattr(normal, "run", lambda sessions, seed: list(flags))
    assert measure.main(STACK + ["--normal-sessions", "2005"]) == 1


# Criterion 3: gateway p99 overhead at most 20 ms at 50 rps, measured through compose
@pytest.mark.parametrize("p99,expect", [(20.0, 0), (20.01, 1)])
def test_p99_overhead_must_be_at_most_20_ms_through_compose(gate, monkeypatch, p99, expect):
    monkeypatch.setattr(measure, "latency", lambda args: p99)
    assert measure.main(STACK) == expect


# Finding 3: the 20 ms line must say it covers both the public route and the protected GET /me route
def test_p99_line_names_both_routes_it_covers(gate, monkeypatch, capsys):
    monkeypatch.setattr(measure, "latency", lambda args: 5.0)
    measure.main(STACK)
    assert "GET /products and GET /me" in capsys.readouterr().out


# Criterion 4: secret scan over container logs is clean
def test_a_secret_hit_in_the_stack_logs_fails_the_gate(gate, monkeypatch):
    monkeypatch.setattr(measure, "log_scan", lambda args: ["stack-logs: one hit"])
    assert measure.main(STACK) == 1


def test_a_log_scan_that_cannot_run_fails_the_gate(gate, monkeypatch):
    def cannot_scan(args):
        raise RuntimeError("docker compose logs failed")

    monkeypatch.setattr(measure, "log_scan", cannot_scan)
    assert measure.main(STACK) == 1


# Guard against tuning the targets to pass (a miss is filed as a bug)
def test_gate_thresholds_match_the_ticket():
    assert measure.FALSE_BLOCK_MAX == 0.02
    assert measure.P99_OVERHEAD_MAX_MS == 20.0
    assert measure.MIN_NORMAL_SESSIONS >= 2000
