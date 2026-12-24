"""#48 acceptance gates: the numbers in traffic/measure.py must match the ticket's success criteria exactly.

Boundaries are tested on purpose: 2 percent false-block and 20 ms p99 are the limits, not the rounded values.
Each test runs the real measure.main gate with the other steps stubbed to pass (see the `measured` fixture).
"""
import pytest

from tests.test_traffic_scripts import measured, world  # noqa: F401  (fixtures)
from traffic import measure, normal
from traffic.attacks import NAMES

STACK = ["--compose-latency"]
NORMAL_SESSIONS = 2100                    # the default set measure.main runs


def _flags(blocked: int) -> list:
    """A normal set of NORMAL_SESSIONS judged sessions, `blocked` of them refused by the gateway."""
    return [True] * blocked + [False] * (NORMAL_SESSIONS - blocked)


@pytest.mark.parametrize("blocked,expected_rc", [(41, 0), (42, 1)])  # 1.95 percent passes, exactly 2.00 fails
def test_false_block_must_be_under_two_percent(measured, monkeypatch, blocked, expected_rc):
    monkeypatch.setattr(normal, "run", lambda sessions, seed: _flags(blocked))
    assert measure.main(STACK) == expected_rc


@pytest.mark.parametrize("p99,expected_rc", [(20.0, 0), (20.01, 1)])  # at most 20 ms passes, just above fails
def test_gateway_p99_overhead_must_be_at_most_twenty_ms(measured, monkeypatch, p99, expected_rc):
    monkeypatch.setattr(measure, "latency", lambda args: p99)
    assert measure.main(STACK) == expected_rc


def test_every_attack_must_be_fully_blocked():
    # Success criterion: "Every attack type blocked". A recall target below 100 percent is a loosened gate,
    # so it fails here until the owner decides otherwise.
    loosened = {name: measure.RECALL_TARGET.get(name, measure.DEFAULT_RECALL) for name in NAMES}
    loosened = {name: t for name, t in loosened.items() if t < 1.0}
    assert not loosened, f"recall target below 100 percent: {loosened}"


def test_one_missed_variant_fails_the_gate_and_is_not_tuned_away(monkeypatch):
    missed = {"variants": [{"name": "a", "stopped": True, "harmful": False},
                           {"name": "b", "stopped": False, "harmful": False}]}
    rows = measure.attack_rows({"bola": missed})
    assert rows[0]["target"] == 1.0 and rows[0]["pass"] is False
    assert measure.RECALL_TARGET.get("bola", measure.DEFAULT_RECALL) == 1.0
