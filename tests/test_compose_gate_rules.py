"""#48 gate rules, checked in process with the real attack_rows, false_block, latency and log scan code.

Complements test_compose_acceptance_criteria.py: that file stubs the gate; this one runs the rules underneath it.
No Docker, no compose ports.
"""
import argparse
import subprocess

import pytest

from traffic import measure, normal
from traffic.attacks import NAMES

GOOD = {"variants": [{"name": "a", "stopped": True, "harmful": False}]}
HALF = {"variants": [{"name": "a", "stopped": True, "harmful": False},
                     {"name": "b", "stopped": False, "harmful": False}]}
HARMED = {"variants": [{"name": "a", "stopped": True, "harmful": True}]}
SIDE = {"flagged": False, "rule_reasons": [], "twin_blocked": False, "harmful": True}
NO_COMPOSE = []
COMPOSE = ["--compose-latency"]


@pytest.fixture
def stub_gate(tmp_path, monkeypatch):
    """Every measurement succeeds and is clean. Individual tests break one thing at a time."""
    monkeypatch.setattr(measure, "RESULTS", tmp_path / "results.json")
    monkeypatch.setattr(measure, "modes", lambda: {"acme": "block", "globex": "block"})
    monkeypatch.setattr(measure, "run_all", lambda: {name: GOOD for name in NAMES})
    monkeypatch.setattr(measure, "model_pair",
                        lambda: {"model_off": SIDE, "model_on": {**SIDE, "flagged": True}, "pass": True})
    monkeypatch.setattr(measure, "latency", lambda args: 5.0)
    monkeypatch.setattr(measure, "log_scan", lambda args: [])
    monkeypatch.setattr(measure, "raised_limits", lambda: {})
    monkeypatch.setattr(normal, "run", lambda sessions, seed: [False] * sessions)
    return tmp_path


# attack_rows: the per-attack pass rule that feeds the gate
def test_attack_rows_pass_only_with_full_recall_and_no_harm():
    rows = measure.attack_rows({name: GOOD for name in NAMES})
    assert len(rows) == len(NAMES) and all(r["pass"] for r in rows)
    assert all(r["recall"] == 1.0 and r["harmful"] == 0 for r in rows)


def test_half_recall_fails_the_attack_row():
    row = measure.attack_rows({"bola": HALF})[0]
    assert row["recall"] == 0.5 and row["pass"] is False


def test_backend_harm_fails_the_row_even_with_full_recall():
    row = measure.attack_rows({"otp": HARMED})[0]
    assert row["recall"] == 1.0 and row["harmful"] == 1 and row["pass"] is False


def test_zero_variants_is_not_a_pass():
    row = measure.attack_rows({"coupon": {"variants": []}})[0]
    assert row["recall"] is None and row["pass"] is False


def test_crashed_attack_is_a_failed_row_by_type_only():
    row = measure.attack_rows({"payment": {"error": "TimeoutError"}})[0]
    assert row == {"attack": "payment", "error": "TimeoutError", "pass": False}


def test_missing_attack_types_become_failed_rows():
    names = [r["attack"] for r in measure.attack_rows({}) if r["error"] == "not in the run"]
    assert sorted(names) == sorted(NAMES)


# false_block: share of judged normal sessions that were refused
def test_false_block_share_counts_only_judged_sessions(monkeypatch):
    monkeypatch.setattr(normal, "run", lambda sessions, seed: [True, False, None, None])
    assert measure.false_block(4, 1) == (0.5, 2, 2)


def test_false_block_with_nothing_judged_has_no_rate(monkeypatch):
    monkeypatch.setattr(normal, "run", lambda sessions, seed: [None] * 4)
    assert measure.false_block(4, 1) == (None, 4, 0)


def test_false_block_passes_sessions_and_seed_through(monkeypatch):
    seen = {}

    def run(sessions, seed):
        seen.update(sessions=sessions, seed=seed)
        return [False]

    monkeypatch.setattr(normal, "run", run)
    measure.false_block(2100, 7)
    assert seen == {"sessions": 2100, "seed": 7}


# gate: the rules around the attacks and the rate
def test_clean_full_run_passes_the_gate(stub_gate):
    assert measure.main(COMPOSE + ["--normal-sessions", "2000"]) == 0


def test_run_outside_compose_never_passes_the_gate(stub_gate):
    # latency and the log scan must come from the running stack
    assert measure.main(NO_COMPOSE + ["--normal-sessions", "2000"]) == 1


def test_gateway_not_in_block_mode_fails(stub_gate, monkeypatch):
    monkeypatch.setattr(measure, "modes", lambda: {"acme": "block", "globex": "monitor"})
    assert measure.main(COMPOSE) == 1


def test_unreadable_gateway_mode_fails(stub_gate, monkeypatch):
    def unreadable():
        raise RuntimeError("admin API down")

    monkeypatch.setattr(measure, "modes", unreadable)
    assert measure.main(COMPOSE) == 1


def test_too_few_judged_sessions_fails_even_at_zero_blocks(stub_gate, monkeypatch):
    monkeypatch.setattr(normal, "run", lambda sessions, seed: [False] * 1500 + [None] * 500)
    assert measure.main(COMPOSE + ["--normal-sessions", "2000"]) == 1


# latency: the p99 comes from the measured output and nothing else
def fake_latency_run(stdout, returncode):
    def run(command, **kwargs):
        return subprocess.CompletedProcess(command, returncode, stdout=stdout, stderr="")
    return run


def test_latency_reads_p99_from_the_output(monkeypatch, capsys):
    monkeypatch.setattr(measure.subprocess, "run",
                        fake_latency_run("added overhead: p50=1.00 ms p99=12.50 ms\n", 0))
    assert measure.latency(argparse.Namespace(compose_latency=True)) == 12.5


def test_latency_failed_run_is_not_a_measurement(monkeypatch, capsys):
    monkeypatch.setattr(measure.subprocess, "run",
                        fake_latency_run("added overhead: p50=1.00 ms p99=12.50 ms\n", 1))
    assert measure.latency(argparse.Namespace(compose_latency=True)) is None


def test_latency_without_a_p99_line_is_not_a_measurement(monkeypatch, capsys):
    monkeypatch.setattr(measure.subprocess, "run", fake_latency_run("no numbers here\n", 0))
    assert measure.latency(argparse.Namespace(compose_latency=True)) is None


def test_latency_takes_the_worst_route_not_the_first_line(monkeypatch, capsys):
    out = ("added overhead: p50=1.00 ms p99=5.00 ms (paired, n=2000)\n"
           "added overhead: p50=2.00 ms p99=25.00 ms (paired, n=2000)\n")
    monkeypatch.setattr(measure.subprocess, "run", fake_latency_run(out, 0))
    assert measure.latency(argparse.Namespace(compose_latency=True)) == 25.0


def test_latency_over_the_line_fails_the_gate(stub_gate, monkeypatch):
    monkeypatch.setattr(measure, "latency", lambda args: 20.5)
    assert measure.main(COMPOSE) == 1


# log scan: a clean compose log passes, a planted secret is caught
def test_clean_compose_log_has_no_hits(monkeypatch):
    monkeypatch.setattr(measure.secret_scan, "secret_values", lambda root: ["known-value-0123456789"])
    monkeypatch.setattr(measure.client, "_state", lambda: {})
    monkeypatch.setattr(measure.subprocess, "run", lambda command, **kw: subprocess.CompletedProcess(
        command, 0, stdout=b"GET /products 200 3ms\n", stderr=b"INFO gateway started\n"))
    assert measure.log_scan(argparse.Namespace()) == []


def test_failed_compose_logs_command_is_not_a_clean_result(monkeypatch):
    monkeypatch.setattr(measure.secret_scan, "secret_values", lambda root: ["known-value-0123456789"])
    monkeypatch.setattr(measure.client, "_state", lambda: {})
    monkeypatch.setattr(measure.subprocess, "run", lambda command, **kw: subprocess.CompletedProcess(
        command, 1, stdout=b"", stderr=b""))
    with pytest.raises(RuntimeError):
        measure.log_scan(argparse.Namespace())


@pytest.mark.parametrize("line", [
    "login ok bearer abcdefghijklmnopqrstuvwxyz0123",
    "set-cookie __Host-horkos_session=abcdefghijklmnop1234",
    "recovery_codes: 1a2b3-4c5d6",
    "password=Hunter2-long-value",
])
def test_log_rules_catch_planted_token_shapes(line):
    hits = measure.secret_scan.scan_text("stack-logs", line + "\n", [], logs=True)
    assert hits, line
