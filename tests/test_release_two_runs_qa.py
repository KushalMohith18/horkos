"""QA for #130, success criteria: two consecutive release runs in block mode both exit 0 with no SESSION_REVOKED failure.

Gap check: test_release_revocation_qa.py covers two runs only by exit code and FAIL count. This file also checks
each run's own output for SESSION_REVOKED and that no revocation is left standing after either run.
Reuses the in-process fakes from test_release_revocation_qa.py. No Docker, no live stack.
"""
from tests.test_release_revocation_qa import RULE_COUNT, _patch, _rules, _Stack


def test_two_consecutive_runs_exit_zero_with_no_session_revoked(monkeypatch, capsys):
    stack = _Stack(revoke_at=3)  # the same stack object carries state from run one into run two
    horkos_test = _patch(monkeypatch, stack, _rules(RULE_COUNT))

    first = horkos_test.main()
    first_out = capsys.readouterr().out
    second = horkos_test.main()
    second_out = capsys.readouterr().out

    assert first == 0, first_out
    assert second == 0, second_out
    for out in (first_out, second_out):
        assert "FAIL" not in out
        assert "SESSION_REVOKED" not in out
    assert not stack.ever_revoked
