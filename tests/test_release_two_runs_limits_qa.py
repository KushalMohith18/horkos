"""QA for #130, success criteria: two consecutive release runs in block mode both exit 0 with default limits.

The live check also depends on two limits the in-process fakes in test_release_revocation_qa.py do not model:
the sign-in code rate limit (5 per 10 minutes) and the account lock after 2 revocations. This file adds both to the
fakes: a login refused with 429 past 5 sign-ins in a 10 minute window, and a login refused with 423 while the probe
user has 2 revocations since its last audited unblock. In process, no Docker.
"""
from tests.test_release_revocation_qa import PROBE_USER, RULE_COUNT, _patch, _rules, _Stack, _Dashboard

from traffic.client import ApiError

LOGIN_WINDOW_SECONDS = 600
LOGIN_LIMIT = 5
LOCK_AFTER = 2


class _LimitedStack(_Stack):
    """Counts each session revocation, and the revocations since the probe user's last audited unblock."""

    def __init__(self, revoke_at=3, honour_unblock=True):
        super().__init__(revoke_at, honour_unblock)
        self.revocations = 0
        self.lock_base = 0
        self.now = 0
        self.login_times = []

    @property
    def revoked(self):
        return self._revoked

    @revoked.setter
    def revoked(self, value):
        if value and not getattr(self, "_revoked", False):
            self.revocations += 1
        self._revoked = value


def _limited_dashboard(stack, rules):
    class _Dash(_Dashboard):
        def post(self, path, json=None):
            response = super().post(path, json)
            if response.status_code == 204 and path == f"/users/{PROBE_USER}/unblock":
                stack.lock_base = stack.revocations
            return response

    return _Dash(rules)


def _limited(monkeypatch, stack, rules):
    horkos_test = _patch(monkeypatch, stack, rules)
    fake_login = horkos_test.login

    def login(email):
        recent = [t for t in stack.login_times if stack.now - t < LOGIN_WINDOW_SECONDS]
        if len(recent) >= LOGIN_LIMIT:
            raise ApiError("POST /auth/login", 429, refused=True)
        if stack.revocations - stack.lock_base >= LOCK_AFTER:
            raise ApiError("POST /auth/login", 423, refused=True)
        stack.login_times.append(stack.now)
        return fake_login(email)

    monkeypatch.setattr(horkos_test, "login", login)
    monkeypatch.setattr(horkos_test, "dashboard_login", lambda username: _limited_dashboard(stack, rules))
    return horkos_test


def test_two_runs_stay_inside_sign_in_limit_and_lock_with_no_refusal(monkeypatch, capsys):
    stack = _LimitedStack(revoke_at=3)
    horkos_test = _limited(monkeypatch, stack, _rules(RULE_COUNT))

    first = horkos_test.main()
    first_out = capsys.readouterr().out
    second = horkos_test.main()
    second_out = capsys.readouterr().out

    assert first == 0, first_out
    assert second == 0, second_out
    assert "login" not in first_out + second_out  # no 429 or 423 on sign-in
    assert len(stack.login_times) == 2 <= LOGIN_LIMIT
    assert stack.revocations == 0
    assert stack.revocations - stack.lock_base < LOCK_AFTER


def test_sign_in_limit_is_modelled_and_fails_the_run(monkeypatch, capsys):
    # The limit must bite, or the test above proves nothing: sixth sign-in in the window is refused.
    stack = _LimitedStack(revoke_at=3)
    stack.login_times = [0] * LOGIN_LIMIT
    horkos_test = _limited(monkeypatch, stack, _rules(RULE_COUNT))

    code = horkos_test.main()

    out = capsys.readouterr().out
    assert code == 1
    assert "FAIL" in out
    assert "status 429" in out
