"""QA for #130: the release test must reach its own 403 refusals on a healthy stack.

Model from the QA correction on #130: the gateway revokes the probe session on the third ownership refusal
(403, 403, 403, then 401 SESSION_REVOKED). A revocation clears on an audited unblock or a fresh sign-in.
In process, fake gateway and fake admin, no Docker.
"""
import base64
import json
import sys

import httpx

from common.events import session_ref

PROBE_USER = "u-acme-c1"
OTHER_USER = "u-acme-c2"
RULE_COUNT = 4  # four signed-in probes per admin-only rule run would reach the third refusal without recovery


def _jwt(sid: str) -> str:
    payload = base64.urlsafe_b64encode(json.dumps({"sid": sid}).encode()).rstrip(b"=").decode()
    return f"eyJhbGciOiJIUzI1NiJ9.{payload}.tok-secret-qa"


def _refusal(status, error):
    return httpx.Response(status, json={"error": error, "request_id": "r1"})


class _Stack:
    def __init__(self, revoke_at=3, honour_unblock=True):
        self.revoke_at = revoke_at
        self.honour_unblock = honour_unblock
        self.refusals = 0  # refusals of the current session since its last clear
        self.revoked = False
        self.ever_revoked = False
        self.session_ref = None
        self.logins = 0
        self.unblocks = []

    def clear(self):
        self.refusals = 0
        self.revoked = False


class _Gateway:
    stack = None

    def __init__(self, token=None):
        self.token = token

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def request(self, method, path, json=None):
        stack = _Gateway.stack
        if self.token is None:
            return _refusal(401, "TOKEN_MISSING")
        if stack.revoked:
            return _refusal(401, "SESSION_REVOKED")
        stack.refusals += 1
        if stack.refusals == stack.revoke_at:
            stack.revoked = stack.ever_revoked = True  # the third refusal is still a 403; the next probe is a 401
        return _refusal(403, "ROLE_DENIED")


class _Dashboard:
    def __init__(self, rules):
        self.rules = rules

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, path):
        if path == "/settings":
            return httpx.Response(200, json={"mode": "block"})
        return httpx.Response(200, json={"items": self.rules})

    def post(self, path, json=None):
        stack = _Gateway.stack
        allowed = {f"/users/{PROBE_USER}/unblock", f"/sessions/{stack.session_ref}/unblock"}
        if path not in allowed or not (json or {}).get("reason"):
            return httpx.Response(400, json={"error": "UNEXPECTED_UNBLOCK", "request_id": "r1"})
        stack.unblocks.append(path)
        if stack.honour_unblock:
            stack.clear()
        return httpx.Response(204)


def _rules(count):
    return [{"operation": f"GET /orders/{{order_id}}/view{i}", "method": "GET", "path": f"/orders/{{order_id}}/view{i}",
             "approved": True, "public": False, "roles": ["admin"],
             "object_refs": [{"location": "path", "type": "order"}]} for i in range(count)]


def _patch(monkeypatch, stack, rules):
    from tools import horkos_test
    _Gateway.stack = stack

    def login(email):
        stack.logins += 1
        stack.clear()
        stack.session_ref = session_ref(f"sid-{stack.logins}")
        return _jwt(f"sid-{stack.logins}")

    monkeypatch.setattr(horkos_test, "end_sessions_on_term", lambda: None)
    monkeypatch.setattr(horkos_test, "login", login)
    monkeypatch.setattr(horkos_test, "dashboard_login", lambda username: _Dashboard(rules))
    monkeypatch.setattr(horkos_test, "gateway_client", lambda token=None: _Gateway(token))
    monkeypatch.setattr(sys, "argv", ["horkos_test"])
    return horkos_test


def test_third_refusal_revocation_is_cleared_before_each_probe(monkeypatch, capsys):
    stack = _Stack(revoke_at=3)
    horkos_test = _patch(monkeypatch, stack, _rules(RULE_COUNT))

    code = horkos_test.main()

    out = capsys.readouterr().out
    assert len(stack.unblocks) >= RULE_COUNT * 2  # release runs before every signed-in probe
    assert not stack.ever_revoked  # cleared before the third refusal accumulates
    assert code == 0, out
    assert "FAIL" not in out
    assert out.count("PASS") == RULE_COUNT * 3  # no token, customer on admin-only, cross-account per rule
    assert "SESSION_REVOKED" not in out
    assert out.count("(status 403)") == RULE_COUNT * 2  # the two signed-in probes per rule are judged by their 403


def test_negative_control_without_release_fails_on_third_refusal(monkeypatch, capsys):
    # The test must be able to fail: if the release does not clear, the third refusal revokes and a probe gets 401.
    stack = _Stack(revoke_at=3, honour_unblock=False)
    horkos_test = _patch(monkeypatch, stack, _rules(RULE_COUNT))

    code = horkos_test.main()

    out = capsys.readouterr().out
    assert code == 1
    assert "FAIL" in out
    assert "status 401, expected 403 refusal" in out


def test_two_consecutive_runs_both_exit_zero(monkeypatch, capsys):
    stack = _Stack(revoke_at=3)
    horkos_test = _patch(monkeypatch, stack, _rules(RULE_COUNT))

    first = horkos_test.main()
    second = horkos_test.main()

    assert first == 0 and second == 0
    assert capsys.readouterr().out.count("FAIL") == 0


def test_recovery_uses_only_audited_unblock_paths(monkeypatch, capsys):
    stack = _Stack(revoke_at=3)
    horkos_test = _patch(monkeypatch, stack, _rules(RULE_COUNT))

    horkos_test.main()

    assert stack.unblocks
    assert all(p in {f"/users/{PROBE_USER}/unblock", f"/sessions/{stack.session_ref}/unblock"} for p in stack.unblocks)


def test_token_value_never_printed(monkeypatch, capsys):
    stack = _Stack(revoke_at=3)
    horkos_test = _patch(monkeypatch, stack, _rules(RULE_COUNT))

    horkos_test.main()

    captured = capsys.readouterr()
    assert "tok-secret" not in captured.out + captured.err
