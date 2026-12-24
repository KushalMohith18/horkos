"""QA for #130, negative control: the release must not mask a real gateway failure.

If the gateway lets a customer through an admin-only operation (200), the release run must still FAIL.
Reuses the in-process fakes from test_release_revocation_qa.py. No Docker.
"""
import httpx

from tests.test_release_revocation_qa import RULE_COUNT, _Gateway, _patch, _rules, _Stack


class _AllowingGateway(_Gateway):
    def request(self, method, path, json=None):
        if self.token is None:
            return httpx.Response(401, json={"error": "TOKEN_MISSING", "request_id": "r1"})
        return httpx.Response(200, json={"items": []})


def test_gateway_allowing_admin_only_operation_fails_the_run(monkeypatch, capsys):
    stack = _Stack(revoke_at=3)
    horkos_test = _patch(monkeypatch, stack, _rules(RULE_COUNT))
    monkeypatch.setattr(horkos_test, "gateway_client", lambda token=None: _AllowingGateway(token))

    code = horkos_test.main()

    out = capsys.readouterr().out
    assert code == 1
    assert "FAIL" in out
    assert "status 200, expected 403 refusal" in out
    assert "(status 403)" not in out  # no signed-in probe is counted as a refusal
    assert stack.unblocks  # the release still ran: the failure is the gateway's, not the release's
