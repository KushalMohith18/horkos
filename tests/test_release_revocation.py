"""Release test must judge each probe by the rule under test, not by a revocation its own earlier probe caused (#130).

A cross-account probe can trigger a `revoke` decision; every later probe on that token then gets 401 SESSION_REVOKED.
The release test must recover (sign in again, or clear the probe user's revocation through the admin API) and repeat
the probe, so the 403 refusal is what gets judged. The gateway behaviour itself is not changed by these tests.
In process, fake gateway and fake admin, no Docker.
"""
import base64
import json
import sys

import httpx
import pytest

from common import seed
from common.events import session_ref

PROBE_USER = "u-acme-c1"
OTHER_USER = "u-acme-c2"


class _World:
    """Shared state of the fake stack: one revocation that either a fresh sign-in or an admin unblock clears."""

    def __init__(self, revoke_after=1, always_revoked=False):
        self.revoke_after = revoke_after
        self.always_revoked = always_revoked
        self.revoked = False
        self.signed_in_sends = 0
        self.logins = 0
        self.unblocks = []
        self.requests = []  # (token, method, path)
        self.session_ref = None  # the gateway reference of the probe session, set at sign-in


def _jwt(sid: str, n: int) -> str:
    """A JWT-shaped fake access token carrying a sid claim. The signature part is a marker, never a real secret."""
    payload = base64.urlsafe_b64encode(json.dumps({"sid": sid}).encode()).rstrip(b"=").decode()
    return f"eyJhbGciOiJIUzI1NiJ9.{payload}.tok-secret-{n}"


def _refusal(status, error):
    return httpx.Response(status, json={"error": error, "request_id": "r1"})


class _FakeGateway:
    world = None

    def __init__(self, token=None):
        self.token = token

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def request(self, method, path, json=None):
        world = _FakeGateway.world
        world.requests.append((self.token, method, path))
        if self.token is None:
            return _refusal(401, "TOKEN_MISSING")
        world.signed_in_sends += 1
        if world.revoked:
            return _refusal(401, "SESSION_REVOKED")
        if world.signed_in_sends == world.revoke_after:
            world.revoked = True  # the decision of this probe; the probe itself is still refused
        return _refusal(403, "ROLE_DENIED")


class _FakeDashboard:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, path):
        if path == "/settings":
            return httpx.Response(200, json={"mode": "block"})
        return httpx.Response(200, json={"items": [{
            "operation": "GET /orders/{order_id}/export", "method": "GET", "path": "/orders/{order_id}/export",
            "approved": True, "public": False, "roles": ["admin"],
            "object_refs": [{"location": "path", "type": "order"}]}]})

    def post(self, path, json=None):
        world = _FakeGateway.world
        allowed = {f"/users/{PROBE_USER}/unblock", f"/sessions/{world.session_ref}/unblock"}
        if path not in allowed:
            return httpx.Response(400, json={"error": "UNEXPECTED_UNBLOCK", "request_id": "r1"})
        if not (json or {}).get("reason"):
            return httpx.Response(422, json={"error": "REASON_REQUIRED", "request_id": "r1"})
        world.unblocks.append((path, json))
        if not world.always_revoked:
            world.revoked = False
        return httpx.Response(204)


def _patch(monkeypatch, world, relogin_clears=True):
    from tools import horkos_test
    _FakeGateway.world = world

    def login(email):
        world.logins += 1
        if relogin_clears and not world.always_revoked:
            world.revoked = False
        sid = f"sid-{world.logins}"
        world.session_ref = session_ref(sid)
        return _jwt(sid, world.logins)

    monkeypatch.setattr(horkos_test, "end_sessions_on_term", lambda: None)
    monkeypatch.setattr(horkos_test, "login", login)
    monkeypatch.setattr(horkos_test, "dashboard_login", lambda username: _FakeDashboard())
    monkeypatch.setattr(horkos_test, "gateway_client", lambda token=None: _FakeGateway(token))
    monkeypatch.setattr(sys, "argv", ["horkos_test"])
    return horkos_test


def test_cross_account_probe_after_revocation_is_judged_by_its_refusal(monkeypatch, capsys):
    world = _World(revoke_after=1)  # the admin-only customer probe revokes; the cross-account probe then sees SESSION_REVOKED
    horkos_test = _patch(monkeypatch, world)

    code = horkos_test.main()

    out = capsys.readouterr().out
    assert code == 0, out
    assert "FAIL" not in out
    assert "PASS GET /orders/{order_id}/export [cross-account object]" in out
    assert "SESSION_REVOKED" not in out  # no body or error text is printed


def test_cross_account_probe_is_sent_to_the_foreign_object(monkeypatch, capsys):
    world = _World(revoke_after=1)
    horkos_test = _patch(monkeypatch, world)

    assert horkos_test.main() == 0

    foreign_id = next(r["id"] for r in seed.ORDERS if r["company"] == "acme" and r["owner"] == OTHER_USER)
    assert any(path == f"/orders/{foreign_id}/export" for _, _, path in world.requests)


def test_recovery_is_audited_admin_api_or_fresh_sign_in_only(monkeypatch, capsys):
    world = _World(revoke_after=1)
    horkos_test = _patch(monkeypatch, world)

    assert horkos_test.main() == 0

    # Any unblock goes through the audited admin API with a reason, never a direct store write.
    assert world.unblocks
    for path, body in world.unblocks:
        assert path in {f"/users/{PROBE_USER}/unblock", f"/sessions/{world.session_ref}/unblock"}
        assert body and body.get("reason")


def test_still_revoked_after_recovery_stays_a_fail(monkeypatch, capsys):
    world = _World(revoke_after=1, always_revoked=True)
    horkos_test = _patch(monkeypatch, world)

    code = horkos_test.main()

    out = capsys.readouterr().out
    assert code == 1
    assert "PASS GET /orders/{order_id}/export [cross-account object]" not in out
    assert "FAIL GET /orders/{order_id}/export [cross-account object] (status 401" in out


def test_recovery_is_bounded_to_one_retry_per_probe(monkeypatch, capsys):
    # Lock after 2 revocations and 5 sign-in codes per 10 minutes: a loop here would lock the probe user.
    world = _World(revoke_after=1, always_revoked=True)
    horkos_test = _patch(monkeypatch, world)

    horkos_test.main()

    assert world.logins <= 3  # initial sign-in plus at most one re-sign-in per signed-in probe
    # One rule: two signed-in probes (admin-only and cross-account), two unblocks each (user and session).
    assert len(world.unblocks) <= 4


def test_token_value_never_printed(monkeypatch, capsys):
    world = _World(revoke_after=1)
    horkos_test = _patch(monkeypatch, world)

    horkos_test.main()

    out = capsys.readouterr()
    assert "tok-secret" not in out.out + out.err


@pytest.mark.parametrize("relogin_clears", [True, False])
def test_either_recovery_path_is_accepted(monkeypatch, capsys, relogin_clears):
    # Re-sign-in or admin unblock: the test must pick one. Either way the probe is judged by its refusal.
    world = _World(revoke_after=1)
    horkos_test = _patch(monkeypatch, world, relogin_clears=relogin_clears)

    code = horkos_test.main()

    out = capsys.readouterr().out
    assert code == 0, out
    assert "FAIL" not in out
