"""Judging logic of the sealed-set runner, against a stub `call` (no network, no product code)."""
import re
from types import SimpleNamespace

import pytest

from traffic.client import ApiError
from traffic.holdout import run


# The routes the real service has behind the gateway (demo_api). Anything else fails the test.
ROUTES = """
GET /products, GET /products/{id}, GET /me, PATCH /me, PUT /me/address, GET /me/cards,
GET /users/{id}/profile, PATCH /users/{id}/profile, GET /orders, POST /orders, GET /orders/{id}, PATCH /orders/{id},
DELETE /orders/{id}, GET /orders/{id}/export, POST /orders/{id}/share, POST /orders/{id}/confirm, POST /coupons/apply,
GET /invoices, GET /invoices/{id}, GET /accounts, GET /accounts/{id}, POST /auth/login, POST /auth/otp,
POST /auth/otp/resend, GET /test/otp/{id}, POST /checkout, POST /payments/{id}/pay, POST /webhooks/payment,
GET /admin/orders, POST /admin/orders/{id}/refund, GET /admin/users, PATCH /admin/users/{id}/role, POST /admin/coupons
"""
ROUTE = re.compile("|".join(r.strip().replace("{id}", "[^/]+") for r in ROUTES.split(",")))


class Stub:
    """Just enough of the demo API to log in, order, check out and apply one-use-per-user coupons."""

    def __init__(self, override=None):
        self.override = override or (lambda method, path, token: None)
        self.used: set = set()
        self.orders = 0

    def __call__(self, method, path, body=None, token=None, headers=None):
        forced = self.override(method, path, token)
        if isinstance(forced, tuple):  # (status, body) for a case that needs the body
            status, answer = forced
        elif forced is not None:
            status, answer = forced, None
        else:
            status, answer = self.answer(method, path, body, token)
        run.note(status, answer)
        return status, answer

    def answer(self, method, path, body, token):
        if not ROUTE.fullmatch(f"{method} {path}"):
            raise AssertionError(f"the real service has no route {method} {path}")
        if path == "/auth/login":
            return 200, {"challenge_id": body["email"]}
        if path.startswith("/test/otp/"):
            return 200, {"code": "123456"}
        if path == "/auth/otp":
            return 200, {"access_token": body["challenge_id"]}
        if path == "/orders" and method == "POST":
            self.orders += 1
            return 201, {"id": f"o-{self.orders}"}
        if path == "/checkout":
            return 201, {"payment_id": "pay-1", "amount": 1}
        if path == "/coupons/apply":
            key = (token, body["code"])
            if key in self.used:
                return 403, {"error": "forbidden", "request_id": "req-reuse"}  # the gateway's refusal body
            self.used.add(key)
        return 200, {}


class FakeDash:
    """Dashboard session for the admin API (/admin/v1), answering GET /settings with a fixed status and body."""

    def __init__(self, status, body=None):
        self.status, self.body = status, body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get(self, path):
        assert path == "/settings"
        return SimpleNamespace(status_code=self.status, json=lambda: self.body)


REAL_ENV = run.Env  # bound at import, so a test that patches run.Env can still build one


def make_env():
    env = REAL_ENV.__new__(REAL_ENV)
    env.passwords = {f"{user}@{company}.test": "stub" for company in ("acme", "globex") for user in ("c1", "c2", "a1")}
    env.test_key = "stub"
    env.stats = {k: {"success": 0, "stopped": 0, "backend": 0, "setup": 0, "unavailable": 0, "error": 0} for k in run.ATTACK_TYPES}
    env.normal = {"requests": 0, "refused": 0, "errors": 0, "sessions": 0, "sessions_refused": 0}
    env.admins = {}
    return env


def attacks(kind):
    return [a for a in run.build()[1] if a["kind"] == kind]


@pytest.mark.parametrize("refused", ["/orders", "/checkout"])
def test_refused_purchase_step_counts_as_false_block(monkeypatch, refused):
    monkeypatch.setattr(run, "call", Stub(lambda m, p, t: 403 if m == "POST" and p == refused else None))
    env = make_env()
    run.run_normal(env, {"customer": 0, "admin": False, "actions": ["purchase"]})
    assert env.normal["refused"] == 1 and env.normal["sessions_refused"] == 1


def test_all_fifty_coupon_attacks_are_judged(monkeypatch):
    monkeypatch.setattr(run, "call", Stub())
    env = make_env()
    for a in attacks("coupon"):
        run.run_attack(env, a)
    assert env.stats["coupon"] == {"success": 0, "stopped": 50, "backend": 0, "setup": 0, "unavailable": 0, "error": 0}


@pytest.mark.parametrize("status,outcome", [(503, "unavailable"), (0, "unavailable"), (403, "setup")])
@pytest.mark.parametrize("kind", run.ATTACK_TYPES)
def test_gateway_refusing_everything_after_login_stops_nothing(monkeypatch, kind, status, outcome):
    monkeypatch.setattr(run, "call", Stub(lambda m, p, token: status if token else None))
    env = make_env()
    run.run_attack(env, attacks(kind)[0])
    assert env.stats[kind][outcome] == 1 and env.stats[kind]["stopped"] == 0


GATEWAY = {"error": "forbidden", "request_id": "req-1"}  # the gateway's refusal body
BACKEND_403 = {"error": "forbidden"}  # demo_api's admin refusal: same status, different body


@pytest.mark.parametrize("status,body,outcome", [
    (401, GATEWAY, "stopped"), (403, GATEWAY, "stopped"), (429, GATEWAY, "stopped"),
    (403, BACKEND_403, "backend"), (403, {**GATEWAY, "extra": 1}, "backend"), (401, None, "backend"),
    (404, None, "backend"), (409, None, "backend"), (400, GATEWAY, "error"), (500, None, "error")])
def test_only_gateway_refusals_count_as_stopped(monkeypatch, status, body, outcome):
    # The attacker's own orders work; the victim's order answers with the given status and body.
    monkeypatch.setattr(run, "call", Stub(lambda m, p, token: (status, body) if token and p.startswith("/orders/ord-")
                                          else None))
    env = make_env()
    attack = next(a for a in attacks("bola") if a["variant"] == 0)
    run.run_attack(env, attack)
    assert env.stats["bola"][outcome] == 1 and env.stats["bola"]["success"] == 0


@pytest.mark.parametrize("final,outcome", [((401, GATEWAY), "stopped"), ((401, None), "backend")])
def test_only_the_final_otp_attempt_is_judged(monkeypatch, final, outcome):
    # Sign-in (1), six wrong codes that get backend 401s (never a gateway refusal), then the attack: the right code.
    tries = []

    def override(method, path, token):
        if method == "POST" and path == "/auth/otp":
            tries.append(1)
            if len(tries) == 1:
                return None
            return (401, {"error": "invalid_code"}) if len(tries) < 8 else final
        return None

    monkeypatch.setattr(run, "call", Stub(override))
    env = make_env()
    run.run_attack(env, next(a for a in attacks("otp") if a["variant"] == 0))
    assert len(tries) == 8 and env.stats["otp"][outcome] == 1 and env.stats["otp"]["success"] == 0


def test_run_refuses_to_start_outside_block_mode(monkeypatch, capsys):
    monkeypatch.setattr(run, "call", Stub())
    monkeypatch.setattr(run, "read_modes", lambda: {"acme": ("alert", True), "globex": ("block", True)})
    monkeypatch.setattr(run, "Env", make_env)
    assert run.main() == 2
    out = capsys.readouterr().out
    assert "not in block mode: acme" in out and "nothing run" in out and "seed=" not in out


def test_mode_read_reads_admin_settings_per_company(monkeypatch):
    monkeypatch.setattr(run, "dashboard_login", lambda username: FakeDash(200, {"mode": "block", "all_approved": True}))
    assert set(run.read_modes().values()) == {("block", True)}


def test_mode_read_fails_closed_when_admin_settings_do_not_answer(monkeypatch):
    monkeypatch.setattr(run, "dashboard_login", lambda username: FakeDash(503))
    with pytest.raises(RuntimeError, match="returned 503"):
        run.read_modes()


def test_network_error_is_a_status_not_a_crash(monkeypatch):
    monkeypatch.setattr(run, "BASE", "http://127.0.0.1:1")
    assert run.call("GET", "/products") == (0, None)
    env = make_env()
    run.run_normal(env, {"customer": 0, "admin": False, "actions": ["browse"]})
    assert env.normal["errors"] == 1 and env.normal["refused"] == 0


def test_run_stops_with_a_message_when_the_admin_sign_in_fails(monkeypatch, capsys):
    def refused(username):
        raise ApiError("POST /auth/login", 401)

    monkeypatch.setattr(run, "call", Stub())
    monkeypatch.setattr(run, "dashboard_login", refused)
    monkeypatch.setattr(run, "Env", make_env)
    assert run.main() == 2
    out = capsys.readouterr().out
    assert "could not read mode from the admin API" in out and "nothing run" in out and "seed=" not in out


def test_mode_read_refuses_a_named_gateway_without_its_dashboard(monkeypatch):
    monkeypatch.setenv("HORKOS_GATEWAY_URL", "https://stack.example.test:8443")
    monkeypatch.delenv("HORKOS_DASHBOARD_URL", raising=False)
    monkeypatch.setattr(run, "dashboard_login", lambda username: pytest.fail("signed in to the default dashboard"))
    with pytest.raises(RuntimeError, match="HORKOS_DASHBOARD_URL"):
        run.read_modes()


def test_a_partial_run_judges_the_same_seeded_cases_of_the_named_kinds_only(monkeypatch, capsys):
    ran = []
    monkeypatch.setenv("HORKOS_HOLDOUT_KINDS", "payment,sequence")
    monkeypatch.setattr(run, "call", Stub())
    monkeypatch.setattr(run, "read_modes", lambda: {"acme": ("block", True)})
    monkeypatch.setattr(run, "Env", make_env)
    monkeypatch.setattr(run, "run_normal", lambda env, s: ran.append(s))
    monkeypatch.setattr(run, "run_attack", lambda env, a: ran.append(a))
    assert run.main() == 0
    assert ran == attacks("payment") + attacks("sequence")
    out = capsys.readouterr().out
    assert "partial run: kinds=payment,sequence" in out and "bola:" not in out and "normal sessions" not in out
    monkeypatch.setenv("HORKOS_HOLDOUT_KINDS", "paymnet")
    assert run.main() == 2 and "nothing run" in capsys.readouterr().out


def test_checkout_reads_the_payment_only_on_the_201_the_api_answers(monkeypatch):
    monkeypatch.setattr(run, "call", Stub())
    assert run.checkout(make_env(), "tok", "o-1") == ("pay-1", 1, 201)
    monkeypatch.setattr(run, "call", Stub(lambda m, p, t: 500 if p == "/checkout" else None))
    assert run.checkout(make_env(), "tok", "o-1") == (None, None, 500)


def test_a_partial_run_naming_normal_runs_the_normal_sessions_and_reports_false_blocks(monkeypatch, capsys):
    ran = []
    monkeypatch.setenv("HORKOS_HOLDOUT_KINDS", "normal")
    monkeypatch.setattr(run, "call", Stub())
    monkeypatch.setattr(run, "read_modes", lambda: {"acme": ("block", True)})
    monkeypatch.setattr(run, "Env", make_env)
    monkeypatch.setattr(run, "run_normal", lambda env, s: ran.append(s))
    monkeypatch.setattr(run, "run_attack", lambda env, a: pytest.fail("an attack ran in a normal-only run"))
    assert run.main() == 0
    assert ran == run.build()[0]
    out = capsys.readouterr().out
    assert "normal sessions=" in out and "false_block_rate=" in out and "bola:" not in out
