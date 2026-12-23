"""Judging logic of the sealed-set runner, against a stub `call` (no network, no product code)."""
import pytest

from traffic.holdout import run


class Stub:
    """Just enough of the demo API to log in, order, check out and apply one-use-per-user coupons."""

    def __init__(self, override=None):
        self.override = override or (lambda method, path, token: None)
        self.used: set = set()
        self.orders = 0

    def __call__(self, method, path, body=None, token=None, headers=None):
        forced = self.override(method, path, token)
        if forced is not None:
            status, answer = forced, None
        else:
            status, answer = self.answer(method, path, body, token)
        run.SEEN.append(status)
        return status, answer

    def answer(self, method, path, body, token):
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
            return 200, {"payment_id": "pay-1", "amount": 1}
        if path == "/coupons/apply":
            key = (token, body["code"])
            if key in self.used:
                return 403, None
            self.used.add(key)
        return 200, {}


def make_env():
    env = run.Env.__new__(run.Env)
    env.passwords = {f"{user}@{company}.test": "stub" for company in ("acme", "globex") for user in ("c1", "c2", "a1")}
    env.test_key = "stub"
    env.stats = {k: {"success": 0, "stopped": 0, "setup": 0, "unavailable": 0} for k in run.ATTACK_TYPES}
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
    assert env.stats["coupon"] == {"success": 0, "stopped": 50, "setup": 0, "unavailable": 0}


@pytest.mark.parametrize("status,outcome", [(503, "unavailable"), (0, "unavailable"), (403, "setup")])
@pytest.mark.parametrize("kind", run.ATTACK_TYPES)
def test_gateway_refusing_everything_after_login_stops_nothing(monkeypatch, kind, status, outcome):
    monkeypatch.setattr(run, "call", Stub(lambda m, p, token: status if token else None))
    env = make_env()
    run.run_attack(env, attacks(kind)[0])
    assert env.stats[kind][outcome] == 1 and env.stats[kind]["stopped"] == 0


def test_network_error_is_a_status_not_a_crash(monkeypatch):
    monkeypatch.setattr(run, "BASE", "http://127.0.0.1:1")
    assert run.call("GET", "/products") == (0, None)
    env = make_env()
    run.run_normal(env, {"customer": 0, "admin": False, "actions": ["browse"]})
    assert env.normal["errors"] == 1 and env.normal["refused"] == 0
