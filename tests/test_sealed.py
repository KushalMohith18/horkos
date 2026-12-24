"""The sealed-run harness clears only limit and lock state, before every case."""
from common import keys
from traffic import sealed


async def test_clears_limits_and_locks_and_nothing_else(redis):
    cleared = [keys.otp("account", "a"), keys.otp("resend", "a"), keys.lock("acme", "u"), keys.risk("acme", "u"),
               keys.revoked("acme", "s"), keys.revocations("acme", "u"), keys.rate("acme", "u", "GET /x"),
               keys.object_miss("acme", "u"), keys.shadow(keys.lock("acme", "u"))]
    kept = [keys.routes(), keys.owner("order", "o-1"), keys.account("a@example.com"), keys.challenge("c-1"),
            keys.settings("acme"), keys.rules("acme"), keys.model("acme"), keys.payment("acme", "p-1"),
            keys.coupon("acme", "X", "u"), keys.history("acme", "u")]
    for key in cleared + kept:
        await redis.set(key, "1")
    await redis.eval(sealed.CLEAR_LUA, 0, *sealed.CASE_KEYS)
    assert sorted([k for k in await redis.keys("*")]) == sorted(kept)


def test_the_holdout_uses_the_shared_scheme_switch(monkeypatch):
    monkeypatch.delenv("HORKOS_GATEWAY_URL", raising=False)
    monkeypatch.setenv("HORKOS_SCHEME", "https")
    monkeypatch.setenv("HORKOS_GATEWAY_PORT", "8443")
    monkeypatch.setattr(sealed.run, "BASE", "http://127.0.0.1:8080")
    monkeypatch.setattr(sealed.run, "run_normal", lambda env, s: None)
    monkeypatch.setattr(sealed.run, "run_attack", lambda env, a: None)
    seen = []
    monkeypatch.setattr(sealed.run, "main", lambda: seen.append(sealed.run.BASE) or 0)
    monkeypatch.setattr(sealed, "clear", lambda patterns: None)
    assert sealed.main() == 0
    assert seen == ["https://127.0.0.1:8443"]


def test_every_case_is_cleared_first(monkeypatch):
    order = []
    monkeypatch.setattr(sealed, "clear", lambda patterns: order.append(patterns))
    monkeypatch.setattr(sealed.run, "run_normal", lambda env, s: order.append("normal"))
    monkeypatch.setattr(sealed.run, "run_attack", lambda env, a: order.append("attack"))

    def fake_main():
        sealed.run.run_normal(None, {})
        sealed.run.run_attack(None, {})
        return 0

    monkeypatch.setattr(sealed.run, "main", fake_main)
    assert sealed.main() == 0
    assert order == [sealed.OTP_KEYS, "normal", sealed.CASE_KEYS, "attack"]
