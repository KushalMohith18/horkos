"""Ticket #59 live-run criteria, in process (fakeredis, no Docker): consent gates every write, the key TTL equals the
company's signals_retention_days (also after shortening it), withdrawing consent deletes the stored keys, and the
stored values are digests, never raw IP or user-agent.
"""
import time

import pytest

from common import keys
from gateway.context import Claims, Ctx

signals = pytest.importorskip("gateway.checks.signals")

RAW_IP = "203.0.113.77"
UA = "UA/1.0 SecretBrowser"
USER = "u-acme-c1"


@pytest.fixture(autouse=True)
def signals_secret(tmp_path, monkeypatch):
    (tmp_path / "signals_hmac").write_bytes(b"qa59-compose-secret-0123456789abcdef")
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))


def _ctx(redis, ua=UA):
    claims = Claims(sub=USER, company="acme", role="customer", sid="s1", jti="j1", exp=int(time.time()) + 600)
    return Ctx(request_id="r1", method="GET", path="/me", query={}, headers={"user-agent": ua},
               body=b"", json=None, client_ip=RAW_IP, redis=redis,
               rule=None, claims=claims, company="acme", mode="block")


async def _settings(redis, consent: str = "1", retention: int | None = None):
    mapping = {"device_signals": consent}
    if retention is not None:
        mapping["signals_retention_days"] = str(retention)
    await redis.hset(keys.settings("acme"), mapping=mapping)


async def test_no_key_is_written_without_consent(redis):
    await _settings(redis, consent="0")
    await signals.check(_ctx(redis))
    assert await redis.exists(keys.signals("acme", USER)) == 0


async def test_key_ttl_equals_signals_retention_days(redis):
    await _settings(redis, retention=3)
    await signals.check(_ctx(redis))
    ttl = await redis.ttl(keys.signals("acme", USER))
    assert 3 * 86400 - 5 < ttl <= 3 * 86400


async def test_shortened_retention_applies_on_next_write(redis):
    await _settings(redis, retention=7)
    await signals.check(_ctx(redis))
    await _settings(redis, retention=1)
    await signals.check(_ctx(redis))
    ttl = await redis.ttl(keys.signals("acme", USER))
    assert 0 < ttl <= 86400


async def test_withdrawing_consent_deletes_stored_keys(redis):
    await _settings(redis, consent="1")
    await signals.check(_ctx(redis))
    assert await redis.exists(keys.signals("acme", USER)) == 1
    await _settings(redis, consent="0")
    await signals.check(_ctx(redis, ua="OtherBrowser/2.0"))
    assert await redis.exists(keys.signals("acme", USER)) == 0


async def test_stored_values_are_digests_not_raw_ip_or_user_agent(redis):
    await _settings(redis, retention=7)
    await signals.check(_ctx(redis))
    stored = await redis.hgetall(keys.signals("acme", USER))
    assert stored, "expected a digest record with consent"
    blob = " ".join([*stored.keys(), *stored.values()])
    assert RAW_IP not in blob
    assert "SecretBrowser" not in blob
    assert all(len(v) == 32 for v in stored.values())
