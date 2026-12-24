"""Acceptance gaps for device and location signals (ticket #59), in process with fakeredis.

Covers what tests/test_signals.py does not: the per-deployment keyed network digest (open item from the backend lead)
and the retention bounds (1 and 90 days). Needs a signals_hmac secret, provided per test from a temp directory.
"""
import time
import uuid

import pytest

from common import keys
from gateway.context import Ctx, Claims
from common.rules import Rule

signals = pytest.importorskip("gateway.checks.signals")

DAY = 86400
RAW_IP = "203.0.113.77"
COARSE_NET = "203.0.0.0"          # IPv4 /16 network address of RAW_IP
ME = Rule(operation="GET /me", method="GET", path="/me", roles=["customer"], sensitivity="normal", approved=True)


@pytest.fixture(autouse=True)
def signals_secret(tmp_path, monkeypatch):
    (tmp_path / "signals_hmac").write_bytes(b"test-signals-secret-" + uuid.uuid4().hex.encode())
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))


def _ctx(redis, company="acme"):
    claims = Claims(sub="u-acme-c1", company=company, role="customer", sid="s1", jti="j1",
                    exp=int(time.time()) + 600)
    return Ctx(request_id="r1", method="GET", path="/me", query={}, headers={"user-agent": "UA/1.0"},
               body=b"", json=None, client_ip=RAW_IP, redis=redis, rule=ME, claims=claims, company="acme")


async def test_stored_network_digest_is_keyed_not_plain_hash(redis):
    # A plain SHA-256 of an IPv4 /16 has only 65536 inputs and is reversible by enumeration.
    # The stored value must depend on a per-deployment secret, so it must differ from the unkeyed digest.
    from common.keys import digest
    await redis.hset(keys.settings("acme"), mapping={"device_signals": "1"})
    await signals.check(_ctx(redis))
    stored = await redis.hget(keys.signals("acme", "u-acme-c1"), "network")
    assert stored is not None
    assert stored != digest(COARSE_NET)


@pytest.mark.parametrize("days", [1, 90])
async def test_retention_bounds_set_key_ttl(redis, days):
    await redis.hset(keys.settings("acme"), mapping={"device_signals": "1", "signals_retention_days": str(days)})
    await signals.check(_ctx(redis))
    ttl = await redis.ttl(keys.signals("acme", "u-acme-c1"))
    assert days * DAY - 5 <= ttl <= days * DAY


async def test_network_digest_depends_on_the_deployment_secret(redis, tmp_path, monkeypatch):
    # Two deployments with different secrets must not produce the same stored digest for the same network.
    await redis.hset(keys.settings("acme"), mapping={"device_signals": "1"})
    await signals.check(_ctx(redis))
    first = await redis.hget(keys.signals("acme", "u-acme-c1"), "network")
    other = tmp_path / "other"
    other.mkdir()
    (other / "signals_hmac").write_bytes(b"another-deployment-secret")
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(other))
    await redis.delete(keys.signals("acme", "u-acme-c1"))
    await signals.check(_ctx(redis))
    second = await redis.hget(keys.signals("acme", "u-acme-c1"), "network")
    assert first is not None and second is not None
    assert first != second


async def test_missing_secret_stores_nothing_and_allows(redis, tmp_path, monkeypatch):
    # No secret means no keyed digest: the advisory is skipped, nothing is written, and the request is allowed.
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path / "absent"))
    await redis.hset(keys.settings("acme"), mapping={"device_signals": "1"})
    result = await signals.check(_ctx(redis))
    assert result.action == "allow"
    assert await redis.keys("h:acme:sig:*") == []
