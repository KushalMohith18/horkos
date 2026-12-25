"""#205 / #232 failover, checked statically. No Docker, no nginx binary.

When one gateway copy stops under load, nginx must move the request to the other copy, so a reused connection to a
dead copy does not surface as a 502. A POST that already reached a copy must never be sent a second time (it could
double a write), so non-idempotent requests are not retried after they were sent. The live check (QA, compose) is the
real measurement; these tests pin the config that makes failover safe.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LB = (ROOT / "deploy" / "lb" / "nginx.conf").read_text(encoding="utf-8")


def _location_root() -> str:
    match = re.search(r"location / \{(.*?)\n        \}", LB, re.S)
    assert match, "location / block is missing from deploy/lb/nginx.conf"
    return match.group(1)


def _next_upstream_directive() -> str:
    match = re.search(r"^\s*proxy_next_upstream\s+([^;]*);", _location_root(), re.M)
    assert match, "proxy_next_upstream must be set so a dead gateway copy is skipped"
    return match.group(1)


def test_lb_fails_over_to_another_gateway_on_connection_error_and_timeout():
    # A reused connection to a stopped copy fails with an error or a timeout; both must move to the next copy.
    directive = _next_upstream_directive().split()
    assert "error" in directive and "timeout" in directive, f"failover must cover error and timeout, got {directive}"


def test_lb_does_not_replay_a_post_that_already_reached_a_gateway():
    # non_idempotent would let nginx resend a POST after it was sent: a second write. Keep it out.
    assert "non_idempotent" not in _next_upstream_directive().split(), \
        "non_idempotent must stay off: a POST already sent must not be replayed on another copy"


def test_lb_retries_are_bounded_by_the_gateway_pool():
    # Retry count must cover the gateway copies without an unbounded loop across the upstream group.
    tries = re.search(r"^\s*proxy_next_upstream_tries\s+(\d+);", _location_root(), re.M)
    assert tries and 2 <= int(tries.group(1)) <= 4, "proxy_next_upstream_tries must be set to 2 to 4"
