"""#205 / #232 connection reuse, checked statically. No Docker, no nginx binary.

Load balancer to gateway and gateway to demo API reuse connections, so a protected request does not pay a new TLS
handshake. The live p99 run (QA, compose) is the real measurement. These checks guard the settings that make reuse
safe: a pool that is enabled, HTTP/1.1 upstream, and idle timeouts that close on the client side first.
"""
import re
from pathlib import Path

from gateway import app as gateway_app

ROOT = Path(__file__).resolve().parents[1]
LB = (ROOT / "deploy" / "lb" / "nginx.conf").read_text(encoding="utf-8")
GATEWAY_DOCKERFILE = (ROOT / "gateway" / "Dockerfile").read_text(encoding="utf-8")
DEMO_DOCKERFILE = (ROOT / "demo_api" / "Dockerfile").read_text(encoding="utf-8")


def _uvicorn_keep_alive_s(dockerfile: str) -> int:
    match = re.search(r'"--timeout-keep-alive",\s*"(\d+)"', dockerfile)
    assert match, "uvicorn keep-alive timeout is not set in the Dockerfile"
    return int(match.group(1))


def _nginx_upstream_block() -> str:
    match = re.search(r"upstream gateways \{(.*?)\n    \}", LB, re.S)
    assert match, "upstream gateways block is missing from deploy/lb/nginx.conf"
    return match.group(1)


def test_lb_keeps_a_pool_of_idle_gateway_connections():
    block = _nginx_upstream_block()
    keepalive = re.search(r"^\s*keepalive\s+(\d+);", block, re.M)
    assert keepalive and int(keepalive.group(1)) > 0, "nginx must keep idle connections to the gateway copies"


def test_lb_idle_timeout_is_below_the_gateway_keep_alive():
    # If the gateway closes first, nginx reuses a dead connection and the client sees a 502.
    block = _nginx_upstream_block()
    match = re.search(r"^\s*keepalive_timeout\s+(\d+)s;", block, re.M)
    assert match, "keepalive_timeout must be set in seconds"
    assert int(match.group(1)) < _uvicorn_keep_alive_s(GATEWAY_DOCKERFILE)


def test_lb_talks_http_1_1_with_empty_connection_header_to_gateways():
    # HTTP/1.0 upstream or a forwarded "Connection: close" disables keepalive, so reuse silently stops.
    location = re.search(r"location / \{(.*?)\n        \}", LB, re.S)
    assert location, "location / block is missing from deploy/lb/nginx.conf"
    body = location.group(1)
    assert re.search(r"^\s*proxy_http_version\s+1\.1;", body, re.M)
    assert re.search(r'^\s*proxy_set_header\s+Connection\s+"";', body, re.M)


def test_lb_still_verifies_gateway_tls_on_reused_connections():
    # Reuse must not turn off certificate checks for the gateway hop.
    assert "proxy_ssl_verify on;" in LB
    assert "proxy_ssl_trusted_certificate /run/horkos/ca_cert.pem;" in LB


def test_gateway_upstream_pool_expires_before_demo_api_closes_idle_connections():
    # The gateway's client to demo_api must drop idle connections before uvicorn (75 s) closes them.
    assert 0 < gateway_app.UPSTREAM_KEEPALIVE_S < _uvicorn_keep_alive_s(DEMO_DOCKERFILE)
