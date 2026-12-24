"""Against docker compose (HORKOS_LIVE=1). Uses the published gateway port only; no backend port is reachable."""
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

REPO = Path(__file__).resolve().parents[2]
GATEWAY = f"http://127.0.0.1:{os.environ.get('HORKOS_GATEWAY_PORT', '8080')}"
pytestmark = pytest.mark.live


async def test_path_tricks_refused_on_live_gateway():
    async with httpx.AsyncClient(base_url=GATEWAY, timeout=10) as c:
        for path in ("/products%2fp-1", "/products/%2e%2e/admin", "/products/p-1%5c..%5cadmin"):
            assert (await c.get(path)).status_code == 403, path


async def test_spoofed_headers_do_not_change_a_tenant_scoped_read():
    # A public read would pass even if a tenant header were honoured, so compare a logged-in, company-scoped read.
    from traffic.holdout.run import Env
    token, status = Env().login("c1@acme.test")
    assert token, f"login failed with {status}"
    async with httpx.AsyncClient(base_url=GATEWAY, timeout=10, headers={"Authorization": f"Bearer {token}"}) as c:
        plain = await c.get("/orders")
        spoofed = await c.get("/orders", headers={"X-Tenant-Id": "globex", "X-Company": "globex",
                                                  "X-Horkos-Signature": "forged"})
    assert plain.status_code == 200 and plain.json()["items"]
    assert (spoofed.status_code, spoofed.json()) == (plain.status_code, plain.json())
    assert "globex" not in spoofed.text


async def test_script_text_in_path_refused_on_live_gateway():
    async with httpx.AsyncClient(base_url=GATEWAY, timeout=10) as c:
        assert (await c.get("/products/%3Cscript%3Ealert(1)%3C%2Fscript%3E")).status_code == 403


async def test_other_company_order_refused_on_live_gateway():
    from traffic.holdout.run import Env
    token, status = Env().login("c1@acme.test")
    assert token, f"login failed with {status}"
    async with httpx.AsyncClient(base_url=GATEWAY, timeout=10, headers={"Authorization": f"Bearer {token}"}) as c:
        # Control: the same session reads its own order, so the refusal is not a missing route or a dead login.
        assert (await c.get("/orders/ord-1001")).status_code == 200
        assert (await c.get("/orders/ord-1005")).status_code == 403


def compose(*args: str) -> str:
    done = subprocess.run(["docker", "compose", *args], cwd=REPO, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, f"docker compose {args[0]} failed"
    return done.stdout


def published_ports(service: str) -> str:
    """Host ports of the running container, as `docker port` lists them. Empty means not published."""
    container = compose("ps", "-q", service).strip()
    assert container, f"{service} is not running"
    done = subprocess.run(["docker", "port", container], capture_output=True, text=True, timeout=30)
    assert done.returncode == 0, "docker port failed"
    return done.stdout.strip()


def test_demo_api_is_not_reachable_from_host():
    assert published_ports("demo_api") == ""


# Stops the redis service of the shared stack, so it runs only when the stack is not shared.
@pytest.mark.skipif(os.environ.get("HORKOS_LIVE_DISRUPT") != "1",
                    reason="stops the shared redis: set HORKOS_LIVE_DISRUPT=1 on an isolated stack only")
async def test_redis_stopped_refuses_logged_in_traffic():
    from traffic.holdout.run import Env
    token, status = Env().login("c1@acme.test")
    assert token, f"login failed with {status}"
    requests = [("GET", "/orders", None), ("POST", "/checkout", {"order_id": "ord-1001"}),
                ("POST", "/payments/pay-1/pay", {}), ("POST", "/coupons/apply", {"order_id": "ord-1001", "code": "FEST20"}),
                ("PATCH", "/admin/users/u-acme-c2/role", {"role": "admin"})]
    compose("stop", "redis")
    try:
        async with httpx.AsyncClient(base_url=GATEWAY, timeout=20,
                                     headers={"Authorization": f"Bearer {token}"}) as c:
            for method, path, body in requests:
                assert (await c.request(method, path, json=body)).status_code == 503, path
    finally:
        compose("start", "redis")


def test_container_logs_contain_no_secret_material():
    logs = subprocess.run(["docker", "compose", "logs", "--no-color"], cwd=REPO, capture_output=True,
                          text=True, timeout=120)
    assert logs.returncode == 0
    scan = subprocess.run([sys.executable, str(REPO / "tools" / "secret_scan.py"), "--logs"], input=logs.stdout,
                          capture_output=True, text=True, timeout=120)
    assert scan.returncode == 0, scan.stdout
