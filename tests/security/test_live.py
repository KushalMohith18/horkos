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


async def test_spoofed_headers_do_not_change_a_public_read():
    async with httpx.AsyncClient(base_url=GATEWAY, timeout=10) as c:
        response = await c.get("/products", headers={"X-Tenant-Id": "globex", "X-Horkos-Signature": "forged"})
        assert response.status_code == 200 and response.json()["items"]


async def test_demo_api_is_not_reachable_from_host():
    async with httpx.AsyncClient(timeout=3) as c:
        with pytest.raises(httpx.TransportError):
            await c.get("http://127.0.0.1:8000/products")


def test_container_logs_contain_no_secret_material():
    logs = subprocess.run(["docker", "compose", "logs", "--no-color"], cwd=REPO, capture_output=True,
                          text=True, timeout=120)
    assert logs.returncode == 0
    scan = subprocess.run([sys.executable, str(REPO / "tools" / "secret_scan.py"), "--logs"], input=logs.stdout,
                          capture_output=True, text=True, timeout=120)
    assert scan.returncode == 0, scan.stdout
