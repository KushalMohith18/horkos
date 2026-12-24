from pathlib import Path

import httpx

from admin.app import create_app

ROOT = Path(__file__).resolve().parents[1]


def test_admin_image_installs_from_the_lock_file():
    dockerfile = (ROOT / "admin" / "Dockerfile").read_text()
    assert "npm ci" in dockerfile
    assert "npm install" not in dockerfile
    assert (ROOT / "dashboard" / "package-lock.json").is_file()


def test_dashboard_ships_the_icon_it_declares():
    # without one the browser requests /favicon.ico and logs a 404
    assert 'href="/favicon.svg"' in (ROOT / "dashboard" / "index.html").read_text()
    assert (ROOT / "dashboard" / "public" / "favicon.svg").is_file()


async def test_admin_app_sends_a_strict_content_security_policy(redis, tmp_path):
    app = create_app(redis=redis, db_path=str(tmp_path / "a.db"), users=[])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="https://admin") as client:
        headers = (await client.get("/health")).headers
    assert headers["content-security-policy"] == "default-src 'self'; frame-ancestors 'none'"
