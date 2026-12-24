"""Issue #11 checks that run in process: dashboard source rules and the admin API surface the dashboard calls.

Covers what can be checked without Docker. Live flows against compose, viewer and company separation in a
browser, and console or CSP errors in a real browser are not covered here; they stay with QA.
"""
import re
from pathlib import Path

import httpx
import pytest

from admin.app import create_app

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "dashboard" / "src"
PREFIX = "/admin/v1"

# Contract section 11 endpoints the dashboard depends on (method, path). Paths use the contract's placeholders.
CONTRACT_ENDPOINTS = [
    ("POST", "/auth/login"), ("POST", "/auth/password"), ("POST", "/auth/mfa/enroll"),
    ("POST", "/auth/mfa/enroll/confirm"), ("POST", "/auth/mfa/verify"), ("POST", "/auth/step-up"),
    ("POST", "/auth/logout"), ("GET", "/auth/me"),
    ("GET", "/summary"), ("GET", "/timeline"), ("GET", "/events"), ("GET", "/events/{event_id}"),
    ("POST", "/events/{event_id}/feedback"),
    ("POST", "/sessions/{session_ref}/revoke"), ("POST", "/sessions/{session_ref}/unblock"),
    ("POST", "/users/{user_id}/unblock"),
    ("POST", "/specs"), ("GET", "/access-rules"), ("PATCH", "/access-rules/{rule_id}"),
    ("POST", "/access-rules/approve"), ("GET", "/identifiers"), ("PUT", "/identifiers/{name}"),
    ("POST", "/ownership/import"), ("GET", "/shares"), ("POST", "/shares"), ("DELETE", "/shares/{share_id}"),
    ("GET", "/learning"), ("POST", "/learning/train"), ("GET", "/settings"), ("PUT", "/settings/mode"),
    ("GET", "/audit"),
]


def _dashboard_sources() -> list[Path]:
    return [p for p in SRC.rglob("*") if p.suffix in {".ts", ".tsx", ".css"} and ".test." not in p.name]


@pytest.fixture
def admin_app(redis, tmp_path):
    return create_app(redis=redis, db_path=str(tmp_path / "a.db"), users=[])


@pytest.fixture
async def http(admin_app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=admin_app), base_url="https://admin") as c:
        yield c


def test_dashboard_never_renders_markup_from_data():
    # Event strings are attacker-influenced; contract section 11 requires them rendered as text only.
    banned = re.compile(r"dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function")
    hits = [f"{p.relative_to(ROOT)}: {m.group(0)}"
            for p in _dashboard_sources() for m in banned.finditer(p.read_text(encoding="utf-8"))]
    assert hits == []


def test_dashboard_loads_nothing_from_another_origin():
    # The index.html CSP is default-src 'self'; any external URL in the bundle source would be blocked or leak data.
    external = re.compile(r"""(?:src|href|url\()\s*=?\s*["'(]?\s*(?:https?:)?//""")
    hits = [str(p.relative_to(ROOT)) for p in _dashboard_sources() if external.search(p.read_text(encoding="utf-8"))]
    assert hits == []
    index = (ROOT / "dashboard" / "index.html").read_text(encoding="utf-8")
    assert "default-src 'self'" in index


def test_dashboard_api_client_uses_same_origin_admin_prefix():
    api = (SRC / "api.ts").read_text(encoding="utf-8")
    assert 'fetch("/admin/v1" + path' in api
    assert "X-CSRF-Token" in api
    assert "X-Horkos-Idle" in api


async def test_every_contract_endpoint_is_mounted(http):
    # Probe over HTTP: FastAPI nests included routers, so walking app.routes does not list them. Unmounted is 404.
    missing = []
    for method, path in CONTRACT_ENDPOINTS:
        r = await http.request(method, PREFIX + re.sub(r"\{[^}]+\}", "1", path))
        if r.status_code == 404:
            missing.append((method, path))
    assert missing == []


async def test_api_refuses_requests_without_a_session(http):
    for method, path in [("GET", "/summary"), ("GET", "/events"), ("GET", "/audit"), ("GET", "/access-rules"),
                         ("GET", "/auth/me")]:
        r = await http.request(method, PREFIX + path)
        assert r.status_code == 401, (path, r.status_code)
        assert set(r.json()) == {"error"}


async def test_every_api_response_is_no_store_with_hsts(http):
    r = await http.get(PREFIX + "/auth/me")
    assert r.headers["cache-control"] == "no-store"
    assert "strict-transport-security" in r.headers


async def test_write_without_a_session_or_csrf_token_is_refused(http):
    r = await http.post(PREFIX + "/auth/logout")
    assert r.status_code in (401, 403)
    r = await http.post(PREFIX + "/events/e1/feedback", json={"verdict": "confirmed"})
    assert r.status_code in (401, 403)


async def test_cross_origin_write_is_refused_before_anything_else(http):
    # Extra CSRF layer: a write whose Origin host differs from Host is 403 regardless of session state.
    r = await http.post(PREFIX + "/auth/logout", headers={"Origin": "https://evil.example"})
    assert r.status_code == 403
    assert "evil.example" not in r.text
