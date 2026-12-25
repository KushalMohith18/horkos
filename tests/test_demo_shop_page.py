"""Demo shop page: the overlay, its proxy and the page's safety rules, checked statically. No Docker, no nginx binary."""
import json
import re
from pathlib import Path

import yaml

from common.seed import USERS
from tools import otp_code

ROOT = Path(__file__).resolve().parents[1]
NGINX = re.sub(r"(?m)#.*$", "", (ROOT / "shop" / "nginx.conf").read_text(encoding="utf-8"))
SHOP = yaml.safe_load((ROOT / "docker-compose.shop.yml").read_text(encoding="utf-8"))["services"]["shop"]
PAGE = {p.name: p.read_text(encoding="utf-8") for p in (ROOT / "shop" / "web").iterdir()}
PROXIED = re.compile(re.search(r"location ~ (\S+) \{", NGINX).group(1))


def test_overlay_is_local_only_and_outside_the_internal_network():
    assert SHOP["ports"] == ["127.0.0.1:${HORKOS_SHOP_PORT:-8090}:8443"]
    assert SHOP["networks"] == ["edge"]
    assert all(v.endswith(":ro") for v in SHOP["volumes"])
    assert [v.split(":")[0] for v in SHOP["volumes"] if "secrets" in v] == ["./secrets/shop"]


def test_proxy_forwards_only_the_paths_and_headers_the_page_needs():
    for path in ("/auth/login", "/auth/otp", "/products", "/orders", "/orders/ord-1001", "/coupons/apply"):
        assert PROXIED.match(path), path
    for path in ("/test/otp/abc", "/test/flawed/orders/ord-1001", "/webhooks/payment", "/_horkos/health",
                 "/admin/coupons", "/orders/a/b"):
        assert not PROXIED.match(path), path
    assert "if ($request_uri != $uri) { return 404; }" in NGINX and "limit_except GET POST" in NGINX
    assert "proxy_pass https://entry;" in NGINX
    assert "proxy_pass_request_headers off" in NGINX
    assert set(re.findall(r"proxy_set_header (\S+)", NGINX)) == {"Authorization", "Content-Type", "Connection"}
    assert "proxy_ssl_verify on" in NGINX and "Access-Control" not in NGINX
    assert "server_name 127.0.0.1 localhost" in NGINX and "return 444" in NGINX


def test_page_has_no_secret_external_host_storage_or_html_injection():
    text = "\n".join(PAGE.values())
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "localStorage",
                   "sessionStorage", "document.cookie", "http://", "https://", "X-Test-Key", "test_key", "@import"):
        assert banned not in text, banned
    assert not any(user["email"] in text for user in USERS)
    ids = set(re.findall(r'<input[^>]* id="([^"]+)"', PAGE["index.html"]))
    assert ids == set(re.findall(r'<label for="([^"]+)"', PAGE["index.html"]))


def test_otp_command_refuses_anything_but_a_challenge_id(capsys):
    assert otp_code.main(["../../me"]) == 2
    assert otp_code.main([]) == 2
    assert "usage" in capsys.readouterr().err
