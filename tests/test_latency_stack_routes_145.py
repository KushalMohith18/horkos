"""#145 success criteria for the stack latency gate: the protected GET /me run, its sign-in, and the labels.

Complements test_traffic_scripts.py (the through_stack path with a fake gateway and demo API) with the cases the
ticket names that it does not cover: a failed sign-in stops the run before any measurement, the latency container
never receives the JWT private key, and the gate label names both routes.
"""
import json
import types
from pathlib import Path

import httpx
import yaml

from common import init_secrets
from traffic import latency, measure

ROOT = Path(__file__).resolve().parents[1]


def _files(tmp_path):
    hmac_file = tmp_path / "gateway_hmac"
    hmac_file.write_bytes(b"gateway-test-secret\n")
    users = tmp_path / "demo_users.json"
    users.write_text(json.dumps({"c1@acme.test": "seeded-password"}))
    test_key = tmp_path / "test_key"
    test_key.write_text("test-key\n")
    init_secrets.main(tmp_path / "secrets")               # real CA and gateway client certificate files
    s = tmp_path / "secrets"
    return ["--url", "https://gateway", "--direct-url", "https://direct", "--hmac-file", str(hmac_file),
            "--demo-users-file", str(users), "--test-key-file", str(test_key),
            "--ca-file", str(s / "ca" / "ca_cert.pem"), "--client-cert", str(s / "gateway" / "client_cert.pem"),
            "--client-key", str(s / "gateway" / "client_key.pem"), "--n", "3", "--rate", "1000",
            "--me-n", "3", "--me-rate", "2"]


def test_failed_sign_in_stops_the_stack_run_before_any_request(tmp_path, monkeypatch, capsys):
    # No token, no protected run: the sign-in failure ends the run with exit 1, names the step and status only,
    # and sends nothing to the direct baseline or the gateway's protected route.
    seen = []

    def gateway(request):
        seen.append(request.url.path)
        return httpx.Response(401, json={"error": "BAD_CREDENTIALS", "password": "seeded-password"})

    def direct(request):
        seen.append("direct:" + request.url.path)
        return httpx.Response(200)

    real = httpx.AsyncClient

    def client(*args, base_url, **kwargs):
        handler = gateway if base_url == "https://gateway" else direct
        return real(transport=httpx.MockTransport(handler), base_url=base_url, **kwargs)

    monkeypatch.setattr(latency.httpx, "AsyncClient", client)
    code = latency.main(_files(tmp_path))
    captured = capsys.readouterr()
    assert code == 1
    assert seen == ["/auth/login"]                                   # stopped at the first step
    assert "POST /auth/login failed with HTTP 401" in captured.err
    assert "seeded-password" not in captured.out + captured.err      # no body, no password echoed
    assert "BAD_CREDENTIALS" not in captured.out + captured.err


def test_latency_container_never_receives_the_jwt_private_key():
    service = yaml.safe_load((ROOT / "docker-compose.measure.yml").read_text())["services"]["latency"]
    mounts = " ".join(service.get("volumes", [])).lower()
    assert "jwt" not in mounts and "private" not in mounts and "signing" not in mounts
    assert "gateway_hmac" in mounts                                  # only the HMAC secret it signs with


def test_gate_label_names_both_routes_and_not_the_public_route_alone():
    source = (ROOT / "traffic" / "measure.py").read_text(encoding="utf-8")
    assert "GET /products and GET /me" in source
    assert "public GET /products only" not in source
