"""Ticket #33: TLS on published links and mutual TLS from gateway to demo_api.

Assumed layout (the ticket names no file names; align with the implementation if it differs):
  <base>/ca/ca_key.pem                 CA private key, only here
  <base>/ca/ca_cert.pem                CA certificate, copied to every consumer
  <base>/<service>/ca_cert.pem         CA certificate for verification
  <base>/<service>/tls_cert.pem        server certificate (serverAuth, SAN includes 127.0.0.1)
  <base>/<service>/tls_key.pem         server private key, only in its own service directory
  <base>/gateway/client_cert.pem       gateway client certificate (clientAuth)
  <base>/gateway/client_key.pem        gateway client private key, only in gateway
"""
import os
import re
import socket
import ssl
import threading
import time
from pathlib import Path

import httpx
import pytest
import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import ExtendedKeyUsageOID

from common import init_secrets, signing
from demo_api.app import create_app as demo_app

ROOT = Path(__file__).resolve().parents[1]
SERVICES = ["gateway", "demo_api", "admin"]
PRODUCT_DIRS = ["common", "gateway", "demo_api", "admin", "payment_fake", "dashboard"]
HMAC_KEY = b"tls-test-hmac-key"


@pytest.fixture(scope="module")
def tls_dir(tmp_path_factory):
    base = tmp_path_factory.mktemp("tls")
    init_secrets.main(base)
    return base


def _cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def _eku(cert: x509.Certificate) -> list:
    return list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)


def test_ca_is_a_ca_and_its_key_is_only_in_ca_dir(tls_dir):
    ca = _cert(tls_dir / "ca" / "ca_cert.pem")
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True
    assert (tls_dir / "ca" / "ca_key.pem").exists()
    for svc in SERVICES:
        assert not (tls_dir / svc / "ca_key.pem").exists()


def test_service_certs_chain_to_ca_with_correct_usage(tls_dir):
    ca = _cert(tls_dir / "ca" / "ca_cert.pem")
    ca_pub = ca.public_key()
    for svc in SERVICES:
        cert = _cert(tls_dir / svc / "tls_cert.pem")
        assert cert.issuer == ca.subject
        ca_pub.verify(cert.signature, cert.tbs_certificate_bytes, *_sig_args(cert))
        assert ExtendedKeyUsageOID.SERVER_AUTH in _eku(cert)
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert "127.0.0.1" in [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    client = _cert(tls_dir / "gateway" / "client_cert.pem")
    assert client.issuer == ca.subject
    ca_pub.verify(client.signature, client.tbs_certificate_bytes, *_sig_args(client))
    assert ExtendedKeyUsageOID.CLIENT_AUTH in _eku(client)


def _sig_args(cert):
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    pub = cert.public_key()
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return (ec.ECDSA(cert.signature_hash_algorithm),)
    return (padding.PKCS1v15(), cert.signature_hash_algorithm)


def test_each_private_key_is_only_in_its_owner_directory(tls_dir):
    # Every TLS private key is its own file: no service holds another service's key, and the CA key is never copied out.
    owned = {svc: (tls_dir / svc / "tls_key.pem").read_bytes() for svc in SERVICES}
    owned["gateway-client"] = (tls_dir / "gateway" / "client_key.pem").read_bytes()
    assert len(set(owned.values())) == len(owned)
    ca_key = (tls_dir / "ca" / "ca_key.pem").read_bytes()
    for svc in SERVICES:
        for f in (tls_dir / svc).iterdir():
            assert f.read_bytes() != ca_key, f"CA key copied to {svc}/{f.name}"
    for svc in SERVICES[1:]:
        assert not (tls_dir / svc / "client_key.pem").exists()
    for svc in SERVICES:
        for other in SERVICES + ["gateway"]:
            if other != svc:
                copy = tls_dir / other / "tls_key.pem"
                assert not copy.exists() or copy.read_bytes() != owned[svc], f"{svc} key copied to {other}"


def test_compose_publishes_https_and_gateway_calls_demo_api_over_https():
    # Static guard on the compose file: published services mount only their own secrets, and gateway upstream is https.
    text = (ROOT / "docker-compose.yml").read_text()
    assert "https://demo_api:" in text
    assert "http://demo_api:" not in text
    assert "./secrets/demo_api:/run/horkos" in text
    assert "./secrets/gateway:/run/horkos" in text


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes only")
def test_private_keys_are_readable_by_owner_only(tls_dir):
    keys = [tls_dir / "ca" / "ca_key.pem", tls_dir / "gateway" / "client_key.pem",
            *(tls_dir / s / "tls_key.pem" for s in SERVICES)]
    for key in keys:
        assert key.stat().st_mode & 0o077 == 0, key.name


def test_rerun_keeps_tls_material(tls_dir, tmp_path):
    init_secrets.main(tmp_path)
    before = (tmp_path / "gateway" / "client_cert.pem").read_bytes()
    init_secrets.main(tmp_path)
    assert (tmp_path / "gateway" / "client_cert.pem").read_bytes() == before


def test_no_certificate_verification_is_disabled_in_product_code():
    banned = re.compile(r"verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False|ssl[-_]cert[-_]reqs[ =]+0\b", re.I)
    hits = []
    for d in PRODUCT_DIRS:
        for path in (ROOT / d).rglob("*"):
            if path.is_file() and (path.suffix in {".py", ".yml"} or path.name == "Dockerfile"):
                if banned.search(path.read_text(errors="ignore")):
                    hits.append(path.relative_to(ROOT).as_posix())
    assert hits == []


def test_demo_api_requires_client_cert_and_all_services_serve_tls():
    def cmd(svc):
        text = (ROOT / svc / "Dockerfile").read_text()
        return re.search(r'^CMD (\[.*\])', text, re.M).group(1)
    import json
    args = json.loads(cmd("demo_api"))
    assert "--ssl-keyfile" in args and "--ssl-certfile" in args and "--ssl-ca-certs" in args
    assert args[args.index("--ssl-cert-reqs") + 1] == "2"  # ssl.CERT_REQUIRED
    for svc in ["gateway", "admin"]:
        args = json.loads(cmd(svc))
        assert "--ssl-keyfile" in args and "--ssl-certfile" in args


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def demo_tls_server(tls_dir, keypair):
    port = _free_port()
    config = uvicorn.Config(
        demo_app(public_key=keypair[1], hmac_key=HMAC_KEY), host="127.0.0.1", port=port, log_level="warning",
        ssl_keyfile=str(tls_dir / "demo_api" / "tls_key.pem"),
        ssl_certfile=str(tls_dir / "demo_api" / "tls_cert.pem"),
        ssl_ca_certs=str(tls_dir / "demo_api" / "ca_cert.pem"),
        ssl_cert_reqs=ssl.CERT_REQUIRED,
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started
    yield port
    server.should_exit = True
    thread.join(5)


def _signed_headers() -> dict:
    # A valid gateway HMAC signature for GET /health: the TLS layer must refuse it anyway when no client cert is sent.
    ts = str(int(time.time()))
    return {signing.TS_HEADER: ts,
            signing.SIG_HEADER: signing.gateway_signature(HMAC_KEY, ts, "GET", "/health", "", "", b"")}


def test_demo_api_refuses_connection_without_gateway_client_cert(tls_dir, demo_tls_server):
    ctx = ssl.create_default_context(cafile=str(tls_dir / "gateway" / "ca_cert.pem"))
    with pytest.raises(httpx.TransportError):
        with httpx.Client(verify=ctx) as c:
            c.get(f"https://127.0.0.1:{demo_tls_server}/health", headers=_signed_headers())


def test_demo_api_accepts_gateway_client_cert(tls_dir, demo_tls_server):
    ctx = ssl.create_default_context(cafile=str(tls_dir / "gateway" / "ca_cert.pem"))
    ctx.load_cert_chain(str(tls_dir / "gateway" / "client_cert.pem"), str(tls_dir / "gateway" / "client_key.pem"))
    with httpx.Client(verify=ctx) as c:
        resp = c.get(f"https://127.0.0.1:{demo_tls_server}/health", headers=_signed_headers())
    assert resp.status_code == 200


def test_gateway_upstream_presents_its_client_certificate():
    # Static guard: the gateway's upstream client must load its own client cert and key (never disable verification).
    text = (ROOT / "gateway" / "app.py").read_text()
    assert "client_cert.pem" in text and "client_key.pem" in text


def test_plain_http_is_refused_on_tls_port(demo_tls_server):
    with pytest.raises(httpx.TransportError):
        httpx.get(f"http://127.0.0.1:{demo_tls_server}/", timeout=5)


def test_payment_webhook_uses_https_and_no_plain_http_gateway_url():
    # Gateway serves only HTTPS, so the webhook target must be https in both the default and the compose file.
    app_text = (ROOT / "payment_fake" / "app.py").read_text()
    compose = (ROOT / "docker-compose.yml").read_text()
    assert "https://gateway:8000/webhooks/payment" in app_text
    assert "https://gateway:8000/webhooks/payment" in compose
    assert "http://gateway" not in app_text + compose


@pytest.fixture
def gateway_tls_port(tls_dir):
    async def ok(scope, receive, send):
        if scope["type"] == "http":
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

    port = _free_port()
    config = uvicorn.Config(ok, host="127.0.0.1", port=port, log_level="warning", lifespan="off",
                            ssl_keyfile=str(tls_dir / "gateway" / "tls_key.pem"),
                            ssl_certfile=str(tls_dir / "gateway" / "tls_cert.pem"))
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started
    yield port
    server.should_exit = True
    thread.join(5)


def test_gateway_serves_https_with_local_ca_and_refuses_plain_http(tls_dir, gateway_tls_port):
    ctx = ssl.create_default_context(cafile=str(tls_dir / "gateway" / "ca_cert.pem"))
    with httpx.Client(verify=ctx) as c:
        assert c.get(f"https://127.0.0.1:{gateway_tls_port}/").status_code == 200
    with pytest.raises(httpx.TransportError):
        httpx.get(f"http://127.0.0.1:{gateway_tls_port}/", timeout=5)


def test_payment_webhook_client_trusts_only_the_local_ca(tls_dir, gateway_tls_port, tmp_path, monkeypatch):
    from payment_fake import app as payment_app
    url = f"https://127.0.0.1:{gateway_tls_port}/webhooks/payment"
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tls_dir / "payment_fake"))
    with httpx.Client(verify=payment_app._webhook_verify()) as c:
        assert c.get(url).status_code == 200
    other = tmp_path / "other-ca"
    init_secrets.main(other)  # a different CA must be refused
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(other / "payment_fake"))
    with pytest.raises(httpx.TransportError):
        with httpx.Client(verify=payment_app._webhook_verify()) as c:
            c.get(url)
