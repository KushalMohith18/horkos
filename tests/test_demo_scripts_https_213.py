"""#213: the README demo scripts default to https and trust the stack's local CA (never verification off).

The client module is loaded from a copy in tmp_path, so the local CA and the real secrets/ folder are never touched.
"""
import datetime
import importlib.util
import ipaddress
import ssl
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

REPO = Path(__file__).resolve().parents[1]
CLIENT_SOURCE = REPO / "traffic" / "client.py"


def _key_and_cert(common_name, issuer_name=None, issuer_key=None, ca=False):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder()
               .subject_name(name)
               .issuer_name(issuer_name or name)
               .public_key(key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(days=1))
               .not_valid_after(now + datetime.timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if not ca:
        builder = (builder
                   .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False))
    cert = builder.sign(issuer_key or key, hashes.SHA256())
    return key, cert


def _pem_cert(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def _pem_key(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _load_client(root: Path, ca_pem: bytes | None):
    """A copy of traffic/client.py whose ROOT is `root`; writes secrets/ca/ca_cert.pem only when ca_pem is given."""
    (root / "traffic").mkdir(parents=True, exist_ok=True)
    (root / "traffic" / "client.py").write_bytes(CLIENT_SOURCE.read_bytes())
    if ca_pem is not None:
        (root / "secrets" / "ca").mkdir(parents=True, exist_ok=True)
        (root / "secrets" / "ca" / "ca_cert.pem").write_bytes(ca_pem)
    spec = importlib.util.spec_from_file_location(f"client_213_{root.name}", root / "traffic" / "client.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Ok(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


@pytest.fixture
def https_server(tmp_path):
    """Starts an https server on 127.0.0.1 with a leaf cert signed by the CA the test passes in."""
    servers = []

    def start(leaf_key, leaf_cert):
        cert_file, key_file = tmp_path / f"leaf{len(servers)}.pem", tmp_path / f"leaf{len(servers)}.key"
        cert_file.write_bytes(_pem_cert(leaf_cert))
        key_file.write_bytes(_pem_key(leaf_key))
        httpd = HTTPServer(("127.0.0.1", 0), _Ok)
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(cert_file, key_file)
        httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        servers.append(httpd)
        return f"https://127.0.0.1:{httpd.server_address[1]}/"

    yield start
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


@pytest.fixture
def local_ca():
    return _key_and_cert("horkos-test-local-ca", ca=True)


def test_scripts_default_to_https_when_no_scheme_is_set(monkeypatch):
    from traffic import client
    monkeypatch.delenv("HORKOS_SCHEME", raising=False)
    monkeypatch.delenv("HORKOS_DASHBOARD_URL", raising=False)
    assert client.gateway_url().startswith("https://127.0.0.1:")
    assert client.dashboard_url().startswith("https://127.0.0.1:")


def test_plain_http_is_used_only_when_asked_for(monkeypatch):
    from traffic import client
    monkeypatch.setenv("HORKOS_SCHEME", "http")
    assert client.gateway_url().startswith("http://127.0.0.1:")


def test_shared_context_keeps_chain_and_hostname_verification_on(tmp_path, local_ca):
    ca_key, ca_cert = local_ca
    client = _load_client(tmp_path / "with_ca", _pem_cert(ca_cert))
    assert client.SSL_CONTEXT.verify_mode == ssl.CERT_REQUIRED
    assert client.SSL_CONTEXT.check_hostname is True


def test_shared_context_trusts_the_local_ca_for_a_real_https_call(tmp_path, local_ca, https_server):
    ca_key, ca_cert = local_ca
    leaf_key, leaf_cert = _key_and_cert("127.0.0.1", issuer_name=ca_cert.subject, issuer_key=ca_key)
    url = https_server(leaf_key, leaf_cert)
    client = _load_client(tmp_path / "with_ca", _pem_cert(ca_cert))
    response = httpx.get(url, verify=client.SSL_CONTEXT, timeout=5)
    assert response.status_code == 200


def test_shared_context_refuses_a_server_from_an_untrusted_ca(tmp_path, local_ca, https_server):
    ca_key, ca_cert = local_ca
    other_key, other_cert = _key_and_cert("other-ca", ca=True)
    leaf_key, leaf_cert = _key_and_cert("127.0.0.1", issuer_name=other_cert.subject, issuer_key=other_key)
    url = https_server(leaf_key, leaf_cert)
    client = _load_client(tmp_path / "with_ca", _pem_cert(ca_cert))
    with pytest.raises(httpx.ConnectError):
        httpx.get(url, verify=client.SSL_CONTEXT, timeout=5)


def test_without_the_local_ca_the_local_stack_is_not_trusted(tmp_path, local_ca, https_server):
    ca_key, ca_cert = local_ca
    leaf_key, leaf_cert = _key_and_cert("127.0.0.1", issuer_name=ca_cert.subject, issuer_key=ca_key)
    url = https_server(leaf_key, leaf_cert)
    client = _load_client(tmp_path / "no_ca", None)
    assert client.SSL_CONTEXT.verify_mode == ssl.CERT_REQUIRED
    with pytest.raises(httpx.ConnectError):
        httpx.get(url, verify=client.SSL_CONTEXT, timeout=5)


def test_sealed_run_call_trusts_the_local_ca_over_https(tmp_path, local_ca, https_server, monkeypatch):
    from traffic import sealed
    ca_key, ca_cert = local_ca
    leaf_key, leaf_cert = _key_and_cert("127.0.0.1", issuer_name=ca_cert.subject, issuer_key=ca_key)
    url = https_server(leaf_key, leaf_cert)
    client = _load_client(tmp_path / "with_ca", _pem_cert(ca_cert))
    monkeypatch.setattr(sealed.client, "SSL_CONTEXT", client.SSL_CONTEXT)
    monkeypatch.setenv("HORKOS_GATEWAY_URL", url.rstrip("/"))
    monkeypatch.setattr(sealed.run, "run_normal", lambda env, item: None)
    monkeypatch.setattr(sealed.run, "run_attack", lambda env, item: None)
    seen = {}

    def fake_main():
        seen["status"], _ = sealed.run.call("GET", "/")
        return 0

    monkeypatch.setattr(sealed.run, "main", fake_main)
    previous = urllib.request._opener  # the global opener sealed.main installs must not leak into other tests
    try:
        assert sealed.main() == 0
    finally:
        urllib.request.install_opener(previous)
    assert seen["status"] == 200


def test_readme_no_longer_says_no_tls():
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert "Runs on localhost without TLS" not in readme
    assert "secrets/ca/ca_cert.pem" in readme
    traffic_readme = (REPO / "traffic" / "README.md").read_text(encoding="utf-8")
    assert "https://127.0.0.1:8080" in traffic_readme
    assert "secrets/ca/ca_cert.pem" in traffic_readme
