"""Ticket #165: TLS on the internal links. Redis, PostgreSQL and demo_api to payment_fake, plus the dashboard dev proxy.

Layout follows tests/test_tls.py: <base>/<service>/tls_cert.pem and tls_key.pem, CA at <base>/ca/ca_cert.pem.
Verification stays on everywhere: no test accepts an unverified peer.
"""
import re
import sys
import types
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

from common import config, db, init_secrets

ROOT = Path(__file__).resolve().parents[1]
INTERNAL_SERVERS = ["redis", "postgres", "payment_fake"]


@pytest.fixture(scope="module")
def tls_dir(tmp_path_factory):
    base = tmp_path_factory.mktemp("tls165")
    init_secrets.main(base)
    return base


def _cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


@pytest.mark.parametrize("svc", INTERNAL_SERVERS)
def test_internal_server_has_own_certificate_chained_to_ca(tls_dir, svc):
    ca = _cert(tls_dir / "ca" / "ca_cert.pem")
    cert = _cert(tls_dir / svc / "tls_cert.pem")
    assert cert.issuer == ca.subject
    ca.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
    assert ExtendedKeyUsageOID.SERVER_AUTH in list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)


@pytest.mark.parametrize("svc", INTERNAL_SERVERS)
def test_internal_server_certificate_names_its_compose_host(tls_dir, svc):
    # Clients verify the host name they dial: redis, postgres and payment_fake must be DNS SANs.
    cert = _cert(tls_dir / svc / "tls_cert.pem")
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert svc in san.get_values_for_type(x509.DNSName)


@pytest.mark.parametrize("svc", INTERNAL_SERVERS)
def test_internal_server_key_is_not_the_ca_key_and_not_shared(tls_dir, svc):
    key = (tls_dir / svc / "tls_key.pem").read_bytes()
    assert key != (tls_dir / "ca" / "ca_key.pem").read_bytes()
    for other in INTERNAL_SERVERS + ["gateway", "demo_api", "admin"]:
        if other != svc:
            copy = tls_dir / other / "tls_key.pem"
            assert not copy.exists() or copy.read_bytes() != key


def test_redis_url_uses_tls_scheme(tmp_path, monkeypatch):
    (tmp_path / "redis_password").write_text("pw\n")
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    assert config.redis_url().startswith("rediss://")


@pytest.mark.parametrize("module_name", ["gateway.app", "admin.app"])
def test_redis_clients_verify_the_server_against_the_local_ca(tmp_path, monkeypatch, module_name):
    svc = module_name.split(".")[0]
    init_secrets.main(tmp_path)
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path / svc))
    seen = []

    class FakeRedis:
        @classmethod
        def from_url(cls, url, **kwargs):
            seen.append((url, kwargs))
            return object()

    module = __import__(module_name, fromlist=["create_app"])
    monkeypatch.setattr(module, "Redis", FakeRedis, raising=False)
    monkeypatch.setattr("redis.asyncio.from_url", FakeRedis.from_url)
    if svc == "gateway":
        module.create_app(upstream=object(), public_key=b"x", hmac_key=b"y")
    else:
        users = [{"username": "acme-admin", "company": "acme", "role": "admin", "password": "pw-admin-1",
                  "setup_code": "setup-a"}]
        module.create_app(users=users)  # the database is connected on first use
    assert seen, "no redis client built"
    url, kwargs = seen[0]
    assert url.startswith("rediss://")
    assert str(kwargs.get("ssl_ca_certs", "")).endswith("ca_cert.pem")
    assert kwargs.get("ssl_cert_reqs") in ("required", 2)


def test_redis_server_serves_tls_only_with_its_own_certificate():
    text = (ROOT / "docker-compose.yml").read_text()
    redis_block = text.split("  redis:", 1)[1].split("\n  demo_api:", 1)[0]
    for flag in ["--tls-port", "--tls-cert-file", "--tls-key-file", "--tls-ca-cert-file", "--port 0"]:
        assert flag in redis_block, flag
    assert "--port 6379" not in redis_block


def test_postgres_serves_ssl_with_its_own_certificate():
    script = (ROOT / "deploy" / "postgres" / "patroni.sh").read_text()
    assert 'ssl: "on"' in script
    assert "ssl_cert_file: /run/horkos/tls_cert.pem" in script
    # The key is copied to an owner-only file before the server starts, and the server reads only that copy.
    assert 'install -o postgres -g postgres -m 600 "$secrets/tls_key.pem" /run/pgtls/tls_key.pem' in script
    assert "ssl_key_file: /run/pgtls/tls_key.pem" in script


def _fake_psycopg(monkeypatch):
    monkeypatch.setitem(sys.modules, "psycopg", types.SimpleNamespace(connect=lambda **kwargs: kwargs))


def test_service_connections_to_postgres_verify_the_server(tmp_path, monkeypatch):
    (tmp_path / db.PASSWORD_FILES[db.GATEWAY_ROLE]).write_text("s3cret\n")
    (tmp_path / "ca_cert.pem").write_text("placeholder")
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    _fake_psycopg(monkeypatch)
    kwargs = db.connect(db.GATEWAY_ROLE)
    assert kwargs["sslmode"] in ("verify-ca", "verify-full")
    assert str(kwargs["sslrootcert"]).endswith("ca_cert.pem")


def test_migration_connection_to_postgres_verifies_the_server(tmp_path, monkeypatch):
    from common import migrate

    (tmp_path / "postgres_password").write_text("s3cret\n")
    (tmp_path / "ca_cert.pem").write_text("placeholder")
    monkeypatch.setenv("HORKOS_SECRETS_DIR", str(tmp_path))
    captured = {}

    class Conn:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_connect(**kwargs):
        captured.update(kwargs)
        return Conn()

    monkeypatch.setitem(sys.modules, "psycopg", types.SimpleNamespace(connect=fake_connect))
    monkeypatch.setattr(migrate, "migrate", lambda conn: [])
    monkeypatch.setattr(migrate, "provision_logins", lambda conn, secret_dir: None)  # covered by tests/test_db_upgrade.py
    migrate.main()
    assert captured["sslmode"] in ("verify-ca", "verify-full")
    assert str(captured["sslrootcert"]).endswith("ca_cert.pem")


def test_demo_api_calls_payment_fake_over_https():
    source = (ROOT / "demo_api" / "routes_payment.py").read_text()
    assert 'config.env("PAYMENT_URL", "https://payment_fake:8000")' in source
    assert "http://payment_fake" not in source
    compose = (ROOT / "docker-compose.yml").read_text()
    assert 'PAYMENT_URL: "https://payment_fake:8000"' in compose
    assert "PAYMENT_URL: \"http://" not in compose


def test_payment_fake_serves_tls_with_its_certificate():
    cmd = (ROOT / "payment_fake" / "Dockerfile").read_text()
    assert "--ssl-keyfile" in cmd and "--ssl-certfile" in cmd
    assert "/run/horkos/tls_key.pem" in cmd and "/run/horkos/tls_cert.pem" in cmd
    compose = (ROOT / "docker-compose.yml").read_text()
    assert "./secrets/payment_fake:/run/horkos:ro" in compose


def test_dashboard_dev_proxy_targets_https_and_keeps_verification():
    text = (ROOT / "dashboard" / "vite.config.ts").read_text()
    assert "https://localhost:8081" in text
    assert "http://localhost:8081" not in text
    assert not re.search(r"secure\s*:\s*false|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED", text)
