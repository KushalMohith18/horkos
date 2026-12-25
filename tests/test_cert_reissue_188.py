"""Ticket 188: a leaf certificate whose names no longer match is reissued under the existing CA on re-run."""
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

from common import init_secrets


def _san(cert: x509.Certificate) -> set[str]:
    return set(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))


def _load_cert(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def _key_matches(cert: x509.Certificate, key_path: Path) -> bool:
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    a = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    b = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return a == b


def _write_old_leaf(base: Path, svc: str, sans: list[str]) -> None:
    """Simulates a certificate from an earlier checkout: same CA, names without the newer entries."""
    ca_key = serialization.load_pem_private_key((base / "ca" / "ca_key.pem").read_bytes(), password=None)
    ca_cert = _load_cert(base / "ca" / "ca_cert.pem")
    key = ec.generate_private_key(ec.SECP256R1())
    cert = init_secrets._sign(init_secrets._name(svc), key.public_key(), ca_cert.subject, ca_key, days=365,
                              eku=ExtendedKeyUsageOID.SERVER_AUTH,
                              sans=[x509.DNSName(n) for n in sans] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))])
    (base / svc / "tls_cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (base / svc / "tls_key.pem").write_bytes(init_secrets._pem_key(key))


def test_redis_cert_without_sentinel_names_is_reissued_under_the_same_ca(tmp_path):
    init_secrets.main(tmp_path)
    ca_before = (tmp_path / "ca" / "ca_cert.pem").read_bytes()
    key_before = (tmp_path / "ca" / "ca_key.pem").read_bytes()
    _write_old_leaf(tmp_path, "redis", ["redis", "localhost"])  # predates REDIS_EXTRA_SANS

    init_secrets.main(tmp_path)

    cert = _load_cert(tmp_path / "redis" / "tls_cert.pem")
    ca = _load_cert(tmp_path / "ca" / "ca_cert.pem")
    assert {"redis", "redis_replica", "sentinel1", "sentinel2", "sentinel3", "localhost"} <= _san(cert)
    assert cert.issuer == ca.subject
    cert.verify_directly_issued_by(ca)  # signed by the existing CA, which was not replaced
    assert (tmp_path / "ca" / "ca_cert.pem").read_bytes() == ca_before
    assert (tmp_path / "ca" / "ca_key.pem").read_bytes() == key_before
    assert _key_matches(cert, tmp_path / "redis" / "tls_key.pem")
    assert list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.SERVER_AUTH]


def test_reissue_refreshes_the_ca_copy_the_redis_directory_trusts(tmp_path):
    init_secrets.main(tmp_path)
    _write_old_leaf(tmp_path, "redis", ["redis", "localhost"])

    init_secrets.main(tmp_path)

    assert (tmp_path / "redis" / "ca_cert.pem").read_bytes() == (tmp_path / "ca" / "ca_cert.pem").read_bytes()


def test_rerun_with_matching_names_keeps_the_existing_certificate(tmp_path):
    init_secrets.main(tmp_path)
    before = (tmp_path / "redis" / "tls_cert.pem").read_bytes()
    init_secrets.main(tmp_path)
    assert (tmp_path / "redis" / "tls_cert.pem").read_bytes() == before


def test_mismatch_is_checked_per_service_and_matching_certs_are_kept(tmp_path):
    init_secrets.main(tmp_path)
    _write_old_leaf(tmp_path, "gateway", ["gateway", "localhost"])  # names match the expected set
    gateway_before = (tmp_path / "gateway" / "tls_cert.pem").read_bytes()
    _write_old_leaf(tmp_path, "admin", ["admin"])  # lacks localhost, which every HTTPS service serves

    init_secrets.main(tmp_path)

    assert (tmp_path / "gateway" / "tls_cert.pem").read_bytes() == gateway_before
    admin = _load_cert(tmp_path / "admin" / "tls_cert.pem")
    assert "localhost" in _san(admin)
    assert _key_matches(admin, tmp_path / "admin" / "tls_key.pem")


def test_reissue_keeps_key_files_owner_only(tmp_path):
    import os
    import stat
    init_secrets.main(tmp_path)
    _write_old_leaf(tmp_path, "redis", ["redis", "localhost"])

    init_secrets.main(tmp_path)

    if os.name != "nt":
        assert stat.S_IMODE(os.stat(tmp_path / "redis" / "tls_key.pem").st_mode) == 0o600
