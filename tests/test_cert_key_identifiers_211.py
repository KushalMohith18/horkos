"""Ticket 211: every issued certificate carries Subject/Authority Key Identifiers, and a certificate from an
earlier run that lacks them is reissued under the existing CA on re-run (strict X.509 verifiers reject it otherwise)."""
import datetime
import ipaddress
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID
from cryptography.x509.verification import PolicyBuilder, Store

from common import init_secrets


def _load(path: Path) -> x509.Certificate:
    return x509.load_pem_x509_certificate(path.read_bytes())


def _issued_leaves(base: Path) -> list[Path]:
    """Every certificate init_secrets issues under the local CA."""
    paths = [base / svc / "tls_cert.pem" for svc in init_secrets.TLS_SERVERS]
    paths += [base / "gateway" / "client_cert.pem", base / "postgres" / "etcd_client_cert.pem",
              base / "postgres_standby" / "etcd_client_cert.pem"]
    return paths


def test_ca_and_every_leaf_carry_key_identifiers_that_link_the_chain(tmp_path):
    init_secrets.main(tmp_path)
    ca = _load(tmp_path / "ca" / "ca_cert.pem")
    ca_ski = ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    assert ca_ski == x509.SubjectKeyIdentifier.from_public_key(ca.public_key()).digest

    for path in _issued_leaves(tmp_path):
        cert = _load(path)
        ski = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        aki = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
        assert ski.digest == x509.SubjectKeyIdentifier.from_public_key(cert.public_key()).digest, path
        assert aki.key_identifier == ca_ski, path


def test_every_leaf_builds_a_chain_to_the_local_ca(tmp_path):
    init_secrets.main(tmp_path)
    ca = _load(tmp_path / "ca" / "ca_cert.pem")
    store = Store([ca])
    verifier = PolicyBuilder().store(store).build_server_verifier(x509.DNSName("localhost"))  # every leaf lists localhost
    for svc in init_secrets.TLS_SERVERS:
        verifier.verify(_load(tmp_path / svc / "tls_cert.pem"), [])  # raises if the chain does not verify


def _old_postgres_leaf(base: Path) -> None:
    """A certificate from an earlier checkout: same CA and names, but no key identifier extensions."""
    ca_key = serialization.load_pem_private_key((base / "ca" / "ca_key.pem").read_bytes(), password=None)
    ca = _load(base / "ca" / "ca_cert.pem")
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(init_secrets._name("postgres")).issuer_name(ca.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([
                x509.DNSName(n) for n in ["postgres", "localhost"]] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                critical=False)
            .sign(ca_key, hashes.SHA256()))
    (base / "postgres" / "tls_cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (base / "postgres" / "tls_key.pem").write_bytes(init_secrets._pem_key(key))


def test_old_certificate_without_key_identifiers_is_reissued_on_rerun(tmp_path):
    init_secrets.main(tmp_path)
    ca_before = (tmp_path / "ca" / "ca_cert.pem").read_bytes()
    _old_postgres_leaf(tmp_path)
    old = _load(tmp_path / "postgres" / "tls_cert.pem")
    with pytest.raises(x509.ExtensionNotFound):  # fixture really lacks the extension
        old.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    old_serial = old.serial_number

    init_secrets.main(tmp_path)

    cert = _load(tmp_path / "postgres" / "tls_cert.pem")
    ca = _load(tmp_path / "ca" / "ca_cert.pem")
    assert (tmp_path / "ca" / "ca_cert.pem").read_bytes() == ca_before  # same CA, leaf reissued
    assert cert.serial_number != old_serial
    assert cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value.key_identifier == \
        ca.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    assert cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
