"""Creates secrets at first start, one directory per consumer. Existing files are kept.

Run: python -m common.init_secrets <base_dir>
"""
import ipaddress
import json
import os
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from common.seed import COMPANIES, USERS

TLS_SERVERS = ["gateway", "demo_api", "admin", "payment_fake", "redis", "postgres", "postgres_standby", "etcd1", "etcd2", "etcd3", "shop"]  # each serves TLS with its own certificate
KEY_OWNER_UID = 10001  # uid the service containers run as (Dockerfiles: useradd --uid 10001)
KEY_OWNER_UIDS = {"postgres": 70, "postgres_standby": 70, "etcd1": 0, "etcd2": 0, "etcd3": 0}  # postgres:17-alpine runs as uid 70; quay.io/coreos/etcd runs as root
# The redis certificate is also served by the replica and the Sentinels, and clients verify the host name they dial
REDIS_EXTRA_SANS = ["redis_replica", "sentinel1", "sentinel2", "sentinel3"]
# Fixed addresses on the internal network (docker-compose.yml): redis, replica, sentinel1-3
REDIS_IPS = ["198.18.250.2", "198.18.250.3", "198.18.250.4", "198.18.250.5", "198.18.250.6"]

# file -> directories that receive it (least privilege)
LAYOUT = {
    "jwt_private.pem": ["demo_api"],
    "jwt_public.pem": ["demo_api", "gateway"],
    "gateway_hmac": ["gateway", "demo_api"],
    "webhook_hmac": ["gateway", "payment_fake"],
    "alert_hmac": ["record_writer"],  # signs alert webhooks sent by the event writer
    "signals_hmac": ["gateway"],  # keys the device and network digests; rotating it causes one false DEVICE_CHANGED flag per user
    "payment_api_key": ["demo_api", "payment_fake"],
    "redis_password": ["redis", "gateway", "admin", "record_writer"],
    "demo_users.json": ["demo_api", "client"],
    "test_key": ["demo_api", "client"],
    "dashboard_users.json": ["admin", "client"],
    "dashboard_setup_codes.json": ["admin", "client"],  # second secret needed at first sign-in
    "admin_mfa_key": ["admin"],  # encrypts TOTP secrets, kept outside the database
    # Both PostgreSQL nodes run the same Patroni script and may bootstrap the cluster, so both get every database secret.
    "postgres_password": ["postgres", "postgres_standby"],  # superuser, used only to create roles and schema
    "pg_replicator_password": ["postgres", "postgres_standby"],  # streaming replication, created by Patroni at bootstrap
    "patroni_api_password": ["postgres", "postgres_standby"],  # basic auth for the Patroni REST API unsafe endpoints
    "pg_gateway_password": ["postgres", "postgres_standby", "gateway"],
    "pg_writer_password": ["postgres", "postgres_standby", "record_writer", "admin"],  # the record writer service (writer/)
    "pg_admin_password": ["postgres", "postgres_standby", "admin"],
    "pg_horkos_admin_owner_password": ["postgres", "postgres_standby", "admin"],  # API owner login, no company
}
# One login per company for gateway and admin (common/pg_init.sh), so each session is bound to its company in the database.
# The record writer has no per-company login: it is one trusted component (see common/schema.sql).
for _company in COMPANIES:
    LAYOUT[f"pg_horkos_gateway_{_company}_password"] = ["postgres", "postgres_standby", "gateway"]
    LAYOUT[f"pg_horkos_admin_{_company}_password"] = ["postgres", "postgres_standby", "admin"]


def _keypair() -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return private, public


def _new(name: str) -> bytes:
    if name == "demo_users.json":
        return json.dumps({u["email"]: secrets.token_urlsafe(12) for u in USERS}, indent=2).encode()
    if name == "dashboard_users.json":
        users = [{"username": f"{c}-{role}", "company": c, "role": role, "password": secrets.token_urlsafe(12)}
                 for c in COMPANIES for role in ("admin", "viewer")]
        return json.dumps(users + [_owner_entry()], indent=2).encode()
    if name == "dashboard_setup_codes.json":
        return json.dumps({f"{c}-{role}": secrets.token_urlsafe(12)
                           for c in COMPANIES for role in ("admin", "viewer")} | {API_OWNER: secrets.token_urlsafe(12)},
                          indent=2).encode()
    if name == "admin_mfa_key":
        return Fernet.generate_key()
    return secrets.token_hex(32).encode()


API_OWNER = "api-owner"  # the first API owner: no company, owns account management and identifier mapping


def _owner_entry() -> dict:
    return {"username": API_OWNER, "company": None, "role": "api_owner", "password": secrets.token_urlsafe(12)}


def _ensure_api_owner(values: dict[str, bytes]) -> None:
    """Existing stacks predate the API owner: add it to their account files, keep everything else."""
    if "dashboard_users.json" not in values:
        return
    users = json.loads(values["dashboard_users.json"])
    if any(u["role"] == "api_owner" for u in users):
        return
    codes = json.loads(values["dashboard_setup_codes.json"] if "dashboard_setup_codes.json" in values
                       else _new("dashboard_setup_codes.json"))  # missing file: company accounts need codes too
    users.append(_owner_entry())
    codes[API_OWNER] = secrets.token_urlsafe(12)
    values["dashboard_users.json"] = json.dumps(users, indent=2).encode()
    values["dashboard_setup_codes.json"] = json.dumps(codes, indent=2).encode()


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _sign(subject: x509.Name, pub, issuer: x509.Name, issuer_key, days: int, *, ca: bool = False,
          eku=None, sans=None) -> x509.Certificate:
    now = datetime.now(timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(pub)
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=days))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
               # strict X.509 verifiers (Python 3.14 in the postgres image) reject certificates without key identifiers
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False))
    if ca:
        builder = builder.add_extension(x509.KeyUsage(
            digital_signature=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False),
            critical=True)
    if eku:
        # Accepts one usage or a list; the etcd members need serverAuth and clientAuth together.
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku if isinstance(eku, (list, tuple)) else [eku]), critical=False)
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def _write(path: Path, data: bytes, private: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if private:  # created owner-only; never world-readable, even briefly
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
    else:
        path.write_bytes(data)


def _pem_key(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _covers(cert_path: Path, sans: list) -> bool:
    """False when the existing certificate does not parse, lacks an expected name, or has no authority key identifier
    (issued before #211), so it is reissued under the same CA."""
    try:
        cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
        cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    except (ValueError, x509.ExtensionNotFound):
        return False
    try:
        names = set(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound:
        names = set()
    return set(sans) <= names


def _has_ski(cert_path: Path) -> bool:
    """False for a CA issued before key identifiers were added: it is replaced, so every leaf is re-issued under it."""
    try:
        x509.load_pem_x509_certificate(cert_path.read_bytes()).extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    except (ValueError, x509.ExtensionNotFound):
        return False
    return True


def _tls(base: Path) -> None:
    """Local CA, one server certificate per HTTPS service, and the gateway client certificate for mutual TLS.
    The CA key stays in ca/ and is never copied. Existing material is kept; a new CA re-issues every leaf."""
    ca_key_path, ca_cert_path = base / "ca" / "ca_key.pem", base / "ca" / "ca_cert.pem"
    fresh = not (ca_key_path.exists() and ca_cert_path.exists()) or not _has_ski(ca_cert_path)
    if fresh:
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_name = _name("Horkos local CA")
        ca_cert = _sign(ca_name, ca_key.public_key(), ca_name, ca_key, days=3650, ca=True)
        _write(ca_cert_path, ca_cert.public_bytes(serialization.Encoding.PEM))
        _write(ca_key_path, _pem_key(ca_key), private=True)
    ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
    ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)

    def leaf(dir_: str, cn: str, eku, sans, name: str) -> None:
        cert_path, key_path = base / dir_ / f"{name}_cert.pem", base / dir_ / f"{name}_key.pem"
        if fresh or not (cert_path.exists() and key_path.exists()) or not _covers(cert_path, sans or []):
            key = ec.generate_private_key(ec.SECP256R1())
            cert = _sign(_name(cn), key.public_key(), ca_cert.subject, ca_key, days=365, eku=eku, sans=sans)
            _write(cert_path, cert.public_bytes(serialization.Encoding.PEM))
            _write(key_path, _pem_key(key), private=True)
        _write(base / dir_ / "ca_cert.pem", ca_pem)

    _write(base / "payment_fake" / "ca_cert.pem", ca_pem)  # verifies the gateway webhook endpoint, no key
    _write(base / "record_writer" / "ca_cert.pem", ca_pem)  # verifies redis and postgres TLS, no key
    for svc in TLS_SERVERS:
        extra = REDIS_EXTRA_SANS if svc == "redis" else []
        ips = ["127.0.0.1", *(REDIS_IPS if svc == "redis" else [])]
        sans = [x509.DNSName(n) for n in [svc, *extra, "localhost"]] + [x509.IPAddress(ipaddress.ip_address(ip)) for ip in ips]
        # etcd members also dial each other on the peer port, so they need client auth as well as server auth
        ekus = [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH] if svc.startswith("etcd") else [ExtendedKeyUsageOID.SERVER_AUTH]
        leaf(svc, svc, ekus, sans, "tls")
    leaf("gateway", "horkos-gateway-client", [ExtendedKeyUsageOID.CLIENT_AUTH], None, "client")
    for node in ("postgres", "postgres_standby"):  # Patroni presents this certificate to etcd (client certificate auth)
        leaf(node, f"horkos-{node}-etcd-client", [ExtendedKeyUsageOID.CLIENT_AUTH], None, "etcd_client")
    # Load balancers get their own directory, so Docker never bind-mounts a file init has not written yet (#189)
    for name in ("tls_cert.pem", "tls_key.pem", "ca_cert.pem"):
        _write(base / "lb" / name, (base / "gateway" / name).read_bytes(), private=name == "tls_key.pem")
    _own_keys(base)


def _own_keys(base: Path) -> None:
    """Run as root (init container): each service's own keys go to its uid, mode stays 0600. The CA key stays root-only."""
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    for svc in TLS_SERVERS:
        os.chown(base / svc / "tls_key.pem", KEY_OWNER_UIDS.get(svc, KEY_OWNER_UID), -1)
    os.chown(base / "gateway" / "client_key.pem", KEY_OWNER_UID, -1)
    os.chown(base / "lb" / "tls_key.pem", KEY_OWNER_UID, -1)  # same owner as the gateway key it copies


def main(base: Path) -> None:
    _tls(base)
    values: dict[str, bytes] = {}
    for name, dirs in LAYOUT.items():
        found = next((base / d / name for d in dirs if (base / d / name).exists()), None)
        if found:
            values[name] = found.read_bytes()
    if "jwt_private.pem" not in values or "jwt_public.pem" not in values:
        values["jwt_private.pem"], values["jwt_public.pem"] = _keypair()
    _ensure_api_owner(values)
    for name, dirs in LAYOUT.items():
        value = values.get(name) or _new(name)
        for d in dirs:
            (base / d).mkdir(parents=True, exist_ok=True)
            (base / d / name).write_bytes(value)
    print("secrets ready")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
