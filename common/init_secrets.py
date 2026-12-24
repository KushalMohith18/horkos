"""Creates secrets at first start, one directory per consumer. Existing files are kept.

Run: python -m common.init_secrets <base_dir>
"""
import json
import secrets
import sys
from pathlib import Path

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from common.seed import COMPANIES, USERS

# file -> directories that receive it (least privilege)
LAYOUT = {
    "jwt_private.pem": ["demo_api"],
    "jwt_public.pem": ["demo_api", "gateway"],
    "gateway_hmac": ["gateway", "demo_api"],
    "webhook_hmac": ["gateway", "payment_fake"],
    "signals_hmac": ["gateway"],  # keys the device and network digests; rotating it causes one false DEVICE_CHANGED flag per user
    "payment_api_key": ["demo_api", "payment_fake"],
    "redis_password": ["redis", "gateway", "admin"],
    "demo_users.json": ["demo_api", "client"],
    "test_key": ["demo_api", "client"],
    "dashboard_users.json": ["admin", "client"],
    "dashboard_setup_codes.json": ["admin", "client"],  # second secret needed at first sign-in
    "admin_mfa_key": ["admin"],  # encrypts TOTP secrets, kept outside the database
    "postgres_password": ["postgres"],  # superuser, used only to create roles and schema
    "pg_gateway_password": ["postgres", "gateway"],
    "pg_writer_password": ["postgres", "record_writer"],
    "pg_admin_password": ["postgres", "admin"],
    "pg_horkos_admin_owner_password": ["postgres", "admin"],  # API owner login, no company
}
# One login per company for gateway and admin (common/pg_init.sh), so each session is bound to its company in the database.
# The record writer has no per-company login: it is one trusted component (see common/schema.sql).
for _company in COMPANIES:
    LAYOUT[f"pg_horkos_gateway_{_company}_password"] = ["postgres", "gateway"]
    LAYOUT[f"pg_horkos_admin_{_company}_password"] = ["postgres", "admin"]


def _keypair() -> tuple[bytes, bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return private, public


def _new(name: str) -> bytes:
    if name == "demo_users.json":
        return json.dumps({u["email"]: secrets.token_urlsafe(12) for u in USERS}, indent=2).encode()
    if name == "dashboard_users.json":
        return json.dumps([{"username": f"{c}-{role}", "company": c, "role": role, "password": secrets.token_urlsafe(12)}
                           for c in COMPANIES for role in ("admin", "viewer")], indent=2).encode()
    if name == "dashboard_setup_codes.json":
        return json.dumps({f"{c}-{role}": secrets.token_urlsafe(12)
                           for c in COMPANIES for role in ("admin", "viewer")}, indent=2).encode()
    if name == "admin_mfa_key":
        return Fernet.generate_key()
    return secrets.token_hex(32).encode()


def main(base: Path) -> None:
    values: dict[str, bytes] = {}
    for name, dirs in LAYOUT.items():
        found = next((base / d / name for d in dirs if (base / d / name).exists()), None)
        if found:
            values[name] = found.read_bytes()
    if "jwt_private.pem" not in values or "jwt_public.pem" not in values:
        values["jwt_private.pem"], values["jwt_public.pem"] = _keypair()
    for name, dirs in LAYOUT.items():
        value = values.get(name) or _new(name)
        for d in dirs:
            (base / d).mkdir(parents=True, exist_ok=True)
            (base / d / name).write_bytes(value)
    print("secrets ready")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
