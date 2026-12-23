"""Environment and secret files. Secrets are files in HORKOS_SECRETS_DIR, never env values."""
import os
from pathlib import Path
from urllib.parse import quote

ISSUER = "horkos-demo-api"
AUDIENCE = "horkos-demo"
JWT_ALG = "RS256"


def env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def secret(name: str) -> bytes:
    """Raises if missing: services must not start without their secrets."""
    value = (Path(env("HORKOS_SECRETS_DIR", "/run/horkos")) / name).read_bytes().strip()
    if not value:
        raise RuntimeError(f"empty secret file: {name}")
    return value


def redis_url() -> str:
    password = quote(secret("redis_password").decode(), safe="")
    return f"redis://:{password}@{env('REDIS_HOST', 'redis')}:{env('REDIS_PORT', '6379')}/0"
