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


def ca_file() -> str:
    """Local CA that signs every internal TLS certificate. Each service has its own copy in its secrets directory."""
    return f"{env('HORKOS_SECRETS_DIR', '/run/horkos')}/ca_cert.pem"


def redis_url() -> str:
    password = quote(secret("redis_password").decode(), safe="")
    return f"rediss://:{password}@{env('REDIS_HOST', 'redis')}:{env('REDIS_PORT', '6379')}/0"


def redis_tls() -> dict:
    """Pass with redis_url(): the server certificate must chain to the local CA."""
    return {"ssl_ca_certs": ca_file(), "ssl_cert_reqs": "required"}


def redis_client(**kwargs):
    """Async client for the current primary. REDIS_SENTINELS=host:port,... (set in compose) asks Sentinel for the
    primary on each reconnect, so a failover needs no restart. Unset: one fixed host from REDIS_HOST."""
    import redis.asyncio as aioredis
    from redis.asyncio.sentinel import Sentinel

    raw = env("REDIS_SENTINELS", "")
    if not raw:
        return aioredis.from_url(redis_url(), **redis_tls(), **kwargs)
    hosts = [(h, int(p)) for h, p in (item.rsplit(":", 1) for item in raw.split(","))]
    password = secret("redis_password").decode()
    tls = {"ssl": True, **redis_tls()}          # Sentinel and the primary both speak TLS with the local CA
    sentinel = Sentinel(hosts, sentinel_kwargs={"password": password, **tls, "socket_timeout": 1.0},
                        password=password, **tls)
    return sentinel.master_for(env("REDIS_SENTINEL_SERVICE", "horkos-primary"), **kwargs)
