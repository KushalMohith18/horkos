"""Latency of GET /products at a fixed request rate (NFR-01). Prints measured numbers only.

Through the running stack, from inside its internal network (the demo API is not published):
    docker compose -f docker-compose.yml -f docker-compose.measure.yml run --rm --no-deps latency

In process (no Docker; the gateway and demo API run in this process with fakeredis):
    python traffic/latency.py
Client, gateway, demo API and Redis then share one event loop. When that saturates, requests queue and p99 grows to
seconds. Such a figure says nothing about the stack.

Exits 1 if any request fails (transport error or non-2xx status).
"""
import argparse
import asyncio
import json
import math
import ssl
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import keys, signing  # noqa: E402
from common.rules import Rule  # noqa: E402

PROTECTED_EMAIL = "c1@acme.test"  # seeded acme customer: the protected GET /me is sent as this user
PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)
# The protected run keeps the stack's real per-user limit (default 120 per minute): 1 rps is 60 per minute, so the
# gateway never answers 429. No raised limit, no bypass.
ME = Rule(operation="GET /me", method="GET", path="/me", public=False, roles=["customer"], sensitivity="normal",
          approved=True)
ME_RATE = 1.0    # requests per second for GET /me
ME_N = 300       # requests for GET /me (a 300 s run)
ME_RATE_MAX = 2.0  # 120 per minute: the default limit; above it the run would be refused


def tls_context(ca_file: str) -> ssl.SSLContext:
    """Verifies the server against the stack CA. Verification is never switched off."""
    return ssl.create_default_context(cafile=ca_file)


def percentile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(p / 100 * len(ordered)) - 1)]


async def probe(client: httpx.AsyncClient, headers: dict, path: str = "/products") -> float | None:
    """One GET of `path`: latency in ms if it succeeded, None otherwise."""
    started = time.perf_counter()
    try:
        response = await client.get(path, headers=headers)
    except httpx.HTTPError:
        return None
    if not 200 <= response.status_code < 300:
        return None
    return (time.perf_counter() - started) * 1000


async def run_paired(direct: httpx.AsyncClient, gw: httpx.AsyncClient, n: int, rate: float,
                     direct_headers, gateway_headers, path: str = "/products") -> tuple[list[float | None], list[float | None]]:
    """Sends n pairs at `rate` per second: each pair is one direct and one gateway request fired together, so the
    added time is a difference of two requests sent at the same moment, not of two separate runs' percentiles."""
    direct_lat: list[float | None] = [None] * n
    gateway_lat: list[float | None] = [None] * n

    async def pair(i: int):
        direct_lat[i], gateway_lat[i] = await asyncio.gather(
            probe(direct, direct_headers(), path), probe(gw, gateway_headers(), path))

    tasks = []
    origin = time.perf_counter()
    for i in range(n):
        delay = origin + i / rate - time.perf_counter()
        if delay > 0:
            await asyncio.sleep(delay)
        tasks.append(asyncio.create_task(pair(i)))
    await asyncio.gather(*tasks)
    return direct_lat, gateway_lat


def report(label: str, latencies: list[float | None], n: int) -> None:
    ok = [x for x in latencies if x is not None]
    line = f"{label}: sent={n} ok={len(ok)} errors={n - len(ok)}"
    if ok:
        line += f" p50={percentile(ok, 50):.2f} ms p99={percentile(ok, 99):.2f} ms"
    print(line)


async def sign_in(gw: httpx.AsyncClient, args) -> str:
    """The stack's normal sign-in with the seeded test account: password, then the OTP from the test route.
    Returns the access token, which is never printed. Errors name the step and status, not the body."""
    passwords = json.loads(Path(args.demo_users_file).read_text(encoding="utf-8"))
    test_key = Path(args.test_key_file).read_text(encoding="utf-8").strip()

    async def call(method: str, url: str, label: str, **kwargs) -> dict:
        response = await gw.request(method, url, **kwargs)
        if response.status_code >= 300:
            raise RuntimeError(f"{label} failed with HTTP {response.status_code}")
        return response.json()

    challenge = (await call("POST", "/auth/login", "POST /auth/login",
                            json={"email": PROTECTED_EMAIL, "password": passwords[PROTECTED_EMAIL]}))["challenge_id"]
    code = (await call("GET", f"/test/otp/{challenge}", "GET /test/otp/{id}",
                       headers={"X-Test-Key": test_key}))["code"]
    return (await call("POST", "/auth/otp", "POST /auth/otp",
                       json={"challenge_id": challenge, "code": code}))["access_token"]


async def through_stack(args) -> int:
    secret = Path(args.hmac_file).read_bytes().strip()

    def signed_headers(path: str = "/products", auth: str = "") -> dict:
        ts = str(int(time.time()))
        headers = {signing.TS_HEADER: ts,
                   signing.SIG_HEADER: signing.gateway_signature(secret, ts, "GET", path, "", auth, b"")}
        if auth:
            headers["Authorization"] = auth
        return headers

    limits = httpx.Limits(max_connections=500, max_keepalive_connections=500)
    async with httpx.AsyncClient(base_url=args.url, limits=limits, timeout=10.0,
                                 verify=tls_context(args.ca_file)) as gw, \
            httpx.AsyncClient(base_url=args.direct_url, limits=limits, timeout=10.0,
                              verify=tls_context(args.ca_file),
                              cert=(args.client_cert, args.client_key)) as direct:
        try:
            authorization = f"Bearer {await sign_in(gw, args)}"
        except (RuntimeError, OSError, ValueError, KeyError) as exc:   # no token, no protected run: fail, do not guess
            print(f"sign-in for the protected run: {exc}", file=sys.stderr)
            return 1
        direct_lat, gateway_lat = await run_paired(direct, gw, args.n, args.rate, signed_headers, lambda: {})
        # protected route: GET /me with the bearer token the gateway verifies (NFR-01)
        me_direct, me_gateway = await run_paired(
            direct, gw, args.me_n, args.me_rate,
            lambda: signed_headers("/me", authorization), lambda: {"Authorization": authorization}, path="/me")
    code = summarise("direct to demo API", direct_lat, "through gateway", gateway_lat, args.rate, args.n)
    protected = summarise("protected GET /me direct to demo API", me_direct,
                          "protected GET /me through gateway", me_gateway, args.me_rate, args.me_n)
    return 1 if code or protected else 0


async def in_process(args) -> int:
    import fakeredis   # here: the latency container has neither fakeredis nor the demo API
    import jwt

    from common import config
    from common.init_secrets import _keypair
    from demo_api.app import create_app as demo_app
    from gateway import rebuild
    from gateway.app import create_app as gateway_app

    redis = fakeredis.FakeAsyncRedis(decode_responses=True)
    private_key, public_key = _keypair()
    hmac_key = b"in-process-signing-key"
    await redis.set(keys.routes(), json.dumps([PRODUCTS.model_dump(), ME.model_dump()]))
    await redis.incr(keys.routes_version())
    # the protected route needs the company's own table and mode, as the admin service publishes them
    await redis.set(keys.rules("acme"), json.dumps([ME.model_dump()]))
    await redis.hset(keys.settings("acme"), mapping={"mode": "block"})
    await redis.hincrby(keys.settings("acme"), "config_version", 1)
    await redis.set(rebuild.ready_key("acme"), await rebuild.run_id(redis))   # the durable-state rebuild marker (#32)

    backend = demo_app(public_key=public_key, hmac_key=hmac_key, private_key=private_key)
    upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=public_key, hmac_key=hmac_key)

    now = int(time.time())
    token = jwt.encode({"iss": config.ISSUER, "aud": config.AUDIENCE, "iat": now, "exp": now + 600,
                        "sub": "u-acme-c1", "company": "acme", "role": "customer",
                        "sid": "latency-session", "jti": "latency-token"}, private_key, algorithm=config.JWT_ALG)
    authorization = f"Bearer {token}"

    def signed_headers(path: str = "/products", auth: str = "") -> dict:
        ts = str(int(time.time()))
        headers = {signing.TS_HEADER: ts,
                   signing.SIG_HEADER: signing.gateway_signature(hmac_key, ts, "GET", path, "", auth, b"")}
        if auth:
            headers["Authorization"] = auth
        return headers

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=backend), base_url="http://demo_api") as direct, \
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as gw:
        direct_lat, gateway_lat = await run_paired(direct, gw, args.n, args.rate, signed_headers, lambda: {})
        code = summarise("direct to demo API (in process)", direct_lat,
                         "through gateway (in process)", gateway_lat, args.rate, args.n)
        # protected route: GET /me with a verified JWT, so the probe measures the identity path too (NFR-01)
        me_direct, me_gateway = await run_paired(
            direct, gw, args.me_n, args.me_rate,
            lambda: signed_headers("/me", authorization), lambda: {"Authorization": authorization}, path="/me")
    await upstream.aclose()
    await redis.aclose()
    protected = summarise("protected GET /me direct to demo API (in process)", me_direct,
                          "protected GET /me through gateway (in process)", me_gateway, args.me_rate, args.me_n)
    return 1 if code or protected else 0


def summarise(d_label, d_lat, g_label, g_lat, rate: float, n: int) -> int:
    print(f"rate={rate}/s requests per run={n}")
    report(d_label, d_lat, n)
    report(g_label, g_lat, n)
    added = [g - d for d, g in zip(d_lat, g_lat) if d is not None and g is not None]
    if added:
        print(f"added overhead: p50={percentile(added, 50):.2f} ms p99={percentile(added, 99):.2f} ms "
              f"(paired, n={len(added)})")
    return 1 if any(x is None for x in d_lat + g_lat) else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", help="gateway base URL, e.g. http://127.0.0.1:18080")
    parser.add_argument("--direct-url", help="demo API base URL (signed requests), for the direct baseline")
    parser.add_argument("--hmac-file", help="gateway HMAC secret file, required with --direct-url")
    parser.add_argument("--demo-users-file", help="seeded demo accounts (email: password), required with --direct-url")
    parser.add_argument("--test-key-file", help="test key for the OTP test route, required with --direct-url")
    parser.add_argument("--ca-file", help="stack CA certificate to verify the HTTPS servers, required with --url")
    parser.add_argument("--client-cert", help="gateway client certificate for demo API mTLS, required with --direct-url")
    parser.add_argument("--client-key", help="gateway client key for demo API mTLS, required with --direct-url")
    parser.add_argument("--n", type=int, default=10000, help="requests per run (default 10000)")
    parser.add_argument("--rate", type=float, default=50.0, help="requests per second (default 50)")
    parser.add_argument("--me-n", type=int, default=ME_N, help=f"protected GET /me requests per run (default {ME_N})")
    parser.add_argument("--me-rate", type=float, default=ME_RATE,
                        help=f"protected GET /me requests per second (default {ME_RATE}, at most {ME_RATE_MAX})")
    args = parser.parse_args(argv)
    if not 0 < args.me_rate <= ME_RATE_MAX or args.me_n < 1:
        parser.error(f"--me-rate must be above 0 and at most {ME_RATE_MAX:g} (the default 120 per minute limit)")
    if bool(args.url) != bool(args.direct_url):
        parser.error("--url and --direct-url must be given together (omit both to measure in process)")
    if args.direct_url and not (args.hmac_file and Path(args.hmac_file).is_file()):
        parser.error("--hmac-file must name the gateway HMAC secret file when --direct-url is given")
    if args.direct_url and not (args.demo_users_file and args.test_key_file):
        parser.error("--demo-users-file and --test-key-file are required when --direct-url is given")
    if args.url and not (args.ca_file and Path(args.ca_file).is_file()):
        parser.error("--ca-file must name the stack CA certificate when --url is given")
    if args.direct_url and not (args.client_cert and args.client_key):
        parser.error("--client-cert and --client-key are required when --direct-url is given")
    if args.n < 1 or args.rate <= 0:
        parser.error("--n must be at least 1 and --rate above 0")
    return asyncio.run(through_stack(args) if args.url else in_process(args))


if __name__ == "__main__":
    sys.exit(main())
