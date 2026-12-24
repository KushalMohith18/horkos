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
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from common import keys, signing  # noqa: E402
from common.rules import Rule  # noqa: E402

PRODUCTS = Rule(operation="GET /products", method="GET", path="/products", public=True,
                sensitivity="public_read", approved=True)


def percentile(values: list[float], p: float) -> float:
    ordered = sorted(values)
    return ordered[max(0, math.ceil(p / 100 * len(ordered)) - 1)]


async def run(client: httpx.AsyncClient, n: int, rate: float, headers_for) -> tuple[list[float], int]:
    """Sends n GETs /products at `rate` per second. Returns (latencies of ok requests in ms, error count)."""
    latencies: list[float] = []
    errors = 0

    async def one():
        nonlocal errors
        started = time.perf_counter()
        try:
            response = await client.get("/products", headers=headers_for())
            ok = 200 <= response.status_code < 300
        except httpx.HTTPError:
            ok = False
        if ok:
            latencies.append((time.perf_counter() - started) * 1000)
        else:
            errors += 1

    tasks = []
    origin = time.perf_counter()
    for i in range(n):
        delay = origin + i / rate - time.perf_counter()
        if delay > 0:
            await asyncio.sleep(delay)
        tasks.append(asyncio.create_task(one()))
    await asyncio.gather(*tasks)
    return latencies, errors


def report(label: str, latencies: list[float], errors: int, n: int) -> None:
    line = f"{label}: sent={n} ok={len(latencies)} errors={errors}"
    if latencies:
        line += f" p50={percentile(latencies, 50):.2f} ms p99={percentile(latencies, 99):.2f} ms"
    print(line)


async def through_stack(args) -> int:
    secret = Path(args.hmac_file).read_bytes().strip()

    def signed_headers() -> dict:
        ts = str(int(time.time()))
        return {signing.TS_HEADER: ts,
                signing.SIG_HEADER: signing.gateway_signature(secret, ts, "GET", "/products", "", "", b"")}

    limits = httpx.Limits(max_connections=500, max_keepalive_connections=500)
    async with httpx.AsyncClient(base_url=args.url, limits=limits, timeout=10.0) as gw, \
            httpx.AsyncClient(base_url=args.direct_url, limits=limits, timeout=10.0) as direct:
        direct_lat, direct_err = await run(direct, args.n, args.rate, signed_headers)
        gateway_lat, gateway_err = await run(gw, args.n, args.rate, lambda: {})
    return summarise("direct to demo API", direct_lat, direct_err, "through gateway", gateway_lat, gateway_err, args)


async def in_process(args) -> int:
    import fakeredis   # here: the latency container has neither fakeredis nor the demo API

    from common.init_secrets import _keypair
    from demo_api.app import create_app as demo_app
    from gateway.app import create_app as gateway_app

    redis = fakeredis.FakeAsyncRedis(decode_responses=True)
    public_key = _keypair()[1]
    hmac_key = b"in-process-signing-key"
    await redis.set(keys.routes(), json.dumps([PRODUCTS.model_dump()]))
    await redis.incr(keys.routes_version())

    backend = demo_app(public_key=public_key, hmac_key=hmac_key)
    upstream = httpx.AsyncClient(transport=httpx.ASGITransport(app=backend), base_url="http://demo_api")
    app = gateway_app(redis=redis, upstream=upstream, public_key=public_key, hmac_key=hmac_key)

    def signed_headers() -> dict:
        ts = str(int(time.time()))
        return {signing.TS_HEADER: ts,
                signing.SIG_HEADER: signing.gateway_signature(hmac_key, ts, "GET", "/products", "", "", b"")}

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=backend), base_url="http://demo_api") as direct, \
            httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://gateway") as gw:
        direct_lat, direct_err = await run(direct, args.n, args.rate, signed_headers)
        gateway_lat, gateway_err = await run(gw, args.n, args.rate, lambda: {})
    await upstream.aclose()
    await redis.aclose()
    return summarise("direct to demo API (in process)", direct_lat, direct_err,
                     "through gateway (in process)", gateway_lat, gateway_err, args)


def summarise(d_label, d_lat, d_err, g_label, g_lat, g_err, args) -> int:
    print(f"rate={args.rate}/s requests per run={args.n}")
    report(d_label, d_lat, d_err, args.n)
    report(g_label, g_lat, g_err, args.n)
    if d_lat and g_lat:
        print(f"added overhead: p50={percentile(g_lat, 50) - percentile(d_lat, 50):.2f} ms "
              f"p99={percentile(g_lat, 99) - percentile(d_lat, 99):.2f} ms")
    return 1 if (d_err or g_err) else 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", help="gateway base URL, e.g. http://127.0.0.1:18080")
    parser.add_argument("--direct-url", help="demo API base URL (signed requests), for the direct baseline")
    parser.add_argument("--hmac-file", help="gateway HMAC secret file, required with --direct-url")
    parser.add_argument("--n", type=int, default=10000, help="requests per run (default 10000)")
    parser.add_argument("--rate", type=float, default=50.0, help="requests per second (default 50)")
    args = parser.parse_args(argv)
    if bool(args.url) != bool(args.direct_url):
        parser.error("--url and --direct-url must be given together (omit both to measure in process)")
    if args.direct_url and not (args.hmac_file and Path(args.hmac_file).is_file()):
        parser.error("--hmac-file must name the gateway HMAC secret file when --direct-url is given")
    if args.n < 1 or args.rate <= 0:
        parser.error("--n must be at least 1 and --rate above 0")
    return asyncio.run(through_stack(args) if args.url else in_process(args))


if __name__ == "__main__":
    sys.exit(main())
