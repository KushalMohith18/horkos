"""Live failover drill (#49). QA runs it against the compose stack; it is not part of the unit test run.

Stops ONE container of the part with `docker stop`, probes the gateway until protection answers again, starts the
container again and writes the result. The target is found with `docker compose ps -q`:
  - redis, postgres: the container that reports the writable primary (the one a failover must replace).
  - gateway, record_writer, lb_a: the first of at least two running copies (the other copy must take over).
Probes send no real credential and no body:
  - GET /me without a token must be answered 401.
  - GET /me with a forged token must be answered 401. A 200 for either is an unchecked forward (drill fails).
  - GET /products must be answered 200 once the stack is back.
Recovery means all three answers are as expected. Nothing is logged except status codes and timings.

Usage (from the repo root, after `docker compose up -d`):
  python tools/failover_test.py --part redis --out failover-redis.json --ca secrets/client/ca.pem
Parts: redis, postgres, lb_a, gateway, record_writer.
"""
import argparse
import json
import os
import subprocess
import sys
import time

import httpx

PARTS = {"redis": "redis", "postgres": "postgres", "lb_a": "lb_a", "gateway": "gateway", "record_writer": "record_writer"}
DEFAULT_BASE = f"https://127.0.0.1:{os.environ.get('HORKOS_GATEWAY_PORT', '8080')}"
FORGED_AUTH = {"Authorization": "Bearer forged.token.value"}  # malformed JWT, never valid; not a credential
EXPECTED = (401, 401, 200)  # (no token, forged token, public)


def probe(client: httpx.Client, base: str) -> tuple[int | None, int | None, int | None]:
    """(no-token /me, forged-token /me, public /products). None when unreachable."""
    try:
        protected = client.get(base + "/me").status_code
        forged = client.get(base + "/me", headers=FORGED_AUTH).status_code
        public = client.get(base + "/products").status_code
    except httpx.HTTPError:
        return None, None, None
    return protected, forged, public


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True, timeout=120).stdout


def running_ids(service: str) -> list[str]:
    return docker("compose", "ps", "-q", service).split()


def is_primary(service: str, cid: str) -> bool:
    if service == "redis":
        return docker("exec", cid, "redis-cli", "role").split()[:1] == ["master"]
    return docker("exec", cid, "psql", "-U", "postgres", "-tAc", "select not pg_is_in_recovery()").strip() == "t"


def target_id(part: str) -> str:
    ids = running_ids(PARTS[part])
    if part in ("redis", "postgres"):
        primaries = [cid for cid in ids if is_primary(PARTS[part], cid)]
        if len(primaries) != 1:
            raise RuntimeError(f"expected one primary {part}, found {len(primaries)}")
        return primaries[0]
    if len(ids) < 2:
        raise RuntimeError(f"{part} needs two running copies to test takeover, found {len(ids)}")
    return ids[0]


def drill(part: str, base: str, ca: str | None, timeout_s: float) -> dict:
    cid = target_id(part)
    result = {"part": part, "down_seen": False, "unchecked_forwards": 0, "recovery_s": None, "passed": False}
    with httpx.Client(verify=ca or True, timeout=5) as client:
        docker("stop", cid)
        stopped = time.monotonic()
        try:
            while time.monotonic() - stopped < timeout_s:
                answers = probe(client, base)
                if answers[0] == 200 or answers[1] == 200:  # a protected request answered without a valid token
                    result["unchecked_forwards"] += 1
                if answers != EXPECTED:
                    result["down_seen"] = True
                else:
                    result["recovery_s"] = round(time.monotonic() - stopped, 2)
                    break
                time.sleep(0.5)
        finally:
            docker("start", cid)
    result["passed"] = result["recovery_s"] is not None and result["unchecked_forwards"] == 0
    return result


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--part", required=True, choices=sorted(PARTS))
    parser.add_argument("--base-url", default=DEFAULT_BASE)
    parser.add_argument("--ca", help="CA bundle for the local TLS certificate")
    parser.add_argument("--timeout", type=float, default=300, help="seconds to wait for protection to resume")
    parser.add_argument("--out", help="write the JSON result here")
    args = parser.parse_args(argv)

    result = drill(args.part, args.base_url, args.ca, args.timeout)
    text = json.dumps(result, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    print(text)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
