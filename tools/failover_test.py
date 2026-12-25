"""Live failover drill (#49). QA runs it against the compose stack; it is not part of the unit test run.

Stops one part with `docker compose stop`, probes the gateway until protection resumes, starts the part again and
writes the result. Probes send no token and no body:
  - GET /me without a token must be answered 401 (checked). Any 200 while a part is down is an unchecked forward.
  - GET /products must be answered 200 once the stack is back.
Nothing is logged except status codes and timings.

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


def probe(client: httpx.Client, base: str) -> tuple[int | None, int | None]:
    """(status of the unauthenticated protected probe, status of the public probe). None when unreachable."""
    try:
        protected = client.get(base + "/me").status_code
        public = client.get(base + "/products").status_code
    except httpx.HTTPError:
        return None, None
    return protected, public


def compose(action: str, service: str) -> None:
    subprocess.run(["docker", "compose", action, service], check=True, timeout=120)


def drill(part: str, base: str, ca: str | None, timeout_s: float) -> dict:
    service = PARTS[part]
    result = {"part": part, "down_seen": False, "unchecked_forwards": 0, "recovery_s": None, "passed": False}
    with httpx.Client(verify=ca or True, timeout=5) as client:
        compose("stop", service)
        stopped = time.monotonic()
        try:
            while time.monotonic() - stopped < timeout_s:
                protected, public = probe(client, base)
                if protected == 200:               # a protected request answered without a token: never acceptable
                    result["unchecked_forwards"] += 1
                if protected != 401 or public != 200:
                    result["down_seen"] = True
                elif result["down_seen"]:          # healthy again after the outage
                    result["recovery_s"] = round(time.monotonic() - stopped, 2)
                    break
                time.sleep(0.5)
        finally:
            compose("start", service)
    result["passed"] = result["recovery_s"] is not None and result["unchecked_forwards"] == 0 and result["down_seen"]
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
