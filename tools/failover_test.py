"""Live failover drill (#49). QA runs it against the compose stack; it is not part of the unit test run.

Stops ONE container of the part with `docker stop`, probes the gateway until protection answers again, starts the
container again and writes the result. Targets (compose service names):
  - redis: redis or redis_replica, whichever reports the writable master (TLS and password, read inside the container).
  - postgres: postgres or postgres_standby, whichever is not in recovery.
  - lb_a: the single lb_a container; lb_b must be running so the edge still answers.
  - gateway: the first of at least two running copies (the other copy must take over).
  - record_writer: the copy that holds the writer advisory lock (found by client address). Recovery also needs
    the lock taken by another running copy.
Probes send no real credential except the signed-in token QA passes in a file (never logged):
  - GET /me without a token must be answered 401.
  - GET /me with a forged token must be answered 401. A 200 for either is an unchecked forward (drill fails).
  - GET /me with the signed-in token must be answered 200 (protection serves the real user again).
  - GET /me with the same token, signature altered, must be answered 401.
  - GET /products must be answered 200 once the stack is back.
Recovery means all five answers are as expected and, for record_writer, the lock moved. Nothing is logged except
status codes and timings. Before stopping, the probes must already give the expected answers (no silent pass).

Usage (from the repo root, after `docker compose up -d`):
  python tools/failover_test.py --part redis --token-file secrets/client/drill_token --out failover-redis.json --ca secrets/client/ca.pem
Parts: redis, postgres, lb_a, gateway, record_writer.
"""
import argparse
import json
import os
import subprocess
import sys
import time

import httpx

PARTS = {
    "redis": ["redis", "redis_replica"],
    "postgres": ["postgres", "postgres_standby"],
    "lb_a": ["lb_a"],
    "gateway": ["gateway"],
    "record_writer": ["record_writer"],
}
DEFAULT_BASE = f"https://127.0.0.1:{os.environ.get('HORKOS_GATEWAY_PORT', '8080')}"
FORGED_AUTH = {"Authorization": "Bearer forged.token.value"}  # malformed JWT, never valid; not a credential
# no token, forged token, signed-in token, signed-in token with altered signature, public
EXPECTED = (401, 401, 200, 401, 200)
WRITER_LOCK = 0x686F726B  # same key as admin/store.py: one active record writer across all copies
LOCK_HOLDER_SQL = (
    "select a.client_addr from pg_locks l join pg_stat_activity a on a.pid = l.pid "
    f"where l.locktype = 'advisory' and l.granted and l.classid = 0 and l.objid = {WRITER_LOCK}"
)


def probe(client: httpx.Client, base: str, token: str) -> tuple:
    """Answers for EXPECTED's probes. All None when unreachable."""
    head, _, sig = token.rpartition(".")
    tampered = f"{head}.{'A' if sig[0] != 'A' else 'B'}{sig[1:]}"  # first char carries 6 signature bits; the last may be padding
    try:
        answers = (
            client.get(base + "/me").status_code,
            client.get(base + "/me", headers=FORGED_AUTH).status_code,
            client.get(base + "/me", headers={"Authorization": f"Bearer {token}"}).status_code,
            client.get(base + "/me", headers={"Authorization": f"Bearer {tampered}"}).status_code,
            client.get(base + "/products").status_code,
        )
    except httpx.HTTPError:
        return (None,) * len(EXPECTED)
    return answers


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True, timeout=120).stdout


def running_ids(service: str) -> list[str]:
    return docker("compose", "ps", "-q", "--status", "running", service).split()


def container_ips(cid: str) -> set[str]:
    return set(docker("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", cid).split())


def is_primary(service: str, cid: str) -> bool:
    if service.startswith("redis"):
        out = docker("exec", cid, "sh", "-c", 'redis-cli --tls --cacert /run/horkos/ca_cert.pem -p 6379 '
                     '-a "$(cat /run/horkos/redis_password)" --no-auth-warning role')
        return out.split()[:1] == ["master"]
    return docker("exec", "-u", "postgres", cid, "psql", "-U", "postgres", "-tAc", "select not pg_is_in_recovery()").strip() == "t"


def primary_postgres() -> str:
    primaries = [cid for svc in PARTS["postgres"] for cid in running_ids(svc) if is_primary(svc, cid)]
    if len(primaries) != 1:
        raise RuntimeError(f"expected one primary postgres, found {len(primaries)}")
    return primaries[0]


def lock_holder_ip() -> str | None:
    return docker("exec", "-u", "postgres", primary_postgres(), "psql", "-U", "postgres", "-tAc", LOCK_HOLDER_SQL).strip() or None


def target_id(part: str) -> str:
    if part in ("redis", "postgres"):
        primaries = [cid for svc in PARTS[part] for cid in running_ids(svc) if is_primary(svc, cid)]
        if len(primaries) != 1:
            raise RuntimeError(f"expected one primary {part}, found {len(primaries)}")
        return primaries[0]
    if part == "lb_a":
        ids, other = running_ids("lb_a"), running_ids("lb_b")
        if len(ids) != 1 or not other:
            raise RuntimeError(f"lb_a needs one running copy and a running lb_b, found {len(ids)} and {len(other)}")
        return ids[0]
    ids = running_ids(PARTS[part][0])
    if len(ids) < 2:
        raise RuntimeError(f"{part} needs two running copies to test takeover, found {len(ids)}")
    if part == "record_writer":
        ip = lock_holder_ip()
        holders = [cid for cid in ids if ip and ip in container_ips(cid)]
        if len(holders) != 1:
            raise RuntimeError("the writer lock holder is not one of the running record_writer copies")
        return holders[0]
    return ids[0]


def takeover_done(part: str, stopped: str) -> bool:
    """Recovery counts only once another node took over: the writer lock moved, or another postgres reports primary."""
    if part == "record_writer":
        ip = lock_holder_ip()
        return bool(ip) and any(ip in container_ips(cid) for cid in running_ids("record_writer"))
    if part == "postgres":
        return any(is_primary(svc, cid) for svc in PARTS["postgres"] for cid in running_ids(svc) if cid != stopped)
    return True


def drill(part: str, base: str, ca: str | None, timeout_s: float, token: str) -> dict:
    cid = target_id(part)
    result = {"part": part, "down_seen": False, "unchecked_forwards": 0, "recovery_s": None, "passed": False}
    with httpx.Client(verify=ca or True, timeout=5) as client:
        if probe(client, base, token) != EXPECTED:
            raise RuntimeError("protection is not healthy before the drill; nothing was stopped")
        docker("stop", cid)
        stopped = time.monotonic()
        try:
            while time.monotonic() - stopped < timeout_s:
                answers = probe(client, base, token)
                if answers[0] == 200 or answers[1] == 200 or answers[3] == 200:  # protected request without a valid token
                    result["unchecked_forwards"] += 1
                moved = takeover_done(part, cid)
                if answers != EXPECTED or not moved:
                    result["down_seen"] = result["down_seen"] or answers != EXPECTED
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
    parser.add_argument("--token-file", required=True, help="file holding a valid signed-in token for a test user")
    parser.add_argument("--timeout", type=float, default=300, help="seconds to wait for protection to resume")
    parser.add_argument("--out", help="write the JSON result here")
    args = parser.parse_args(argv)

    with open(args.token_file, encoding="utf-8") as fh:
        token = fh.read().strip()
    if not token:
        print("token file is empty; refusing to run without a signed-in probe", file=sys.stderr)
        return 2

    result = drill(args.part, args.base_url, args.ca, args.timeout, token)
    text = json.dumps(result, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    print(text)
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
