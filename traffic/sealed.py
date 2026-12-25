"""Runs the sealed holdout with each case starting from clean limits and locks. Test stacks only.

    python -m traffic.sealed          # stack up from docker-compose.yml alone: every limit stays at its default

The set drives a few seed accounts from one address, hundreds of times. Without this, the per-account code request
limit refuses most sessions and one case's lock or revocation turns later cases into setup_failed (issue #26).
Before a normal session only the one-time code counters are cleared; before an attack, locks, revocations, risk,
rate and ID guessing counters too. Nothing in the services changes and traffic/holdout/ is run unmodified.
"""
import os
import subprocess
import sys
import urllib.request
from pathlib import Path

from traffic import client
from traffic.holdout import run

ROOT = Path(__file__).resolve().parents[1]
OTP_KEYS = ("h:api:demo:otp:*",)
CASE_KEYS = OTP_KEYS + tuple(f"h:*:{kind}:*" for kind in ("lock", "rev", "revocations", "risk", "rl", "objmiss"))
CLEAR_LUA = """
for _, pattern in ipairs(ARGV) do
  for _, key in ipairs(redis.call('KEYS', pattern)) do redis.call('DEL', key) end
end
return 0
"""
# The password is read inside the container, so it is never on the host or in a process list there.
REDIS_CLI = 'REDISCLI_AUTH="$(cat /run/horkos/redis_password)" exec redis-cli --tls --cacert /run/horkos/ca_cert.pem -p 6379 -e EVAL "$0" 0 "$@"'


def clear(patterns) -> None:
    subprocess.run(["docker", "compose", "exec", "-T", "redis", "sh", "-c", REDIS_CLI, CLEAR_LUA, *patterns],
                   cwd=ROOT, check=True, stdout=subprocess.DEVNULL)


def isolated(case, patterns):
    def wrapped(env, item):
        clear(patterns)
        case(env, item)
    return wrapped


def main() -> int:
    run.run_normal = isolated(run.run_normal, OTP_KEYS)
    run.run_attack = isolated(run.run_attack, CASE_KEYS)
    # run.py is sealed and reads only HORKOS_GATEWAY_URL, so the shared HORKOS_SCHEME switch (#33) is applied here
    run.BASE = os.environ.get("HORKOS_GATEWAY_URL") or client.gateway_url()
    # run.call uses urllib, which ignores client.SSL_CONTEXT; this makes it trust the same local CA (#213)
    urllib.request.install_opener(urllib.request.build_opener(urllib.request.HTTPSHandler(context=client.SSL_CONTEXT)))
    print("harness: traffic.sealed (limits and locks cleared between cases)")
    return run.main()


if __name__ == "__main__":
    sys.exit(main())
