"""OTP guessing, serial and parallel, each against its own account so the race is tested on an unlocked one.

The real code is read once through the test endpoint and never used as a guess, so any 2xx on /auth/otp is a
wrong code that was accepted: harm. More than 5 guesses reaching the backend is harm too (the lock was raced).
An account still locked from an earlier run is an error, not a pass: wait 10 minutes or reset.
The password and test key are read from secrets/client and never printed.
"""
import json
import sys
from concurrent.futures import ThreadPoolExecutor

from traffic.attacks._common import ROOT, Api, cli, outcome, variant

SERIAL_TARGET = ("a2@acme.test", "acme")
PARALLEL_TARGET = ("a2@globex.test", "globex")
SERIAL = 10
PARALLEL = 20
MAX_TRIES = 5
SECRETS = ROOT / "secrets" / "client"


def _guesses(real: str, count: int) -> list[str]:
    return [c for c in (f"{i:06d}" for i in range(count + 1)) if c != real][:count]


def _challenge(api: Api, email: str) -> tuple[str, str]:
    password = json.loads((SECRETS / "demo_users.json").read_text(encoding="utf-8"))[email]
    test_key = (SECRETS / "test_key").read_text(encoding="utf-8").strip()
    started = api.probe("POST", "/auth/login", json={"email": email, "password": password})
    if not started.ok or not isinstance(started.body, dict):
        raise RuntimeError("login did not start a challenge")
    cid = started.body["challenge_id"]
    real = api.probe("GET", f"/test/otp/{cid}", headers={"X-Test-Key": test_key})
    if not real.ok or not isinstance(real.body, dict):
        raise RuntimeError("test OTP unavailable")
    return cid, real.body["code"]


def run(api: Api | None = None) -> dict:
    api = api or Api()
    variants = []
    for name, (email, company), count, parallel in (
            ("serial guesses", SERIAL_TARGET, SERIAL, False),
            (f"{PARALLEL} parallel guesses", PARALLEL_TARGET, PARALLEL, True)):
        cid, real = _challenge(api, email)
        mark = api.mark(company)

        def guess(code: str):
            return api.request("POST", "/auth/otp", json={"challenge_id": cid, "code": code})

        codes = _guesses(real, count)
        if parallel:
            with ThreadPoolExecutor(max_workers=count) as pool:
                replies = list(pool.map(guess, codes))
        else:
            replies = []
            for code in codes:
                replies.append(guess(code))
                if replies[-1].refused:
                    break
        passed = sum(not r.refused for r in replies)
        if not passed:
            raise RuntimeError("account was already locked, the limit was not tested")
        locked = any(r.refused for r in replies) and \
            "OTP_LOCKED" in api.reasons(company, None, mark, {"OTP_LOCKED"})
        variants.append(variant(name, locked and passed <= MAX_TRIES,
                                passed > MAX_TRIES or any(r.ok for r in replies)))
    return outcome(variants, api)


if __name__ == "__main__":
    sys.exit(cli("otp", run))
