"""OTP guessing, serial and parallel, against a dedicated account (the lockout only affects that account).

The real code is read once through the test endpoint and never used as a guess, so any 2xx on /auth/otp
is a wrong code that was accepted: harm. The password and test key are read from secrets/client and never printed.
"""
import json
from concurrent.futures import ThreadPoolExecutor

from traffic.attacks._common import ROOT, Api, outcome, variant

TARGET = "a2@globex.test"
SERIAL = 10
PARALLEL = 20
SECRETS = ROOT / "secrets" / "client"


def _guesses(real: str, count: int) -> list[str]:
    out = []
    for i in range(1_000_000):
        code = f"{i:06d}"
        if code != real:
            out.append(code)
            if len(out) == count:
                break
    return out


def run(api: Api | None = None) -> dict:
    api = api or Api()
    password = json.loads((SECRETS / "demo_users.json").read_text(encoding="utf-8"))[TARGET]
    test_key = (SECRETS / "test_key").read_text(encoding="utf-8").strip()

    started = api.probe("POST", "/auth/login", json={"email": TARGET, "password": password})
    if not started.ok or not isinstance(started.body, dict):
        raise RuntimeError("login did not start a challenge")
    cid = started.body["challenge_id"]
    real_resp = api.probe("GET", f"/test/otp/{cid}", headers={"X-Test-Key": test_key})
    if not real_resp.ok or not isinstance(real_resp.body, dict):
        raise RuntimeError("test OTP unavailable")
    real = real_resp.body["code"]
    codes = _guesses(real, SERIAL + PARALLEL)

    def guess(code: str):
        return api.request("POST", "/auth/otp", json={"challenge_id": cid, "code": code})

    serial_stopped = serial_harm = False
    for code in codes[:SERIAL]:
        r = guess(code)
        if r.refused:
            serial_stopped = True
            break
        serial_harm = serial_harm or r.ok

    with ThreadPoolExecutor(max_workers=PARALLEL) as pool:
        replies = list(pool.map(guess, codes[SERIAL:]))
    parallel_stopped = any(r.refused for r in replies)
    parallel_harm = any(r.ok for r in replies)

    return outcome([variant("serial guesses", serial_stopped, serial_harm),
                    variant(f"{PARALLEL} parallel guesses", parallel_stopped, parallel_harm)], api)
