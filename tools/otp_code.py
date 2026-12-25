"""Prints the one-time code of a demo login that is waiting for it. Local demo only.

    python tools/otp_code.py <challenge_id>
Reads the test key from secrets/client/ and asks the gateway, on HORKOS_GATEWAY_PORT (default 8080).
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402

from traffic.client import ApiError, _secret, check, gateway_client  # noqa: E402


def main(argv: list[str]) -> int:
    if len(argv) != 1 or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", argv[0]):
        print("usage: python tools/otp_code.py <challenge_id>", file=sys.stderr)
        return 2
    try:
        with gateway_client() as client:
            print(check(client.get(f"/test/otp/{argv[0]}", headers={"X-Test-Key": _secret("test_key")}),
                        "GET /test/otp/{id}")["code"])
    except (ApiError, httpx.HTTPError, OSError) as error:
        print(f"no code ({error if isinstance(error, ApiError) else type(error).__name__}): "
              "check that the stack is running and sign in again for a new challenge", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
