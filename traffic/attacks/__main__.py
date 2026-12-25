import json
import sys

from traffic.attacks import FLAG_ONLY, run_all
from traffic.attacks._common import failed
from traffic.client import end_sessions_on_term


def main() -> int:
    end_sessions_on_term()
    results = run_all()
    for name, result in results.items():
        print(json.dumps({"attack": name, **result}))
    return int(any(failed(r, judge_harm=name not in FLAG_ONLY) for name, r in results.items()))


if __name__ == "__main__":
    sys.exit(main())
