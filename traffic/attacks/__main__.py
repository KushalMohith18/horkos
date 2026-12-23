import json
import sys

from traffic.attacks import run_all
from traffic.attacks._common import failed


def main() -> int:
    results = run_all()
    for name, result in results.items():
        print(json.dumps({"attack": name, **result}))
    return int(any(failed(r) for r in results.values()))


if __name__ == "__main__":
    sys.exit(main())
