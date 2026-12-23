import json
import sys

from traffic.attacks import run_all


def main() -> int:
    for name, result in run_all().items():
        print(json.dumps({"attack": name, **result}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
