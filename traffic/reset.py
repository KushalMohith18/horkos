"""Restores a clean stack: stops it, deletes its volumes (Redis data, dashboard database), starts it again.

    python traffic/reset.py --yes
Secrets in secrets/ are kept. Run traffic/setup.py afterwards.
"""
import argparse
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--yes", action="store_true", help="required: deletes all Horkos volumes")
    if not parser.parse_args().yes:
        print("Not run: this deletes all Horkos volumes. Re-run with --yes.", file=sys.stderr)
        return 2
    for args in (["down", "-v"], ["up", "-d", "--build"]):
        subprocess.run(["docker", "compose", *args], cwd=ROOT, check=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
