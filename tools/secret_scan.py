"""Secret scan. Stdlib only.

Scans git-tracked files, or stdin with --logs (e.g. `docker compose logs | python tools/secret_scan.py --logs`).
Also flags any line that contains a value from the local secrets/ directory (never printed).
Prints file and line number only, never the matched text. Exit 0 clean, 1 a hit, 2 the scan could not run.
"""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

PATTERNS = {
    "private-key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "aws-access-key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "slack-token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "api-key": re.compile(r"\bsk-[A-Za-z0-9_-]{20,}"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    "long-hex": re.compile(r"\b[0-9a-fA-F]{40,}\b"),
}
MIN_VALUE = 16          # generated secrets are at least 16 characters; shorter strings give false hits


def _json_leaves(node, out: list[str]) -> None:
    if isinstance(node, dict):
        for v in node.values():
            _json_leaves(v, out)
    elif isinstance(node, list):
        for v in node:
            _json_leaves(v, out)
    elif isinstance(node, str):
        out.append(node)


def secret_values(root: Path) -> list[str]:
    values: list[str] = []
    base = root / "secrets"
    if not base.is_dir():
        return values
    for f in base.rglob("*"):
        if not f.is_file():
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        found: list[str] = []
        if f.suffix == ".json":
            try:
                _json_leaves(json.loads(text), found)
            except ValueError:
                found = text.splitlines()
        else:
            found = text.splitlines()
        values += [v.strip() for v in found if len(v.strip()) >= MIN_VALUE]
    return values


def scan_text(name: str, text: str, values: list[str]) -> list[str]:
    hits = []
    for number, line in enumerate(text.splitlines(), 1):
        for rule, pattern in PATTERNS.items():
            if pattern.search(line):
                hits.append(f"{name}:{number}: {rule}")
        if any(v in line for v in values):
            hits.append(f"{name}:{number}: known-secret-value")
    return hits


def tracked_files(root: Path) -> list[Path]:
    result = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True)
    return [root / p for p in result.stdout.decode("utf-8", "surrogateescape").split("\0") if p]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--logs", action="store_true", help="scan stdin instead of tracked files")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    try:
        values = secret_values(root)
        if args.logs:
            hits = scan_text("<stdin>", sys.stdin.read(), values)
        else:
            hits = []
            for path in tracked_files(root):
                data = path.read_bytes()
                if b"\0" in data[:8000]:
                    continue
                hits += scan_text(path.relative_to(root).as_posix(), data.decode("utf-8", "replace"), values)
    except (subprocess.CalledProcessError, OSError) as exc:
        print(f"scan could not run: {type(exc).__name__}", file=sys.stderr)
        return 2
    for hit in hits:
        print(hit)
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
