"""Secret scan. Stdlib only.

Scans git-tracked files, or stdin with --logs (e.g. `docker compose logs | python tools/secret_scan.py --logs`).
Also flags any line that contains a value from the local secrets/ directory (never printed).
Prints file and line number only, never the matched text. Exit 0 clean, 1 a hit, 2 the scan could not run.
Without secrets/ the known-value check is skipped with a warning; with --logs that is exit 2, not clean.
"""
import argparse
import hashlib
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
# Logs only: a labelled OTP or password is a secret even though it has no fixed shape. Too loose for source files.
LOG_PATTERNS = {
    "labelled-otp": re.compile(r"(?i)\b(?:otp|totp|one[_ -]?time[_ -]?(?:code|password)|verification[_ -]?code)"
                               r"[\"']?\s*[:=]\s*[\"']?\d{6}\b"),
    # Opaque tokens have no shape of their own, so the header, cookie or field name is the label.
    "bearer-token": re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}"),
    "session-cookie": re.compile(r"__Host-horkos_(?:session|pending)=[A-Za-z0-9._~+/=-]{16,}"),
    "recovery-code": re.compile(r"(?i)recovery[_ -]?codes?[\"']?\s*[:=]\s*[\[\"' ]*[0-9a-f]{5}-[0-9a-f]{5}\b"),
    "labelled-password": re.compile(r"(?i)\b(?:password|passwd|(?:totp|otp)[_ -]?secret)[\"']?\s*[:=]\s*[\"']?\S{6,}"),
}
MIN_VALUE = 16          # generated secrets are at least 16 characters; shorter strings give false hits
CHECKSUM_LINE = re.compile(r"([0-9a-f]{64}) [ *]([\w.-]+)")


def decode(data: bytes) -> str:
    """Dropping NULs makes UTF-16 and UTF-32 text (and strings inside binaries) readable to the patterns."""
    return data.replace(b"\0", b"").decode("utf-8", "replace")


def checksum_lines(path: Path, text: str) -> set[int]:
    """Lines of a SHA256 manifest whose digest really is that of the named file next to it: not secrets."""
    lines: set[int] = set()
    if path.name != "SHA256":
        return lines
    for number, line in enumerate(text.splitlines(), 1):
        match = CHECKSUM_LINE.fullmatch(line)
        if match:
            target = path.parent / match[2]
            if target.is_file() and hashlib.sha256(target.read_bytes()).hexdigest() == match[1]:
                lines.add(number)
    return lines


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
        text = decode(f.read_bytes()).lstrip("\ufffd")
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


def scan_text(name: str, text: str, values: list[str], checksums: set[int] = frozenset(),
              logs: bool = False) -> list[str]:
    hits = []
    rules = {**PATTERNS, **LOG_PATTERNS} if logs else PATTERNS
    for number, line in enumerate(text.splitlines(), 1):
        for rule, pattern in rules.items():
            if pattern.search(line) and not (rule == "long-hex" and number in checksums):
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
        if not values:
            print("warning: no values found under secrets/, known-value check skipped", file=sys.stderr)
        if args.logs:
            hits = scan_text("<stdin>", decode(sys.stdin.buffer.read()), values, logs=True)
        else:
            hits = []
            for path in tracked_files(root):
                text = decode(path.read_bytes())
                hits += scan_text(path.relative_to(root).as_posix(), text, values, checksum_lines(path, text))
    except (subprocess.CalledProcessError, OSError) as exc:
        print(f"scan could not run: {type(exc).__name__}", file=sys.stderr)
        return 2
    for hit in hits:
        print(hit)
    if hits:
        return 1
    return 2 if args.logs and not values else 0


if __name__ == "__main__":
    sys.exit(main())
