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
    "labelled-otp": re.compile(r"(?i)\b(?:(?:totp|otp)(?:[_ -]?code)?|one[_ -]?time[_ -]?(?:code|password)|verification[_ -]?code)"
                               r"[\"']?\s*[:=]\s*[\"']?\d{6}\b"),
    # Opaque tokens have no shape of their own, so the header, cookie or field name is the label.
    "bearer-token": re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}"),
    "session-cookie": re.compile(r"__Host-horkos_(?:session|pending)=[A-Za-z0-9._~+/=-]{16,}"),
    "recovery-code": re.compile(r"(?i)recovery[_ -]?codes?[\"']?\s*[:=]\s*[\[\"' ]*[0-9a-f]{5}-[0-9a-f]{5}\b"),
    "labelled-password": re.compile(r"(?i)\b(?:password|passwd|(?:totp|otp)[_ -]?secret)[\"']?\s*[:=]\s*[\"']?\S{6,}"),
    # Personal data in logs: client and employee addresses are not to be stored in logs.
    "email-address": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"),
    # Unlabelled opaque token: 32+ url-safe characters with lower, upper and digit together.
    # shortcut: a token shorter than 32 or without mixed case is missed, labelled ones are caught above.
    "opaque-token": re.compile(r"\b(?=[A-Za-z0-9_-]*[a-z])(?=[A-Za-z0-9_-]*[A-Z])(?=[A-Za-z0-9_-]*\d)[A-Za-z0-9_-]{32,}\b"),
    # Unlabelled recovery code: the 5-5 hex shape on its own, not inside a longer hex or UUID-like run.
    "recovery-code-shape": re.compile(r"(?<![0-9a-fA-F-])[0-9a-f]{5}-[0-9a-f]{5}(?![0-9a-fA-F-])"),
}
MIN_VALUE = 16          # generated secrets are at least 16 characters; shorter strings give false hits
CHECKSUM_LINE = re.compile(r"([0-9a-f]{64}) [ *]([\w.-]+)")
# Redis and Sentinel log their run and replication IDs as bare 40-hex values, in these messages only (logs mode).
REDIS_ID_MESSAGE = re.compile(
    r"Sentinel ID is [0-9a-f]{40}\b"
    r"|\+sentinel sentinel [0-9a-f]{40}\b"
    r"|Full resync from master: [0-9a-f]{40}:\d+"
    r"|Trying a partial resynchronization \(request [0-9a-f]{40}:\d+\)"
    r"|\+vote-for-leader [0-9a-f]{40} \d+"
    r"|[0-9a-f]{40} voted for [0-9a-f]{40} \d+"
    r"|\+config-update-from sentinel [0-9a-f]{40} [\d.]+ \d+ @ horkos-primary [\d.]+ \d+"
    r"|Setting secondary replication ID to [0-9a-f]{40}, valid up to offset: \d+\. New replication ID is [0-9a-f]{40}"
    r"|Replication ID mismatch \(Replica asked for '[0-9a-f]{40}', my replication IDs are '[0-9a-f]{40}' and '[0-9a-f]{40}'\)"
    r"|Replication backlog created, my new replication IDs are '[0-9a-f]{40}' and '[0-9a-f]{40}'")
# PostgreSQL logs its mock authentication nonce (64 hex) at each start of an existing data volume. Only this message, nothing else.
POSTGRES_NONCE_MESSAGE = re.compile(r"Mock authentication nonce: [0-9a-f]{64}$")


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


def redis_id_line(line: str) -> bool:
    """A Redis/Sentinel ID message whose every long hex run is one of the IDs in that message; any other still fails."""
    match = REDIS_ID_MESSAGE.search(line)
    return match is not None and len(re.findall(r"\b[0-9a-fA-F]{40,}\b", line)) == len(re.findall(r"[0-9a-f]{40}", match.group()))


def nonce_line(line: str) -> bool:
    """The PostgreSQL nonce message with its one nonce and no other long hex run on the line."""
    return POSTGRES_NONCE_MESSAGE.search(line) is not None and len(re.findall(r"\b[0-9a-fA-F]{40,}\b", line)) == 1


def scan_text(name: str, text: str, values: list[str], checksums: set[int] = frozenset(),
              logs: bool = False) -> list[str]:
    hits = []
    rules = {**PATTERNS, **LOG_PATTERNS} if logs else PATTERNS
    for number, line in enumerate(text.splitlines(), 1):
        for rule, pattern in rules.items():
            exempt = number in checksums or (logs and (redis_id_line(line) or nonce_line(line)))
            if pattern.search(line) and not (rule == "long-hex" and exempt):
                hits.append(f"{name}:{number}: {rule}")
        if any(v in line for v in values):
            hits.append(f"{name}:{number}: known-secret-value")
    return hits


def tracked_files(root: Path) -> list[Path]:
    result = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True)
    return [root / p for p in result.stdout.decode("utf-8", "surrogateescape").split("\0") if p]


def history_hits(root: Path, values: list[str]) -> list[str]:
    """Every line ever added to any file on any branch, so a secret committed and later removed still fails."""
    log = subprocess.run(["git", "-C", str(root), "log", "--all", "-p", "-m", "--text", "-U0", "--no-color",
                          "--format=COMMIT %H"],
                         capture_output=True, check=True)
    hits: list[str] = []
    commit, path, added = "", "", []

    def flush() -> None:
        if added:
            name = f"history:{commit[:12]}:{path}"
            # shortcut: manifest lines are exempt by format only, not verified against a file (history has no file).
            manifest = {n for n, text in enumerate(added, 1) if path.endswith("SHA256") and CHECKSUM_LINE.fullmatch(text)}
            hits.extend(scan_text(name, "\n".join(added), values, manifest))

    for line in decode(log.stdout).splitlines():
        if line.startswith("COMMIT "):
            flush()
            commit, path, added = line[7:], "", []
        elif line.startswith("+++ b/"):
            flush()
            path, added = line[6:], []
        elif line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    flush()
    return hits


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--logs", action="store_true", help="scan stdin instead of tracked files")
    parser.add_argument("--history", action="store_true", help="scan every added line in git history")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    try:
        values = secret_values(root)
        if not values:
            print("warning: no values found under secrets/, known-value check skipped", file=sys.stderr)
        if args.logs:
            hits = scan_text("<stdin>", decode(sys.stdin.buffer.read()), values, logs=True)
        elif args.history:
            hits = history_hits(root, values)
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
