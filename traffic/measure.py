"""Runs the attacks and a normal set against the running stack (in block mode), then prints recall per attack type,
false-block rate and latency against the targets. Writes traffic/results.json. Failures are printed as they are.

Before measuring, set the stack to block mode and reset to clean data:
    python -m traffic.reset --yes
    python -m traffic.setup --mode block
    python -m traffic.measure --latency-url http://127.0.0.1:18080 --latency-direct-url http://127.0.0.1:19000 --hmac-file PATH

Without the latency options, latency is measured in process (no Docker).
Recall per type = share of its variants the gateway refused. Harm is counted separately, from the backend.
"""
import argparse
import contextlib
import io
import json
import re
import sys
from pathlib import Path

from traffic.attacks import run_all

RESULTS = Path(__file__).with_name("results.json")
RECALL_TARGET = {"abuse_sequence": 0.8}          # all other types: 100 percent
DEFAULT_RECALL = 1.0
FALSE_BLOCK_MAX = 0.02
P99_OVERHEAD_MAX_MS = 20.0


def recall(result: dict) -> float | None:
    variants = result.get("variants") or []
    if not variants:
        return None
    return sum(v["stopped"] for v in variants) / len(variants)


def attack_rows(results: dict) -> list[dict]:
    rows = []
    for name, result in results.items():
        if "error" in result:
            rows.append({"attack": name, "error": result["error"], "pass": False})
            continue
        target = RECALL_TARGET.get(name, DEFAULT_RECALL)
        got = recall(result)
        rows.append({"attack": name, "variants": len(result["variants"]), "recall": got, "target": target,
                     "harmful": sum(v["harmful"] for v in result["variants"]),
                     "pass": got is not None and got >= target})
    return rows


def false_block(sessions: int, seed: int) -> float | None:
    """normal.py contract: run(sessions, seed) -> list[bool], True when a session had any block. None if unavailable."""
    try:
        from traffic import normal
    except ImportError:
        return None
    flags = normal.run(sessions=sessions, seed=seed)
    return sum(bool(f) for f in flags) / len(flags) if flags else None


def latency(args) -> float | None:
    from traffic import latency as lat
    argv = []
    if args.latency_url:
        argv = ["--url", args.latency_url, "--direct-url", args.latency_direct_url, "--hmac-file", args.hmac_file]
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        lat.main(argv)
    print(buf.getvalue(), end="")
    m = re.search(r"added overhead: p50=(-?[\d.]+) ms p99=(-?[\d.]+) ms", buf.getvalue())
    return float(m.group(2)) if m else None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--normal-sessions", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--latency-url")
    parser.add_argument("--latency-direct-url")
    parser.add_argument("--hmac-file")
    args = parser.parse_args(argv)
    if bool(args.latency_url) != bool(args.latency_direct_url) or (args.latency_url and not args.hmac_file):
        parser.error("--latency-url, --latency-direct-url and --hmac-file go together")

    results = run_all()
    rows = attack_rows(results)
    fb = false_block(args.normal_sessions, args.seed)
    p99 = latency(args)

    lines = [f"{'attack':<16}{'variants':>9}{'recall':>9}{'target':>8}{'harmful':>9}  result"]
    for r in rows:
        if "error" in r:
            lines.append(f"{r['attack']:<16}  ERROR {r['error']}  FAIL")
            continue
        lines.append(f"{r['attack']:<16}{r['variants']:>9}{r['recall']:>9.0%}{r['target']:>8.0%}{r['harmful']:>9}  "
                     f"{'PASS' if r['pass'] else 'FAIL'}")
    fb_ok = fb is not None and fb < FALSE_BLOCK_MAX
    lines.append(f"false-block rate: {'not measured (normal.py missing)' if fb is None else f'{fb:.2%}'} "
                 f"(target < {FALSE_BLOCK_MAX:.0%})  {'PASS' if fb_ok else 'FAIL'}")
    lat_ok = p99 is not None and p99 <= P99_OVERHEAD_MAX_MS
    lines.append(f"p99 overhead: {'not measured' if p99 is None else f'{p99:.2f} ms'} "
                 f"(target <= {P99_OVERHEAD_MAX_MS:.0f} ms)  {'PASS' if lat_ok else 'FAIL'}")
    print("\n".join(lines))

    RESULTS.write_text(json.dumps({"attacks": results, "false_block_rate": fb, "p99_overhead_ms": p99,
                                   "normal_sessions": args.normal_sessions, "seed": args.seed},
                                  indent=2), encoding="utf-8")
    return 0 if all(r.get("pass") for r in rows) and fb_ok and lat_ok else 1


if __name__ == "__main__":
    sys.exit(main())
