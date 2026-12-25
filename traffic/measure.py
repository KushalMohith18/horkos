"""Measures the running stack (in block mode): the sequence model off and on, a normal set, the attacks and latency.
Prints a table against the targets and writes traffic/results.json. Failures are printed as they are.

Order (README "Measure" has the compose commands):
    python traffic/reset.py --yes
    python traffic/setup.py
    python traffic/normal.py                 # learning data, alert mode
    python traffic/setup.py --mode block
    python -m traffic.measure --compose-latency

Model off and on: globex is never trained (off), acme is trained here (on).
--compose-latency runs traffic/latency.py inside the compose internal network, so nothing extra is published.
Without it, latency is measured in process (no Docker), results.json says so and it never passes.
Nothing passes unless both companies are in block mode, and the false-block line needs the full normal set.
Recall per type = share of its variants the gateway refused or flagged for a fitting reason. Harm is judged
from the backend; any harm fails the type, except abuse_sequence (FLAG_ONLY): judged on flagging, harm reported.
"""
import argparse
import contextlib
import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

from common.seed import COMPANIES
from traffic import normal
from traffic.attacks import FLAG_ONLY, NAMES, abuse_sequence, run_all
from traffic.attacks._common import ATTACKER, Api
from tools import secret_scan
from traffic import client
from traffic.client import check, end_sessions_on_term

RESULTS = Path(__file__).with_name("results.json")
ROOT = Path(__file__).resolve().parents[1]      # the compose files live here
MODEL_OFF_USER = "u-globex-c2"
RECALL_TARGET = {}                               # every attack type: 100 percent
DEFAULT_RECALL = 1.0
FALSE_BLOCK_MAX = 0.02
P99_OVERHEAD_MAX_MS = 20.0
MIN_NORMAL_SESSIONS = 2000                       # fewer cannot show a rate under 2 percent
COMPOSE_LOGS = ["docker", "compose", "-f", "docker-compose.yml", "-f", "docker-compose.measure.yml",
                "logs", "--no-color"]
COMPOSE_LATENCY = ["docker", "compose", "-f", "docker-compose.yml", "-f", "docker-compose.measure.yml",
                   "run", "--rm", "-T", "--build", "--no-deps", "latency"]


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
        harmful = sum(v["harmful"] for v in result["variants"])
        judged_harm = not harmful or name in FLAG_ONLY
        rows.append({"attack": name, "variants": len(result["variants"]), "recall": got, "target": target,
                     "harmful": harmful, "pass": got is not None and got >= target and judged_harm})
    for name in NAMES:
        if name not in results:                  # a type left out of the run is not a pass
            rows.append({"attack": name, "error": "not in the run", "pass": False})
    return rows


def false_block(sessions: int, seed: int) -> tuple[float | None, int, int]:
    """(share of normal sessions the gateway refused at least once, sessions that failed for another reason,
    sessions the gateway judged). Dashboard sessions carry no gateway flag, so only judged ones count."""
    flags = normal.run(sessions=sessions, seed=seed)
    judged = [f for f in flags if f is not None]
    return (sum(judged) / len(judged) if judged else None), len(flags) - len(judged), len(judged)


def chosen_values() -> list[str]:
    """Passwords and TOTP secrets the scripts chose or the operator set. They sit encrypted in dashboard_state.json,
    so the plain file scan cannot see them. A key or file that cannot be read raises: the logs are then not clean."""
    values = []
    for entry in client._state().values():
        values += [entry[k] for k in ("password", "secret") if entry.get(k)]
    values += [os.environ[name] for name in (client.RESET_PASSWORD_ENV, client.RESET_SETUP_ENV) if os.environ.get(name)]
    return [v for v in values if len(v) >= secret_scan.MIN_VALUE]


def log_scan(args) -> list[str]:
    """Secret hits in the stack's logs (compose mode only): known values from secrets/ and labelled OTPs and passwords."""
    values = secret_scan.secret_values(ROOT)
    if not values:                              # script-chosen values alone must not stand in for secrets/
        raise RuntimeError("no values under secrets/, so the logs cannot be shown clean")
    values += chosen_values()
    done = subprocess.run(COMPOSE_LOGS, cwd=ROOT, capture_output=True, timeout=120)
    if done.returncode:
        raise RuntimeError("docker compose logs failed")
    # compose replays a container's stderr on stderr, which is where Python logging writes
    return secret_scan.scan_text("stack-logs", secret_scan.decode(done.stdout + done.stderr), values, logs=True)


def modes(api: Api | None = None) -> dict:
    """Enforcement mode per company, read from the admin API."""
    api = api or Api()
    return {c: check(api.dashboard(f"{c}-viewer").get("/settings"), "GET /settings")["mode"] for c in COMPANIES}


def model_pair(api: Api | None = None) -> dict:
    """Success criterion 3: the same abuse and its normal twin with the model off (globex) and on (acme)."""
    api = api or Api()
    status = {c: check(api.dashboard(f"{c}-viewer").get("/learning"), "GET /learning")["status"]
              for c in ("acme", "globex")}
    if status["globex"] != "not_trained":
        raise RuntimeError("globex must stay untrained to be the model-off side: reset first")
    if status["acme"] != "ready":
        check(api.dashboard("acme-admin").post("/learning/train", timeout=120), "POST /learning/train")
    off = abuse_sequence.pair(MODEL_OFF_USER, api)
    on = abuse_sequence.pair(ATTACKER, api)
    ok = (not off["flagged"] and on["flagged"] and not off["rule_reasons"] and not on["rule_reasons"]
          and not off["twin_blocked"] and not on["twin_blocked"])
    return {"model_off": off, "model_on": on, "pass": ok}


def raised_limits() -> dict:
    """Settings docker-compose.measure.yml raises, per service. They stay raised on the running stack until it is
    restarted from docker-compose.yml alone, so a demo after a measurement needs that first."""
    spec = yaml.safe_load((ROOT / "docker-compose.measure.yml").read_text(encoding="utf-8"))
    return {name: dict(svc.get("environment") or {}) for name, svc in (spec.get("services") or {}).items()
            if svc.get("environment")}


def attempt(step, *args):
    """A step that cannot run is reported by exception type; the other numbers are still measured."""
    try:
        return step(*args), None
    except Exception as exc:
        return None, type(exc).__name__


def latency(args) -> float | None:
    if args.compose_latency:
        done = subprocess.run(COMPOSE_LATENCY, cwd=ROOT, capture_output=True, text=True, timeout=900)
        output, failed = done.stdout, done.returncode
    else:
        from traffic import latency as lat
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            failed = lat.main([])
        output = buf.getvalue()
    print(output, end="")
    p99s = [float(x) for x in re.findall(r"added overhead: p50=-?[\d.]+ ms p99=(-?[\d.]+) ms", output)]
    # worst route (public and protected GET /me) decides; a failed run is not a measurement
    return max(p99s) if p99s and not failed else None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--normal-sessions", type=int, default=2100)   # ~3% are dashboard, not judged
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--compose-latency", action="store_true", help="measure latency inside the compose stack")
    args = parser.parse_args(argv)
    end_sessions_on_term()

    mode, mode_error = attempt(modes)
    block = mode is not None and set(mode.values()) == {"block"}
    normal_result, normal_error = attempt(false_block, args.normal_sessions, args.seed)
    fb, broken, judged = normal_result or (None, 0, 0)
    Api.forget_dashboards()                         # sessions from before the normal run have idled out
    pair, pair_error = attempt(model_pair)          # after the normal run: acme trains on that traffic
    results = run_all()
    rows = attack_rows(results)
    p99, latency_error = attempt(latency, args)
    # last, so the logs of everything above are scanned
    leaks, leak_error = attempt(log_scan, args) if args.compose_latency else (None, "not in compose mode")
    source = "stack" if args.compose_latency else "in_process"
    limits, limits_error = attempt(raised_limits)

    lines = [f"{'attack':<16}{'variants':>9}{'recall':>9}{'target':>8}{'harmful':>9}  result"]
    for r in rows:
        if "error" in r:
            lines.append(f"{r['attack']:<16}  ERROR {r['error']}  FAIL")
            continue
        note = "  (harm reported, not judged)" if r["attack"] in FLAG_ONLY else ""
        lines.append(f"{r['attack']:<16}{r['variants']:>9}{r['recall']:>9.0%}{r['target']:>8.0%}{r['harmful']:>9}  "
                     f"{'PASS' if r['pass'] else 'FAIL'}{note}")
    pair_ok = pair is not None and pair["pass"]
    if pair is None:
        lines.append(f"sequence model off/on: not measured ({pair_error})  FAIL")
    else:
        off, on = pair["model_off"], pair["model_on"]
        lines.append(f"sequence model off/on: flagged {off['flagged']}/{on['flagged']}, normal twin blocked "
                     f"{off['twin_blocked']}/{on['twin_blocked']}, rule reasons {off['rule_reasons']}/"
                     f"{on['rule_reasons']}  {'PASS' if pair_ok else 'FAIL'}")
    lines.append(f"gateway mode: {f'not verified ({mode_error})' if mode is None else mode} (need block)  "
                 f"{'PASS' if block else 'FAIL'}")
    full = judged >= MIN_NORMAL_SESSIONS
    fb_ok = block and full and fb is not None and fb < FALSE_BLOCK_MAX and not broken
    lines.append(f"false-block rate: {f'not measured ({normal_error})' if fb is None else f'{fb:.2%}'} "
                 f"(target < {FALSE_BLOCK_MAX:.0%}), gateway sessions judged: {judged} (need {MIN_NORMAL_SESSIONS}), "
                 f"sessions failed for other reasons: {broken}  "
                 f"{'PASS' if fb_ok else 'FAIL'}")
    lat_ok = source == "stack" and p99 is not None and p99 <= P99_OVERHEAD_MAX_MS
    shown = f"{p99:.2f} ms" if p99 is not None else f"not measured ({latency_error})" if latency_error else "not measured"
    # worst p99 of the routes measured: public GET /products and protected GET /me, in process and through the stack
    lines.append(f"p99 overhead ({source}, GET /products and GET /me): {shown} "
                 f"(target <= {P99_OVERHEAD_MAX_MS:.0f} ms)  {'PASS' if lat_ok else 'FAIL'}")
    leak_ok = leaks == []
    shown_leaks = f"{len(leaks)} hit(s)" if leaks is not None else f"not measured ({leak_error})"
    lines.append(f"log scan: {shown_leaks} (need 0)  {'PASS' if leak_ok else 'FAIL'}")
    lines.append(f"limits raised for this run: {f'not read ({limits_error})' if limits is None else sorted(limits)} "
                 f"(before a demo: docker compose -f docker-compose.yml up -d)")
    print("\n".join(lines))

    RESULTS.write_text(json.dumps({"attacks": results, "sequence_model": pair or {"error": pair_error},
                                   "modes": mode or {"error": mode_error},
                                   "false_block_rate": fb, "normal_sessions_failed": broken,
                                   "p99_overhead_ms": p99, "latency_source": source,
                                   "normal_sessions": args.normal_sessions, "gateway_sessions_judged": judged,
                                   "log_scan_hits": leaks, "limits_raised": limits or {"error": limits_error},
                                   "seed": args.seed},
                                  indent=2), encoding="utf-8")
    return 0 if all(r.get("pass") for r in rows) and pair_ok and fb_ok and lat_ok and leak_ok else 1


if __name__ == "__main__":
    sys.exit(main())
