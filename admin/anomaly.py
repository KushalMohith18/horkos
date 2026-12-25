"""Isolation Forest advice per session, with one combined risk score. Advisory only: nothing here writes to Redis or
reaches the gateway, so no decision follows from a score.

Pure Python (no new dependency). Trained only on one company's own clean sessions, the same clean rule the sequence
trainer uses (trainer._fit). A session's risk is the average of its forest score and its refused share.
"""
import math
import random

from common.reasons import Reason

FEATURES = ("requests", "distinct_operations", "error_share", "duration_s")
MIN_SESSIONS = 20  # fewer clean sessions and the advice is not shown (null, never an invented score)
TREES = 100
SAMPLE = 256
SEED = 58  # fixed: the same stored events always give the same advice
SIGNAL_SIGMA = 3.0
FOREST_SIGNAL = 0.5  # Liu et al.: a score above one half is the forest's own anomaly line, so it must have a signal
REFUSED = ("block", "revoke", "would_block")


def _c(n: int) -> float:
    """Average path length of an unsuccessful search in a binary tree of n points (Liu et al., 2008)."""
    if n <= 1:
        return 0.0
    return 2 * (math.log(n - 1) + 0.5772156649) - 2 * (n - 1) / n


def _is_clean(rows: list[dict]) -> bool:
    # a would_block only for a missing approval passed every other check (contracts.md section 10)
    return all(r["decision"] == "allow" or (r["decision"] == "would_block" and r["reasons"] == [Reason.RULE_NOT_APPROVED.value])
               for r in rows)


def _sessions(rows: list[dict]) -> dict[str, dict]:
    grouped: dict[str, list[dict]] = {}
    for r in rows:
        if r["session_ref"]:
            grouped.setdefault(r["session_ref"], []).append(r)
    out = {}
    for ref, items in grouped.items():
        n = len(items)
        ts = [r["ts"] for r in items]
        out[ref] = {
            "user_id": items[0]["user_id"], "role": items[0]["role"], "requests": n,
            "vector": [float(n), float(len({r["operation"] for r in items})),
                       sum(1 for r in items if (r["status"] or 0) >= 400) / n, max(ts) - min(ts)],
            "refused_share": sum(1 for r in items if r["decision"] in REFUSED) / n,
            "clean": _is_clean(items),
        }
    return out


def _build(data: list[list[float]], rng: random.Random, depth: int, limit: int):
    if len(data) <= 1 or depth >= limit:
        return ("leaf", len(data))
    f = rng.randrange(len(FEATURES))
    lo = min(v[f] for v in data)
    hi = max(v[f] for v in data)
    if lo == hi:
        return ("leaf", len(data))
    split = rng.uniform(lo, hi)
    return ("node", f, split,
            _build([v for v in data if v[f] < split], rng, depth + 1, limit),
            _build([v for v in data if v[f] >= split], rng, depth + 1, limit))


def _path(tree, x: list[float]) -> float:
    depth = 0
    node = tree
    while node[0] == "node":
        _, f, split, left, right = node
        node = left if x[f] < split else right
        depth += 1
    return depth + _c(node[1])


def _fit(data: list[list[float]]) -> tuple[list, int]:
    rng = random.Random(SEED)
    size = min(SAMPLE, len(data))
    limit = math.ceil(math.log2(size))
    return [_build(rng.sample(data, size), rng, 0, limit) for _ in range(TREES)], size


def _score(forest: list, size: int, x: list[float]) -> float:
    mean = sum(_path(t, x) for t in forest) / len(forest)
    return 2 ** (-mean / _c(size))  # 0 to 1, higher is more isolated


def advise(rows: list[dict], limit: int = 20) -> dict:
    """Returns the advice for the company's stored session rows; the caller passes rows read for its own company."""
    sessions = _sessions(rows)
    clean = [s["vector"] for s in sessions.values() if s["clean"]]
    if len(clean) < MIN_SESSIONS:
        return {"status": "not_enough_data", "clean_sessions": len(clean), "min_sessions": MIN_SESSIONS}
    forest, size = _fit(clean)
    means = [sum(v[f] for v in clean) / len(clean) for f in range(len(FEATURES))]
    stds = [math.sqrt(sum((v[f] - means[f]) ** 2 for v in clean) / len(clean)) for f in range(len(FEATURES))]

    items = []
    for ref, s in sessions.items():
        forest_score = _score(forest, size, s["vector"])
        signals = [{"feature": FEATURES[f], "value": round(s["vector"][f], 3), "typical": round(means[f], 3)}
                   for f in range(len(FEATURES)) if abs(s["vector"][f] - means[f]) > SIGNAL_SIGMA * stds[f]]
        if s["refused_share"] > 0:
            signals.append({"feature": "refused_share", "value": round(s["refused_share"], 3), "typical": 0.0})
        if not signals and forest_score > FOREST_SIGNAL:
            # isolated by a combination of features, none past SIGNAL_SIGMA: name the most unusual one so the score is explained
            f = max(range(len(FEATURES)), key=lambda i: abs(s["vector"][i] - means[i]) / (stds[i] or 1.0))
            signals.append({"feature": FEATURES[f], "value": round(s["vector"][f], 3), "typical": round(means[f], 3)})
        items.append({"session_ref": ref, "user_id": s["user_id"], "role": s["role"], "requests": s["requests"],
                      "forest_score": round(forest_score, 3), "refused_share": round(s["refused_share"], 3),
                      "risk": round((forest_score + s["refused_share"]) / 2, 3), "signals": signals})
    items.sort(key=lambda i: (-i["risk"], i["session_ref"]))
    return {"status": "ready", "clean_sessions": len(clean), "features": list(FEATURES), "sessions": items[:limit]}
