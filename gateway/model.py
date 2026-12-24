"""Markov sequence model (FR-12, FR-13). Pure functions only: no web or Redis imports, the admin image copies this file.

Tokens are "operation|2xx". Counts are kept for order 0, 1 and 2. Scoring backs off from order 2 to 0 and
smooths with add-alpha. The model is plain JSON (never pickle).
"""
import math

ALPHA = 0.1
WINDOW = 5
MIN_SESSIONS = 10  # shortcut: thin data gives unstable thresholds, raise once real traffic volume is known
SEP = "\x1f"  # joins context tokens into a JSON object key


def status_class(status) -> str:
    if status is None:
        return "none"
    if isinstance(status, str):
        return status
    return f"{int(status) // 100}xx"


def token(operation: str, status) -> str:
    return f"{operation}|{status_class(status)}"


def _op(tok: str) -> str:
    return tok.rsplit("|", 1)[0]


def _ctx_key(history, order: int) -> str:
    return SEP.join(history[-order:]) if order else ""


def _bump(table: dict, key: str, tok: str) -> None:
    row = table.setdefault(key, {})
    row[tok] = row.get(tok, 0) + 1


def _percentile(values, p: float):
    xs = sorted(values)
    return xs[min(len(xs) - 1, math.ceil(p * len(xs)) - 1)]


def _dist(counts: dict, history) -> dict:
    """Next-token counts from the highest order that has data for this context (backoff)."""
    for order in (2, 1, 0):
        if len(history) < order:
            continue
        row = counts[str(order)].get(_ctx_key(history, order))
        if row:
            return row
    return {}


def _prob(counts: dict, vocab: int, history, tok: str) -> float:
    row = _dist(counts, history)
    return (row.get(tok, 0) + ALPHA) / (sum(row.values()) + ALPHA * vocab)


def train(sessions: list[list[str]]) -> dict:
    """Build counts, per-operation loop limits and the flag/block thresholds from sessions of tokens.

    Every 5th session is held out (20 percent) to set thresholds: low = 99th percentile of held-out
    prefix scores, high = max held-out score * 1.5.
    """
    sessions = [s for s in sessions if s]
    if len(sessions) < MIN_SESSIONS:
        raise ValueError("not enough sessions")
    train_set = [s for i, s in enumerate(sessions) if i % 5 != 4]
    held = [s for i, s in enumerate(sessions) if i % 5 == 4]

    counts = {"0": {}, "1": {}, "2": {}}
    per_op: dict[str, list[int]] = {}
    for s in train_set:
        for i, tok in enumerate(s):
            for order in (0, 1, 2):
                if i >= order:
                    _bump(counts[str(order)], _ctx_key(s[:i], order), tok)
        seen: dict[str, int] = {}
        for tok in s:
            seen[_op(tok)] = seen.get(_op(tok), 0) + 1
        for op, n in seen.items():
            per_op.setdefault(op, []).append(n)  # only sessions that contain the operation

    model = {"counts": counts, "loop": {op: _percentile(ns, 0.99) for op, ns in per_op.items()}}
    held_scores = [score(model, s[:i])[0] for s in held for i in range(1, len(s) + 1)]
    model["low"] = _percentile(held_scores, 0.99)
    model["high"] = max(max(held_scores) * 1.5, model["low"])
    return model


def score(model: dict, history) -> tuple[float, int | None, str | None]:
    """Average surprise of the last WINDOW steps, the index in history of the most surprising step, and the expected next token."""
    if not history:
        return 0.0, None, None
    counts = model["counts"]
    vocab = len(counts["0"].get("", {})) + 1  # one extra unit of mass for unseen tokens
    start = max(0, len(history) - WINDOW)
    window = list(history[start:])
    surprises = [-math.log(_prob(counts, vocab, history[:start + j], tok)) for j, tok in enumerate(window)]
    unusual = start + max(range(len(window)), key=lambda j: surprises[j])
    nxt = _dist(counts, history)
    expected = max(nxt.items(), key=lambda kv: (kv[1], kv[0]))[0] if nxt else None
    return sum(surprises) / len(surprises), unusual, expected
