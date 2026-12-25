"""Severity of one event: high, medium or low. Pure function, shared by the timeline and the alerts."""
from typing import Literal

Severity = Literal["high", "medium", "low"]

# Reason codes that are high on their own, even when the decision is only a flag or a would-be block.
HIGH_REASONS = frozenset({
    "WEBHOOK_BAD_SIGNATURE", "WEBHOOK_REPLAY", "RESPONSE_LEAK", "OTHER_COMPANY", "ID_ENUMERATION", "TOKEN_INVALID",
})


def severity(decision: str, reasons: list[str]) -> Severity:
    if decision in ("block", "revoke") or HIGH_REASONS.intersection(reasons):
        return "high"
    if decision in ("would_block", "flag"):
        return "medium"
    return "low"
