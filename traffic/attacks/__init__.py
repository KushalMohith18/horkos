"""Attack scripts (FR-20). `python -m traffic.attacks` runs all of them and prints one JSON line per attack."""
import importlib

NAMES = ("bola", "enumeration", "privilege", "otp", "coupon", "payment", "abuse_sequence")
FLAG_ONLY = frozenset({"abuse_sequence"})  # judged on flagging only; its harm is reported, not failed (#29, D18)


def run_all() -> dict[str, dict]:
    results = {}
    for name in NAMES:
        try:
            results[name] = importlib.import_module(f"traffic.attacks.{name}").run()
        except Exception as exc:  # reported by type only; a crashed attack is not a pass
            results[name] = {"error": type(exc).__name__}
    return results
