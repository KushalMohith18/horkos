"""HMAC signatures: gateway to backend, and payment provider to gateway."""
import hashlib
import hmac
import time

WINDOW_S = 30
TS_HEADER = "x-horkos-timestamp"
SIG_HEADER = "x-horkos-signature"
PAY_TS_HEADER = "x-payment-timestamp"
PAY_SIG_HEADER = "x-payment-signature"
GRANT_HEADER = "x-horkos-grant"   # gateway-set JSON statement of a live explicit grant; covered by the gateway MAC


def _mac(secret: bytes, message: bytes) -> str:
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def _equal(given: str, expected: str) -> bool:
    # compare_digest raises on non-ASCII str; client headers can carry any text, so compare bytes.
    return hmac.compare_digest(given.encode("utf-8", "surrogatepass"), expected.encode())


def _fresh(ts: str) -> bool:
    try:
        return abs(time.time() - int(ts)) <= WINDOW_S
    except (TypeError, ValueError, OverflowError):   # client-supplied
        return False


def gateway_signature(secret: bytes, ts: str, method: str, path: str, query: str, authorization: str, body: bytes,
                      grant: str = "") -> str:
    message = "\n".join([ts, method.upper(), path, query, authorization, hashlib.sha256(body).hexdigest(), grant])
    return _mac(secret, message.encode())


def verify_gateway(secret: bytes, sig: str, ts: str, method: str, path: str, query: str, authorization: str, body: bytes,
                   grant: str = "") -> bool:
    if not sig or not _fresh(ts):
        return False
    return _equal(sig, gateway_signature(secret, ts, method, path, query, authorization, body, grant))


def webhook_signature(secret: bytes, ts: str, body: bytes) -> str:
    return _mac(secret, ts.encode() + b"." + body)


def verify_webhook(secret: bytes, sig: str, ts: str, body: bytes) -> bool:
    return bool(sig) and _fresh(ts) and _equal(sig, webhook_signature(secret, ts, body))
