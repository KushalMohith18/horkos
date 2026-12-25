"""High-severity events to the company's alert webhook, signed with the alerts key.

Destinations come only from the operator's secret file alert_destinations (JSON {"company": "https://..."}), never
from the UI, and a company only ever gets its own entry. Payloads hold no tokens, bodies or emails. Delivery runs in
a background task with a short timeout and no redirects, so an unreachable target never delays the caller.
"""
import asyncio
import json
import logging
import time
import urllib.error
import urllib.request

from admin.severity import severity
from common import config, signing

log = logging.getLogger("admin.notify")
TIMEOUT_S = 3.0
PER_MINUTE = 30  # shortcut: counted per company in this process only, add a shared Redis counter when the writer runs more than one copy
_window: dict[str, tuple[float, int]] = {}
_tasks: set[asyncio.Task] = set()
_sent: dict[str, None] = {}  # event ids already dispatched, oldest first


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect would send the signed alert somewhere the operator did not configure


_opener = urllib.request.build_opener(_NoRedirect)


def _destination(company: str) -> str | None:
    try:
        table = json.loads(config.secret("alert_destinations"))
    except (OSError, RuntimeError, ValueError):
        return None  # no file or bad JSON: alerts stay off, the gateway is unaffected
    url = table.get(company) if isinstance(table, dict) else None
    return url if isinstance(url, str) and url.startswith("https://") else None


def _allowed(company: str) -> bool:
    now = time.time()
    start, count = _window.get(company, (now, 0))
    if now - start >= 60:
        start, count = now, 0
    if count >= PER_MINUTE:
        return False
    _window[company] = (start, count + 1)
    return True


def _post(url: str, body: bytes, headers: dict) -> int:
    request = urllib.request.Request(url, data=body, headers=headers, method="POST")
    with _opener.open(request, timeout=TIMEOUT_S) as response:
        return response.status


async def send(company: str, event) -> bool:
    if severity(event.decision, event.reasons) != "high":
        return False
    url = _destination(company)
    if url is None:
        return False
    if not _allowed(company):
        log.warning("alert rate limited; not sent")
        return False
    try:
        key = config.secret("alert_hmac")
    except (OSError, RuntimeError):
        log.warning("alert signing key missing; alert not sent")
        return False
    body = json.dumps({"event_id": event.id, "ts": event.ts, "severity": "high", "decision": event.decision,
                       "reasons": event.reasons, "operation": event.operation, "status": event.status},
                      separators=(",", ":"), sort_keys=True).encode()
    ts = str(int(time.time()))
    headers = {"content-type": "application/json", "x-horkos-alert-timestamp": ts,
               "x-horkos-alert-signature": signing.webhook_signature(key, ts, body)}
    try:
        status = await asyncio.to_thread(_post, url, body, headers)
        return 200 <= status < 300
    except Exception as exc:  # class only: no message, URL or body
        log.warning("alert delivery failed: %s", type(exc).__name__)
        return False


def dispatch(company: str, event) -> None:
    """Called by the event writer after the event is stored. Fire and forget: the caller never waits for the POST."""
    if severity(event.decision, event.reasons) != "high" or event.id in _sent:  # same event can return on another stream position
        return
    _sent[event.id] = None
    if len(_sent) > 10000:  # shortcut: remembered per process only, a restart may alert once more, add a durable record when alerts matter for audit
        del _sent[next(iter(_sent))]
    task = asyncio.create_task(send(company, event))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
