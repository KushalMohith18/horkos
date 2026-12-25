"""GET /anomaly: Isolation Forest advice and one combined risk score per session (advisory only, contracts.md section 11).

Company comes only from the verified session. Reads stored events; nothing is written.
"""
import asyncio
import time

from fastapi import APIRouter, Depends, Query, Request

from admin import anomaly
from admin.auth import User, require_company_user
from admin.routes_timeline import _storage_503

router = APIRouter()
CACHE_SECONDS = 60
# shortcut: advice cached in process per company for 60 s (keyed only by the verified company), so a poll does not
# reload history or retrain; upgrade with a time window in the query and a shared cache when history or replicas grow
_cache: dict[str, tuple[float, dict]] = {}


@router.get("/anomaly")
async def get_anomaly(request: Request, limit: int = Query(20, ge=1, le=100),
                      user: User = Depends(require_company_user)):
    now = time.monotonic()
    hit = _cache.get(user.company)
    if hit and hit[0] > now:
        advice = hit[1]
    else:
        # the database connection stays on the loop thread (as in trainer.py); only the CPU work goes off it
        rows = _storage_503(request.app.state.store.session_events, user.company)
        advice = await asyncio.to_thread(anomaly.advise, rows, 100)
        _cache[user.company] = (now + CACHE_SECONDS, advice)
    if "sessions" in advice:
        return {**advice, "sessions": advice["sessions"][:limit]}
    return advice
