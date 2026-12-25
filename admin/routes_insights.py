"""GET /insights: refused operations, gateway latency, false positives and the alert-mode vs block-mode view.

Reads stored events and feedback only, for the session company. Company comes only from the verified session.
Missing data is null, never an invented number.
"""
import time

from fastapi import APIRouter, Depends, Query, Request

from admin.auth import User, require_company_user
from admin.routes_timeline import _storage_503
from admin.store import EVENTS

router = APIRouter()

CTE = f"WITH ev AS ({EVENTS.format(where='')}) "


def _read(store, company: str, since: float):
    with store.transaction(company) as c:
        ops = c.execute(CTE +
                        "SELECT operation, count(*) FROM ev WHERE ts >= %s AND decision IN ('block', 'revoke') "
                        "GROUP BY operation ORDER BY count(*) DESC, operation", (company, since)).fetchall()
        # Outcome rows directly: EVENTS only joins outcomes that share a decision's id.
        lat = c.execute("SELECT count(latency_ms), percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms), "
                        "percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms) FROM events "
                        "WHERE company = %s AND kind = 'outcome' AND latency_ms IS NOT NULL "
                        "AND extract(epoch FROM ts) >= %s", (company, since)).fetchone()
        ba = c.execute(CTE +
                       "SELECT count(*) FILTER (WHERE decision = 'would_block' AND mode = 'alert'), "
                       "count(*) FILTER (WHERE decision IN ('block', 'revoke') AND mode = 'block') FROM ev WHERE ts >= %s",
                       (company, since)).fetchone()
        fp = c.execute(CTE +
                       "SELECT count(*) FROM (SELECT DISTINCT ON (f.event_id) f.verdict FROM feedback f "
                       "WHERE f.company = %s AND f.event_id IN (SELECT id FROM ev WHERE ts >= %s) "
                       "ORDER BY f.event_id, f.id DESC) latest WHERE latest.verdict = 'false_positive'",
                       (company, company, since)).fetchone()[0]
    return ops, lat, ba, fp


@router.get("/insights")
async def insights(request: Request, minutes: int = Query(1440, ge=1, le=10080),
                   user: User = Depends(require_company_user)):
    ops, lat, ba, fp = _storage_503(_read, request.app.state.store, user.company, time.time() - minutes * 60)
    # Alert-mode would_block and block-mode blocked are different modes: shown side by side, not a measured effect.
    before = {"mode": "alert", "refused": ba[0], "label": "would_block in alert mode, not enforced"} if ba[0] else None
    after = {"mode": "block", "refused": ba[1], "label": "blocked in block mode"} if ba[1] else None
    return {
        "window_minutes": minutes,
        "operations": [{"operation": op, "refused": n} for op, n in ops],
        "latency": {"count": lat[0], "p50_ms": lat[1], "p95_ms": lat[2]},
        "false_positives": fp,
        "before_after": {"before": before, "after": after},
    }
