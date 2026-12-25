"""GET /learning and POST /learning/train (contracts.md section 11). Company comes only from the session."""
import json

from fastapi import APIRouter, Depends, HTTPException, Request

from admin.auth import User, require_admin, require_company_user
from admin.routes_timeline import _change
from admin.trainer import train
from common import keys

router = APIRouter()
_training: set[str] = set()  # shortcut: per process, move to Redis if admin ever runs more than one worker


def _summary(meta: dict | None) -> dict:
    if not meta:
        return {"status": "not_trained"}
    return {"status": "ready", "trained_at": meta["trained_at"], "data_hash": meta["data_hash"],
            "counts": {role: c["sessions"] for role, c in meta["counts"].items()}}  # a number per role, the dashboard renders it


@router.get("/learning")
async def get_learning(request: Request, user: User = Depends(require_company_user)):
    raw = await request.app.state.redis.get(keys.model(user.company))
    out = _summary(json.loads(raw)["meta"] if raw else None)
    return {**out, "status": "training"} if user.company in _training else out


@router.post("/learning/train")
async def post_train(request: Request, user: User = Depends(require_admin)):
    if user.company in _training:
        raise HTTPException(409, "training is already running")
    _training.add(user.company)
    try:
        try:
            meta, save = await train(request.app.state.store, request.app.state.redis, user.company)
        except ValueError:
            raise HTTPException(409, "not enough clean sessions to train")
        # audit is committed before the model is written: if the audit fails the old model stays
        await _change(request, user, "train", "model", meta["data_hash"], redis_op=save)
    finally:
        _training.discard(user.company)
    return _summary(meta)
