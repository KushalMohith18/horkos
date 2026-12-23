"""GET /learning and POST /learning/train (contracts.md section 11).

make_router takes the auth dependencies so the module imports before admin/auth.py exists. The company
comes only from the dependency's session object, never from the request.
"""
import json

from fastapi import APIRouter, Depends, HTTPException, Request

from admin.trainer import train
from common import keys


def _summary(meta: dict | None) -> dict:
    if not meta:
        return {"status": "not_trained"}
    return {"status": "ready", "trained_at": meta["trained_at"], "data_hash": meta["data_hash"],
            "counts": meta["counts"]}


def make_router(require_user, require_admin) -> APIRouter:
    router = APIRouter()

    @router.get("/learning")
    async def get_learning(request: Request, user=Depends(require_user)):
        raw = await request.app.state.redis.get(keys.model(user.company))
        return _summary(json.loads(raw)["meta"] if raw else None)

    @router.post("/learning/train")
    async def post_train(request: Request, user=Depends(require_admin)):
        try:
            meta = await train(request.app.state.store, request.app.state.redis, user.company)
        except ValueError:
            raise HTTPException(409, "not enough clean sessions to train")
        request.app.state.store.audit(user.company, user.username, "train", "model", meta["data_hash"])
        return _summary(meta)

    return router
