"""Fake payment provider, internal network only. TODO: POST /charges (see docs/contracts.md)."""
from fastapi import FastAPI, HTTPException


def create_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    def health():
        return {"ok": True}

    @app.post("/charges")
    def charge():
        raise HTTPException(501, "not implemented")

    return app
