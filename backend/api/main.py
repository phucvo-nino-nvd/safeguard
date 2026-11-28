"""SafeGuard API: only aggregates the routers each module declares in its own main.py.

Run from inside ``backend/`` (modules are top-level namespace packages, no __init__.py):
    uvicorn api.main:app --reload
"""

from __future__ import annotations

import base64
import binascii
import os
import secrets

from fastapi import FastAPI, Request
from fastapi.responses import PlainTextResponse

from assessor.main import router as assessor_router
from demo.main import router as demo_router
from extractor.main import router as extractor_router
from intake.main import router as intake_router
from investigator.main import router as investigator_router
from store import main as store
from common.main import router as feeds_router

app = FastAPI(title="SafeGuard", version="0.1.0",
              description="AI-powered transaction verification assistant (built on Scop3).")

for r in (intake_router, extractor_router, assessor_router, feeds_router, store.router,
          investigator_router, demo_router):
    app.include_router(r)


@app.middleware("http")
async def require_password(request: Request, call_next):
    password = os.environ.get("SITE_PASSWORD")
    if password and request.url.path != "/healthz":
        scheme, _, value = request.headers.get("authorization", "").partition(" ")
        try:
            given = base64.b64decode(value, validate=True).decode().partition(":")[2]
        except (binascii.Error, UnicodeDecodeError):
            given = ""
        if scheme != "Basic" or not secrets.compare_digest(given.encode(), password.encode()):
            return PlainTextResponse("unauthorized", status_code=401)
    return await call_next(request)


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok", "version": app.version, "cached": len(store._cache)}
