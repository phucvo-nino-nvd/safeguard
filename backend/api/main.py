"""SafeGuard API: only aggregates the routers each module declares in its own main.py.

Run from inside ``backend/`` (modules are top-level namespace packages, no __init__.py):
    uvicorn api.main:app --reload
"""

from __future__ import annotations

from fastapi import FastAPI

from assessor.main import router as assessor_router
from extractor.main import router as extractor_router
from intake.main import router as intake_router
from investigator.main import router as investigator_router
from store import main as store
from verifiers.main import router as verifiers_router

app = FastAPI(title="SafeGuard", version="0.1.0",
              description="AI-powered transaction verification assistant (built on Scop3).")

for r in (intake_router, extractor_router, assessor_router, verifiers_router, store.router,
          investigator_router):
    app.include_router(r)


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok", "version": app.version, "cached": len(store._cache)}
