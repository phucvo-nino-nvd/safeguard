"""SafeGuard API: only aggregates the routers each module declares in its own main.py.

Run from the folder that contains ``backend/``:
    uvicorn backend.api.main:app --reload
"""

from __future__ import annotations

from fastapi import FastAPI

from backend.assessor.main import router as assessor_router
from backend.intake.main import router as intake_router
from backend.investigator.main import router as investigator_router
from backend.store import main as store
from backend.verifiers.main import router as verifiers_router

app = FastAPI(title="SafeGuard", version="0.1.0",
              description="AI-powered transaction verification assistant (built on Scop3).")

for r in (intake_router, assessor_router, verifiers_router, store.router, investigator_router):
    app.include_router(r)


@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok", "version": app.version, "cached": len(store._cache)}
