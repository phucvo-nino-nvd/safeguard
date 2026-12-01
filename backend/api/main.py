"""SafeGuard API: only aggregates the routers each module declares in its own main.py.

Run from inside ``backend/`` (modules are top-level namespace packages, no __init__.py):
    uvicorn api.main:app --reload
"""

from __future__ import annotations

import base64
import binascii
from contextlib import asynccontextmanager
import os
import re
import secrets
import threading

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from assessor.main import case_json, router as assessor_router
from common.main import router as feeds_router
from common.runtime import SlidingWindowRateLimiter, client_ip
from core import settings_store
from core.logging import get_logger
from demo.main import router as demo_router
from extractor.main import router as extractor_router
from intake.main import router as intake_router
from investigator.main import router as investigator_router
from store import main as store


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    try:
        store.cleanup_orphan_media()
    except Exception:
        pass
    if os.environ.get("WARM_CASES", "1") != "0" and "PYTEST_CURRENT_TEST" not in os.environ:
        threading.Thread(target=warm_cases, daemon=True).start()
    yield


app = FastAPI(title="SafeGuard", version="0.1.0",
              description="AI-powered transaction verification assistant (built on Scop3).",
              lifespan=_lifespan)

for r in (intake_router, extractor_router, assessor_router, feeds_router, store.router,
          investigator_router, demo_router):
    app.include_router(r)

_rate_limiter = SlidingWindowRateLimiter()
_RATE_LIMIT_RE = re.compile(
    r"^(/demo/seed/|/assistant/sessions$|/assistant/session/[^/]+$|/cases/[^/]+/(evidence(/[^/]+/product)?|explore)$|/scan/|/extract$|/assistant/chat$|/analyze$)"
)


def warm_cases() -> None:
    log = get_logger("warm")
    st = store.open_session_store()
    try:
        try:
            limit = max(0, int(os.environ.get("WARM_CASES_LIMIT", "20")))
        except ValueError:
            limit = 20
        for s in st.list_sessions()[:limit]:
            try:
                case_json(st, s["id"], settings_store.effective())
            except Exception as exc:  # noqa: BLE001
                log.warning("warming %s failed: %s", s["id"], exc)
    finally:
        st.close()


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    if request.method in ("POST", "PATCH", "DELETE") and _RATE_LIMIT_RE.match(request.url.path):
        allowed, retry_after = _rate_limiter.allow(client_ip(request))
        if not allowed:
            return JSONResponse(
                {"detail": "Quá nhiều yêu cầu từ IP này trong 1 phút. Vui lòng thử lại sau."},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
    return await call_next(request)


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
def healthz():
    s = None
    try:
        s = store.open_session_store()
        s.connect().execute("SELECT 1").fetchone()
    except Exception:
        return JSONResponse({"status": "error", "db": "error"}, status_code=503)
    finally:
        if s is not None:
            try:
                s.close()
            except Exception:
                pass
    return {"status": "ok", "db": "ok", "version": app.version, "cached": len(store._cache)}
