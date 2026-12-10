from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import os
import re
from typing import Optional

from fastapi import FastAPI, Request
from clerk_backend_api import AuthenticateRequestOptions, authenticate_request
from fastapi.responses import JSONResponse

from phases.risk_detection.api import router as risk_detection_router
from api.feeds import router as feeds_router
from common.runtime import SlidingWindowRateLimiter, client_ip
from phases.extractor.api import router as extractor_router
from phases.investigator.api import router as investigator_router
from common.store import main as store
from common.store.api import router as store_router


@asynccontextmanager
async def _lifespan(_app: FastAPI):
    try:
        store.cleanup_orphan_media()
    except Exception:
        pass
    yield


app = FastAPI(title="SafeGuard", version="0.1.0",
              description="AI-powered transaction verification assistant (built on Scop3).",
              lifespan=_lifespan)

for r in (extractor_router, risk_detection_router, feeds_router, store_router, investigator_router):
    app.include_router(r)

_rate_limiter = SlidingWindowRateLimiter()
_RATE_LIMIT_RE = re.compile(r"^(/cases/[^/]+/evidence$|/scan/|/extract$|/assistant/chat$)")


_OWNED_PATH = re.compile(r"^/(?:assistant/session|assess|cases|extract)/([^/]+)")


def _clerk_user(request: Request, secret: str) -> Optional[str]:
    state = authenticate_request(request, AuthenticateRequestOptions(secret_key=secret))
    claims = state.payload or {}
    parties = [p.strip() for p in os.getenv("CLERK_AUTHORIZED_PARTIES", "").split(",") if p.strip()]
    if not state.is_signed_in or (parties and claims.get("azp") not in (None, *parties)):
        return None
    return claims.get("sub")


@app.middleware("http")
async def require_user(request: Request, call_next):
    user = None
    secret = os.environ.get("CLERK_SECRET_KEY")
    if not secret and os.environ.get("RAILWAY_ENVIRONMENT") and request.url.path != "/healthz":
        return JSONResponse({"detail": "Đăng nhập chưa được cấu hình."}, status_code=503)
    if secret and request.url.path != "/healthz":
        user = await asyncio.to_thread(_clerk_user, request, secret)
        if not user:
            return JSONResponse({"detail": "Cần đăng nhập."}, status_code=401, headers={"WWW-Authenticate": "Bearer"})
    token = store.CURRENT_USER.set(user)
    try:
        if user and (m := _OWNED_PATH.match(request.url.path)):
            st = store.open_session_store()
            try:
                if st.get_session(m.group(1)) is None:
                    return JSONResponse({"detail": "unknown session"}, status_code=404)
            finally:
                st.close()
        return await call_next(request)
    finally:
        store.CURRENT_USER.reset(token)


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    if request.method == "POST" and _RATE_LIMIT_RE.match(request.url.path):
        allowed, retry_after = _rate_limiter.allow(client_ip(request))
        if not allowed:
            return JSONResponse(
                {"detail": "Quá nhiều yêu cầu từ IP này trong 1 phút. Vui lòng thử lại sau."},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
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
    return {"status": "ok", "db": "ok", "version": app.version}
