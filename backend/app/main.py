"""PhishShield FastAPI Application Entrypoint (FZ-1: Quishing-to-Incident)."""
from __future__ import annotations

from collections import defaultdict, deque
from contextlib import asynccontextmanager
import logging
import time
import uuid

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, Response

from app.api import (
    alerts,
    analytics,
    audit,
    auth,
    cases,
    classify,
    demo,
    evidence,
    feedback,
    incidents,
    ingest,
    lists,
    logs,
    metrics,
    notifications,
    plugins,
    soar,
    stream,
    threat_intel,
)
from app.core.config import ALLOW_LIVE_NETWORK_FETCH, APP_NAME, APP_VERSION, CORS_ORIGINS
from app.db.database import init_db
from app.engines.phishing.ensemble import ensemble

logger = logging.getLogger("firewall_zero")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

# Sliding-window in-memory rate limiter (requests per 60s per client IP)
_RATE_LIMIT_MAX = 300
_RATE_BUCKETS: dict[str, deque[float]] = defaultdict(deque)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    ensemble.ensure_loaded()
    logger.info("PhishShield 3.0 initialized | inert_safety_mode=%s", not ALLOW_LIVE_NETWORK_FETCH)
    yield


app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description=(
        "PHISHSHIELD 3.0: Enterprise AI-Powered Security Operations Center. "
        "Unified threat detection across phishing messages, offline QR codes, malicious URLs "
        "(3 integrated models), auth log anomalies, Threat Intelligence, SOC Cases, "
        "Digital Forensics Evidence Vault, RBAC, and Approval-Gated SOAR. "
        "All suspicious URLs are processed strictly as inert strings — zero outbound fetches."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_and_rate_limit_middleware(request: Request, call_next):
    req_id = uuid.uuid4().hex[:12]
    client_ip = request.client.host if request.client else "unknown"
    # Skip rate limit for SSE stream and health check
    if request.url.path not in ("/health", "/api/stream"):
        now = time.monotonic()
        bucket = _RATE_BUCKETS[client_ip]
        while bucket and now - bucket[0] > 60.0:
            bucket.popleft()
        if len(bucket) >= _RATE_LIMIT_MAX:
            return JSONResponse(
                status_code=429,
                content={"detail": "Rate limit exceeded. Please retry shortly.", "request_id": req_id},
            )
        bucket.append(now)

    response = await call_next(request)
    response.headers["X-Request-ID"] = req_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error. Check server logs.", "path": request.url.path},
    )


# Existing v1/v2 compatible routers
app.include_router(ingest.router)
app.include_router(classify.router)
app.include_router(logs.router)
app.include_router(incidents.router)
app.include_router(metrics.router)
app.include_router(feedback.router)
app.include_router(demo.router)
app.include_router(lists.router)
app.include_router(stream.router)
app.include_router(plugins.router)

# PhishShield 3.0 enterprise routers (/api/v3/*)
app.include_router(auth.router)
app.include_router(threat_intel.router)
app.include_router(cases.router)
app.include_router(evidence.router)
app.include_router(alerts.router)
app.include_router(soar.router)
app.include_router(analytics.router)
app.include_router(notifications.router)
app.include_router(audit.router)


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def root():
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>PhishShield API — FZ-1</title>
<style>
  body { background:#0B0F14; color:#E6EDF3; font-family:'Segoe UI',Inter,Arial,sans-serif; margin:0; display:flex; align-items:center; justify-content:center; min-height:100vh; }
  .card { max-width:620px; width:92%; background:#111821; border:1px solid #213042; border-radius:16px; padding:32px; box-shadow:0 16px 48px rgba(0,0,0,.45); }
  .pill { display:inline-block; padding:4px 10px; border-radius:999px; background:#10B98122; border:1px solid #10B981; color:#10B981; font:600 12px Consolas,monospace; }
  h1 { margin:14px 0 6px; font-size:26px; letter-spacing:-0.4px; }
  .sub { color:#94A3B8; margin:0 0 22px; line-height:1.5; }
  .links { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:10px; }
  a { display:block; padding:12px 14px; background:#16202C; border:1px solid #213042; border-radius:10px; color:#00E5FF; text-decoration:none; font:600 13px Consolas,monospace; }
  a:hover { border-color:#00E5FF; background:#00E5FF14; }
  .note { margin-top:20px; font-size:12px; color:#64748B; }
</style>
</head>
<body>
  <div class="card">
    <span class="pill">ONLINE · INERT SAFETY MODE</span>
    <h1>PhishShield API (FZ-1)</h1>
    <p class="sub">Unified Quishing-to-Incident Threat Detection backend is running with 3 integrated models, offline QR decoding, and log anomaly correlation.</p>
    <div class="links">
      <a href="/docs">OpenAPI Docs (/docs)</a>
      <a href="/health">Health (/health)</a>
      <a href="/api/dashboard/summary">Dashboard JSON</a>
      <a href="/api/metrics">Metrics JSON</a>
      <a href="/api/incidents">Incidents JSON</a>
    </div>
    <p class="note">Tip: Use POST <code>/api/demo/run</code> from <code>/docs</code> or connect the Flutter app to <code>http://127.0.0.1:8000</code>.</p>
  </div>
</body>
</html>"""


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return Response(status_code=204)


@app.get("/health", tags=["Health"])
def health():
    return {
        "status": "ok",
        "service": APP_NAME,
        "version": APP_VERSION,
        "inert_safety_mode": not ALLOW_LIVE_NETWORK_FETCH,
        "models_loaded": len([m for m in ensemble.active_models_info() if m["ready"]]),
        "active_models": ensemble.active_models_info(),
    }
