"""Server-Sent Events (SSE) real-time telemetry stream."""
from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import StreamingResponse

from app.core.events import subscribe_events

router = APIRouter(prefix="/api", tags=["Live Stream"])


@router.get("/stream")
async def stream_events():
    return StreamingResponse(
        subscribe_events(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
