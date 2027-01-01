"""Lightweight in-memory SSE event bus for real-time SOC dashboard updates."""
from __future__ import annotations

import asyncio
import json
import threading
from datetime import datetime, timezone
from typing import Any, AsyncGenerator, Dict, List

_lock = threading.Lock()
_subscribers: List[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = []


def publish_event(event_type: str, payload: Dict[str, Any]) -> None:
    """Broadcast a JSON event to all connected SSE clients (thread-safe)."""
    msg = {
        "type": event_type,
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "data": payload,
    }
    encoded = f"event: {event_type}\ndata: {json.dumps(msg)}\n\n"
    with _lock:
        for loop, q in list(_subscribers):
            if not loop.is_closed():
                loop.call_soon_threadsafe(q.put_nowait, encoded)


async def subscribe_events() -> AsyncGenerator[str, None]:
    """Yield SSE-formatted events for a single connected client."""
    loop = asyncio.get_running_loop()
    q: asyncio.Queue[str] = asyncio.Queue()
    entry = (loop, q)
    with _lock:
        _subscribers.append(entry)
    try:
        # Send initial connected heartbeat
        yield f"event: connected\ndata: {json.dumps({'status': 'connected'})}\n\n"
        while True:
            try:
                msg = await asyncio.wait_for(q.get(), timeout=20.0)
                yield msg
            except asyncio.TimeoutError:
                yield ": keepalive\n\n"
    finally:
        with _lock:
            if entry in _subscribers:
                _subscribers.remove(entry)
