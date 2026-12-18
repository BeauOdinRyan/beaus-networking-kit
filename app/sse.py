"""Server-Sent Events helpers."""
from __future__ import annotations

import asyncio
import json
from typing import Any, AsyncIterator

from fastapi import Request
from fastapi.responses import StreamingResponse

HEARTBEAT_S = 15.0


def format_event(event: str, data: Any) -> str:
    return f"event: {event}\ndata: {json.dumps(data, separators=(',', ':'))}\n\n"


def sse_response(request: Request, queue: "asyncio.Queue[tuple[str, Any] | None]",
                 on_close=None) -> StreamingResponse:
    """Stream (event, data) tuples from a queue. A None item ends the stream."""

    async def gen() -> AsyncIterator[str]:
        yield "retry: 3000\n\n"
        try:
            while True:
                if await request.is_disconnected():
                    break
                try:
                    item = await asyncio.wait_for(queue.get(), timeout=HEARTBEAT_S)
                except asyncio.TimeoutError:
                    yield ": keep-alive\n\n"
                    continue
                if item is None:
                    yield format_event("end", {})
                    break
                event, data = item
                yield format_event(event, data)
        finally:
            if on_close:
                on_close()

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive"},
    )
