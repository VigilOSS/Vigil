from __future__ import annotations

import asyncio
import json
from collections import defaultdict
from dataclasses import dataclass

from fastapi import WebSocket


@dataclass
class _Subscriber:
    pending: asyncio.Queue
    sender: asyncio.Task | None = None


class EngagementBroadcaster:
    def __init__(self) -> None:
        self._connections: dict[str, dict[WebSocket, _Subscriber]] = defaultdict(dict)
        self._pending_limit = 64
        self._closing: set[asyncio.Task] = set()

    async def connect(self, engagement_key: str, websocket: WebSocket) -> None:
        await websocket.accept()
        subscriber = _Subscriber(asyncio.Queue(maxsize=self._pending_limit))
        self._connections[engagement_key][websocket] = subscriber
        subscriber.sender = asyncio.create_task(
            self._send(engagement_key, websocket, subscriber)
        )

    def disconnect(self, engagement_key: str, websocket: WebSocket) -> None:
        subscribers = self._connections.get(engagement_key)
        if subscribers is None:
            return
        subscriber = subscribers.pop(websocket, None)
        if subscriber and subscriber.sender and subscriber.sender is not asyncio.current_task():
            subscriber.sender.cancel()
        if not subscribers:
            self._connections.pop(engagement_key, None)

    async def _send(self, engagement_key: str, websocket: WebSocket, subscriber: _Subscriber) -> None:
        try:
            while True:
                payload = await subscriber.pending.get()
                try:
                    await websocket.send_json(payload)
                except UnicodeEncodeError:
                    # A text frame cannot encode lone surrogates; JSON escapes
                    # preserve authored values without dropping the subscriber.
                    await websocket.send_text(
                        json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
                    )
        except asyncio.CancelledError:
            raise
        except Exception:
            self._close_for_resync(websocket)
        finally:
            self.disconnect(engagement_key, websocket)

    def _close_for_resync(self, websocket: WebSocket) -> None:
        async def close() -> None:
            try:
                await asyncio.wait_for(
                    websocket.close(code=1013, reason="Reconnect to refresh durable state"),
                    timeout=1.0,
                )
            except Exception:
                pass
        task = asyncio.create_task(close())
        self._closing.add(task)
        task.add_done_callback(self._closing.discard)

    async def publish(self, engagement_key: str, payload: dict) -> None:
        # Notifications trigger a read of durable state, not the mutation's commit.
        # Each browser has an ordered sender; its transport can never hold a
        # successful HTTP response open. A browser that falls behind reconnects
        # and the frontend's existing onopen handler refreshes missed state.
        for websocket, subscriber in tuple(self._connections.get(engagement_key, {}).items()):
            try:
                subscriber.pending.put_nowait(payload)
            except asyncio.QueueFull:
                self.disconnect(engagement_key, websocket)
                self._close_for_resync(websocket)


broadcaster = EngagementBroadcaster()
