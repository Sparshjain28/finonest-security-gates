"""Fan-out of small 'something changed' events to every open browser tab (server-sent events)."""
from __future__ import annotations

import asyncio


class Broadcaster:
    def __init__(self):
        self._subs: dict[asyncio.Queue, asyncio.AbstractEventLoop] = {}

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=100)
        self._subs[q] = asyncio.get_running_loop()
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        self._subs.pop(q, None)

    def publish(self, event: dict) -> None:
        """Safe to call from any thread. A slow tab loses events and simply refetches on the next one."""
        for q, loop in list(self._subs.items()):
            def put(q=q):
                try:
                    q.put_nowait(event)
                except asyncio.QueueFull:
                    pass
            try:
                loop.call_soon_threadsafe(put)
            except RuntimeError:  # that tab's loop is gone
                self._subs.pop(q, None)
