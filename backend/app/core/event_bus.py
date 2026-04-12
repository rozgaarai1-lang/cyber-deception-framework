import asyncio
import fnmatch
import logging
from collections import defaultdict
from typing import Callable, Coroutine, Any

logger = logging.getLogger(__name__)
Handler = Callable[[str, dict], Coroutine[Any, Any, None]]


class EventBus:
    def __init__(self):
        self._exact_subs: dict[str, list[Handler]] = defaultdict(list)
        self._wildcard_subs: list[tuple[str, Handler]] = []

    def subscribe(self, channel: str, handler: Handler) -> None:
        if "*" in channel:
            self._wildcard_subs.append((channel, handler))
        else:
            self._exact_subs[channel].append(handler)

    def unsubscribe(self, channel: str, handler: Handler) -> None:
        if "*" in channel:
            self._wildcard_subs = [
                (p, h)
                for p, h in self._wildcard_subs
                if not (p == channel and h is handler)
            ]
        else:
            self._exact_subs[channel] = [
                h for h in self._exact_subs.get(channel, []) if h is not handler
            ]

    async def publish(self, channel: str, data: dict) -> None:
        handlers = list(self._exact_subs.get(channel, []))
        for pattern, handler in self._wildcard_subs:
            if fnmatch.fnmatch(channel, pattern):
                handlers.append(handler)
        for handler in handlers:
            try:
                await handler(channel, data)
            except Exception as e:
                logger.warning(f"EventBus handler error on {channel}: {e}")


event_bus = EventBus()  # singleton
