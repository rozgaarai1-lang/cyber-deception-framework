import logging
from dataclasses import dataclass, field
from typing import Any

from app.core.event_bus import event_bus, Handler

logger = logging.getLogger(__name__)


@dataclass
class ConnectionInfo:
    user_id: str
    username: str
    role: str
    subscribed_channels: set[str] = field(default_factory=set)
    handlers: dict[str, Handler] = field(default_factory=dict)


class WebSocketManager:
    def __init__(self):
        self._connections: dict[Any, ConnectionInfo] = {}

    async def connect(self, websocket, user_id: str, username: str, role: str) -> None:
        self._connections[websocket] = ConnectionInfo(
            user_id=user_id,
            username=username,
            role=role,
        )

    async def disconnect(self, websocket) -> None:
        info = self._connections.pop(websocket, None)
        if info is None:
            return
        for channel, handler in info.handlers.items():
            event_bus.unsubscribe(channel, handler)

    async def subscribe(self, websocket, channels: list[str]) -> None:
        info = self._connections.get(websocket)
        if info is None:
            return
        for channel in channels:
            if channel in info.subscribed_channels:
                continue

            async def _make_handler(ws, ch=channel):
                async def handler(event_channel: str, data: dict):
                    await ws.send_json({
                        "channel": event_channel,
                        "event": "update",
                        "data": data,
                    })
                return handler

            handler = await _make_handler(websocket, channel)
            info.subscribed_channels.add(channel)
            info.handlers[channel] = handler
            event_bus.subscribe(channel, handler)

    async def unsubscribe(self, websocket, channels: list[str]) -> None:
        info = self._connections.get(websocket)
        if info is None:
            return
        for channel in channels:
            handler = info.handlers.pop(channel, None)
            if handler is not None:
                info.subscribed_channels.discard(channel)
                event_bus.unsubscribe(channel, handler)


ws_manager = WebSocketManager()
