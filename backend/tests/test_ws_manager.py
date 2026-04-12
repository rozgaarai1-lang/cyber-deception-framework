import pytest
from unittest.mock import AsyncMock

from app.core.event_bus import EventBus, event_bus as _singleton_bus
from app.services.ws_manager import WebSocketManager
import app.services.ws_manager as ws_manager_module


@pytest.fixture
def bus():
    return EventBus()


@pytest.fixture
def manager(bus, monkeypatch):
    mgr = WebSocketManager()
    # Patch the module-level event_bus so the manager uses our test bus
    monkeypatch.setattr(ws_manager_module, "event_bus", bus)
    return mgr


def _make_ws():
    ws = AsyncMock()
    ws.send_json = AsyncMock()
    return ws


@pytest.mark.asyncio
async def test_connect_and_disconnect(manager):
    ws = _make_ws()
    await manager.connect(ws, "u1", "alice", "analyst")
    assert ws in manager._connections

    await manager.disconnect(ws)
    assert ws not in manager._connections


@pytest.mark.asyncio
async def test_subscribe_receives_events(manager, bus):
    ws = _make_ws()
    await manager.connect(ws, "u1", "alice", "analyst")
    await manager.subscribe(ws, ["alerts"])
    await bus.publish("alerts", {"level": "high"})

    ws.send_json.assert_called_once_with({
        "channel": "alerts",
        "event": "update",
        "data": {"level": "high"},
    })


@pytest.mark.asyncio
async def test_unsubscribe_stops_events(manager, bus):
    ws = _make_ws()
    await manager.connect(ws, "u1", "alice", "analyst")
    await manager.subscribe(ws, ["alerts"])
    await manager.unsubscribe(ws, ["alerts"])
    await bus.publish("alerts", {"level": "high"})

    ws.send_json.assert_not_called()


@pytest.mark.asyncio
async def test_wildcard_subscribe(manager, bus):
    ws = _make_ws()
    await manager.connect(ws, "u1", "alice", "analyst")
    await manager.subscribe(ws, ["honeypot:*"])
    await bus.publish("honeypot:hp-1", {"status": "up"})

    ws.send_json.assert_called_once_with({
        "channel": "honeypot:hp-1",
        "event": "update",
        "data": {"status": "up"},
    })


@pytest.mark.asyncio
async def test_disconnect_cleans_up_subscriptions(manager, bus):
    ws = _make_ws()
    await manager.connect(ws, "u1", "alice", "analyst")
    await manager.subscribe(ws, ["alerts"])
    await manager.disconnect(ws)

    # Publishing after disconnect should not error or call send_json
    await bus.publish("alerts", {"level": "high"})
    ws.send_json.assert_not_called()


@pytest.mark.asyncio
async def test_multiple_clients(manager, bus):
    ws1 = _make_ws()
    ws2 = _make_ws()
    await manager.connect(ws1, "u1", "alice", "analyst")
    await manager.connect(ws2, "u2", "bob", "responder")
    await manager.subscribe(ws1, ["alerts"])
    await manager.subscribe(ws2, ["alerts"])
    await bus.publish("alerts", {"level": "critical"})

    expected = {"channel": "alerts", "event": "update", "data": {"level": "critical"}}
    ws1.send_json.assert_called_once_with(expected)
    ws2.send_json.assert_called_once_with(expected)
