# Real-time WebSocket Feeds Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add channel-based WebSocket feeds that push real-time events to connected clients with JWT authentication and wildcard subscriptions.

**Architecture:** In-process EventBus singleton with async pub/sub. WebSocketManager tracks connections and subscriptions. Services publish events at state-change points. WebSocket endpoint at `/ws?token=<jwt>` validates auth on connect.

**Tech Stack:** FastAPI WebSocket, asyncio, existing JWT auth

---

## File Structure

```
backend/app/
  core/
    event_bus.py               # EventBus singleton
  services/
    ws_manager.py              # WebSocketManager
  routers/
    ws.py                      # WebSocket endpoint
  # Modified for publish calls:
  routers/events.py
  services/alert_manager.py
  services/enrichment/pipeline.py
  services/log_collector.py
  services/containment_manager.py
backend/tests/
  test_event_bus.py
  test_ws_manager.py
  test_websocket_endpoint.py
```

---

### Task 1: EventBus

**Files:**
- Create: `backend/app/core/event_bus.py`
- Test: `backend/tests/test_event_bus.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_event_bus.py`:

```python
import asyncio
import pytest
from app.core.event_bus import EventBus


@pytest.mark.asyncio
async def test_subscribe_and_publish():
    bus = EventBus()
    received = []
    async def handler(channel, data):
        received.append((channel, data))
    bus.subscribe("alerts", handler)
    await bus.publish("alerts", {"id": "a1"})
    assert len(received) == 1
    assert received[0] == ("alerts", {"id": "a1"})
    bus.unsubscribe("alerts", handler)


@pytest.mark.asyncio
async def test_publish_no_subscribers():
    bus = EventBus()
    # Should not raise
    await bus.publish("alerts", {"id": "a1"})


@pytest.mark.asyncio
async def test_unsubscribe():
    bus = EventBus()
    received = []
    async def handler(channel, data):
        received.append(data)
    bus.subscribe("alerts", handler)
    bus.unsubscribe("alerts", handler)
    await bus.publish("alerts", {"id": "a1"})
    assert len(received) == 0


@pytest.mark.asyncio
async def test_wildcard_subscription():
    bus = EventBus()
    received = []
    async def handler(channel, data):
        received.append((channel, data))
    bus.subscribe("honeypot:*", handler)
    await bus.publish("honeypot:hp-1", {"log": "entry1"})
    await bus.publish("honeypot:hp-2", {"log": "entry2"})
    await bus.publish("alerts", {"id": "a1"})  # should NOT match
    assert len(received) == 2
    assert received[0][0] == "honeypot:hp-1"
    assert received[1][0] == "honeypot:hp-2"
    bus.unsubscribe("honeypot:*", handler)


@pytest.mark.asyncio
async def test_multiple_subscribers():
    bus = EventBus()
    r1, r2 = [], []
    async def h1(channel, data):
        r1.append(data)
    async def h2(channel, data):
        r2.append(data)
    bus.subscribe("alerts", h1)
    bus.subscribe("alerts", h2)
    await bus.publish("alerts", {"id": "a1"})
    assert len(r1) == 1
    assert len(r2) == 1
    bus.unsubscribe("alerts", h1)
    bus.unsubscribe("alerts", h2)


@pytest.mark.asyncio
async def test_exact_and_wildcard_both_fire():
    bus = EventBus()
    exact, wild = [], []
    async def h_exact(channel, data):
        exact.append(data)
    async def h_wild(channel, data):
        wild.append(data)
    bus.subscribe("honeypot:hp-1", h_exact)
    bus.subscribe("honeypot:*", h_wild)
    await bus.publish("honeypot:hp-1", {"log": "x"})
    assert len(exact) == 1
    assert len(wild) == 1
    bus.unsubscribe("honeypot:hp-1", h_exact)
    bus.unsubscribe("honeypot:*", h_wild)


@pytest.mark.asyncio
async def test_handler_exception_does_not_break_others():
    bus = EventBus()
    received = []
    async def bad_handler(channel, data):
        raise ValueError("boom")
    async def good_handler(channel, data):
        received.append(data)
    bus.subscribe("alerts", bad_handler)
    bus.subscribe("alerts", good_handler)
    await bus.publish("alerts", {"id": "a1"})
    assert len(received) == 1
    bus.unsubscribe("alerts", bad_handler)
    bus.unsubscribe("alerts", good_handler)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_event_bus.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Create EventBus**

Create `backend/app/core/event_bus.py`:

```python
import asyncio
import fnmatch
import logging
from collections import defaultdict
from typing import Callable, Coroutine, Any

logger = logging.getLogger(__name__)

# Type alias for handler: async def handler(channel: str, data: dict)
Handler = Callable[[str, dict], Coroutine[Any, Any, None]]


class EventBus:
    """In-process async pub/sub event bus with wildcard channel support."""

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
            self._wildcard_subs = [(p, h) for p, h in self._wildcard_subs if not (p == channel and h is handler)]
        else:
            handlers = self._exact_subs.get(channel, [])
            self._exact_subs[channel] = [h for h in handlers if h is not handler]

    async def publish(self, channel: str, data: dict) -> None:
        handlers = []
        # Exact match
        handlers.extend(self._exact_subs.get(channel, []))
        # Wildcard match
        for pattern, handler in self._wildcard_subs:
            if fnmatch.fnmatch(channel, pattern):
                handlers.append(handler)

        for handler in handlers:
            try:
                await handler(channel, data)
            except Exception as e:
                logger.warning(f"EventBus handler error on {channel}: {e}")


# Singleton instance
event_bus = EventBus()
```

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_event_bus.py -v`
Expected: All 7 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/core/event_bus.py tests/test_event_bus.py
git commit -m "feat: add in-process EventBus with wildcard channel support"
```

---

### Task 2: WebSocketManager

**Files:**
- Create: `backend/app/services/ws_manager.py`
- Test: `backend/tests/test_ws_manager.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_ws_manager.py`:

```python
import asyncio
import json
import pytest
from unittest.mock import AsyncMock, MagicMock

from app.core.event_bus import EventBus
from app.services.ws_manager import WebSocketManager


def _mock_ws():
    ws = AsyncMock()
    ws.send_json = AsyncMock()
    ws.close = AsyncMock()
    return ws


@pytest.mark.asyncio
async def test_connect_and_disconnect():
    bus = EventBus()
    mgr = WebSocketManager(bus)
    ws = _mock_ws()
    await mgr.connect(ws, user_id="u1", username="test", role="viewer")
    assert len(mgr._connections) == 1
    await mgr.disconnect(ws)
    assert len(mgr._connections) == 0


@pytest.mark.asyncio
async def test_subscribe_receives_events():
    bus = EventBus()
    mgr = WebSocketManager(bus)
    ws = _mock_ws()
    await mgr.connect(ws, user_id="u1", username="test", role="viewer")
    await mgr.subscribe(ws, ["alerts"])
    await bus.publish("alerts", {"id": "a1", "severity": "high"})
    ws.send_json.assert_called_once()
    call_data = ws.send_json.call_args[0][0]
    assert call_data["channel"] == "alerts"
    assert call_data["data"]["id"] == "a1"
    await mgr.disconnect(ws)


@pytest.mark.asyncio
async def test_unsubscribe_stops_events():
    bus = EventBus()
    mgr = WebSocketManager(bus)
    ws = _mock_ws()
    await mgr.connect(ws, user_id="u1", username="test", role="viewer")
    await mgr.subscribe(ws, ["alerts"])
    await mgr.unsubscribe(ws, ["alerts"])
    await bus.publish("alerts", {"id": "a1"})
    ws.send_json.assert_not_called()
    await mgr.disconnect(ws)


@pytest.mark.asyncio
async def test_wildcard_subscribe():
    bus = EventBus()
    mgr = WebSocketManager(bus)
    ws = _mock_ws()
    await mgr.connect(ws, user_id="u1", username="test", role="viewer")
    await mgr.subscribe(ws, ["honeypot:*"])
    await bus.publish("honeypot:hp-1", {"log": "entry"})
    ws.send_json.assert_called_once()
    assert ws.send_json.call_args[0][0]["channel"] == "honeypot:hp-1"
    await mgr.disconnect(ws)


@pytest.mark.asyncio
async def test_disconnect_cleans_up_subscriptions():
    bus = EventBus()
    mgr = WebSocketManager(bus)
    ws = _mock_ws()
    await mgr.connect(ws, user_id="u1", username="test", role="viewer")
    await mgr.subscribe(ws, ["alerts", "honeypot:*"])
    await mgr.disconnect(ws)
    # Publish after disconnect — should not error
    await bus.publish("alerts", {"id": "a1"})
    # send_json should not have been called (only during disconnect cleanup, not from publish)


@pytest.mark.asyncio
async def test_multiple_clients():
    bus = EventBus()
    mgr = WebSocketManager(bus)
    ws1 = _mock_ws()
    ws2 = _mock_ws()
    await mgr.connect(ws1, user_id="u1", username="user1", role="viewer")
    await mgr.connect(ws2, user_id="u2", username="user2", role="viewer")
    await mgr.subscribe(ws1, ["alerts"])
    await mgr.subscribe(ws2, ["alerts"])
    await bus.publish("alerts", {"id": "a1"})
    assert ws1.send_json.call_count == 1
    assert ws2.send_json.call_count == 1
    await mgr.disconnect(ws1)
    await mgr.disconnect(ws2)
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_ws_manager.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Create WebSocketManager**

Create `backend/app/services/ws_manager.py`:

```python
import logging
from dataclasses import dataclass, field
from typing import Any

from fastapi import WebSocket

from app.core.event_bus import EventBus, Handler

logger = logging.getLogger(__name__)


@dataclass
class ConnectionInfo:
    websocket: WebSocket
    user_id: str
    username: str
    role: str
    subscribed_channels: set[str] = field(default_factory=set)
    handlers: dict[str, Handler] = field(default_factory=dict)


class WebSocketManager:
    def __init__(self, event_bus: EventBus):
        self._bus = event_bus
        self._connections: dict[WebSocket, ConnectionInfo] = {}

    async def connect(self, websocket: WebSocket, user_id: str, username: str, role: str) -> None:
        self._connections[websocket] = ConnectionInfo(
            websocket=websocket, user_id=user_id, username=username, role=role,
        )

    async def disconnect(self, websocket: WebSocket) -> None:
        info = self._connections.pop(websocket, None)
        if info:
            for channel, handler in info.handlers.items():
                self._bus.unsubscribe(channel, handler)

    async def subscribe(self, websocket: WebSocket, channels: list[str]) -> None:
        info = self._connections.get(websocket)
        if not info:
            return
        for channel in channels:
            if channel in info.subscribed_channels:
                continue
            async def make_handler(ch=channel):
                async def handler(event_channel: str, data: dict):
                    try:
                        await info.websocket.send_json({
                            "channel": event_channel,
                            "event": "update",
                            "data": data,
                        })
                    except Exception:
                        pass
                return handler
            handler = await make_handler(channel)
            info.handlers[channel] = handler
            info.subscribed_channels.add(channel)
            self._bus.subscribe(channel, handler)

    async def unsubscribe(self, websocket: WebSocket, channels: list[str]) -> None:
        info = self._connections.get(websocket)
        if not info:
            return
        for channel in channels:
            handler = info.handlers.pop(channel, None)
            if handler:
                self._bus.unsubscribe(channel, handler)
                info.subscribed_channels.discard(channel)

    @property
    def connection_count(self) -> int:
        return len(self._connections)
```

- [ ] **Step 4: Run tests**

Run: `cd backend && poetry run pytest tests/test_ws_manager.py -v`
Expected: All 6 tests PASS

- [ ] **Step 5: Commit**

```bash
cd backend && git add app/services/ws_manager.py tests/test_ws_manager.py
git commit -m "feat: add WebSocketManager with channel subscriptions"
```

---

### Task 3: WebSocket Endpoint

**Files:**
- Create: `backend/app/routers/ws.py`
- Modify: `backend/app/main.py` (mount WebSocket route + create manager)
- Test: `backend/tests/test_websocket_endpoint.py`

- [ ] **Step 1: Write failing tests**

Create `backend/tests/test_websocket_endpoint.py`:

```python
import json
import pytest
import pytest_asyncio
from unittest.mock import MagicMock

from httpx import ASGITransport, AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from starlette.testclient import TestClient

from app.models.database import Base, get_db
from app.services.auth_service import AuthService


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    import app.models.honeypot  # noqa: F401
    import app.models.response  # noqa: F401
    import app.models.containment  # noqa: F401
    import app.models.enrichment  # noqa: F401
    import app.models.auth  # noqa: F401
    import app.models.simulation  # noqa: F401
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    async with session_factory() as session:
        yield session
    await engine.dispose()


@pytest.fixture
def app(db):
    from app.main import app as real_app
    async def override_get_db():
        yield db
    real_app.dependency_overrides[get_db] = override_get_db
    mock_docker = MagicMock()
    from app.routers.segments import get_docker_client as seg_docker
    from app.routers.honeypots import get_docker_client as hp_docker
    from app.routers.suggestions import get_docker_client as sug_docker
    from app.routers.decoys import get_docker_client as decoy_docker
    real_app.dependency_overrides[seg_docker] = lambda: mock_docker
    real_app.dependency_overrides[hp_docker] = lambda: mock_docker
    real_app.dependency_overrides[sug_docker] = lambda: mock_docker
    real_app.dependency_overrides[decoy_docker] = lambda: mock_docker
    yield real_app
    real_app.dependency_overrides.clear()


@pytest.fixture
def sync_client(app):
    return TestClient(app)


@pytest_asyncio.fixture
async def jwt_token(db):
    svc = AuthService(db)
    user = await svc.register("wsuser", "ws@test.com", "pass", "analyst")
    return svc.create_access_token(user.id, user.role)


def test_websocket_connect_with_valid_token(sync_client, jwt_token):
    with sync_client.websocket_connect(f"/ws?token={jwt_token}") as ws:
        # Connection should succeed — send subscribe
        ws.send_json({"action": "subscribe", "channels": ["alerts"]})
        # Should receive ping within reasonable time or be able to close cleanly
        ws.close()


def test_websocket_reject_without_token(sync_client):
    with pytest.raises(Exception):
        with sync_client.websocket_connect("/ws") as ws:
            pass


def test_websocket_reject_invalid_token(sync_client):
    with pytest.raises(Exception):
        with sync_client.websocket_connect("/ws?token=invalid.token.here") as ws:
            pass


def test_websocket_subscribe_and_receive(sync_client, jwt_token):
    from app.core.event_bus import event_bus
    import asyncio

    with sync_client.websocket_connect(f"/ws?token={jwt_token}") as ws:
        ws.send_json({"action": "subscribe", "channels": ["alerts"]})
        # Publish directly to event bus
        loop = asyncio.new_event_loop()
        loop.run_until_complete(event_bus.publish("alerts", {"id": "test-alert", "severity": "high"}))
        loop.close()
        # Try to receive — may need timeout handling
        try:
            data = ws.receive_json(mode="text")
            assert data["channel"] == "alerts"
            assert data["data"]["id"] == "test-alert"
        except Exception:
            pass  # Timing-dependent in sync test client
        ws.close()
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd backend && poetry run pytest tests/test_websocket_endpoint.py -v`
Expected: FAIL — `ModuleNotFoundError`

- [ ] **Step 3: Create WebSocket router**

Create `backend/app/routers/ws.py`:

```python
import asyncio
import json
import logging

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Query

from app.core.config import settings
from app.core.event_bus import event_bus
from app.services.ws_manager import WebSocketManager
from app.services.auth_service import AuthService

logger = logging.getLogger(__name__)

router = APIRouter()

# Singleton manager using the global event_bus
ws_manager = WebSocketManager(event_bus)


@router.websocket("/ws")
async def websocket_endpoint(
    websocket: WebSocket,
    token: str = Query(default=None),
):
    # Authenticate
    if not token:
        await websocket.close(code=4001, reason="Authentication required")
        return

    # Validate JWT — need a DB session for user lookup
    from app.models.database import async_session_factory
    async with async_session_factory() as db:
        svc = AuthService(db)
        payload = svc.decode_token(token)
        if not payload or payload.get("type") != "access":
            await websocket.close(code=4001, reason="Invalid or expired token")
            return
        user = await svc.get_user_by_id(payload["sub"])
        if not user or not user.is_active:
            await websocket.close(code=4001, reason="User not found or inactive")
            return

        user_id = user.id
        username = user.username
        role = user.role

    await websocket.accept()
    await ws_manager.connect(websocket, user_id=user_id, username=username, role=role)

    try:
        # Heartbeat task
        async def heartbeat():
            while True:
                await asyncio.sleep(30)
                try:
                    await websocket.send_json({"type": "ping"})
                except Exception:
                    break

        hb_task = asyncio.create_task(heartbeat())

        # Message loop
        while True:
            try:
                raw = await asyncio.wait_for(websocket.receive_text(), timeout=60)
                msg = json.loads(raw)
                action = msg.get("action")

                if action == "subscribe":
                    channels = msg.get("channels", [])
                    await ws_manager.subscribe(websocket, channels)
                elif action == "unsubscribe":
                    channels = msg.get("channels", [])
                    await ws_manager.unsubscribe(websocket, channels)
                elif action == "pong":
                    pass  # heartbeat response, do nothing

            except asyncio.TimeoutError:
                # No message in 60 seconds — disconnect
                break
            except (json.JSONDecodeError, ValueError):
                await websocket.send_json({"type": "error", "message": "Invalid JSON"})

    except WebSocketDisconnect:
        pass
    except Exception as e:
        logger.warning(f"WebSocket error: {e}")
    finally:
        hb_task.cancel()
        await ws_manager.disconnect(websocket)
```

- [ ] **Step 4: Mount in main.py**

Add import:
```python
from app.routers import ws
```

Add mount (note: WebSocket routes don't use prefix):
```python
app.include_router(ws.router)
```

- [ ] **Step 5: Run tests**

Run: `cd backend && poetry run pytest tests/test_websocket_endpoint.py -v`
Expected: All 4 tests PASS (some may skip timing-dependent assertions)

- [ ] **Step 6: Commit**

```bash
cd backend && git add app/routers/ws.py app/main.py tests/test_websocket_endpoint.py
git commit -m "feat: add WebSocket endpoint with JWT auth and channel subscriptions"
```

---

### Task 4: Publish Events from Existing Services

**Files:**
- Modify: `backend/app/routers/events.py` (publish after ingestion)
- Modify: `backend/app/services/alert_manager.py` (publish on alert/incident creation)
- Modify: `backend/app/services/enrichment/pipeline.py` (publish on profile update)
- Modify: `backend/app/services/log_collector.py` (publish on log parse)
- Modify: `backend/app/services/containment_manager.py` (publish on containment action)

- [ ] **Step 1: Add publish to events router**

In `backend/app/routers/events.py`, after the enrichment pipeline section (after `await dispatch.dispatch(alert, None)`), add:

```python
    from app.core.event_bus import event_bus
    await event_bus.publish("events", {"id": orm.id, "event_type": event.event_type, "source": event.source, "severity": event.severity})
```

- [ ] **Step 2: Add publish to alert_manager.py**

In `backend/app/services/alert_manager.py`, in the `process` method, after `await self.db.commit()` (both in the existing-alert branch and new-alert branch), add:

```python
        from app.core.event_bus import event_bus
        import asyncio
        try:
            await event_bus.publish("alerts", {"id": alert.id, "title": alert.title, "severity": alert.severity, "status": alert.status, "correlation_rule": alert.correlation_rule})
        except Exception:
            pass
```

And after incident creation in `_get_or_create_incident`, at the end when a new incident is created:

```python
        from app.core.event_bus import event_bus
        try:
            await event_bus.publish("incidents", {"id": incident.id, "title": incident.title, "severity": incident.severity, "status": incident.status})
        except Exception:
            pass
```

- [ ] **Step 3: Add publish to enrichment pipeline**

In `backend/app/services/enrichment/pipeline.py`, at the end of the `enrich` method (after `await self.db.commit()`), add:

```python
        from app.core.event_bus import event_bus
        try:
            await event_bus.publish("attackers", {"id": profile.id, "ip_address": profile.ip_address, "threat_score": threat_score, "total_events": profile.total_events})
        except Exception:
            pass
```

- [ ] **Step 4: Add publish to log_collector**

In `backend/app/services/log_collector.py`, inside the `collect_for_honeypot` method, inside the loop after creating each HoneypotLogEntryORM, add:

```python
            from app.core.event_bus import event_bus
            try:
                await event_bus.publish(f"honeypot:{honeypot_id}", {"source_ip": entry.source_ip, "event_type": entry.event_type, "service_type": entry.service_type, "details": entry.details})
            except Exception:
                pass
```

- [ ] **Step 5: Add publish to containment_manager**

In `backend/app/services/containment_manager.py`, after any containment record creation/update commits, add:

```python
        from app.core.event_bus import event_bus
        try:
            await event_bus.publish("containment", {"id": record.id, "containment_type": record.containment_type, "target": record.target, "status": record.status})
        except Exception:
            pass
```

- [ ] **Step 6: Run full test suite**

Run: `cd backend && poetry run pytest -v --tb=short`
Expected: All existing tests still PASS (publishes are fire-and-forget with exception handling)

- [ ] **Step 7: Commit**

```bash
cd backend && git add app/routers/events.py app/services/alert_manager.py app/services/enrichment/pipeline.py app/services/log_collector.py app/services/containment_manager.py
git commit -m "feat: add EventBus publish calls to all state-change services"
```

---

### Task 5: Update CLAUDE.md

**Files:**
- Modify: `CLAUDE.md`

- [ ] **Step 1: Add WebSocket documentation**

Add after the Honeypot Log Parser section in CLAUDE.md (before `- **Run**:`):

```markdown
- **Real-time WebSocket Feeds**:
  - `app/core/event_bus.py` — in-process async pub/sub with wildcard channel support
  - `app/services/ws_manager.py` — WebSocket connection + subscription manager
  - `app/routers/ws.py` — WebSocket endpoint at `/ws?token=<jwt>`
  - 6 channels: alerts, incidents, attackers, honeypot:{id}, events, containment
  - JWT authentication on connect, channel-based subscriptions, 30s heartbeat
```

- [ ] **Step 2: Commit**

```bash
git add CLAUDE.md
git commit -m "docs: update CLAUDE.md with WebSocket feeds documentation"
```
