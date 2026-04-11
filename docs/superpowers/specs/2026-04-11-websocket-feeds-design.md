# Real-time WebSocket Feeds — Design Spec

**Sub-project**: Real-time WebSocket Feeds
**Date**: 2026-04-11
**Status**: Approved

## Overview

Channel-based WebSocket system that pushes real-time events to connected clients. In-process EventBus with pub/sub pattern — services publish at state-change points, WebSocket connections subscribe to channels. JWT authentication on connect, channel-based subscriptions with wildcard support.

Key capabilities:
- 6 event channels: alerts, incidents, attackers, honeypot:{id}, events, containment
- JWT authentication on WebSocket connect (token in query parameter)
- Dynamic subscribe/unsubscribe via JSON messages
- Wildcard channel support (e.g., `honeypot:*`)
- Fire-and-forget publishing from existing services
- Heartbeat ping every 30 seconds, disconnect on 60s inactivity

## Event Bus

`EventBus` — singleton in-process async pub/sub (`app/core/event_bus.py`):

| Method | Description |
|--------|-------------|
| `subscribe(channel, callback)` | Register async callback for channel pattern (supports `*` wildcard) |
| `unsubscribe(channel, callback)` | Remove callback |
| `publish(channel, data)` | Fire-and-forget to all matching subscribers |

Channel matching: exact match first, then wildcard patterns. `honeypot:*` matches `honeypot:hp-1`, `honeypot:hp-2`, etc.

Singleton instance: `event_bus = EventBus()` at module level, imported by services.

## WebSocket Manager

`WebSocketManager` — manages connected clients (`app/services/ws_manager.py`):

| Method | Description |
|--------|-------------|
| `connect(websocket, user)` | Accept connection, store with user context |
| `disconnect(websocket)` | Clean up all subscriptions |
| `subscribe(websocket, channels)` | Register interest on EventBus |
| `unsubscribe(websocket, channels)` | Remove interest |

Each WebSocket connection maintains a set of subscribed channels and corresponding EventBus callbacks.

## Channels

| Channel | Data pushed | Triggered by |
|---------|-----------|-------------|
| `alerts` | New/updated AlertORM fields | AlertManager.process(), alert status changes |
| `incidents` | New/updated IncidentORM fields | AlertManager (incident creation/escalation) |
| `attackers` | New/updated AttackerProfileORM fields | EnrichmentPipeline.enrich() |
| `honeypot:{id}` | Parsed log entries | LogCollector.collect_for_honeypot() |
| `events` | New EventORM fields | Event ingestion endpoint |
| `containment` | Containment record changes | ContainmentManager actions |

## Client Protocol

JSON messages over WebSocket connection.

### Client → Server

```json
{"action": "subscribe", "channels": ["alerts", "honeypot:hp-1"]}
{"action": "unsubscribe", "channels": ["honeypot:hp-1"]}
{"action": "pong"}
```

### Server → Client

```json
{"channel": "alerts", "event": "created", "data": {"id": "...", "title": "...", "severity": "high", ...}}
{"channel": "honeypot:hp-1", "event": "log_entry", "data": {"source_ip": "10.0.0.1", "event_type": "ssh_login_attempt", ...}}
{"type": "ping"}
{"type": "error", "message": "Invalid channel"}
```

## WebSocket Endpoint

`GET /ws?token=<jwt>` — in `app/routers/ws.py`

1. Extract `token` from query parameters
2. Decode JWT via AuthService, verify type="access"
3. If invalid/expired → close with code 4001
4. Accept WebSocket connection
5. Register with WebSocketManager
6. Listen for client messages (subscribe/unsubscribe)
7. Forward EventBus events to client as JSON
8. Heartbeat: send `{"type": "ping"}` every 30 seconds
9. Disconnect after 60 seconds of no activity
10. On disconnect: clean up all subscriptions

## Integration Points

Services publish to EventBus at existing state-change points. Each publish is one line added:

| File | After what | Publish call |
|------|-----------|-------------|
| `app/routers/events.py` | Event ingestion (POST) | `event_bus.publish("events", {...})` |
| `app/services/alert_manager.py` | Alert creation/update | `event_bus.publish("alerts", {...})` |
| `app/services/alert_manager.py` | Incident creation | `event_bus.publish("incidents", {...})` |
| `app/services/enrichment/pipeline.py` | Profile update | `event_bus.publish("attackers", {...})` |
| `app/services/log_collector.py` | Log entry parsed | `event_bus.publish("honeypot:{id}", {...})` |
| `app/services/containment_manager.py` | Containment action | `event_bus.publish("containment", {...})` |

All publishes are fire-and-forget. If no WebSocket clients are connected, the event is dropped with zero overhead.

## Authentication

- JWT token passed as query parameter: `/ws?token=<access_token>`
- Validated on connect using existing `AuthService.decode_token()`
- User role extracted but not used for channel filtering (all GET data is viewer-accessible)
- Connection rejected with code 4001 if token is invalid or expired

## Heartbeat

- Server sends `{"type": "ping"}` every 30 seconds
- Client may respond with `{"action": "pong"}` (optional)
- Server closes connection if no messages (incoming or outgoing) for 60 seconds

## File Structure

```
backend/app/
  core/
    event_bus.py               # EventBus singleton
  services/
    ws_manager.py              # WebSocketManager
  routers/
    ws.py                      # WebSocket endpoint
  # Existing files modified to add publish calls:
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

## Testing Strategy

- Unit tests for EventBus: subscribe, publish, wildcard matching, unsubscribe
- Unit tests for WebSocketManager: connect, subscribe, disconnect cleanup
- Integration test for WebSocket endpoint: connect with JWT, subscribe, receive event
- Integration test for auth rejection: connect with invalid token, verify close code 4001
- Verify publish calls don't error when no clients connected
