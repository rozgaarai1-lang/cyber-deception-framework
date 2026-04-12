"""WebSocket endpoint with JWT authentication and channel subscriptions."""

import asyncio
import logging

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Query
from starlette.websockets import WebSocketState

from app.core.event_bus import event_bus
from app.services.ws_manager import WebSocketManager
from app.services.auth_service import AuthService
import app.models.database as db_module

logger = logging.getLogger(__name__)

router = APIRouter()
ws_manager = WebSocketManager()


@router.websocket("/ws")
async def websocket_endpoint(
    websocket: WebSocket,
    token: str | None = Query(default=None),
):
    # 1. Check token presence
    if token is None:
        await websocket.close(code=4001)
        return

    # 2. Validate JWT
    try:
        async with db_module.async_session_factory() as db:
            auth_svc = AuthService(db)
            payload = auth_svc.decode_token(token)
            if payload is None or payload.get("type") != "access":
                await websocket.close(code=4001)
                return
            user = await auth_svc.get_user_by_id(payload["sub"])
            if user is None or not user.is_active:
                await websocket.close(code=4001)
                return
            user_id = user.id
            username = user.username
            role = user.role
    except Exception:
        await websocket.close(code=4001)
        return

    # 3. Accept and register
    await websocket.accept()
    await ws_manager.connect(websocket, user_id=user_id, username=username, role=role)

    # 4. Heartbeat task
    async def heartbeat():
        try:
            while True:
                await asyncio.sleep(30)
                if websocket.client_state == WebSocketState.CONNECTED:
                    await websocket.send_json({"type": "ping"})
                else:
                    break
        except Exception:
            pass

    heartbeat_task = asyncio.create_task(heartbeat())

    # 5. Message loop
    try:
        while True:
            try:
                data = await asyncio.wait_for(websocket.receive_json(), timeout=60)
            except asyncio.TimeoutError:
                # 6. Timeout — close
                break

            action = data.get("action")
            if action == "subscribe":
                channels = data.get("channels", [])
                await ws_manager.subscribe(websocket, channels)
                await websocket.send_json({"type": "subscribed", "channels": channels})
            elif action == "unsubscribe":
                channels = data.get("channels", [])
                await ws_manager.unsubscribe(websocket, channels)
                await websocket.send_json({"type": "unsubscribed", "channels": channels})
            elif action == "pong":
                pass  # Keep-alive acknowledged
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        # 6. Cleanup
        heartbeat_task.cancel()
        await ws_manager.disconnect(websocket)
        try:
            if websocket.client_state == WebSocketState.CONNECTED:
                await websocket.close()
        except Exception:
            pass
