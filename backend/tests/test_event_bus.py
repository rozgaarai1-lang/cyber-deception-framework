import pytest
from app.core.event_bus import EventBus


@pytest.fixture
def bus():
    return EventBus()


@pytest.mark.asyncio
async def test_subscribe_and_publish(bus):
    received = []

    async def handler(channel, data):
        received.append((channel, data))

    bus.subscribe("alerts", handler)
    await bus.publish("alerts", {"level": "high"})

    assert len(received) == 1
    assert received[0] == ("alerts", {"level": "high"})


@pytest.mark.asyncio
async def test_publish_no_subscribers(bus):
    # Should not raise
    await bus.publish("alerts", {"level": "high"})


@pytest.mark.asyncio
async def test_unsubscribe(bus):
    received = []

    async def handler(channel, data):
        received.append((channel, data))

    bus.subscribe("alerts", handler)
    bus.unsubscribe("alerts", handler)
    await bus.publish("alerts", {"level": "high"})

    assert len(received) == 0


@pytest.mark.asyncio
async def test_wildcard_subscription(bus):
    received = []

    async def handler(channel, data):
        received.append(channel)

    bus.subscribe("honeypot:*", handler)
    await bus.publish("honeypot:hp-1", {"status": "up"})
    await bus.publish("honeypot:hp-2", {"status": "down"})
    await bus.publish("alerts", {"level": "low"})

    assert received == ["honeypot:hp-1", "honeypot:hp-2"]


@pytest.mark.asyncio
async def test_multiple_subscribers(bus):
    received_a = []
    received_b = []

    async def handler_a(channel, data):
        received_a.append(data)

    async def handler_b(channel, data):
        received_b.append(data)

    bus.subscribe("alerts", handler_a)
    bus.subscribe("alerts", handler_b)
    await bus.publish("alerts", {"level": "critical"})

    assert len(received_a) == 1
    assert len(received_b) == 1


@pytest.mark.asyncio
async def test_exact_and_wildcard_both_fire(bus):
    received = []

    async def exact_handler(channel, data):
        received.append(("exact", channel))

    async def wildcard_handler(channel, data):
        received.append(("wildcard", channel))

    bus.subscribe("honeypot:hp-1", exact_handler)
    bus.subscribe("honeypot:*", wildcard_handler)
    await bus.publish("honeypot:hp-1", {})

    assert ("exact", "honeypot:hp-1") in received
    assert ("wildcard", "honeypot:hp-1") in received
    assert len(received) == 2


@pytest.mark.asyncio
async def test_handler_exception_does_not_break_others(bus):
    received = []

    async def bad_handler(channel, data):
        raise RuntimeError("boom")

    async def good_handler(channel, data):
        received.append(data)

    bus.subscribe("alerts", bad_handler)
    bus.subscribe("alerts", good_handler)
    await bus.publish("alerts", {"ok": True})

    assert len(received) == 1
    assert received[0] == {"ok": True}
