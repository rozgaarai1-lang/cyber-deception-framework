import asyncio
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.models.honeypot import HoneypotORM, SegmentORM
from app.services.honeypot_manager import HoneypotManager


@pytest.fixture
def mock_docker():
    client = MagicMock()
    client.containers = MagicMock()
    return client


@pytest.fixture
def mock_db_session():
    session = AsyncMock()
    session.execute = AsyncMock()
    session.commit = AsyncMock()
    session.add = MagicMock()
    session.delete = MagicMock()
    return session


@pytest.fixture
def manager(mock_docker, mock_db_session):
    return HoneypotManager(mock_docker, mock_db_session)


def _make_segment(seg_id="seg-001", network_id="net-abc"):
    seg = SegmentORM()
    seg.id = seg_id
    seg.name = "Test Segment"
    seg.network_id = network_id
    seg.subnet = "172.20.1.0/24"
    seg.created_at = datetime.now(timezone.utc)
    return seg


def test_deploy_creates_container(manager, mock_docker, mock_db_session):
    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = _make_segment()

    mock_port_result = MagicMock()
    mock_port_result.scalars.return_value.all.return_value = []

    mock_db_session.execute = AsyncMock(side_effect=[mock_result, mock_port_result])

    mock_container = MagicMock()
    mock_container.id = "container-xyz"
    mock_docker.containers.run.return_value = mock_container

    honeypot = asyncio.get_event_loop().run_until_complete(
        manager.deploy("seg-001", "ssh")
    )

    assert honeypot.segment_id == "seg-001"
    assert honeypot.service_type == "ssh"
    assert honeypot.status == "running"
    assert honeypot.container_id == "container-xyz"
    assert honeypot.host_port == 10000
    mock_docker.containers.run.assert_called_once()


def test_deploy_allocates_unique_ports(manager, mock_docker, mock_db_session):
    seg = _make_segment()
    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = seg

    mock_port_result = MagicMock()
    mock_port_result.scalars.return_value.all.return_value = [10000, 10001]

    mock_db_session.execute = AsyncMock(side_effect=[mock_result, mock_port_result])

    mock_container = MagicMock()
    mock_container.id = "container-2"
    mock_docker.containers.run.return_value = mock_container

    honeypot = asyncio.get_event_loop().run_until_complete(
        manager.deploy("seg-001", "ssh")
    )

    assert honeypot.host_port == 10002


def test_deploy_invalid_service_type_raises(manager, mock_docker, mock_db_session):
    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = _make_segment()
    mock_db_session.execute = AsyncMock(return_value=mock_result)

    with pytest.raises(ValueError, match="Unknown service type"):
        asyncio.get_event_loop().run_until_complete(
            manager.deploy("seg-001", "invalid_type")
        )


def test_deploy_nonexistent_segment_raises(manager, mock_docker, mock_db_session):
    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = None
    mock_db_session.execute = AsyncMock(return_value=mock_result)

    with pytest.raises(ValueError, match="Segment .* not found"):
        asyncio.get_event_loop().run_until_complete(
            manager.deploy("seg-999", "ssh")
        )


def test_stop_updates_status(manager, mock_docker, mock_db_session):
    hp = HoneypotORM()
    hp.id = str(uuid.uuid4())
    hp.container_id = "container-xyz"
    hp.status = "running"
    hp.segment_id = "seg-001"
    hp.service_type = "ssh"
    hp.host_port = 10000
    hp.container_image = "cowrie/cowrie:latest"
    hp.created_at = datetime.now(timezone.utc)
    hp.stopped_at = None

    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = hp
    mock_db_session.execute = AsyncMock(return_value=mock_result)

    mock_container = MagicMock()
    mock_docker.containers.get.return_value = mock_container

    result = asyncio.get_event_loop().run_until_complete(
        manager.stop(hp.id)
    )

    mock_container.stop.assert_called_once()
    assert result.status == "stopped"
    assert result.stopped_at is not None


def test_get_logs(manager, mock_docker, mock_db_session):
    hp = HoneypotORM()
    hp.id = str(uuid.uuid4())
    hp.container_id = "container-xyz"
    hp.status = "running"

    mock_result = MagicMock()
    mock_result.scalar_one_or_none.return_value = hp
    mock_db_session.execute = AsyncMock(return_value=mock_result)

    mock_container = MagicMock()
    mock_container.logs.return_value = b"line1\nline2\nline3\n"
    mock_docker.containers.get.return_value = mock_container

    logs = asyncio.get_event_loop().run_until_complete(
        manager.get_logs(hp.id, tail=10)
    )

    assert logs == ["line1", "line2", "line3"]
    mock_container.logs.assert_called_once_with(tail=10)
