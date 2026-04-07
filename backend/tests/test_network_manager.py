import asyncio
from unittest.mock import MagicMock

import pytest

from app.services.network_manager import NetworkManager


@pytest.fixture
def mock_docker():
    client = MagicMock()
    client.networks = MagicMock()
    return client


@pytest.fixture
def network_manager(mock_docker):
    return NetworkManager(mock_docker)


def test_create_segment_network_name_and_driver(network_manager, mock_docker):
    mock_network = MagicMock()
    mock_network.id = "net-abc123"
    mock_docker.networks.create.return_value = mock_network

    result = asyncio.get_event_loop().run_until_complete(
        network_manager.create_segment_network("seg-002", "172.20.2.0/24")
    )

    assert result == "net-abc123"
    call_kwargs = mock_docker.networks.create.call_args
    assert call_kwargs.kwargs["name"] == "cdf-seg-seg-002"
    assert call_kwargs.kwargs["driver"] == "bridge"


def test_remove_segment_network(network_manager, mock_docker):
    mock_network = MagicMock()
    mock_docker.networks.get.return_value = mock_network

    asyncio.get_event_loop().run_until_complete(
        network_manager.remove_segment_network("seg-001")
    )

    mock_docker.networks.get.assert_called_once_with("cdf-seg-seg-001")
    mock_network.remove.assert_called_once()


def test_remove_nonexistent_network_handles_gracefully(network_manager, mock_docker):
    from docker.errors import NotFound
    mock_docker.networks.get.side_effect = NotFound("not found")

    asyncio.get_event_loop().run_until_complete(
        network_manager.remove_segment_network("seg-999")
    )


def test_list_networks(network_manager, mock_docker):
    mock_net1 = MagicMock()
    mock_net1.name = "cdf-seg-seg-001"
    mock_net1.id = "net-1"
    mock_net1.attrs = {"IPAM": {"Config": [{"Subnet": "172.20.1.0/24"}]}}

    mock_net2 = MagicMock()
    mock_net2.name = "bridge"
    mock_net2.id = "net-default"
    mock_net2.attrs = {}

    mock_docker.networks.list.return_value = [mock_net1, mock_net2]

    result = asyncio.get_event_loop().run_until_complete(
        network_manager.list_networks()
    )

    assert len(result) == 1
    assert result[0]["name"] == "cdf-seg-seg-001"
