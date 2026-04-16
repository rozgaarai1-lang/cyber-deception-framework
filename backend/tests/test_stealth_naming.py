"""Tests ensuring no CDF-identifying strings leak into honeypot containers."""
import re
import inspect
import pytest


def test_no_cdf_in_decoy_container_names():
    from app.services.decoy_network import DecoyNetworkManager
    source = inspect.getsource(DecoyNetworkManager.deploy_decoy)
    assert "cdf-decoy" not in source


def test_no_cdf_in_honeypot_container_names():
    from app.services.honeypot_manager import HoneypotManager
    source = inspect.getsource(HoneypotManager.deploy)
    assert 'name=f"cdf-' not in source


def test_no_cdf_in_artifact_scripts():
    from app.services.artifact_generator import ArtifactGenerator
    for method_name in [
        "_generate_docker_leak_removal",
        "_generate_traffic_simulator",
        "_generate_log_grower",
        "_generate_init_wrapper",
        "_generate_proc_dynamic_updater",
    ]:
        method = getattr(ArtifactGenerator, method_name)
        method_source = inspect.getsource(method)
        shell_blocks = re.findall(r"'''(.*?)'''", method_source, re.DOTALL)
        for block in shell_blocks:
            assert "/opt/cdf" not in block, f"{method_name} still references /opt/cdf"


def test_no_latest_tags():
    from app.services.container_configs import CONTAINER_CONFIGS
    for name, config in CONTAINER_CONFIGS.items():
        assert ":latest" not in config.image, f"{name} still uses :latest tag"


def test_no_cdf_in_agent_config_paths():
    from agent import agent
    source = inspect.getsource(agent)
    assert "cdf-honeypot" not in source
    assert "cdf-agent" not in source
