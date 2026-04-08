import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.services.iptables_manager import IptablesManager


@pytest.fixture
def ipt():
    return IptablesManager()


def _mock_subprocess(returncode=0, stdout=b"", stderr=b""):
    proc = AsyncMock()
    proc.returncode = returncode
    proc.communicate = AsyncMock(return_value=(stdout, stderr))
    return proc


@pytest.mark.asyncio
async def test_ensure_chain_exists(ipt):
    with patch("app.services.iptables_manager.asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_exec.return_value = _mock_subprocess(returncode=0)
        await ipt.ensure_chain_exists()
        assert mock_exec.call_count >= 2


@pytest.mark.asyncio
async def test_add_rule(ipt):
    with patch("app.services.iptables_manager.asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_exec.return_value = _mock_subprocess()
        await ipt.add_rule("-s 172.20.1.0/24 -j DROP")
        args = mock_exec.call_args[0]
        assert "iptables" in args[0]
        assert "-A" in args
        assert "CDF-CONTAINMENT" in args
        assert "-s" in args


@pytest.mark.asyncio
async def test_remove_rule(ipt):
    with patch("app.services.iptables_manager.asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_exec.return_value = _mock_subprocess()
        await ipt.remove_rule("-s 172.20.1.0/24 -j DROP")
        args = mock_exec.call_args[0]
        assert "-D" in args
        assert "CDF-CONTAINMENT" in args


@pytest.mark.asyncio
async def test_flush_chain(ipt):
    with patch("app.services.iptables_manager.asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_exec.return_value = _mock_subprocess()
        await ipt.flush_chain()
        args = mock_exec.call_args[0]
        assert "-F" in args
        assert "CDF-CONTAINMENT" in args


@pytest.mark.asyncio
async def test_list_rules(ipt):
    output = b"Chain CDF-CONTAINMENT (1 references)\nnum  target  prot  opt  source    destination\n1    DROP    all   --  172.20.1.0/24  0.0.0.0/0\n2    DROP    all   --  0.0.0.0/0  172.20.1.0/24\n"
    with patch("app.services.iptables_manager.asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_exec.return_value = _mock_subprocess(stdout=output)
        rules = await ipt.list_rules()
        assert len(rules) == 2


@pytest.mark.asyncio
async def test_add_rule_nat_table(ipt):
    with patch("app.services.iptables_manager.asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_exec.return_value = _mock_subprocess()
        await ipt.add_rule("-s 172.20.1.0/24 -p udp --dport 53 -j DNAT --to-destination 10.0.0.1:5353", table="nat", chain="PREROUTING")
        args = mock_exec.call_args[0]
        assert "-t" in args
        assert "nat" in args


@pytest.mark.asyncio
async def test_failed_command_raises(ipt):
    with patch("app.services.iptables_manager.asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
        mock_exec.return_value = _mock_subprocess(returncode=1, stderr=b"iptables: error")
        with pytest.raises(RuntimeError, match="iptables"):
            await ipt.add_rule("-s 10.0.0.0/8 -j DROP")
