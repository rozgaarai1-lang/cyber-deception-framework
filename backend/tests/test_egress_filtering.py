import asyncio
from unittest.mock import AsyncMock, patch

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
async def test_setup_egress_rules_creates_rules(ipt):
    with patch(
        "app.services.iptables_manager.asyncio.create_subprocess_exec",
        new_callable=AsyncMock,
    ) as mock_exec:
        mock_exec.return_value = _mock_subprocess()
        rules = await ipt.setup_egress_rules("172.18.0.5")

        # Should create 6 rules: DNS, NTP, ESTABLISHED, ICMP, localhost, DROP
        assert len(rules) == 6
        assert any("--dport 53" in r for r in rules)
        assert any("--dport 123" in r for r in rules)
        assert any("ESTABLISHED" in r for r in rules)
        assert any("icmp" in r for r in rules)
        assert any("127.0.0.0/8" in r for r in rules)
        assert rules[-1].endswith("-j DROP")  # DROP must be last
        assert mock_exec.call_count == 6


@pytest.mark.asyncio
async def test_setup_egress_rules_uses_correct_ip(ipt):
    with patch(
        "app.services.iptables_manager.asyncio.create_subprocess_exec",
        new_callable=AsyncMock,
    ) as mock_exec:
        mock_exec.return_value = _mock_subprocess()
        rules = await ipt.setup_egress_rules("10.99.0.100")
        for rule in rules:
            assert "10.99.0.100" in rule


@pytest.mark.asyncio
async def test_remove_egress_rules_deletes_in_reverse(ipt):
    list_output = (
        b"Chain CDF-CONTAINMENT (1 references)\n"
        b"num  target  prot  opt  source         destination\n"
        b"1    ACCEPT  udp   --   172.18.0.5     0.0.0.0/0   udp dpt:53\n"
        b"2    ACCEPT  udp   --   172.18.0.5     0.0.0.0/0   udp dpt:123\n"
        b"3    DROP    all   --   172.18.0.5     0.0.0.0/0\n"
    )
    with patch(
        "app.services.iptables_manager.asyncio.create_subprocess_exec",
        new_callable=AsyncMock,
    ) as mock_exec:
        mock_exec.return_value = _mock_subprocess(stdout=list_output)
        await ipt.remove_egress_rules("172.18.0.5")

        # 1 list call + 3 delete calls
        assert mock_exec.call_count == 4
        # Verify deletions happen in reverse order (3, 2, 1)
        delete_calls = mock_exec.call_args_list[1:]
        line_nums = [call[0][-1] for call in delete_calls]
        assert line_nums == ["3", "2", "1"]


@pytest.mark.asyncio
async def test_remove_egress_rules_ignores_other_ips(ipt):
    list_output = (
        b"Chain CDF-CONTAINMENT (1 references)\n"
        b"num  target  prot  opt  source         destination\n"
        b"1    DROP    all   --   10.0.0.99      0.0.0.0/0\n"
        b"2    ACCEPT  udp   --   172.18.0.5     0.0.0.0/0   udp dpt:53\n"
    )
    with patch(
        "app.services.iptables_manager.asyncio.create_subprocess_exec",
        new_callable=AsyncMock,
    ) as mock_exec:
        mock_exec.return_value = _mock_subprocess(stdout=list_output)
        await ipt.remove_egress_rules("172.18.0.5")

        # 1 list call + 1 delete (only line 2 matches 172.18.0.5)
        assert mock_exec.call_count == 2
