import asyncio
import shlex


class IptablesManager:
    """Manages the CDF-CONTAINMENT iptables chain via asyncio.subprocess."""

    CHAIN = "CDF-CONTAINMENT"

    async def _run(self, *args: str, ignore_errors: bool = False) -> tuple[int, str, str]:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await proc.communicate()
        if proc.returncode != 0 and not ignore_errors:
            raise RuntimeError(f"iptables command failed: {' '.join(args)} — {stderr.decode().strip()}")
        return proc.returncode, stdout.decode(), stderr.decode()

    async def ensure_chain_exists(self) -> None:
        await self._run("iptables", "-N", self.CHAIN, ignore_errors=True)
        rc, _, _ = await self._run("iptables", "-C", "FORWARD", "-j", self.CHAIN, ignore_errors=True)
        if rc != 0:
            await self._run("iptables", "-I", "FORWARD", "-j", self.CHAIN)

    async def add_rule(self, rule_spec: str, table: str | None = None, chain: str | None = None) -> None:
        target_chain = chain or self.CHAIN
        parts = shlex.split(rule_spec)
        cmd = ["iptables"]
        if table:
            cmd.extend(["-t", table])
        cmd.extend(["-A", target_chain])
        cmd.extend(parts)
        await self._run(*cmd)

    async def remove_rule(self, rule_spec: str, table: str | None = None, chain: str | None = None) -> None:
        target_chain = chain or self.CHAIN
        parts = shlex.split(rule_spec)
        cmd = ["iptables"]
        if table:
            cmd.extend(["-t", table])
        cmd.extend(["-D", target_chain])
        cmd.extend(parts)
        await self._run(*cmd, ignore_errors=True)

    async def flush_chain(self) -> None:
        await self._run("iptables", "-F", self.CHAIN)

    async def list_rules(self) -> list[str]:
        _, stdout, _ = await self._run("iptables", "-L", self.CHAIN, "-n", "--line-numbers", ignore_errors=True)
        lines = stdout.strip().split("\n")
        rules = []
        for line in lines[2:]:
            if line.strip():
                rules.append(line.strip())
        return rules

    async def setup_egress_rules(self, container_ip: str) -> list[str]:
        """Apply egress filtering to prevent honeypot containers from being used as attack launchpads.

        Allows: DNS (53), NTP (123), established connections, ICMP
        Blocks: everything else outbound from the container IP
        """
        rules: list[str] = []

        # Allow DNS resolution (needed for realistic traffic simulator)
        rule = f"-s {container_ip} -p udp --dport 53 -j ACCEPT"
        await self.add_rule(rule)
        rules.append(rule)

        # Allow NTP (needed for time sync simulation)
        rule = f"-s {container_ip} -p udp --dport 123 -j ACCEPT"
        await self.add_rule(rule)
        rules.append(rule)

        # Allow established/related connections (responses to inbound attacker traffic)
        rule = f"-s {container_ip} -m state --state ESTABLISHED,RELATED -j ACCEPT"
        await self.add_rule(rule)
        rules.append(rule)

        # Allow ICMP (ping responses expected)
        rule = f"-s {container_ip} -p icmp -j ACCEPT"
        await self.add_rule(rule)
        rules.append(rule)

        # Allow localhost communication
        rule = f"-s {container_ip} -d 127.0.0.0/8 -j ACCEPT"
        await self.add_rule(rule)
        rules.append(rule)

        # Block all other outbound from this container
        rule = f"-s {container_ip} -j DROP"
        await self.add_rule(rule)
        rules.append(rule)

        return rules

    async def remove_egress_rules(self, container_ip: str) -> None:
        """Remove egress rules for a container (on stop/remove)."""
        _, stdout, _ = await self._run(
            "iptables", "-L", self.CHAIN, "--line-numbers", "-n",
            ignore_errors=True,
        )
        lines_to_delete: list[int] = []
        for line in stdout.strip().split("\n"):
            if container_ip in line:
                parts = line.split()
                if parts and parts[0].isdigit():
                    lines_to_delete.append(int(parts[0]))
        # Delete in reverse order so line numbers stay valid
        for line_num in sorted(lines_to_delete, reverse=True):
            await self._run(
                "iptables", "-D", self.CHAIN, str(line_num),
                ignore_errors=True,
            )
