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
