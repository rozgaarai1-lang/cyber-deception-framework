"""Generates realistic filesystem artifacts for container anti-fingerprinting."""

from __future__ import annotations

import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path


class ArtifactGenerator:
    """Creates fake files that make a container look like a real server."""

    def generate(self, honeypot_id: str, profile: dict, template: dict, base_dir: str) -> Path:
        """Generate all artifacts under base_dir/honeypot_id/. Returns the base path."""
        root = Path(base_dir) / honeypot_id
        root.mkdir(parents=True, exist_ok=True)

        hostname = self._generate_hostname(profile["hostname_pattern"])
        human_users = self._pick_human_users(template["human_user_names"], profile["user_count"])
        now = datetime.now(timezone.utc)
        boot_time = now - timedelta(days=profile["uptime_days"])

        self._generate_etc(root, template, hostname, human_users)
        self._generate_proc(root, template, profile["uptime_days"])
        self._generate_logs(root, template, boot_time, now, hostname)
        self._generate_bash_histories(root, template, human_users)
        self._generate_cron(root, template)
        self._generate_home_dirs(root, human_users, template["default_shell"])
        self._generate_init_wrapper(root, template)

        return root

    def _generate_hostname(self, pattern: str) -> str:
        nn = f"{random.randint(1, 99):02d}"
        return pattern.replace("{nn}", nn)

    def _pick_human_users(self, names: list[str], count: int) -> list[str]:
        return names[:min(count, len(names))]

    def _generate_etc(self, root: Path, template: dict, hostname: str, human_users: list[str]) -> None:
        etc = root / "etc"
        etc.mkdir(parents=True, exist_ok=True)

        # passwd: system users + human users
        passwd_lines = list(template["system_users"])
        base_uid = 1000
        for i, user in enumerate(human_users):
            uid = base_uid + i
            passwd_lines.append(f"{user}:x:{uid}:{uid}:{user.title()}:/home/{user}:{template['default_shell']}")
        (etc / "passwd").write_text("\n".join(passwd_lines) + "\n")

        # shadow: locked entries for all
        shadow_lines = []
        for line in passwd_lines:
            uname = line.split(":")[0]
            shadow_lines.append(f"{uname}:!:19700:0:99999:7:::")
        (etc / "shadow").write_text("\n".join(shadow_lines) + "\n")

        # group: system groups + human user groups + add humans to sudo/wheel
        group_lines = list(template["system_groups"])
        for i, user in enumerate(human_users):
            gid = 1000 + i
            group_lines.append(f"{user}:x:{gid}:")
        # Add first 3 human users to sudo/wheel
        sudo_group = "wheel" if template["os_id"] == "centos" else "sudo"
        for j, line in enumerate(group_lines):
            if line.startswith(f"{sudo_group}:"):
                members = ",".join(human_users[:3])
                group_lines[j] = line.rstrip(":") + members if line.endswith(":") else line + "," + members
                break
        (etc / "group").write_text("\n".join(group_lines) + "\n")

        # hostname
        (etc / "hostname").write_text(hostname + "\n")

        # hosts
        fake_hosts = [f"10.0.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(3)]
        hosts_content = (
            f"127.0.0.1\tlocalhost\n"
            f"::1\t\tlocalhost ip6-localhost ip6-loopback\n"
            f"127.0.1.1\t{hostname}\n"
            f"{fake_hosts[0]}\tdb-primary.internal\n"
            f"{fake_hosts[1]}\tredis-01.internal\n"
            f"{fake_hosts[2]}\tmonitoring.internal\n"
        )
        (etc / "hosts").write_text(hosts_content)

        # os-release
        (etc / "os-release").write_text(template["os_release_content"] + "\n")

        # machine-id
        machine_id = uuid.uuid4().hex
        (etc / "machine-id").write_text(machine_id + "\n")

        # resolv.conf
        dns1 = f"10.0.{random.randint(0,3)}.{random.randint(1,5)}"
        dns2 = f"10.0.{random.randint(0,3)}.{random.randint(1,5)}"
        (etc / "resolv.conf").write_text(
            f"nameserver {dns1}\nnameserver {dns2}\nsearch internal.corp\n"
        )

        # nsswitch.conf
        (etc / "nsswitch.conf").write_text(
            "passwd:         files systemd\n"
            "group:          files systemd\n"
            "shadow:         files\n"
            "hosts:          files dns\n"
            "networks:       files\n"
            "protocols:      db files\n"
            "services:       db files\n"
        )

    def _generate_proc(self, root: Path, template: dict, uptime_days: int) -> None:
        proc = root / "proc"
        proc.mkdir(parents=True, exist_ok=True)

        # /proc/version
        kernel = template["kernel_version"]
        (proc / "version").write_text(
            f"Linux version {kernel} (gcc version 12.3.0 (Ubuntu 12.3.0-1ubuntu1~22.04)) "
            f"#1 SMP PREEMPT_DYNAMIC Tue Oct 10 14:10:20 UTC 2023\n"
        )

        # /proc/uptime
        uptime_secs = uptime_days * 86400 + random.randint(0, 86400)
        idle_secs = int(uptime_secs * random.uniform(0.85, 0.95))
        (proc / "uptime").write_text(f"{uptime_secs:.2f} {idle_secs:.2f}\n")

        # /proc/1/cgroup (in a subdirectory)
        proc1 = proc / "1"
        proc1.mkdir(parents=True, exist_ok=True)
        (proc1 / "cgroup").write_text(template["proc_cgroup_content"] + "\n")

        # /proc/1/environ
        (proc1 / "environ").write_text(
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\x00"
            "HOME=/root\x00"
            "LANG=en_US.UTF-8\x00"
            "TERM=linux\x00"
        )

        # /proc/self/cgroup (symlink content — just a file)
        proc_self = proc / "self"
        proc_self.mkdir(parents=True, exist_ok=True)
        (proc_self / "cgroup").write_text(template["proc_cgroup_content"] + "\n")

    def _generate_logs(self, root: Path, template: dict, boot_time: datetime, now: datetime, hostname: str) -> None:
        var_log = root / "var" / "log"
        var_log.mkdir(parents=True, exist_ok=True)

        services = template["syslog_services"]
        log_name = "messages" if template["os_id"] == "centos" else "syslog"

        # Generate syslog/messages
        entries = []
        total_entries = random.randint(200, 500)
        time_span = (now - boot_time).total_seconds()

        for i in range(total_entries):
            offset = time_span * (i / total_entries) + random.uniform(-300, 300)
            ts = boot_time + timedelta(seconds=max(0, offset))
            service = random.choice(services)
            pid = random.randint(100, 9999)
            msg = self._random_syslog_message(service)
            entry = ts.strftime("%b %d %H:%M:%S") + f" {hostname} {service}[{pid}]: {msg}"
            entries.append(entry)

        entries.sort()
        (var_log / log_name).write_text("\n".join(entries) + "\n")

        # Generate auth.log
        auth_entries = []
        auth_count = random.randint(50, 100)
        fake_ips = [f"10.0.{random.randint(1,10)}.{random.randint(1,254)}" for _ in range(5)]

        for i in range(auth_count):
            offset = time_span * (i / auth_count) + random.uniform(-600, 600)
            ts = boot_time + timedelta(seconds=max(0, offset))
            ip = random.choice(fake_ips)
            user = random.choice(["root", "admin", "jsmith"])
            msg = f"Accepted publickey for {user} from {ip} port {random.randint(40000,65000)} ssh2"
            entry = ts.strftime("%b %d %H:%M:%S") + f" {hostname} sshd[{random.randint(1000,9999)}]: {msg}"
            auth_entries.append(entry)

        auth_entries.sort()
        (var_log / "auth.log").write_text("\n".join(auth_entries) + "\n")

        # kern.log — boot messages
        kern_entries = []
        for i in range(30):
            ts = boot_time + timedelta(seconds=i * random.uniform(0.1, 2.0))
            msg = random.choice([
                "Linux version " + template["kernel_version"],
                "Command line: BOOT_IMAGE=/vmlinuz root=/dev/sda1 ro quiet",
                "ACPI: Core revision 20210730",
                "SCSI subsystem initialized",
                "PCI: Using configuration type 1 for base access",
                "clocksource: tsc: mask: 0xffffffffffffffff",
                "NET: Registered PF_INET protocol family",
                "EXT4-fs (sda1): mounted filesystem with ordered data mode",
                "systemd[1]: Detected architecture x86-64.",
                "systemd[1]: Set hostname to <" + hostname + ">.",
            ])
            entry = ts.strftime("%b %d %H:%M:%S") + f" {hostname} kernel: [{i * 0.5:.6f}] {msg}"
            kern_entries.append(entry)
        (var_log / "kern.log").write_text("\n".join(kern_entries) + "\n")

    def _random_syslog_message(self, service: str) -> str:
        messages = {
            "kernel": [
                "audit: type=1400 audit(1702000000.000:100): avc:  denied  { read }",
                "[UFW BLOCK] IN=eth0 OUT= MAC=00:00:00:00:00:00 SRC=192.168.1.1",
                "TCP: out of memory -- consider tuning tcp_mem",
            ],
            "CRON": ["(root) CMD (   cd / && run-parts --report /etc/cron.hourly)"],
            "crond": ["(root) CMD (/usr/lib64/sa/sa1 1 1)"],
            "sshd": [
                "Server listening on 0.0.0.0 port 22.",
                "Connection closed by authenticating user admin",
                "Received disconnect from 10.0.1.5 port 52100:11: disconnected by user",
            ],
            "systemd": [
                "Started Session 42 of user admin.",
                "Starting Daily apt download activities...",
                "Finished Daily apt download activities.",
                "Starting Cleanup of Temporary Directories...",
            ],
            "systemd-logind": [
                "New session 42 of user admin.",
                "Removed session 41.",
            ],
            "dbus-daemon": [
                "[system] Activating via systemd: service name='org.freedesktop.timedate1'",
                "[system] Successfully activated service 'org.freedesktop.timedate1'",
            ],
            "polkitd": ["Registered Authentication Agent for unix-process"],
        }
        return random.choice(messages.get(service, ["Started service."]))

    def _generate_bash_histories(self, root: Path, template: dict, human_users: list[str]) -> None:
        # root bash_history
        root_hist = root / "root"
        root_hist.mkdir(parents=True, exist_ok=True)
        admin_cmds = list(template.get("bash_history_admin", []))
        count = random.randint(50, 200)
        history = []
        for _ in range(count):
            history.append(random.choice(admin_cmds))
        (root_hist / ".bash_history").write_text("\n".join(history) + "\n")

        # per-user bash_history
        dev_cmds = list(template.get("bash_history_dev", []))
        for user in human_users:
            user_home = root / "home" / user
            user_home.mkdir(parents=True, exist_ok=True)
            user_count = random.randint(20, 50)
            cmds = dev_cmds if user in ("jsmith", "mchen", "devops") else admin_cmds
            user_hist = [random.choice(cmds) for _ in range(user_count)]
            (user_home / ".bash_history").write_text("\n".join(user_hist) + "\n")

    def _generate_cron(self, root: Path, template: dict) -> None:
        cron_dir = root / "var" / "spool" / "cron" / "crontabs"
        cron_dir.mkdir(parents=True, exist_ok=True)
        (cron_dir / "root").write_text("\n".join(template["cron_jobs"]) + "\n")

    def _generate_home_dirs(self, root: Path, human_users: list[str], default_shell: str) -> None:
        for user in human_users:
            home = root / "home" / user
            home.mkdir(parents=True, exist_ok=True)
            ssh_dir = home / ".ssh"
            ssh_dir.mkdir(exist_ok=True)
            (ssh_dir / "authorized_keys").write_text("")
            (home / ".bashrc").write_text(
                f"# ~/.bashrc: executed by bash for non-login shells.\n"
                f"export PATH=$HOME/bin:$PATH\n"
                f"alias ll='ls -alF'\nalias la='ls -A'\n"
            )
            (home / ".profile").write_text(
                f'# ~/.profile: executed by the command interpreter for login shells.\n'
                f'if [ -n "$BASH_VERSION" ]; then\n'
                f'    if [ -f "$HOME/.bashrc" ]; then\n'
                f'        . "$HOME/.bashrc"\n'
                f'    fi\n'
                f'fi\n'
            )

    def _generate_init_wrapper(self, root: Path, template: dict) -> None:
        stubs = template.get("stub_processes", ["cron", "rsyslogd"])
        stub_lines = []
        for proc_name in stubs:
            stub_lines.append('(while true; do sleep 3600; done) &')
            stub_lines.append(f'echo "$!" > /var/run/{proc_name}.pid')

        script = (
            "#!/bin/sh\n"
            "# CDF hardening init wrapper — starts stub processes, then execs honeypot\n"
            + "\n".join(stub_lines) + "\n"
            "\n"
            "export LANG=en_US.UTF-8\n"
            "export LC_ALL=en_US.UTF-8\n"
            "export TERM=xterm-256color\n"
            "\n"
            'exec "$@"\n'
        )
        (root / "cdf-init.sh").write_text(script)
