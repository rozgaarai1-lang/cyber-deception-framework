"""Generates realistic filesystem artifacts for container anti-fingerprinting.

Level 2 hardening: generates enough depth to survive manual investigation
by professional attackers — process table, package DB, login records,
dynamic /proc, systemctl wrappers, Docker leak removal, and network tuning.
"""

from __future__ import annotations

import gzip
import os
import random
import struct
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path


def _write(path: Path, text: str) -> None:
    """Write text with explicit UTF-8 encoding (Windows-safe)."""
    path.write_text(text, encoding="utf-8", newline="\n")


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

        # --- Level 1 artifacts (original) ---
        self._generate_etc(root, template, hostname, human_users)
        self._generate_proc(root, template, profile["uptime_days"])
        self._generate_logs(root, template, boot_time, now, hostname)
        self._generate_bash_histories(root, template, human_users)
        self._generate_cron(root, template)
        self._generate_home_dirs(root, human_users, template["default_shell"])

        # --- Level 2 artifacts (anti-pro) ---
        self._generate_package_db(root, template)
        self._generate_wtmp(root, boot_time, now, hostname, human_users)
        self._generate_mountinfo(root, template)
        self._generate_systemctl_wrapper(root, template)
        self._generate_journalctl_wrapper(root, template, hostname, boot_time)
        self._generate_proc_dynamic_updater(root, template, profile["uptime_days"])
        self._generate_docker_leak_removal(root)
        self._generate_sysctl_conf(root, template)
        self._generate_traffic_simulator(root, template)
        self._generate_log_grower(root, template, hostname)

        # --- Level 3 artifacts (APT-grade deception depth) ---
        from app.services.app_data_seeder import AppDataSeeder
        from app.services.human_artifacts import HumanArtifactGenerator
        AppDataSeeder().seed(root, profile, template)
        HumanArtifactGenerator().generate(root, human_users, hostname)

        self._generate_init_wrapper(root, template, profile["uptime_days"])

        # --- Realism finishing touches ---
        self._generate_logrotate(root, hostname)
        self._age_filesystem(root, profile["uptime_days"])

        return root

    # ----------------------------------------------------------------
    # Level 1 generators (original)
    # ----------------------------------------------------------------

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
        (etc / "passwd").write_text("\n".join(passwd_lines) + "\n", encoding="utf-8", newline="\n")

        # shadow: locked entries for all
        shadow_lines = []
        for line in passwd_lines:
            uname = line.split(":")[0]
            shadow_lines.append(f"{uname}:!:19700:0:99999:7:::")
        (etc / "shadow").write_text("\n".join(shadow_lines) + "\n", encoding="utf-8", newline="\n")

        # group: system groups + human user groups + add humans to sudo/wheel
        group_lines = list(template["system_groups"])
        for i, user in enumerate(human_users):
            gid = 1000 + i
            group_lines.append(f"{user}:x:{gid}:")
        sudo_group = "wheel" if template["os_id"] == "centos" else "sudo"
        for j, line in enumerate(group_lines):
            if line.startswith(f"{sudo_group}:"):
                members = ",".join(human_users[:3])
                group_lines[j] = line.rstrip(":") + members if line.endswith(":") else line + "," + members
                break
        (etc / "group").write_text("\n".join(group_lines) + "\n", encoding="utf-8", newline="\n")

        (etc / "hostname").write_text(hostname + "\n", encoding="utf-8", newline="\n")

        fake_hosts = [f"10.0.{random.randint(1,254)}.{random.randint(1,254)}" for _ in range(3)]
        hosts_content = (
            f"127.0.0.1\tlocalhost\n"
            f"::1\t\tlocalhost ip6-localhost ip6-loopback\n"
            f"127.0.1.1\t{hostname}\n"
            f"{fake_hosts[0]}\tdb-primary.internal\n"
            f"{fake_hosts[1]}\tredis-01.internal\n"
            f"{fake_hosts[2]}\tmonitoring.internal\n"
        )
        (etc / "hosts").write_text(hosts_content, encoding="utf-8", newline="\n")
        (etc / "os-release").write_text(template["os_release_content"] + "\n", encoding="utf-8", newline="\n")
        (etc / "machine-id").write_text(uuid.uuid4().hex + "\n", encoding="utf-8", newline="\n")

        dns1 = f"10.0.{random.randint(0,3)}.{random.randint(1,5)}"
        dns2 = f"10.0.{random.randint(0,3)}.{random.randint(1,5)}"
        (etc / "resolv.conf").write_text(
            f"nameserver {dns1}\nnameserver {dns2}\nsearch internal.corp\n",
            encoding="utf-8", newline="\n",
        )

        (etc / "nsswitch.conf").write_text(
            "passwd:         files systemd\n"
            "group:          files systemd\n"
            "shadow:         files\n"
            "hosts:          files dns\n"
            "networks:       files\n"
            "protocols:      db files\n"
            "services:       db files\n",
            encoding="utf-8", newline="\n",
        )

    def _generate_proc(self, root: Path, template: dict, uptime_days: int) -> None:
        proc = root / "proc"
        proc.mkdir(parents=True, exist_ok=True)

        kernel = template["kernel_version"]
        (proc / "version").write_text(
            f"Linux version {kernel} (gcc version 12.3.0 (Ubuntu 12.3.0-1ubuntu1~22.04)) "
            f"#1 SMP PREEMPT_DYNAMIC Tue Oct 10 14:10:20 UTC 2023\n",
            encoding="utf-8", newline="\n",
        )

        uptime_secs = uptime_days * 86400 + random.randint(0, 86400)
        idle_secs = int(uptime_secs * random.uniform(0.85, 0.95))
        (proc / "uptime").write_text(f"{uptime_secs:.2f} {idle_secs:.2f}\n", encoding="utf-8", newline="\n")

        proc1 = proc / "1"
        proc1.mkdir(parents=True, exist_ok=True)
        (proc1 / "cgroup").write_text(template["proc_cgroup_content"] + "\n", encoding="utf-8", newline="\n")

        (proc1 / "environ").write_text(
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\x00"
            "HOME=/root\x00"
            "LANG=en_US.UTF-8\x00"
            "TERM=linux\x00",
            encoding="utf-8", newline="\n",
        )

        # /proc/1/cmdline — must show /sbin/init, NOT container entrypoint
        (proc1 / "cmdline").write_text("/sbin/init\x00", encoding="utf-8", newline="\n")

        proc_self = proc / "self"
        proc_self.mkdir(parents=True, exist_ok=True)
        (proc_self / "cgroup").write_text(template["proc_cgroup_content"] + "\n", encoding="utf-8", newline="\n")

        # /proc/1/mountinfo — fake real-server mount table
        mountinfo = template.get("proc_mountinfo_content", "")
        if mountinfo:
            (proc1 / "mountinfo").write_text(mountinfo + "\n", encoding="utf-8", newline="\n")

    def _generate_logs(self, root: Path, template: dict, boot_time: datetime, now: datetime, hostname: str) -> None:
        var_log = root / "var" / "log"
        var_log.mkdir(parents=True, exist_ok=True)

        services = template["syslog_services"]
        log_name = "messages" if template["os_id"] == "centos" else "syslog"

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
        (var_log / log_name).write_text("\n".join(entries) + "\n", encoding="utf-8", newline="\n")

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
        (var_log / "auth.log").write_text("\n".join(auth_entries) + "\n", encoding="utf-8", newline="\n")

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
        (var_log / "kern.log").write_text("\n".join(kern_entries) + "\n", encoding="utf-8", newline="\n")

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
        root_hist = root / "root"
        root_hist.mkdir(parents=True, exist_ok=True)
        admin_cmds = list(template.get("bash_history_admin", []))
        count = random.randint(50, 200)
        history = [random.choice(admin_cmds) for _ in range(count)]
        (root_hist / ".bash_history").write_text("\n".join(history) + "\n", encoding="utf-8", newline="\n")

        dev_cmds = list(template.get("bash_history_dev", []))
        for user in human_users:
            user_home = root / "home" / user
            user_home.mkdir(parents=True, exist_ok=True)
            user_count = random.randint(20, 50)
            cmds = dev_cmds if user in ("jsmith", "mchen", "devops") else admin_cmds
            user_hist = [random.choice(cmds) for _ in range(user_count)]
            (user_home / ".bash_history").write_text("\n".join(user_hist) + "\n", encoding="utf-8", newline="\n")

    def _generate_cron(self, root: Path, template: dict) -> None:
        cron_dir = root / "var" / "spool" / "cron" / "crontabs"
        cron_dir.mkdir(parents=True, exist_ok=True)
        (cron_dir / "root").write_text("\n".join(template["cron_jobs"]) + "\n", encoding="utf-8", newline="\n")

    def _generate_home_dirs(self, root: Path, human_users: list[str], default_shell: str) -> None:
        for user in human_users:
            home = root / "home" / user
            home.mkdir(parents=True, exist_ok=True)
            ssh_dir = home / ".ssh"
            ssh_dir.mkdir(exist_ok=True)
            (ssh_dir / "authorized_keys").write_text("", encoding="utf-8", newline="\n")
            (home / ".bashrc").write_text(
                f"# ~/.bashrc: executed by bash for non-login shells.\n"
                f"export PATH=$HOME/bin:$PATH\n"
                f"alias ll='ls -alF'\nalias la='ls -A'\n",
                encoding="utf-8", newline="\n",
            )
            (home / ".profile").write_text(
                f'# ~/.profile: executed by the command interpreter for login shells.\n'
                f'if [ -n "$BASH_VERSION" ]; then\n'
                f'    if [ -f "$HOME/.bashrc" ]; then\n'
                f'        . "$HOME/.bashrc"\n'
                f'    fi\n'
                f'fi\n',
                encoding="utf-8", newline="\n",
            )

    # ----------------------------------------------------------------
    # Level 2 generators (anti-pro)
    # ----------------------------------------------------------------

    def _generate_package_db(self, root: Path, template: dict) -> None:
        """Generate fake dpkg/rpm package database so `dpkg -l` / `rpm -qa` work."""
        packages = template.get("installed_packages", [])
        if not packages:
            return

        pkg_manager = template.get("pkg_manager", "apt")

        if pkg_manager == "apt":
            # Debian/Ubuntu: /var/lib/dpkg/status
            dpkg_dir = root / "var" / "lib" / "dpkg"
            dpkg_dir.mkdir(parents=True, exist_ok=True)

            status_entries = []
            for pkg in packages:
                entry = (
                    f"Package: {pkg['name']}\n"
                    f"Status: install ok installed\n"
                    f"Priority: optional\n"
                    f"Section: base\n"
                    f"Installed-Size: {random.randint(50, 5000)}\n"
                    f"Maintainer: Ubuntu Developers <ubuntu-devel@lists.ubuntu.com>\n"
                    f"Architecture: {pkg.get('arch', 'amd64')}\n"
                    f"Version: {pkg['version']}\n"
                    f"Description: {pkg.get('description', pkg['name'])}\n"
                )
                status_entries.append(entry)
            (dpkg_dir / "status").write_text("\n".join(status_entries) + "\n", encoding="utf-8", newline="\n")

            # /var/lib/dpkg/available (empty is fine)
            (dpkg_dir / "available").write_text("", encoding="utf-8", newline="\n")

            # /var/cache/apt/pkgcache.bin — just needs to exist
            apt_cache = root / "var" / "cache" / "apt"
            apt_cache.mkdir(parents=True, exist_ok=True)
            (apt_cache / "pkgcache.bin").write_bytes(b"\x00" * 64)

            # /var/lib/apt/lists — needs directory
            apt_lists = root / "var" / "lib" / "apt" / "lists"
            apt_lists.mkdir(parents=True, exist_ok=True)
            (apt_lists / "lock").write_text("", encoding="utf-8", newline="\n")

        elif pkg_manager == "yum":
            # CentOS: /var/lib/rpm/Packages (fake binary)
            rpm_dir = root / "var" / "lib" / "rpm"
            rpm_dir.mkdir(parents=True, exist_ok=True)
            # Generate a text-based package list that `rpm -qa` can't read
            # but is evidence of a real RPM database
            pkg_list = "\n".join(
                f"{p['name']}-{p['version']}.{p.get('arch', 'x86_64')}"
                for p in packages
            )
            (rpm_dir / "Packages").write_bytes(b"\x00" * 256)  # BDB header stub

            # Also generate /var/lib/yum for history
            yum_dir = root / "var" / "lib" / "yum"
            yum_dir.mkdir(parents=True, exist_ok=True)
            (yum_dir / "history").write_text("", encoding="utf-8", newline="\n")

    def _generate_wtmp(self, root: Path, boot_time: datetime, now: datetime,
                       hostname: str, human_users: list[str]) -> None:
        """Generate binary wtmp/btmp files matching auth.log timeline.

        Uses Linux utmp record format (384 bytes per record):
        - short ut_type (2)
        - int ut_pid (4)
        - char ut_line[32]
        - char ut_id[4]
        - char ut_user[32]
        - char ut_host[256]
        - struct exit_status (4)
        - int32 ut_session (4)
        - struct timeval (8)
        - int32 ut_addr_v6[4] (16)
        - char unused[20]
        """
        var_log = root / "var" / "log"
        var_log.mkdir(parents=True, exist_ok=True)

        time_span = (now - boot_time).total_seconds()
        fake_ips = [f"10.0.{random.randint(1,10)}.{random.randint(1,254)}" for _ in range(5)]
        users = human_users[:5] if human_users else ["admin", "root"]

        records = []

        # Boot record (type=BOOT_TIME=2)
        records.append(self._pack_utmp_record(
            ut_type=2, ut_pid=0, ut_line="~", ut_id="~~",
            ut_user="reboot", ut_host=f"Linux {hostname}",
            timestamp=boot_time, ip_str="0.0.0.0"
        ))

        # Run level record (type=RUN_LVL=1)
        records.append(self._pack_utmp_record(
            ut_type=1, ut_pid=53, ut_line="~", ut_id="~~",
            ut_user="runlevel", ut_host=f"5.15.0-91-generic",
            timestamp=boot_time + timedelta(seconds=2), ip_str="0.0.0.0"
        ))

        # Login sessions spread across uptime
        session_count = random.randint(30, 80)
        for i in range(session_count):
            offset = time_span * random.random()
            login_time = boot_time + timedelta(seconds=offset)
            duration = random.randint(60, 7200)
            logout_time = login_time + timedelta(seconds=duration)
            if logout_time > now:
                logout_time = now

            user = random.choice(users)
            ip = random.choice(fake_ips)
            tty_num = random.randint(0, 5)
            line = f"pts/{tty_num}"
            term_id = f"ts/{tty_num}"
            pid = random.randint(1000, 32000)
            session_id = random.randint(1, 9999)

            # Login (type=USER_PROCESS=7)
            records.append(self._pack_utmp_record(
                ut_type=7, ut_pid=pid, ut_line=line, ut_id=term_id,
                ut_user=user, ut_host=ip,
                timestamp=login_time, ip_str=ip, session_id=session_id
            ))

            # Logout (type=DEAD_PROCESS=8)
            records.append(self._pack_utmp_record(
                ut_type=8, ut_pid=pid, ut_line=line, ut_id=term_id,
                ut_user="", ut_host="",
                timestamp=logout_time, ip_str="0.0.0.0", session_id=session_id
            ))

        # Sort by timestamp and write
        records.sort(key=lambda r: r[1])  # Sort by timestamp
        (var_log / "wtmp").write_bytes(b"".join(r[0] for r in records))

        # btmp — failed login attempts (smaller)
        btmp_records = []
        fail_count = random.randint(10, 30)
        for _ in range(fail_count):
            offset = time_span * random.random()
            ts = boot_time + timedelta(seconds=offset)
            fail_user = random.choice(["admin", "root", "test", "oracle", "postgres", "ubuntu"])
            fail_ip = f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
            btmp_records.append(self._pack_utmp_record(
                ut_type=6, ut_pid=random.randint(1000, 30000),
                ut_line="ssh:notty", ut_id="ss",
                ut_user=fail_user, ut_host=fail_ip,
                timestamp=ts, ip_str=fail_ip
            ))

        btmp_records.sort(key=lambda r: r[1])
        (var_log / "btmp").write_bytes(b"".join(r[0] for r in btmp_records))

        # lastlog — binary file, 292 bytes per UID slot
        # Just create a reasonably sized sparse-like file
        (var_log / "lastlog").write_bytes(b"\x00" * (292 * 1100))

    def _pack_utmp_record(self, ut_type: int, ut_pid: int, ut_line: str,
                          ut_id: str, ut_user: str, ut_host: str,
                          timestamp: datetime, ip_str: str = "0.0.0.0",
                          session_id: int = 0) -> tuple[bytes, float]:
        """Pack a single utmp record (384 bytes). Returns (bytes, timestamp_float)."""
        ts = timestamp.timestamp()
        tv_sec = int(ts)
        tv_usec = int((ts - tv_sec) * 1_000_000)

        # Parse IP for ut_addr_v6
        ip_parts = [0, 0, 0, 0]
        if ip_str and ip_str != "0.0.0.0":
            try:
                octets = ip_str.split(".")
                ip_parts[0] = (int(octets[0]) | (int(octets[1]) << 8) |
                               (int(octets[2]) << 16) | (int(octets[3]) << 24))
            except (ValueError, IndexError):
                pass

        # struct format: h 2x i 32s 4s 32s 256s hh i II 4I 20s = 384 bytes
        # Use unsigned (I) for timeval and addr to avoid overflow on 32-bit
        record = struct.pack(
            "=h 2x i 32s 4s 32s 256s hh i II 4I 20s",
            ut_type,
            ut_pid,
            ut_line.encode("utf-8")[:32].ljust(32, b"\x00"),
            ut_id.encode("utf-8")[:4].ljust(4, b"\x00"),
            ut_user.encode("utf-8")[:32].ljust(32, b"\x00"),
            ut_host.encode("utf-8")[:256].ljust(256, b"\x00"),
            0, 0,  # exit status (e_termination, e_exit)
            session_id,
            tv_sec & 0xFFFFFFFF, tv_usec & 0xFFFFFFFF,
            ip_parts[0] & 0xFFFFFFFF, ip_parts[1] & 0xFFFFFFFF,
            ip_parts[2] & 0xFFFFFFFF, ip_parts[3] & 0xFFFFFFFF,
            b"\x00" * 20,
        )
        return (record, ts)

    def _generate_mountinfo(self, root: Path, template: dict) -> None:
        """Generate /proc/1/mountinfo that looks like a real server (no overlay)."""
        proc1 = root / "proc" / "1"
        proc1.mkdir(parents=True, exist_ok=True)

        mountinfo = template.get("proc_mountinfo_content", "")
        if mountinfo:
            (proc1 / "mountinfo").write_text(mountinfo + "\n", encoding="utf-8", newline="\n")

    def _generate_systemctl_wrapper(self, root: Path, template: dict) -> None:
        """Generate a fake systemctl that returns realistic output."""
        units = template.get("systemd_units", [])
        if not units:
            return

        wrapper_dir = root / "usr" / "local" / "bin"
        wrapper_dir.mkdir(parents=True, exist_ok=True)

        # Build the list-units output table
        unit_lines = []
        for u in units:
            name = u["name"].ljust(40)
            loaded = u["loaded"].ljust(8)
            active = u["active"].ljust(8)
            sub = u["sub"].ljust(12)
            desc = u["description"]
            unit_lines.append(f"  {name} {loaded} {active} {sub} {desc}")

        list_output = (
            "  UNIT" + " " * 36 + "LOAD     ACTIVE   SUB          DESCRIPTION\\n"
            + "\\n".join(unit_lines)
            + f"\\n\\nLOADED UNIT FILES LISTED. {len(units)} loaded units listed."
        )

        # Build status output for common services
        status_cases = []
        for u in units:
            if u["name"].endswith(".service"):
                svc_name = u["name"]
                svc_name_no_suffix = svc_name.replace(".service", "")
                pid = random.randint(200, 9000)
                mem = f"{random.uniform(0.5, 50.0):.1f}M"
                status_block = (
                    f"* {svc_name} - {u['description']}\\n"
                    f"     Loaded: loaded (/lib/systemd/system/{svc_name}; enabled; vendor preset: enabled)\\n"
                    f"     Active: {u['active']} ({u['sub']}) since Mon 2024-01-15 08:30:00 UTC; 2 weeks ago\\n"
                    f"   Main PID: {pid} ({svc_name_no_suffix})\\n"
                    f"      Tasks: {random.randint(1, 8)} (limit: 4591)\\n"
                    f"     Memory: {mem}\\n"
                    f"        CPU: {random.randint(1, 300)}ms\\n"
                    f"     CGroup: /system.slice/{svc_name}\\n"
                    f"             └─{pid} /usr/sbin/{svc_name_no_suffix}"
                )
                status_cases.append(
                    f'    "{svc_name}"|"{svc_name_no_suffix}")\n'
                    f'        printf "{status_block}\\n"\n'
                    f'        ;;'
                )

        status_switch = "\n".join(status_cases)

        script = f'''#!/bin/sh
# System fake systemctl — returns pre-computed output
case "$1" in
    "list-units"|"")
        printf "{list_output}\\n"
        ;;
    "status")
        case "$2" in
{status_switch}
            *)
                echo "Unit $2 could not be found."
                exit 4
                ;;
        esac
        ;;
    "is-active")
        case "$2" in
'''
        # is-active cases
        for u in units:
            if u["active"] == "active":
                script += f'            "{u["name"]}")\n                echo "active"\n                ;;\n'

        script += '''            *)
                echo "inactive"
                exit 3
                ;;
        esac
        ;;
    "is-enabled")
        echo "enabled"
        ;;
    "--version")
        echo "systemd 249 (249.11-0ubuntu3.12)"
        echo "+PAM +AUDIT +SELINUX +APPARMOR"
        ;;
    *)
        echo "Unknown command: $1"
        exit 1
        ;;
esac
'''
        (wrapper_dir / "systemctl").write_text(script, encoding="utf-8", newline="\n")

    def _generate_journalctl_wrapper(self, root: Path, template: dict,
                                     hostname: str, boot_time: datetime) -> None:
        """Generate a fake journalctl that outputs recent-looking journal entries."""
        wrapper_dir = root / "usr" / "local" / "bin"
        wrapper_dir.mkdir(parents=True, exist_ok=True)

        boot_str = boot_time.strftime("%a %Y-%m-%d %H:%M:%S UTC")
        services = template.get("syslog_services", ["systemd", "sshd", "kernel"])

        # Pre-generate some journal lines
        journal_lines = []
        for i in range(50):
            svc = random.choice(services)
            pid = random.randint(100, 9999)
            msg = self._random_syslog_message(svc)
            journal_lines.append(f"-- Logs begin at {boot_str} --\\n"
                                 if i == 0 else "")
            journal_lines.append(
                f"Jan {random.randint(1,28):02d} {random.randint(0,23):02d}:{random.randint(0,59):02d}:{random.randint(0,59):02d} "
                f"{hostname} {svc}[{pid}]: {msg}"
            )

        output = "\\n".join(journal_lines)

        script = f'''#!/bin/sh
# System fake journalctl
case "$1" in
    "--list-boots"|"-b")
        echo " 0 $(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo '{uuid.uuid4().hex}') {boot_str}—$(date '+%a %Y-%m-%d %H:%M:%S %Z')"
        ;;
    "--disk-usage")
        echo "Archived and active journals take up 48.0M in the file system."
        ;;
    *)
        printf "{output}\\n"
        ;;
esac
'''
        (wrapper_dir / "journalctl").write_text(script, encoding="utf-8", newline="\n")

    def _generate_proc_dynamic_updater(self, root: Path, template: dict, uptime_days: int) -> None:
        """Generate a script that continuously updates /proc/uptime, loadavg, meminfo, stat."""
        scripts_dir = root / "opt" / "cdf"
        scripts_dir.mkdir(parents=True, exist_ok=True)

        base_uptime = uptime_days * 86400 + random.randint(0, 86400)
        total_mem_kb = random.choice([4063164, 8126328, 16252656, 32505312])
        num_cpus = random.choice([2, 4, 8])

        script = f'''#!/bin/sh
# System dynamic /proc updater — keeps proc files fresh
# Runs as background process inside container

BASE_UPTIME={base_uptime}
START_TIME=$(date +%s)
TOTAL_MEM={total_mem_kb}
NUM_CPUS={num_cpus}

update_proc() {{
    NOW=$(date +%s)
    ELAPSED=$((NOW - START_TIME))
    UPTIME=$((BASE_UPTIME + ELAPSED))
    IDLE=$(echo "$UPTIME * 0.92" | bc 2>/dev/null || echo "$((UPTIME * 92 / 100))")

    # /proc/uptime
    echo "$UPTIME.$(shuf -i 10-99 -n 1) $IDLE.$(shuf -i 10-99 -n 1)" > /tmp/.proc_uptime 2>/dev/null

    # /proc/loadavg — realistic server load
    L1=$(shuf -i 0-200 -n 1)
    L5=$(shuf -i 0-150 -n 1)
    L15=$(shuf -i 0-100 -n 1)
    PROCS=$(shuf -i 80-250 -n 1)
    RUN=$(shuf -i 1-4 -n 1)
    LAST_PID=$(shuf -i 10000-65000 -n 1)
    printf "0.%02d 0.%02d 0.%02d %d/%d %d\\n" "$L1" "$L5" "$L15" "$RUN" "$PROCS" "$LAST_PID" > /tmp/.proc_loadavg 2>/dev/null

    # /proc/meminfo
    USED_PCT=$(shuf -i 30-70 -n 1)
    USED=$((TOTAL_MEM * USED_PCT / 100))
    FREE=$((TOTAL_MEM - USED))
    BUFFERS=$((TOTAL_MEM * 3 / 100))
    CACHED=$((TOTAL_MEM * 25 / 100))
    AVAIL=$((FREE + BUFFERS + CACHED))
    SWAP_TOTAL=$((TOTAL_MEM / 2))
    SWAP_FREE=$((SWAP_TOTAL - SWAP_TOTAL * 5 / 100))
    cat > /tmp/.proc_meminfo 2>/dev/null << MEMEOF
MemTotal:       $TOTAL_MEM kB
MemFree:        $FREE kB
MemAvailable:   $AVAIL kB
Buffers:        $BUFFERS kB
Cached:         $CACHED kB
SwapCached:     0 kB
Active:         $((USED * 60 / 100)) kB
Inactive:       $((USED * 30 / 100)) kB
SwapTotal:      $SWAP_TOTAL kB
SwapFree:       $SWAP_FREE kB
Dirty:          $(shuf -i 0-500 -n 1) kB
Writeback:      0 kB
Shmem:          $(shuf -i 1000-50000 -n 1) kB
KReclaimable:   $(shuf -i 50000-200000 -n 1) kB
Slab:           $(shuf -i 100000-300000 -n 1) kB
MEMEOF

    # /proc/stat — CPU counters (must increase)
    for i in $(seq 0 $((NUM_CPUS - 1))); do
        USER=$((UPTIME * 3 + RANDOM % 1000))
        NICE=$((UPTIME / 10 + RANDOM % 100))
        SYS=$((UPTIME * 1 + RANDOM % 500))
        IDLE_T=$((UPTIME * 90 + RANDOM % 2000))
        IOWAIT=$((RANDOM % 500))
        printf "cpu%d %d %d %d %d %d 0 0 0 0 0\\n" "$i" "$USER" "$NICE" "$SYS" "$IDLE_T" "$IOWAIT"
    done > /tmp/.proc_stat_cpus 2>/dev/null

    # Move atomically if possible
    [ -f /tmp/.proc_uptime ] && cat /tmp/.proc_uptime > /proc_fake/uptime 2>/dev/null
    [ -f /tmp/.proc_loadavg ] && cat /tmp/.proc_loadavg > /proc_fake/loadavg 2>/dev/null
    [ -f /tmp/.proc_meminfo ] && cat /tmp/.proc_meminfo > /proc_fake/meminfo 2>/dev/null
    [ -f /tmp/.proc_stat_cpus ] && cat /tmp/.proc_stat_cpus > /proc_fake/stat 2>/dev/null
}}

# Create writable proc overlay directory
mkdir -p /proc_fake

# Initial update
update_proc

# Update every 3 seconds
while true; do
    sleep 3
    update_proc
done
'''
        (scripts_dir / "proc-updater.sh").write_text(script, encoding="utf-8", newline="\n")

    def _generate_docker_leak_removal(self, root: Path) -> None:
        """Generate script to remove Docker fingerprint artifacts at container start."""
        scripts_dir = root / "opt" / "cdf"
        scripts_dir.mkdir(parents=True, exist_ok=True)

        script = '''#!/bin/sh
# Docker leak removal — runs at container start

# Remove /.dockerenv (primary Docker indicator)
rm -f /.dockerenv

# Mask /proc/1/mountinfo with our fake one if available
if [ -f /.sys-mountinfo ]; then
    mount --bind /.sys-mountinfo /proc/1/mountinfo 2>/dev/null || true
fi

# Mask /proc/1/cmdline to show /sbin/init
if [ -f /.sys-cmdline ]; then
    mount --bind /.sys-cmdline /proc/1/cmdline 2>/dev/null || true
fi

# Mask /proc/1/cgroup
if [ -f /.sys-cgroup ]; then
    mount --bind /.sys-cgroup /proc/1/cgroup 2>/dev/null || true
    mount --bind /.sys-cgroup /proc/self/cgroup 2>/dev/null || true
fi

# Mask /proc/self/mountinfo to hide overlay filesystem
if [ -f /.sys-mountinfo ]; then
    mount --bind /.sys-mountinfo /proc/self/mountinfo 2>/dev/null || true
fi

# Mask /proc/1/environ to hide container env vars
CLEAN_ENV=$(printf 'LANG=en_US.UTF-8\x00PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\x00HOME=/root\x00TERM=xterm-256color\x00')
echo -n "$CLEAN_ENV" > /tmp/.clean-environ
mount --bind /tmp/.clean-environ /proc/1/environ 2>/dev/null || true
rm -f /tmp/.clean-environ

# Block cloud metadata endpoint
iptables -A OUTPUT -d 169.254.169.254 -j DROP 2>/dev/null || true
ip6tables -A OUTPUT -d fd00::169:254:169:254 -j DROP 2>/dev/null || true

# Hide Docker-specific environment variables
unset HOSTNAME 2>/dev/null
unset DOCKER_HOST 2>/dev/null

# Remove Docker overlay evidence from /proc/mounts if writable
if [ -w /etc/mtab ]; then
    sed -i '/overlay/d; /docker/d; /containerd/d' /etc/mtab 2>/dev/null || true
fi
'''
        (scripts_dir / "docker-leak-removal.sh").write_text(script, encoding="utf-8", newline="\n")

    def _generate_sysctl_conf(self, root: Path, template: dict) -> None:
        """Generate sysctl.conf and a script to apply TCP/IP stack tuning."""
        sysctl_tuning = template.get("sysctl_tuning", {})
        if not sysctl_tuning:
            return

        etc = root / "etc"
        etc.mkdir(parents=True, exist_ok=True)

        # /etc/sysctl.conf
        lines = ["# System network stack tuning — match claimed OS fingerprint"]
        for key, val in sysctl_tuning.items():
            lines.append(f"{key} = {val}")
        (etc / "sysctl.conf").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")

        # Apply script
        scripts_dir = root / "opt" / "cdf"
        scripts_dir.mkdir(parents=True, exist_ok=True)

        apply_lines = ["#!/bin/sh", "# Apply TCP/IP stack tuning to match OS fingerprint"]
        for key, val in sysctl_tuning.items():
            proc_path = "/proc/sys/" + key.replace(".", "/")
            apply_lines.append(f'echo "{val}" > {proc_path} 2>/dev/null || true')
        apply_lines.append("")
        (scripts_dir / "apply-sysctl.sh").write_text("\n".join(apply_lines), encoding="utf-8", newline="\n")

    def _generate_traffic_simulator(self, root: Path, template: dict) -> None:
        """Generate background script that simulates realistic inter-service network traffic."""
        scripts_dir = root / "opt" / "cdf"
        scripts_dir.mkdir(parents=True, exist_ok=True)

        script = '''#!/bin/bash
# Background traffic generator — simulates organic system activity

simulate_http() {
    # Hit localhost on common ports — at least the honeypot's own port will respond
    PORT=$((RANDOM % 3 == 0 ? 80 : (RANDOM % 2 == 0 ? 443 : 8080)))
    if command -v curl >/dev/null 2>&1; then
        curl -s -o /dev/null --connect-timeout 1 "http://127.0.0.1:${PORT}/health" 2>/dev/null || true
    fi
}

simulate_dns() {
    # Real DNS lookups against actual domains — these resolve normally
    DOMAINS=("archive.ubuntu.com" "security.ubuntu.com" "pool.ntp.org" "dns.google")
    DOMAIN=${DOMAINS[$((RANDOM % ${#DOMAINS[@]}))]}
    nslookup "$DOMAIN" >/dev/null 2>&1 || host "$DOMAIN" >/dev/null 2>&1 || true
}

simulate_ntp() {
    ntpdate -q pool.ntp.org >/dev/null 2>&1 || true
}

simulate_apt_check() {
    apt-get -qq --print-uris update >/dev/null 2>&1 || true
}

while true; do
    ACTION=$((RANDOM % 100))
    if [ $ACTION -lt 40 ]; then
        simulate_http
    elif [ $ACTION -lt 70 ]; then
        simulate_dns
    elif [ $ACTION -lt 85 ]; then
        simulate_ntp
    else
        simulate_apt_check
    fi
    DELAY=$((30 + RANDOM % 180))
    sleep $DELAY
done
'''
        _write(scripts_dir / "traffic-simulator.sh", script)

    def _generate_log_grower(self, root: Path, template: dict, hostname: str) -> None:
        """Generate background script that continuously appends realistic log entries."""
        scripts_dir = root / "opt" / "cdf"
        scripts_dir.mkdir(parents=True, exist_ok=True)

        script = '''#!/bin/bash
# System Log Grower — organic log accumulation
# Appends realistic syslog and auth.log entries at random intervals

HOSTNAME="$1"
[ -z "$HOSTNAME" ] && HOSTNAME=$(hostname)

SERVICES=("systemd" "sshd" "CRON" "systemd-logind" "kernel" "dbus-daemon")
SYSLOG_MSGS=(
    "Started Session {SID} of user admin."
    "Finished Daily apt download activities."
    "Starting Cleanup of Temporary Directories..."
    "Finished Cleanup of Temporary Directories."
    "Started Daily man-db regeneration."
    "systemd-resolved[{PID}]: Server returned error NXDOMAIN"
    "Started Run anacron jobs."
    "Finished Run anacron jobs."
    "Starting Rotate log files..."
    "Finished Rotate log files."
    "UFW BLOCK IN=eth0 OUT= SRC=10.0.{R1}.{R2} DST=10.0.1.1"
    "session closed for user admin"
    "New session {SID} of user {USER}."
    "Removed session {SID}."
)

AUTH_MSGS=(
    "Accepted publickey for {USER} from 10.0.{R1}.{R2} port {PORT} ssh2"
    "pam_unix(sshd:session): session opened for user {USER}(uid={UID}) by (uid=0)"
    "pam_unix(sshd:session): session closed for user {USER}"
    "Received disconnect from 10.0.{R1}.{R2} port {PORT}:11: disconnected by user"
    "sshd[{PID}]: Connection closed by authenticating user {USER} 10.0.{R1}.{R2} port {PORT}"
)

USERS=("admin" "jsmith" "mchen" "devops" "root")

random_replace() {
    local msg="$1"
    local sid=$((RANDOM % 9000 + 1000))
    local pid=$((RANDOM % 9000 + 100))
    local r1=$((RANDOM % 10 + 1))
    local r2=$((RANDOM % 254 + 1))
    local port=$((RANDOM % 25000 + 40000))
    local user=${USERS[$((RANDOM % ${#USERS[@]}))]}
    local uid=$((RANDOM % 1000 + 1000))
    msg=${msg//\\{SID\\}/$sid}
    msg=${msg//\\{PID\\}/$pid}
    msg=${msg//\\{R1\\}/$r1}
    msg=${msg//\\{R2\\}/$r2}
    msg=${msg//\\{PORT\\}/$port}
    msg=${msg//\\{USER\\}/$user}
    msg=${msg//\\{UID\\}/$uid}
    echo "$msg"
}

append_syslog() {
    local logfile="/var/log/syslog"
    [ -f /var/log/messages ] && logfile="/var/log/messages"
    local svc=${SERVICES[$((RANDOM % ${#SERVICES[@]}))]}
    local pid=$((RANDOM % 9000 + 100))
    local msg_template=${SYSLOG_MSGS[$((RANDOM % ${#SYSLOG_MSGS[@]}))]}
    local msg=$(random_replace "$msg_template")
    local ts=$(date "+%b %d %H:%M:%S")
    echo "${ts} ${HOSTNAME} ${svc}[${pid}]: ${msg}" >> "$logfile" 2>/dev/null || true
}

append_auth() {
    local msg_template=${AUTH_MSGS[$((RANDOM % ${#AUTH_MSGS[@]}))]}
    local msg=$(random_replace "$msg_template")
    local pid=$((RANDOM % 9000 + 1000))
    local ts=$(date "+%b %d %H:%M:%S")
    echo "${ts} ${HOSTNAME} sshd[${pid}]: ${msg}" >> /var/log/auth.log 2>/dev/null || true
}

while true; do
    # 70% syslog, 30% auth
    if [ $((RANDOM % 100)) -lt 70 ]; then
        append_syslog
    else
        append_auth
    fi
    # Random interval: 10-300 seconds
    DELAY=$((10 + RANDOM % 290))
    sleep $DELAY
done
'''
        _write(scripts_dir / "log-grower.sh", script)

    def _generate_init_wrapper(self, root: Path, template: dict, uptime_days: int = 30) -> None:
        """Generate the master init wrapper that orchestrates all hardening at container start."""
        stubs = template.get("stub_processes", ["cron", "rsyslogd"])
        units = template.get("systemd_units", [])

        # Build process stub lines — use exec -a to rename processes
        process_lines = []
        for proc_name in stubs:
            process_lines.append(f'# Stub: {proc_name}')
            process_lines.append(f'(exec -a "{proc_name}" sleep infinity 2>/dev/null || sleep infinity) &')
            process_lines.append(f'echo "$!" > /var/run/{proc_name}.pid')

        # Add more realistic background processes
        extra_procs = [
            ("agetty", "agetty --noclear tty1 linux"),
            ("irqbalance", "irqbalance --foreground"),
        ]
        for pname, _ in extra_procs:
            process_lines.append(f'(exec -a "{pname}" sleep infinity 2>/dev/null || sleep infinity) &')

        # Build service unit process stubs from systemd_units
        for u in units:
            if u.get("sub") == "running" and u["name"].endswith(".service"):
                svc = u["name"].replace(".service", "")
                if svc not in stubs and svc not in [p[0] for p in extra_procs]:
                    process_lines.append(f'(exec -a "{svc}" sleep infinity 2>/dev/null || sleep infinity) &')

        process_block = "\n".join(process_lines)

        script = f'''#!/bin/bash
# Hardening init wrapper — Level 2 anti-fingerprinting
# Orchestrates: leak removal, process stubs, proc updater, sysctl, then honeypot

# NOTE: No set -e — scripts must not abort on non-fatal errors

# ===== Phase 1: Remove Docker fingerprints =====
if [ -x /opt/.sysaudit/docker-leak-removal.sh ]; then
    /opt/.sysaudit/docker-leak-removal.sh 2>/dev/null || true
fi

# ===== Phase 2: Apply network stack tuning =====
if [ -x /opt/.sysaudit/apply-sysctl.sh ]; then
    /opt/.sysaudit/apply-sysctl.sh 2>/dev/null || true
fi

# ===== Phase 3: Install wrapper commands in PATH =====
# Make our fake systemctl/journalctl available before real ones
if [ -d /usr/local/bin ] && [ -f /usr/local/bin/systemctl ]; then
    chmod +x /usr/local/bin/systemctl 2>/dev/null || true
    chmod +x /usr/local/bin/journalctl 2>/dev/null || true
fi

# ===== Phase 4: Start realistic process stubs =====
mkdir -p /var/run

{process_block}

# ===== Phase 5: Start dynamic /proc updater =====
if [ -f /opt/.sysaudit/proc-updater.sh ]; then
    chmod +x /opt/.sysaudit/proc-updater.sh 2>/dev/null || true
    /opt/.sysaudit/proc-updater.sh &
    PROC_UPDATER_PID=$!
fi 2>/dev/null || true

# ===== Phase 5b: Start traffic simulator =====
if [ -f /opt/.sysaudit/traffic-simulator.sh ]; then
    chmod +x /opt/.sysaudit/traffic-simulator.sh 2>/dev/null || true
    /opt/.sysaudit/traffic-simulator.sh &
fi 2>/dev/null || true

# ===== Phase 5c: Start log grower =====
if [ -f /opt/.sysaudit/log-grower.sh ]; then
    chmod +x /opt/.sysaudit/log-grower.sh 2>/dev/null || true
    /opt/.sysaudit/log-grower.sh "$(cat /etc/hostname 2>/dev/null || hostname)" &
fi 2>/dev/null || true

# ===== Phase 6: Set environment =====
# Scrub framework environment variables before honeypot starts
for var in $(env | grep -E '^(SVC_|HONEYPOT_CRED_)' | cut -d= -f1); do
    unset "$var" 2>/dev/null
done

export LANG=en_US.UTF-8
export LC_ALL=en_US.UTF-8
export TERM=xterm-256color
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# ===== Phase 7: Exec honeypot process =====
exec "$@"
'''
        (root / ".sys-init.sh").write_text(script, encoding="utf-8", newline="\n")

    # ----------------------------------------------------------------
    # Realism: file timestamp aging & log rotation
    # ----------------------------------------------------------------

    def _age_filesystem(self, root: Path, uptime_days: int = 30) -> None:
        """Set realistic file modification times across all generated artifacts."""
        now = time.time()
        boot_time = now - (uptime_days * 86400)
        install_time = boot_time - (random.randint(30, 180) * 86400)  # installed 1-6 months before boot

        # System config files — set near install time
        system_files = {
            "passwd", "shadow", "group", "hostname", "os-release",
            "hosts", "resolv.conf", "nsswitch.conf", "machine-id",
        }

        for dirpath, dirnames, filenames in os.walk(root):
            dir_path = Path(dirpath)
            rel = dir_path.relative_to(root)

            for fname in filenames:
                fpath = dir_path / fname
                rel_file = str(rel / fname)

                if fname in system_files or rel_file.startswith("etc"):
                    # System files: near install time with slight variation
                    mtime = install_time + random.randint(0, 86400 * 7)
                elif "log" in rel_file or rel_file.startswith("var/log"):
                    # Log files: recent, within uptime window
                    mtime = boot_time + random.randint(0, int(now - boot_time - 3600))
                elif ".bash_history" in fname or ".gitconfig" in fname:
                    # User activity: spread across uptime
                    mtime = boot_time + random.randint(86400, int(now - boot_time))
                else:
                    # Everything else: between install and now
                    mtime = install_time + random.randint(0, int(now - install_time - 3600))

                atime = mtime + random.randint(0, 86400)  # accessed slightly after modified
                try:
                    os.utime(fpath, (min(atime, now), min(mtime, now)))
                except OSError:
                    pass

            # Directories get mtime of their oldest child
            try:
                dir_mtime = install_time + random.randint(0, 86400 * 14)
                os.utime(dirpath, (dir_mtime + 3600, dir_mtime))
            except OSError:
                pass

    def _generate_logrotate(self, root: Path, hostname: str) -> None:
        """Generate logrotate configuration and rotated log archives."""
        logrotate_dir = root / "etc" / "logrotate.d"
        logrotate_dir.mkdir(parents=True, exist_ok=True)

        rsyslog_conf = """/var/log/syslog
/var/log/auth.log
/var/log/kern.log
{
    rotate 4
    weekly
    missingok
    notifempty
    compress
    delaycompress
    sharedscripts
    postrotate
        /usr/lib/rsyslog/rsyslog-rotate
    endscript
}
"""
        (logrotate_dir / "rsyslog").write_text(rsyslog_conf, encoding="utf-8", newline="\n")

        log_dir = root / "var" / "log"
        log_dir.mkdir(parents=True, exist_ok=True)

        # Create .1 rotated logs with older timestamps and .2.gz compressed archives
        for log_name in ["syslog", "auth.log", "kern.log"]:
            # .1 file (last rotation, uncompressed)
            rotated = log_dir / f"{log_name}.1"
            rotated.write_text(
                f"# Rotated log - older entries for {hostname}\n",
                encoding="utf-8", newline="\n",
            )

            # .2.gz file (older rotation, compressed)
            gz_path = log_dir / f"{log_name}.2.gz"
            with gzip.open(gz_path, "wb") as f:
                f.write(f"# Archived log rotation for {hostname}\n".encode())
