from dataclasses import dataclass, field


@dataclass
class ContainerConfig:
    image: str
    internal_port: int
    environment: dict[str, str] = field(default_factory=dict)
    volumes: dict[str, str] = field(default_factory=dict)
    command: str | None = None
    description: str = ""
    security_opt: list[str] = field(default_factory=lambda: ["no-new-privileges:true"])
    mem_limit: str = "256m"
    cpu_shares: int = 512


CONTAINER_CONFIGS: dict[str, ContainerConfig] = {
    "ssh": ContainerConfig(
        image="cowrie/cowrie:v2.5.0",
        internal_port=2222,
        environment={"COWRIE_OUTPUT_JSON": "true"},
        volumes={"cowrie_logs": "/cowrie/var/log/cowrie"},
        description="SSH/Telnet honeypot (Cowrie) — captures brute force, shell interaction",
    ),
    "smb": ContainerConfig(
        image="dinotools/dionaea:0.11.0",
        internal_port=445,
        environment={},
        volumes={"dionaea_logs": "/opt/dionaea/var/log"},
        description="SMB/FTP/HTTP honeypot (Dionaea) — captures malware, exploits",
    ),
    "http": ContainerConfig(
        image="mushorg/snare:v0.7.0",
        internal_port=80,
        environment={},
        volumes={"snare_logs": "/opt/snare/log"},
        description="HTTP honeypot (SNARE/TANNER) — web application attack surface",
    ),
    "https": ContainerConfig(
        image="mushorg/snare:v0.7.0",
        internal_port=443,
        environment={"SNARE_TLS": "true"},
        volumes={"snare_tls_logs": "/opt/snare/log"},
        description="HTTPS honeypot (SNARE/TANNER) — TLS-enabled web honeypot",
    ),
    "rdp": ContainerConfig(
        image="0x4d31/rdphoney:v1.0.0",
        internal_port=3389,
        environment={"RDPHONEY_JSON_LOG": "true"},
        volumes={"rdp_logs": "/var/log/rdphoney"},
        description="RDP honeypot — captures Remote Desktop brute force and exploitation",
    ),
    "smtp": ContainerConfig(
        image="phin3has/mailoney:v1.0.0",
        internal_port=25,
        environment={"MAILONEY_TYPE": "open_relay"},
        volumes={"smtp_logs": "/var/log/mailoney"},
        description="SMTP honeypot (Mailoney) — captures email credential harvesting",
    ),
    "ics": ContainerConfig(
        image="mushorg/conpot:v0.6.0",
        internal_port=502,
        environment={"CONPOT_TEMPLATE": "default"},
        volumes={"ics_logs": "/var/log/conpot"},
        description="ICS/SCADA honeypot (Conpot) — Modbus/S7/HTTP industrial protocols",
    ),
    "ftp": ContainerConfig(
        image="dinotools/dionaea:0.11.0",
        internal_port=21,
        environment={"DIONAEA_SERVICES": "ftp"},
        volumes={"ftp_logs": "/opt/dionaea/var/log"},
        description="FTP honeypot (Dionaea) — captures credential theft and malware uploads",
    ),
}

VALID_SERVICE_TYPES = set(CONTAINER_CONFIGS.keys())
