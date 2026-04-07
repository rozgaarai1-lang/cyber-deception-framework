from dataclasses import dataclass, field


@dataclass
class ContainerConfig:
    image: str
    internal_port: int
    environment: dict[str, str] = field(default_factory=dict)
    volumes: dict[str, str] = field(default_factory=dict)
    command: str | None = None


CONTAINER_CONFIGS: dict[str, ContainerConfig] = {
    "ssh": ContainerConfig(
        image="cowrie/cowrie:latest",
        internal_port=2222,
        environment={"COWRIE_OUTPUT_JSON": "true"},
        volumes={"cowrie_logs": "/cowrie/var/log/cowrie"},
    ),
    "smb": ContainerConfig(
        image="dinotools/dionaea:latest",
        internal_port=445,
        environment={},
        volumes={"dionaea_logs": "/opt/dionaea/var/log"},
    ),
    "http": ContainerConfig(
        image="mushorg/glastopf:latest",
        internal_port=80,
        environment={},
        volumes={"web_logs": "/opt/glastopf/log"},
    ),
}

VALID_SERVICE_TYPES = set(CONTAINER_CONFIGS.keys())
