from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    app_name: str = "Cyber Deception Framework"
    debug: bool = False

    # Database
    database_url: str = "sqlite+aiosqlite:///./data/cdf.db"

    # Docker
    docker_base_url: str = "unix:///var/run/docker.sock"

    # Honeypot port range
    honeypot_port_min: int = 10000
    honeypot_port_max: int = 11000

    # ML inference service
    ml_service_url: str = "http://localhost:8001"

    # Escalation settings
    escalation_high_timeout: int = 300
    escalation_high_timeout_action: str = "escalate"
    escalation_critical_timeout: int = 600
    escalation_critical_timeout_action: str = "reject"

    # SOC notification
    soc_webhook_url: str = ""

    # Playbooks directory
    playbooks_dir: str = "app/playbooks"

    # Audit log file
    audit_log_file: str = "data/audit_chain.jsonl"

    # Engine polling interval (seconds)
    engine_poll_interval: int = 30
    approval_check_interval: int = 10

    class Config:
        env_file = ".env"


settings = Settings()
