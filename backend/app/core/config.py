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

    # Containment settings
    sinkhole_listen_ip: str = "0.0.0.0"
    sinkhole_listen_port: int = 5353
    sinkhole_upstream_dns: str = "8.8.8.8"
    containment_default_ttl: int = 3600

    # Enrichment settings
    threat_intel_cache_ttl: int = 86400
    threat_intel_timeout: float = 5.0
    threat_intel_circuit_breaker_threshold: int = 5
    threat_intel_circuit_breaker_cooldown: int = 300

    # Alert settings
    alert_dedup_window_seconds: int = 300
    # Alert response delay (simulate human SOC response time)
    alert_delay_min_seconds: int = 0
    alert_delay_max_seconds: int = 0
    alert_auto_escalation_threshold: int = 3

    # SIEM settings
    siem_dispatch_interval: int = 15
    siem_max_retries: int = 3
    siem_retry_backoff_base: float = 1.0
    siem_unhealthy_threshold: int = 5

    # Incident auto-escalation check interval
    incident_escalation_interval: int = 30

    # Decoy settings
    decoy_echo_image: str = "alpine:latest"
    decoy_icmp_image: str = "alpine:latest"

    # Auth settings
    jwt_secret_key: str = "CHANGE-ME-IN-PRODUCTION-use-a-real-secret-key"
    jwt_algorithm: str = "HS256"
    jwt_access_token_expire_minutes: int = 30
    jwt_refresh_token_expire_days: int = 7
    default_admin_username: str = "admin"
    default_admin_password: str = "changeme"

    # Log collection settings
    log_collect_interval: int = 60

    # Threat intel feed settings
    abuseipdb_api_key: str = ""
    abuseipdb_daily_limit: int = 1000
    virustotal_api_key: str = ""
    virustotal_minute_limit: int = 4
    threat_intel_refresh_interval: int = 3600

    # Forensics settings
    artifacts_dir: str = "data/artifacts"

    # Campaign settings
    campaign_check_interval: int = 30
    campaign_attacker_active_window: int = 3600  # 1 hour

    # CORS
    cors_allowed_origins: str = "http://localhost:5173"

    # Multi-tenancy
    default_tenant_name: str = "Default"
    default_tenant_slug: str = "default"

    # VM honeypot settings
    vm_image_dir: str = "data/vm-images"
    vm_instance_dir: str = "data/vm-instances"
    vm_default_vcpus: int = 1
    vm_default_memory_mb: int = 1024
    vm_agent_heartbeat_timeout: int = 120
    vm_graceful_shutdown_timeout: int = 30
    vm_agent_socket_dir: str = "/var/run/cdf"

    class Config:
        env_file = ".env"


settings = Settings()
