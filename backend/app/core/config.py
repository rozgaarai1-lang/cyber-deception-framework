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

    class Config:
        env_file = ".env"


settings = Settings()
