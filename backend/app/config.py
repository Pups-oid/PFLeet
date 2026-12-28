from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings, loaded from environment variables / .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "Pfleet"
    environment: str = "development"
    log_level: str = "INFO"

    # Database (SQLite by default, PostgreSQL supported via DATABASE_URL + asyncpg)
    database_url: str = "sqlite+aiosqlite:///./data/pfleet.db"

    # Security
    # If SECRET_KEY is empty/unset, a random key is generated once and persisted to
    # SECRET_KEY_FILE (or next to the SQLite database) so encrypted data survives restarts.
    # In production set SECRET_KEY explicitly and back it up separately.
    secret_key: str | None = None
    secret_key_file: str | None = None
    fernet_key: str | None = None
    access_token_expire_minutes: int = 720
    admin_username: str = "admin"
    admin_password: str = "admin"
    # Explicit one-time rotation of the existing admin password from ADMIN_PASSWORD.
    admin_password_force_reset: bool = False
    expose_api_docs: bool = True

    # CORS (comma-separated origins)
    cors_origins: str = "http://localhost:5173,http://localhost:8080,http://127.0.0.1:5173,http://127.0.0.1:8080"
    # Proxy peers whose X-Forwarded-For header is trusted (CIDR, comma-separated).
    trusted_proxies: str = "127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

    # Scheduler / polling
    scheduler_enabled: bool = True
    poll_interval_seconds: int = 60
    backup_interval_hours: int = 24
    backup_retention: int = 30
    metrics_retention_days: int = 7
    pfsense_timeout_seconds: float = 15.0
    # Post-install verification: how often to re-check and when a result is stale.
    verification_interval_seconds: int = 300
    verification_stale_seconds: int = 900
    verification_history_days: int = 30
    # Provisioning wizard: dead-man rollback timer after network changes (seconds, 0 disables)
    provisioning_rollback_seconds: int = 300

    # Demo mode: seed two nodes pointing to the bundled mock pfSense server
    demo_mode: bool = False
    mock_pfsense_url: str = "http://localhost:8100"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]
