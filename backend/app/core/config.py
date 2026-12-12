"""Single source of configuration — no os.environ outside this module."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ROOT = Path(__file__).resolve().parents[2]
PROJECT_ROOT = Path(__file__).resolve().parents[3]
DATA_DIR = Path(__file__).resolve().parents[1] / "data"

_DEFAULT_JWT_SECRETS = {
    "dev-only-change-me-please-use-openssl-rand-hex-32",
    "dev-only-change-me-use-openssl-rand-hex-32",
}
_DEFAULT_ADMIN_PASSWORDS = {"admin", "Admin12345", "password", "changeme"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="P2_",
        env_file=(str(PROJECT_ROOT / ".env"), ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "SIME Threat Intelligence Platform"
    app_version: str = "1.0.0"
    environment: str = "development"
    api_prefix: str = "/api/v1"

    database_url: str = "sqlite+aiosqlite:///./threat_intel.db"

    jwt_secret: str = "dev-only-change-me-please-use-openssl-rand-hex-32"
    jwt_algorithm: str = "HS256"
    jwt_ttl_hours: int = 8

    admin_username: str = "admin"
    admin_password: str = "Admin12345"
    admin_email: str = "admin@sime.local"

    handoff_secret: str = ""
    handoff_secrets: str = "{}"
    handoff_max_skew_seconds: int = 300
    max_webhook_bytes: int = 10 * 1024 * 1024

    correlation_enabled: bool = True
    cti_enabled: bool = True
    anomaly_enabled: bool = True
    anomaly_z_threshold: float = 3.5
    anomaly_min_samples: int = 8
    anomaly_bucket_seconds: int = 300

    ml_enabled: bool = True
    ml_model_path: str = "app/data/models/network_flow_model.joblib"
    ml_threshold: float = 0.0
    ml_min_features: int = 10
    ml_min_coverage: float = 0.75

    connector_enabled: bool = False
    connector_base_url: str = ""
    connector_username: str = ""
    connector_password: str = ""
    connector_bearer_token: str = ""
    connector_events_subscription_id: str = ""
    connector_alerts_subscription_id: str = ""
    connector_interval_seconds: int = 30
    connector_page_size: int = 200

    cors_origins: str = "http://localhost:5273,http://127.0.0.1:5273,http://localhost:5173"
    seed_demo: bool = False

    @field_validator("handoff_secrets", mode="before")
    @classmethod
    def _validate_secrets_json(cls, value: Any) -> str:
        if isinstance(value, dict):
            return json.dumps(value)
        text = str(value or "{}").strip() or "{}"
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError("P2_HANDOFF_SECRETS must be valid JSON") from exc
        if not isinstance(parsed, dict):
            raise ValueError("P2_HANDOFF_SECRETS must be a JSON object")
        return text

    @property
    def cors_origin_list(self) -> list[str]:
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def webhook_secret_map(self) -> dict[str, str]:
        raw: dict[str, Any] = json.loads(self.handoff_secrets)
        return {str(key): str(value) for key, value in raw.items() if value}

    @model_validator(mode="after")
    def _validate_production_hardening(self) -> Settings:
        if not self.is_production:
            return self
        problems: list[str] = []
        if self.jwt_secret.strip() in _DEFAULT_JWT_SECRETS or len(self.jwt_secret) < 32:
            problems.append("P2_JWT_SECRET must be a random value of at least 32 characters")
        if (
            self.admin_password.strip() in _DEFAULT_ADMIN_PASSWORDS
            or len(self.admin_password) < 12
        ):
            problems.append("P2_ADMIN_PASSWORD must be changed to a strong password")
        if self.admin_password == self.jwt_secret:
            problems.append("P2_ADMIN_PASSWORD must differ from P2_JWT_SECRET")
        secret_values = [self.handoff_secret, *self.webhook_secret_map.values()]
        if not any(len(secret) >= 32 for secret in secret_values):
            problems.append("at least one handoff secret of 32+ characters is required")
        if problems:
            raise ValueError("; ".join(problems))
        return self

    @property
    def is_production(self) -> bool:
        return self.environment.lower() in {"production", "prod"}


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
