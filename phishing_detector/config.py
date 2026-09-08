"""Centralized application configuration, sourced from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env_float(name: str, default: float) -> float:
    value = os.environ.get(name)
    if value is None or value == "":
        return default
    try:
        return float(value)
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    """Runtime configuration for the phishing detector."""

    database_url: str = field(
        default_factory=lambda: os.environ.get(
            "PHISHING_DB_URL", "sqlite:///./phishing_detector.db"
        )
    )
    log_level: str = field(
        default_factory=lambda: os.environ.get("LOG_LEVEL", "INFO").upper()
    )
    log_file: str = field(
        default_factory=lambda: os.environ.get("LOG_FILE", "phishing_detector.log")
    )

    virustotal_api_key: str | None = field(
        default_factory=lambda: os.environ.get("VIRUSTOTAL_API_KEY") or None
    )
    safe_browsing_api_key: str | None = field(
        default_factory=lambda: os.environ.get("SAFE_BROWSING_API_KEY") or None
    )
    api_request_timeout: float = field(
        default_factory=lambda: _env_float("API_REQUEST_TIMEOUT", 5.0)
    )
    enable_external_lookups: bool = field(
        default_factory=lambda: _env_bool("ENABLE_EXTERNAL_LOOKUPS", True)
    )

    # Risk score thresholds (0-100) used to translate a numeric score into a verdict.
    threshold_medium: int = field(
        default_factory=lambda: int(os.environ.get("THRESHOLD_MEDIUM", "30"))
    )
    threshold_high: int = field(
        default_factory=lambda: int(os.environ.get("THRESHOLD_HIGH", "60"))
    )
    threshold_critical: int = field(
        default_factory=lambda: int(os.environ.get("THRESHOLD_CRITICAL", "85"))
    )


def get_settings() -> Settings:
    """Return a fresh Settings instance built from the current environment.

    A fresh instance (rather than a cached singleton) keeps tests that
    monkeypatch environment variables isolated from each other.
    """
    return Settings()
