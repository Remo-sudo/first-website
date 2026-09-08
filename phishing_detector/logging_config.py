"""Logging configuration for the phishing detector application."""

from __future__ import annotations

import logging
import logging.config

from phishing_detector.config import Settings, get_settings

_CONFIGURED = False


def configure_logging(settings: Settings | None = None) -> None:
    """Configure console + rotating file logging exactly once per process."""
    global _CONFIGURED
    if _CONFIGURED:
        return

    settings = settings or get_settings()

    logging.config.dictConfig(
        {
            "version": 1,
            "disable_existing_loggers": False,
            "formatters": {
                "default": {
                    "format": "%(asctime)s %(levelname)-8s %(name)s: %(message)s",
                },
            },
            "handlers": {
                "console": {
                    "class": "logging.StreamHandler",
                    "formatter": "default",
                    "level": settings.log_level,
                },
                "file": {
                    "class": "logging.handlers.RotatingFileHandler",
                    "formatter": "default",
                    "level": settings.log_level,
                    "filename": settings.log_file,
                    "maxBytes": 5 * 1024 * 1024,
                    "backupCount": 3,
                },
            },
            "root": {
                "level": settings.log_level,
                "handlers": ["console", "file"],
            },
        }
    )
    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    configure_logging()
    return logging.getLogger(name)
