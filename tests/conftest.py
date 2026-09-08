from __future__ import annotations

from pathlib import Path

import pytest

from phishing_detector.config import Settings
from phishing_detector.database import Database
from phishing_detector.email_parser import ParsedEmail, parse_email

FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def fixtures_dir() -> Path:
    return FIXTURES_DIR


def _load(name: str) -> bytes:
    return (FIXTURES_DIR / name).read_bytes()


@pytest.fixture
def benign_email_raw() -> bytes:
    return _load("benign.eml")


@pytest.fixture
def phishing_email_raw() -> bytes:
    return _load("phishing.eml")


@pytest.fixture
def benign_email(benign_email_raw: bytes) -> ParsedEmail:
    return parse_email(benign_email_raw)


@pytest.fixture
def phishing_email(phishing_email_raw: bytes) -> ParsedEmail:
    return parse_email(phishing_email_raw)


@pytest.fixture
def test_settings(tmp_path) -> Settings:
    return Settings(
        database_url=f"sqlite:///{tmp_path / 'test.db'}",
        log_file=str(tmp_path / "test.log"),
        enable_external_lookups=False,
        virustotal_api_key=None,
        safe_browsing_api_key=None,
    )


@pytest.fixture
def test_database(test_settings: Settings) -> Database:
    return Database(test_settings)
