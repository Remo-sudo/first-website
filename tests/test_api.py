from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from phishing_detector import api


@pytest.fixture
def client(monkeypatch, tmp_path):
    db_path = tmp_path / "api_test.db"
    monkeypatch.setenv("PHISHING_DB_URL", f"sqlite:///{db_path}")
    monkeypatch.setenv("ENABLE_EXTERNAL_LOOKUPS", "false")
    monkeypatch.setenv("LOG_FILE", str(tmp_path / "api_test.log"))
    api.get_scanner.cache_clear()
    with TestClient(api.app) as test_client:
        yield test_client
    api.get_scanner.cache_clear()


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_create_scan_from_json(client, benign_email_raw):
    response = client.post(
        "/scans", json={"raw_email": benign_email_raw.decode("utf-8")}
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["verdict"] == "LOW"
    assert payload["sender"] == "alice@example.com"


def test_create_scan_from_upload(client, fixtures_dir):
    with open(fixtures_dir / "phishing.eml", "rb") as f:
        response = client.post(
            "/scans/upload", files={"file": ("phishing.eml", f, "message/rfc822")}
        )
    assert response.status_code == 200
    payload = response.json()
    assert payload["verdict"] in {"HIGH", "CRITICAL"}
    assert len(payload["findings"]) >= 5


def test_list_and_get_scan(client, benign_email_raw):
    create_resp = client.post(
        "/scans", json={"raw_email": benign_email_raw.decode("utf-8")}
    )
    scan_id = create_resp.json()["id"]

    list_resp = client.get("/scans")
    assert list_resp.status_code == 200
    assert any(s["id"] == scan_id for s in list_resp.json())

    get_resp = client.get(f"/scans/{scan_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == scan_id


def test_get_missing_scan_returns_404(client):
    response = client.get("/scans/99999")
    assert response.status_code == 404
