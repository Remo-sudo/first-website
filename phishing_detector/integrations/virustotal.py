"""VirusTotal URL-reputation lookup client (API v3)."""

from __future__ import annotations

import base64

import requests

from phishing_detector.integrations.base import IntelResult, ThreatIntelClient
from phishing_detector.logging_config import get_logger

logger = get_logger(__name__)

_API_BASE = "https://www.virustotal.com/api/v3"
_MALICIOUS_THRESHOLD = 1  # any engine flagging it as malicious/phishing is enough


class VirusTotalClient(ThreatIntelClient):
    name = "virustotal"

    def __init__(self, api_key: str | None, timeout: float = 5.0):
        self.api_key = api_key
        self.timeout = timeout

    def is_configured(self) -> bool:
        return bool(self.api_key)

    @staticmethod
    def _url_id(url: str) -> str:
        return base64.urlsafe_b64encode(url.encode()).decode().strip("=")

    def check_url(self, url: str) -> IntelResult | None:
        if not self.is_configured():
            return None

        try:
            response = requests.get(
                f"{_API_BASE}/urls/{self._url_id(url)}",
                headers={"x-apikey": self.api_key},
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            logger.warning("VirusTotal request failed for %s: %s", url, exc)
            return None

        if response.status_code == 404:
            return IntelResult(
                source=self.name, url=url, malicious=False, detail="not previously scanned"
            )
        if response.status_code != 200:
            logger.warning(
                "VirusTotal returned unexpected status %s for %s",
                response.status_code,
                url,
            )
            return None

        try:
            payload = response.json()
            stats = payload["data"]["attributes"]["last_analysis_stats"]
            malicious = int(stats.get("malicious", 0))
            suspicious = int(stats.get("suspicious", 0))
        except (KeyError, ValueError, TypeError) as exc:
            logger.warning("VirusTotal response parsing failed for %s: %s", url, exc)
            return None

        is_malicious = malicious >= _MALICIOUS_THRESHOLD
        detail = f"{malicious} malicious / {suspicious} suspicious vendor flags"
        return IntelResult(source=self.name, url=url, malicious=is_malicious, detail=detail)
