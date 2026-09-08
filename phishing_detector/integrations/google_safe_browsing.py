"""Google Safe Browsing URL-reputation lookup client (API v4)."""

from __future__ import annotations

import requests

from phishing_detector.integrations.base import IntelResult, ThreatIntelClient
from phishing_detector.logging_config import get_logger

logger = get_logger(__name__)

_API_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

_THREAT_TYPES = [
    "MALWARE",
    "SOCIAL_ENGINEERING",
    "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
]


class GoogleSafeBrowsingClient(ThreatIntelClient):
    name = "google_safe_browsing"

    def __init__(self, api_key: str | None, timeout: float = 5.0):
        self.api_key = api_key
        self.timeout = timeout

    def is_configured(self) -> bool:
        return bool(self.api_key)

    def check_url(self, url: str) -> IntelResult | None:
        if not self.is_configured():
            return None

        body = {
            "client": {"clientId": "phishing-detector", "clientVersion": "0.1.0"},
            "threatInfo": {
                "threatTypes": _THREAT_TYPES,
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }

        try:
            response = requests.post(
                _API_URL,
                params={"key": self.api_key},
                json=body,
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            logger.warning("Safe Browsing request failed for %s: %s", url, exc)
            return None

        if response.status_code != 200:
            logger.warning(
                "Safe Browsing returned unexpected status %s for %s",
                response.status_code,
                url,
            )
            return None

        try:
            payload = response.json()
        except ValueError as exc:
            logger.warning("Safe Browsing response parsing failed for %s: %s", url, exc)
            return None

        matches = payload.get("matches") or []
        if matches:
            threat_types = ", ".join(sorted({m.get("threatType", "?") for m in matches}))
            return IntelResult(
                source=self.name,
                url=url,
                malicious=True,
                detail=f"flagged for: {threat_types}",
            )
        return IntelResult(source=self.name, url=url, malicious=False, detail="no threats found")
