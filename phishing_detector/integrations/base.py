"""Common interface for external threat-intelligence lookup clients."""

from __future__ import annotations

import abc
from dataclasses import dataclass


@dataclass(frozen=True)
class IntelResult:
    """Outcome of a threat-intel lookup for a single URL."""

    source: str
    url: str
    malicious: bool
    detail: str


class ThreatIntelClient(abc.ABC):
    """Base class for external reputation lookups (VirusTotal, Safe Browsing, ...).

    Implementations must fail open: any network/auth/parsing error should be
    caught internally, logged, and result in `None` rather than raising, so
    that a single flaky external API never prevents an email from being
    scored using the always-available local heuristics.
    """

    name: str = "unknown"

    @abc.abstractmethod
    def is_configured(self) -> bool:
        """Whether this client has the credentials needed to make requests."""

    @abc.abstractmethod
    def check_url(self, url: str) -> IntelResult | None:
        """Look up a single URL's reputation, or None if unavailable."""
