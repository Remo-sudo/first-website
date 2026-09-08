"""Orchestrates parsing, heuristic checks, external lookups, scoring and persistence."""

from __future__ import annotations

from dataclasses import dataclass, field

from phishing_detector.checks import CheckFinding, attachment_checks, content_checks
from phishing_detector.checks import header_checks, link_checks
from phishing_detector.config import Settings, get_settings
from phishing_detector.database import Database
from phishing_detector.email_parser import ParsedEmail, parse_email
from phishing_detector.integrations.base import ThreatIntelClient
from phishing_detector.integrations.google_safe_browsing import GoogleSafeBrowsingClient
from phishing_detector.integrations.virustotal import VirusTotalClient
from phishing_detector.logging_config import get_logger
from phishing_detector.models import Finding, ScanRecord
from phishing_detector.scoring import ScoreResult, score_findings

logger = get_logger(__name__)

_CHECK_MODULES = (header_checks, content_checks, link_checks, attachment_checks)

# Cap the number of URLs sent to external APIs per scan, both to bound
# latency/cost and to avoid leaking every link from every email to a
# third party.
_MAX_URLS_PER_LOOKUP = 5


@dataclass
class ScanResult:
    parsed: ParsedEmail
    score: ScoreResult
    record_id: int | None = None
    intel_findings: list[CheckFinding] = field(default_factory=list)


def _build_default_clients(settings: Settings) -> list[ThreatIntelClient]:
    return [
        VirusTotalClient(settings.virustotal_api_key, timeout=settings.api_request_timeout),
        GoogleSafeBrowsingClient(
            settings.safe_browsing_api_key, timeout=settings.api_request_timeout
        ),
    ]


def run_local_checks(parsed: ParsedEmail) -> list[CheckFinding]:
    findings: list[CheckFinding] = []
    for module in _CHECK_MODULES:
        findings.extend(module.run(parsed))
    return findings


def run_external_lookups(
    parsed: ParsedEmail,
    clients: list[ThreatIntelClient],
    settings: Settings,
) -> list[CheckFinding]:
    if not settings.enable_external_lookups:
        return []

    findings: list[CheckFinding] = []
    urls = parsed.urls[:_MAX_URLS_PER_LOOKUP]

    for client in clients:
        if not client.is_configured():
            logger.debug("Skipping unconfigured threat-intel client: %s", client.name)
            continue
        for url in urls:
            result = client.check_url(url)
            if result is None:
                continue
            if result.malicious:
                findings.append(
                    CheckFinding(
                        category="external_intel",
                        name=f"{result.source}_flagged_url",
                        description=(
                            f"{result.source} flagged '{result.url}' as "
                            f"malicious ({result.detail})."
                        ),
                        severity=50,
                    )
                )
    return findings


class Scanner:
    """High-level entry point: parse an email, score it, and persist the result."""

    def __init__(
        self,
        settings: Settings | None = None,
        database: Database | None = None,
        clients: list[ThreatIntelClient] | None = None,
    ):
        self.settings = settings or get_settings()
        self.database = database or Database(self.settings)
        self.clients = clients if clients is not None else _build_default_clients(self.settings)

    def scan(self, raw_email: str | bytes, source_filename: str | None = None) -> ScanResult:
        parsed = parse_email(raw_email)
        logger.info(
            "Scanning email from=%r subject=%r", parsed.from_address, parsed.subject
        )

        local_findings = run_local_checks(parsed)
        intel_findings = run_external_lookups(parsed, self.clients, self.settings)
        all_findings = local_findings + intel_findings

        score = score_findings(all_findings, self.settings)
        logger.info("Scan result: score=%s verdict=%s", score.score, score.verdict)

        record_id = self._persist(parsed, score, source_filename)
        return ScanResult(
            parsed=parsed, score=score, record_id=record_id, intel_findings=intel_findings
        )

    def _persist(
        self, parsed: ParsedEmail, score: ScoreResult, source_filename: str | None
    ) -> int:
        with self.database.session() as session:
            record = ScanRecord(
                message_id=parsed.message_id,
                sender=parsed.from_address,
                subject=parsed.subject,
                source_filename=source_filename,
                risk_score=score.score,
                verdict=score.verdict,
            )
            record.findings = [
                Finding(
                    category=f.category,
                    name=f.name,
                    description=f.description,
                    severity=f.severity,
                )
                for f in score.findings
            ]
            session.add(record)
            session.flush()
            record_id = record.id
        return record_id
