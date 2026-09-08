"""Aggregation of individual check findings into an overall risk verdict."""

from __future__ import annotations

from dataclasses import dataclass

from phishing_detector.checks import CheckFinding
from phishing_detector.config import Settings, get_settings

VERDICT_LOW = "LOW"
VERDICT_MEDIUM = "MEDIUM"
VERDICT_HIGH = "HIGH"
VERDICT_CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class ScoreResult:
    score: float
    verdict: str
    findings: list[CheckFinding]


def score_findings(
    findings: list[CheckFinding], settings: Settings | None = None
) -> ScoreResult:
    """Combine finding severities into a single 0-100 risk score and verdict.

    Severities are combined with diminishing returns (rather than a plain
    sum) so that a handful of weak signals don't automatically outweigh a
    single strong one, while many corroborating signals still push the
    score up towards the ceiling.
    """
    settings = settings or get_settings()

    residual = 100.0
    for finding in findings:
        residual *= 1 - (finding.severity / 100.0)
    score = round(100.0 - residual, 2)

    if score >= settings.threshold_critical:
        verdict = VERDICT_CRITICAL
    elif score >= settings.threshold_high:
        verdict = VERDICT_HIGH
    elif score >= settings.threshold_medium:
        verdict = VERDICT_MEDIUM
    else:
        verdict = VERDICT_LOW

    return ScoreResult(score=score, verdict=verdict, findings=list(findings))
