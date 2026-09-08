"""Content-based phishing indicators: urgency language, credential harvesting cues."""

from __future__ import annotations

import re

from phishing_detector.checks import CheckFinding
from phishing_detector.email_parser import ParsedEmail

CATEGORY = "content"

_URGENCY_PHRASES = (
    "act now",
    "act immediately",
    "urgent action required",
    "immediate action",
    "verify your account",
    "your account will be suspended",
    "your account has been limited",
    "confirm your identity",
    "unusual activity",
    "unauthorized login",
    "click here immediately",
    "within 24 hours",
    "avoid suspension",
    "failure to comply",
    "final notice",
)

_CREDENTIAL_PHRASES = (
    "enter your password",
    "confirm your password",
    "verify your password",
    "update your billing information",
    "provide your social security number",
    "enter your credit card",
    "confirm your bank details",
    "login to verify",
)

_GENERIC_GREETINGS = (
    "dear customer",
    "dear user",
    "dear valued customer",
    "dear account holder",
    "dear sir/madam",
)


def _count_hits(body_lower: str, phrases: tuple[str, ...]) -> list[str]:
    return [phrase for phrase in phrases if phrase in body_lower]


def run(parsed: ParsedEmail) -> list[CheckFinding]:
    findings: list[CheckFinding] = []
    combined = f"{parsed.subject}\n{parsed.text_body}\n{parsed.html_body}".lower()

    urgency_hits = _count_hits(combined, _URGENCY_PHRASES)
    if urgency_hits:
        findings.append(
            CheckFinding(
                category=CATEGORY,
                name="urgency_language",
                description=(
                    "Message uses urgency/pressure language commonly seen in "
                    f"phishing lures: {', '.join(sorted(set(urgency_hits))[:5])}."
                ),
                severity=min(8 * len(set(urgency_hits)), 30),
            )
        )

    credential_hits = _count_hits(combined, _CREDENTIAL_PHRASES)
    if credential_hits:
        findings.append(
            CheckFinding(
                category=CATEGORY,
                name="credential_harvesting_language",
                description=(
                    "Message asks the recipient to submit credentials or "
                    f"sensitive data: {', '.join(sorted(set(credential_hits))[:5])}."
                ),
                severity=min(12 * len(set(credential_hits)), 35),
            )
        )

    greeting_hits = _count_hits(combined, _GENERIC_GREETINGS)
    if greeting_hits:
        findings.append(
            CheckFinding(
                category=CATEGORY,
                name="generic_greeting",
                description=(
                    "Message uses a generic, non-personalized greeting "
                    f"('{greeting_hits[0]}'), typical of mass phishing campaigns."
                ),
                severity=8,
            )
        )

    if re.search(r"\$[\d,]+(\.\d{2})?|\b\d+\s*(usd|btc|bitcoin)\b", combined):
        if urgency_hits or credential_hits:
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="financial_urgency_combo",
                    description=(
                        "Message references money or payment alongside urgency "
                        "or credential-harvesting language, a strong scam signal."
                    ),
                    severity=15,
                )
            )

    if re.search(r"[A-Z]{4,}.*!{2,}", parsed.subject) or parsed.subject.count("!") >= 3:
        findings.append(
            CheckFinding(
                category=CATEGORY,
                name="alarming_subject_formatting",
                description=(
                    "Subject line uses excessive capitalization and/or "
                    "exclamation marks to create alarm."
                ),
                severity=6,
            )
        )

    return findings
