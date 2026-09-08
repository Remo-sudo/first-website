"""Header-based phishing indicators: spoofing, mismatched reply-to, etc."""

from __future__ import annotations

from phishing_detector.checks import CheckFinding
from phishing_detector.email_parser import ParsedEmail

CATEGORY = "headers"

# Common free-mail domains that are unusual for automated/corporate senders
# but are not inherently malicious on their own; used only as a weak signal
# in combination with an authoritative-sounding display name.
_FREEMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com",
    "aol.com",
    "icloud.com",
    "mail.com",
    "protonmail.com",
}

_AUTHORITATIVE_KEYWORDS = (
    "support",
    "security",
    "billing",
    "helpdesk",
    "admin",
    "accounts",
    "bank",
    "verification",
    "it department",
)


def _domain_of(address: str | None) -> str | None:
    if not address or "@" not in address:
        return None
    return address.rsplit("@", 1)[-1].lower()


def run(parsed: ParsedEmail) -> list[CheckFinding]:
    findings: list[CheckFinding] = []

    from_domain = _domain_of(parsed.from_address)
    reply_to_domain = _domain_of(parsed.reply_to_address)
    return_path_domain = _domain_of(parsed.return_path_address)

    if parsed.reply_to_address and reply_to_domain and from_domain:
        if reply_to_domain != from_domain:
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="reply_to_mismatch",
                    description=(
                        f"Reply-To domain '{reply_to_domain}' differs from "
                        f"From domain '{from_domain}'; replies are silently "
                        "redirected elsewhere."
                    ),
                    severity=15,
                )
            )

    if parsed.return_path_address and return_path_domain and from_domain:
        if return_path_domain != from_domain:
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="return_path_mismatch",
                    description=(
                        f"Return-Path domain '{return_path_domain}' differs "
                        f"from From domain '{from_domain}', a common sign of "
                        "envelope-sender spoofing."
                    ),
                    severity=10,
                )
            )

    if parsed.from_display_name and from_domain:
        display_lower = parsed.from_display_name.lower()
        if any(keyword in display_lower for keyword in _AUTHORITATIVE_KEYWORDS):
            if from_domain in _FREEMAIL_DOMAINS:
                findings.append(
                    CheckFinding(
                        category=CATEGORY,
                        name="authoritative_display_name_freemail",
                        description=(
                            f"Display name '{parsed.from_display_name}' implies "
                            f"an official sender, but the address uses the "
                            f"free consumer email domain '{from_domain}'."
                        ),
                        severity=20,
                    )
                )

    if parsed.from_display_name and parsed.from_address:
        if (
            "@" in parsed.from_display_name
            and parsed.from_display_name.lower() != parsed.from_address.lower()
        ):
            display_domain = _domain_of(
                parsed.from_display_name.rsplit("@", 1)[-1]
                if "@" in parsed.from_display_name
                else None
            )
            if display_domain and from_domain and display_domain != from_domain:
                findings.append(
                    CheckFinding(
                        category=CATEGORY,
                        name="display_name_address_mismatch",
                        description=(
                            f"Display name contains an email address "
                            f"('{parsed.from_display_name}') that does not "
                            f"match the actual From address domain "
                            f"'{from_domain}'."
                        ),
                        severity=25,
                    )
                )

    if not parsed.received_headers:
        findings.append(
            CheckFinding(
                category=CATEGORY,
                name="missing_received_headers",
                description=(
                    "Message has no Received headers, which is unusual for "
                    "mail that has actually transited the internet."
                ),
                severity=8,
            )
        )

    auth_results = parsed.headers.get("Authentication-Results", "")
    auth_lower = auth_results.lower()
    if auth_results:
        if "spf=fail" in auth_lower or "spf=softfail" in auth_lower:
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="spf_fail",
                    description="SPF authentication failed or soft-failed for this message.",
                    severity=20,
                )
            )
        if "dkim=fail" in auth_lower:
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="dkim_fail",
                    description="DKIM signature verification failed for this message.",
                    severity=20,
                )
            )
        if "dmarc=fail" in auth_lower:
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="dmarc_fail",
                    description="DMARC policy check failed for this message.",
                    severity=25,
                )
            )

    return findings
