"""Attachment-based phishing indicators: dangerous types, double extensions."""

from __future__ import annotations

import re

from phishing_detector.checks import CheckFinding
from phishing_detector.email_parser import ParsedEmail

CATEGORY = "attachments"

_DANGEROUS_EXTENSIONS = {
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".com",
    ".pif",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".ps1",
    ".jar",
    ".msi",
    ".hta",
}

_MACRO_ENABLED_EXTENSIONS = {".docm", ".xlsm", ".pptm"}

_ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".iso", ".img"}

_DOUBLE_EXTENSION_RE = re.compile(
    r"\.(pdf|doc|docx|xls|xlsx|txt|jpg|png)\.(exe|scr|bat|cmd|js|vbs|com|pif)$",
    re.IGNORECASE,
)


def _extension_of(filename: str) -> str:
    if "." not in filename:
        return ""
    return "." + filename.rsplit(".", 1)[-1].lower()


def run(parsed: ParsedEmail) -> list[CheckFinding]:
    findings: list[CheckFinding] = []

    for attachment in parsed.attachments:
        filename = attachment.filename
        ext = _extension_of(filename)

        if _DOUBLE_EXTENSION_RE.search(filename):
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="double_extension_attachment",
                    description=(
                        f"Attachment '{filename}' uses a double extension to "
                        "disguise an executable as a document/image."
                    ),
                    severity=35,
                )
            )
            continue

        if ext in _DANGEROUS_EXTENSIONS:
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="dangerous_attachment_type",
                    description=(
                        f"Attachment '{filename}' has an executable/script "
                        f"extension ('{ext}') rarely sent legitimately over email."
                    ),
                    severity=30,
                )
            )
        elif ext in _MACRO_ENABLED_EXTENSIONS:
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="macro_enabled_attachment",
                    description=(
                        f"Attachment '{filename}' is a macro-enabled Office "
                        "document, commonly used to deliver malware payloads."
                    ),
                    severity=20,
                )
            )
        elif ext in _ARCHIVE_EXTENSIONS:
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="archive_attachment",
                    description=(
                        f"Attachment '{filename}' is an archive; contents "
                        "cannot be inspected by static header/body checks."
                    ),
                    severity=8,
                )
            )

        if attachment.size == 0:
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="empty_attachment",
                    description=(
                        f"Attachment '{filename}' has zero bytes of content, "
                        "which is unusual for a legitimate file."
                    ),
                    severity=5,
                )
            )

    return findings
