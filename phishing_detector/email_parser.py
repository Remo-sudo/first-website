"""Parsing of raw RFC 5322 email messages into a structured representation."""

from __future__ import annotations

import email
import email.policy
import email.utils
from dataclasses import dataclass, field
from email.message import EmailMessage


@dataclass
class ParsedEmail:
    """A normalized view over a raw email message used by the checks."""

    raw: str
    message: EmailMessage
    headers: dict[str, str]
    subject: str
    from_address: str | None
    from_display_name: str | None
    reply_to_address: str | None
    return_path_address: str | None
    message_id: str | None
    received_headers: list[str]
    text_body: str
    html_body: str
    urls: list[str] = field(default_factory=list)
    attachments: list["Attachment"] = field(default_factory=list)


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int


def _get_header(msg: EmailMessage, name: str) -> str | None:
    value = msg.get(name)
    return str(value) if value is not None else None


def _extract_bodies(msg: EmailMessage) -> tuple[str, str]:
    text_parts: list[str] = []
    html_parts: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            content_type = part.get_content_type()
            if part.get_content_disposition() == "attachment":
                continue
            try:
                content = part.get_content()
            except Exception:
                continue
            if content_type == "text/plain" and isinstance(content, str):
                text_parts.append(content)
            elif content_type == "text/html" and isinstance(content, str):
                html_parts.append(content)
    else:
        content_type = msg.get_content_type()
        try:
            content = msg.get_content()
        except Exception:
            content = ""
        if content_type == "text/html" and isinstance(content, str):
            html_parts.append(content)
        elif isinstance(content, str):
            text_parts.append(content)

    return "\n".join(text_parts), "\n".join(html_parts)


def _extract_attachments(msg: EmailMessage) -> list[Attachment]:
    attachments: list[Attachment] = []
    if not msg.is_multipart():
        return attachments
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        if disposition == "attachment" or filename:
            try:
                payload = part.get_payload(decode=True) or b""
            except Exception:
                payload = b""
            attachments.append(
                Attachment(
                    filename=filename or "(unnamed)",
                    content_type=part.get_content_type(),
                    size=len(payload),
                )
            )
    return attachments


def parse_email(raw: str | bytes) -> ParsedEmail:
    """Parse a raw email (as returned by `.eml` files) into a ParsedEmail."""
    if isinstance(raw, bytes):
        raw_bytes = raw
        raw_text = raw.decode("utf-8", errors="replace")
    else:
        raw_text = raw
        raw_bytes = raw.encode("utf-8", errors="replace")

    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    assert isinstance(msg, EmailMessage)

    headers = {k: str(v) for k, v in msg.items()}

    from_header = _get_header(msg, "From")
    display_name, from_address = email.utils.parseaddr(from_header or "")
    from_address = from_address or None
    display_name = display_name or None

    reply_to_header = _get_header(msg, "Reply-To")
    _, reply_to_address = email.utils.parseaddr(reply_to_header or "")
    reply_to_address = reply_to_address or None

    return_path_header = _get_header(msg, "Return-Path")
    _, return_path_address = email.utils.parseaddr(return_path_header or "")
    return_path_address = return_path_address or None

    received = [str(v) for v in msg.get_all("Received", [])]

    text_body, html_body = _extract_bodies(msg)
    attachments = _extract_attachments(msg)

    return ParsedEmail(
        raw=raw_text,
        message=msg,
        headers=headers,
        subject=_get_header(msg, "Subject") or "",
        from_address=from_address,
        from_display_name=display_name,
        reply_to_address=reply_to_address,
        return_path_address=return_path_address,
        message_id=_get_header(msg, "Message-ID"),
        received_headers=received,
        text_body=text_body,
        html_body=html_body,
        attachments=attachments,
    )
