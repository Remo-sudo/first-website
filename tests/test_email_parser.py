from __future__ import annotations

from phishing_detector.email_parser import parse_email


def test_parses_basic_headers(benign_email):
    assert benign_email.from_address == "alice@example.com"
    assert benign_email.from_display_name == "Alice Smith"
    assert benign_email.subject == "Lunch tomorrow?"
    assert benign_email.message_id == "<benign-001@example.com>"


def test_parses_plain_text_body(benign_email):
    assert "free for lunch" in benign_email.text_body


def test_parses_multipart_bodies_and_reply_to(phishing_email):
    assert "Dear Customer" in phishing_email.text_body
    assert "<html>" in phishing_email.html_body
    assert phishing_email.reply_to_address == "reply-collector@totally-different-domain.ru"
    assert phishing_email.return_path_address == "bounce@another-domain.top"


def test_parses_attachments(phishing_email):
    assert len(phishing_email.attachments) == 1
    attachment = phishing_email.attachments[0]
    assert attachment.filename == "invoice.pdf.exe"
    assert attachment.size > 0


def test_handles_string_input():
    raw = (
        "From: a@example.com\r\n"
        "Subject: hi\r\n"
        "Content-Type: text/plain\r\n"
        "\r\n"
        "body text\r\n"
    )
    parsed = parse_email(raw)
    assert parsed.from_address == "a@example.com"
    assert "body text" in parsed.text_body
