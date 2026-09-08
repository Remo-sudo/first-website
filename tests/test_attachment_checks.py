from __future__ import annotations

from phishing_detector.checks import attachment_checks


def test_benign_email_has_no_attachment_findings(benign_email):
    findings = attachment_checks.run(benign_email)
    assert findings == []


def test_phishing_email_flags_double_extension(phishing_email):
    findings = attachment_checks.run(phishing_email)
    names = {f.name for f in findings}
    assert "double_extension_attachment" in names


def test_dangerous_extension_detected():
    from phishing_detector.email_parser import Attachment, parse_email

    parsed = parse_email(
        "From: a@example.com\r\nSubject: hi\r\nContent-Type: text/plain\r\n\r\nbody\r\n"
    )
    parsed.attachments = [Attachment(filename="update.exe", content_type="application/x-msdownload", size=1024)]
    findings = attachment_checks.run(parsed)
    names = {f.name for f in findings}
    assert "dangerous_attachment_type" in names
