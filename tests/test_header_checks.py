from __future__ import annotations

from phishing_detector.checks import header_checks


def test_benign_email_has_no_header_findings(benign_email):
    findings = header_checks.run(benign_email)
    assert findings == []


def test_phishing_email_flags_reply_to_and_return_path_mismatch(phishing_email):
    findings = header_checks.run(phishing_email)
    names = {f.name for f in findings}
    assert "reply_to_mismatch" in names
    assert "return_path_mismatch" in names


def test_phishing_email_flags_auth_failures(phishing_email):
    findings = header_checks.run(phishing_email)
    names = {f.name for f in findings}
    assert "spf_fail" in names
    assert "dkim_fail" in names
    assert "dmarc_fail" in names


def test_authoritative_display_name_on_freemail_domain():
    from phishing_detector.email_parser import parse_email

    raw = (
        "From: \"IT Support\" <support-team@gmail.com>\r\n"
        "Subject: hi\r\n"
        "Content-Type: text/plain\r\n"
        "\r\n"
        "body\r\n"
    )
    parsed = parse_email(raw)
    findings = header_checks.run(parsed)
    names = {f.name for f in findings}
    assert "authoritative_display_name_freemail" in names
