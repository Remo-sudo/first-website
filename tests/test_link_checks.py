from __future__ import annotations

from phishing_detector.checks import link_checks


def test_benign_email_has_no_link_findings(benign_email):
    findings = link_checks.run(benign_email)
    assert findings == []


def test_phishing_email_flags_ip_literal_url(phishing_email):
    findings = link_checks.run(phishing_email)
    names = {f.name for f in findings}
    assert "ip_literal_url" in names


def test_phishing_email_flags_url_shortener(phishing_email):
    findings = link_checks.run(phishing_email)
    names = {f.name for f in findings}
    assert "url_shortener" in names


def test_phishing_email_flags_anchor_text_mismatch(phishing_email):
    findings = link_checks.run(phishing_email)
    names = {f.name for f in findings}
    assert "anchor_text_mismatch" in names


def test_extract_urls_populates_parsed_urls(phishing_email):
    link_checks.run(phishing_email)
    assert "http://192.168.1.50/verify" in phishing_email.urls
    assert "http://bit.ly/2xJk9Q" in phishing_email.urls
