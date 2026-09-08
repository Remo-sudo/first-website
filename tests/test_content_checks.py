from __future__ import annotations

from phishing_detector.checks import content_checks


def test_benign_email_has_no_content_findings(benign_email):
    findings = content_checks.run(benign_email)
    assert findings == []


def test_phishing_email_flags_urgency_and_credential_language(phishing_email):
    findings = content_checks.run(phishing_email)
    names = {f.name for f in findings}
    assert "urgency_language" in names
    assert "credential_harvesting_language" in names
    assert "generic_greeting" in names


def test_alarming_subject_formatting_detected(phishing_email):
    findings = content_checks.run(phishing_email)
    names = {f.name for f in findings}
    assert "alarming_subject_formatting" in names
