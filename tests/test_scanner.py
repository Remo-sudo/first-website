from __future__ import annotations

from phishing_detector.integrations.base import IntelResult, ThreatIntelClient
from phishing_detector.models import ScanRecord
from phishing_detector.scanner import Scanner


class FakeIntelClient(ThreatIntelClient):
    name = "fake_intel"

    def __init__(self, malicious_urls: set[str]):
        self.malicious_urls = malicious_urls

    def is_configured(self) -> bool:
        return True

    def check_url(self, url: str) -> IntelResult | None:
        return IntelResult(
            source=self.name,
            url=url,
            malicious=url in self.malicious_urls,
            detail="fake lookup",
        )


def test_scan_benign_email_persists_low_verdict(test_settings, test_database, benign_email_raw):
    scanner = Scanner(settings=test_settings, database=test_database, clients=[])
    result = scanner.scan(benign_email_raw, source_filename="benign.eml")

    assert result.score.verdict == "LOW"
    assert result.record_id is not None

    with test_database.session() as session:
        record = session.get(ScanRecord, result.record_id)
        assert record is not None
        assert record.sender == "alice@example.com"
        assert record.verdict == "LOW"


def test_scan_phishing_email_yields_high_or_critical_verdict(
    test_settings, test_database, phishing_email_raw
):
    scanner = Scanner(settings=test_settings, database=test_database, clients=[])
    result = scanner.scan(phishing_email_raw, source_filename="phishing.eml")

    assert result.score.verdict in {"HIGH", "CRITICAL"}
    assert len(result.score.findings) >= 5

    with test_database.session() as session:
        record = session.get(ScanRecord, result.record_id)
        assert record is not None
        assert len(record.findings) == len(result.score.findings)


def test_external_intel_hit_adds_finding_and_raises_score(test_settings, test_database):
    from dataclasses import replace

    settings = replace(test_settings, enable_external_lookups=True)
    fake_client = FakeIntelClient(malicious_urls=set())

    scanner = Scanner(settings=settings, database=test_database, clients=[fake_client])

    # Craft an email whose body contains a URL the fake client will flag.
    raw = (
        b"From: a@example.com\r\nSubject: hi\r\nContent-Type: text/plain\r\n\r\n"
        b"visit http://evil.example.test/login now\r\n"
    )
    fake_client.malicious_urls = {"http://evil.example.test/login"}
    result = scanner.scan(raw)

    names = {f.name for f in result.score.findings}
    assert "fake_intel_flagged_url" in names
    assert result.score.score >= 50
