from __future__ import annotations

from phishing_detector.checks import CheckFinding
from phishing_detector.config import Settings
from phishing_detector.scoring import score_findings


def test_no_findings_yields_zero_score_and_low_verdict():
    result = score_findings([], Settings())
    assert result.score == 0
    assert result.verdict == "LOW"


def test_single_strong_finding_pushes_score_up():
    findings = [
        CheckFinding(category="c", name="n", description="d", severity=90),
    ]
    result = score_findings(findings, Settings())
    assert result.score == 90
    assert result.verdict == "CRITICAL"


def test_many_weak_findings_combine_with_diminishing_returns():
    findings = [
        CheckFinding(category="c", name=f"n{i}", description="d", severity=10)
        for i in range(3)
    ]
    result = score_findings(findings, Settings())
    # 1 - 0.9^3 = 0.271 -> 27.1, strictly less than a naive sum of 30
    assert 0 < result.score < 30
    assert result.verdict == "LOW"


def test_severity_out_of_range_rejected():
    import pytest

    with pytest.raises(ValueError):
        CheckFinding(category="c", name="n", description="d", severity=150)
