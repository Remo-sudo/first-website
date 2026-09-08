from __future__ import annotations

import responses
from requests.exceptions import ConnectionError as RequestsConnectionError

from phishing_detector.integrations.google_safe_browsing import GoogleSafeBrowsingClient
from phishing_detector.integrations.virustotal import VirusTotalClient


def test_virustotal_not_configured_returns_none_without_request():
    client = VirusTotalClient(api_key=None)
    assert client.is_configured() is False
    assert client.check_url("http://example.com") is None


@responses.activate
def test_virustotal_flags_malicious_url():
    client = VirusTotalClient(api_key="fake-key")
    url = "http://evil.example.test/login"
    url_id = client._url_id(url)
    responses.add(
        responses.GET,
        f"https://www.virustotal.com/api/v3/urls/{url_id}",
        json={
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 5, "suspicious": 2, "harmless": 60}
                }
            }
        },
        status=200,
    )
    result = client.check_url(url)
    assert result is not None
    assert result.malicious is True
    assert "5 malicious" in result.detail


@responses.activate
def test_virustotal_clean_url_not_flagged():
    client = VirusTotalClient(api_key="fake-key")
    url = "http://example.com"
    url_id = client._url_id(url)
    responses.add(
        responses.GET,
        f"https://www.virustotal.com/api/v3/urls/{url_id}",
        json={
            "data": {
                "attributes": {
                    "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 60}
                }
            }
        },
        status=200,
    )
    result = client.check_url(url)
    assert result.malicious is False


@responses.activate
def test_virustotal_handles_network_error_gracefully():
    client = VirusTotalClient(api_key="fake-key")
    url = "http://example.com"
    url_id = client._url_id(url)
    responses.add(
        responses.GET,
        f"https://www.virustotal.com/api/v3/urls/{url_id}",
        body=RequestsConnectionError("boom"),
    )
    assert client.check_url(url) is None


def test_safe_browsing_not_configured_returns_none():
    client = GoogleSafeBrowsingClient(api_key=None)
    assert client.check_url("http://example.com") is None


@responses.activate
def test_safe_browsing_flags_match():
    client = GoogleSafeBrowsingClient(api_key="fake-key")
    responses.add(
        responses.POST,
        "https://safebrowsing.googleapis.com/v4/threatMatches:find",
        json={"matches": [{"threatType": "SOCIAL_ENGINEERING"}]},
        status=200,
    )
    result = client.check_url("http://evil.example.test")
    assert result.malicious is True
    assert "SOCIAL_ENGINEERING" in result.detail


@responses.activate
def test_safe_browsing_no_match_not_flagged():
    client = GoogleSafeBrowsingClient(api_key="fake-key")
    responses.add(
        responses.POST,
        "https://safebrowsing.googleapis.com/v4/threatMatches:find",
        json={},
        status=200,
    )
    result = client.check_url("http://example.com")
    assert result.malicious is False
