"""Link-based phishing indicators: shorteners, IP-literal URLs, anchor spoofing."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from phishing_detector.checks import CheckFinding
from phishing_detector.email_parser import ParsedEmail

CATEGORY = "links"

_URL_RE = re.compile(r"https?://[^\s\"'<>\)\]]+", re.IGNORECASE)
_ANCHOR_RE = re.compile(
    r"<a\b[^>]*\bhref\s*=\s*[\"']([^\"']+)[\"'][^>]*>(.*?)</a>",
    re.IGNORECASE | re.DOTALL,
)
_TAG_RE = re.compile(r"<[^>]+>")
_IPV4_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")

_SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorte.st",
}


def extract_urls(parsed: ParsedEmail) -> list[str]:
    urls: set[str] = set(_URL_RE.findall(parsed.text_body))
    urls |= set(_URL_RE.findall(parsed.html_body))
    for href, _text in _ANCHOR_RE.findall(parsed.html_body):
        if href.lower().startswith(("http://", "https://")):
            urls.add(href)
    return sorted(urls)


def _is_ip_literal_host(host: str) -> bool:
    host = host.strip("[]")
    return bool(_IPV4_RE.match(host)) or ":" in host


def run(parsed: ParsedEmail) -> list[CheckFinding]:
    findings: list[CheckFinding] = []
    urls = extract_urls(parsed)
    parsed.urls = urls

    seen_categories: set[str] = set()

    for url in urls:
        try:
            host = urlparse(url).hostname or ""
        except ValueError:
            continue
        if not host:
            continue

        if _is_ip_literal_host(host) and "ip_literal_url" not in seen_categories:
            seen_categories.add("ip_literal_url")
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="ip_literal_url",
                    description=(
                        f"Link points directly at a raw IP address ('{url}') "
                        "instead of a domain name, a common evasion tactic."
                    ),
                    severity=25,
                )
            )

        if host.lower() in _SHORTENER_DOMAINS and "url_shortener" not in seen_categories:
            seen_categories.add("url_shortener")
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="url_shortener",
                    description=(
                        f"Link uses a URL-shortening service ('{host}') that "
                        "hides the true destination."
                    ),
                    severity=12,
                )
            )

        if "xn--" in host.lower() and "punycode_domain" not in seen_categories:
            seen_categories.add("punycode_domain")
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="punycode_domain",
                    description=(
                        f"Link domain '{host}' uses punycode encoding, often "
                        "used to spoof lookalike internationalized domains."
                    ),
                    severity=20,
                )
            )

        if host.count("-") >= 3 and "suspicious_hyphenated_domain" not in seen_categories:
            seen_categories.add("suspicious_hyphenated_domain")
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="suspicious_hyphenated_domain",
                    description=(
                        f"Link domain '{host}' contains an unusually high "
                        "number of hyphens, a pattern common in disposable "
                        "phishing domains."
                    ),
                    severity=10,
                )
            )

    if parsed.html_body:
        for href, anchor_html in _ANCHOR_RE.findall(parsed.html_body):
            if not href.lower().startswith(("http://", "https://")):
                continue
            anchor_text = _TAG_RE.sub("", anchor_html).strip()
            anchor_url_match = _URL_RE.search(anchor_text)
            if not anchor_url_match:
                continue
            anchor_url = anchor_url_match.group(0)
            try:
                anchor_host = urlparse(anchor_url).hostname or ""
                href_host = urlparse(href).hostname or ""
            except ValueError:
                continue
            if anchor_host and href_host and anchor_host.lower() != href_host.lower():
                findings.append(
                    CheckFinding(
                        category=CATEGORY,
                        name="anchor_text_mismatch",
                        description=(
                            f"Displayed link text points to '{anchor_host}' but "
                            f"the actual href goes to '{href_host}', a classic "
                            "link-spoofing technique."
                        ),
                        severity=30,
                    )
                )
                break

    from_domain = None
    if parsed.from_address and "@" in parsed.from_address:
        from_domain = parsed.from_address.rsplit("@", 1)[-1].lower()

    if from_domain and urls:
        external_link_count = 0
        for url in urls:
            try:
                host = urlparse(url).hostname or ""
            except ValueError:
                continue
            if host and not host.lower().endswith(from_domain):
                external_link_count += 1
        if external_link_count and external_link_count == len(urls):
            findings.append(
                CheckFinding(
                    category=CATEGORY,
                    name="all_links_external_to_sender_domain",
                    description=(
                        "All links in the message point to domains unrelated "
                        f"to the sender's domain '{from_domain}'."
                    ),
                    severity=8,
                )
            )

    return findings
