"""Explainable warning signs shown next to the URL model's estimate.

The Gradient Boosting model is limited to the UCI dataset's features. These checks cover strong,
well-known phishing patterns that the dataset does not encode (or encodes unreliably), such as a
brand name inside an unrelated domain or a password form that sends data to another site.
They never change the model's probability; they are listed separately so the reason is visible.
"""

from __future__ import annotations

import re
from typing import Dict, List
from urllib.parse import urlsplit

# Brand token -> first label of the brand's own registrable domains (e.g. "hdfcbank" in hdfcbank.com).
_BRANDS: Dict[str, frozenset] = {
    brand: frozenset(owners.split())
    for brand, owners in {
        "paypal": "paypal", "apple": "apple icloud", "icloud": "apple icloud", "itunes": "apple",
        "microsoft": "microsoft live office outlook", "outlook": "microsoft live office outlook",
        "office365": "microsoft office office365", "onedrive": "microsoft live onedrive",
        "google": "google youtube gmail", "gmail": "google gmail", "amazon": "amazon",
        "netflix": "netflix", "facebook": "facebook fb", "instagram": "instagram",
        "whatsapp": "whatsapp", "linkedin": "linkedin", "dropbox": "dropbox", "docusign": "docusign",
        "adobe": "adobe", "yahoo": "yahoo", "ebay": "ebay", "steam": "steampowered steamcommunity",
        "coinbase": "coinbase", "binance": "binance", "metamask": "metamask", "chase": "chase",
        "wellsfargo": "wellsfargo", "hsbc": "hsbc", "citibank": "citi citibank", "dhl": "dhl",
        "fedex": "fedex", "usps": "usps", "sbi": "sbi onlinesbi sbicard", "onlinesbi": "onlinesbi sbi",
        "hdfc": "hdfc hdfcbank", "hdfcbank": "hdfcbank hdfc", "icici": "icici icicibank",
        "icicibank": "icicibank icici", "axisbank": "axisbank", "kotak": "kotak", "paytm": "paytm",
        "phonepe": "phonepe", "irctc": "irctc", "flipkart": "flipkart", "airtel": "airtel",
        "jio": "jio", "uidai": "uidai", "incometax": "incometax", "epfo": "epfindia epfo",
    }.items()
}


def _tokens(label: str) -> List[str]:
    return [token for token in re.split(r"[^a-z]+", label.lower()) if token]


def find_warning_signs(extraction) -> List[Dict[str, str]]:
    """Return [{'text', 'severity'}] where severity is 'strong' or 'caution'."""
    from feature import _REPORTED_DOMAINS, _SHORTENERS, _host_is_ip

    signs: List[Dict[str, str]] = []

    def add(text: str, severity: str) -> None:
        signs.append({"text": text, "severity": severity})

    host = extraction.host
    owner_label = extraction.domain.split(".", 1)[0]

    if not _host_is_ip(host):
        host_tokens = set()
        for label in host.split("."):
            host_tokens.update(_tokens(label))
        for brand in sorted(host_tokens & set(_BRANDS)):
            if owner_label not in _BRANDS[brand]:
                add(
                    "The address uses the name '{}' but the site is registered as '{}', not as that "
                    "brand's own domain.".format(brand, extraction.domain),
                    "strong",
                )
                break

    if "@" in extraction.url.split("://", 1)[-1].split("/", 1)[0]:
        add("The address contains '@', which can hide the real destination.", "strong")
    if extraction.domain in _REPORTED_DOMAINS or extraction.values.get("StatsReport") == -1:
        add("The host or its IP address is on the dataset's list of reported phishing hosts.", "strong")
    if extraction.tls_error:
        add("The site's HTTPS certificate is not trusted.", "strong")

    if extraction.soup is not None:
        page_is_https = urlsplit(extraction.page_url).scheme == "https"
        for form in extraction.soup.find_all("form"):
            if form.find("input", attrs={"type": re.compile("^password$", re.I)}) is None:
                continue
            action = (form.get("action") or "").strip()
            if action and extraction._is_external(action):
                add("A password form sends what you type to a different website.", "strong")
                break
            if not page_is_https:
                add("The page asks for a password without HTTPS.", "strong")
                break

    if any(label.startswith("xn--") for label in host.split(".")):
        add("The domain uses punycode, which can imitate another site's name with look-alike letters.", "caution")
    if _host_is_ip(host):
        add("The link uses a raw IP address instead of a domain name.", "caution")
    if extraction.domain in _SHORTENERS or host in _SHORTENERS:
        add("The link uses a URL shortener, so its final destination is hidden.", "caution")
    if extraction.values.get("NonStdPort") == -1:
        add("The link uses an unusual network port.", "caution")
    return signs


def combined_verdict(phishing_probability: float, signs: List[Dict[str, str]]) -> Dict[str, str]:
    strong = sum(1 for sign in signs if sign["severity"] == "strong")
    if phishing_probability >= 0.5:
        return {"level": "high", "label": "Potential phishing"}
    if strong:
        return {"level": "high", "label": "Suspicious: strong warning signs found"}
    if signs:
        return {"level": "elevated", "label": "Lower model signal, but review the warnings"}
    return {"level": "low", "label": "No strong warning signs found"}
