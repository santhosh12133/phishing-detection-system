"""Explainable baseline scoring for phishing-like email and message text."""

from __future__ import annotations

import re
from typing import Dict, List
from urllib.parse import urlparse


_INDICATORS = (
    (
        'credential_request',
        30,
        'Asks you to verify your account or share passwords, PINs or codes.',
        # A bare "sign in" or "confirm" is normal website/email vocabulary; require a request
        # aimed at the reader's account, identity, password or payment details.
        re.compile(
            r'\b(?:verify|confirm|validate|update|renew|re-?enter|reactivate|unlock|restore|secure|authenticate)\s+'
            r'(?:your|the|this)\s+(?:\w+\s+){0,2}?'
            r'(?:account|identity|password|passcode|credentials?|log ?in|sign[ -]?in|details|information|'
            r'billing|payment|card|bank|mailbox|email|access)\b'
            r'|\b(?:provide|send|submit|share|reply with|confirm)\s+(?:us\s+)?(?:your|the)\s+(?:\w+\s+)?'
            r'(?:password|passcode|pin|one[- ]time (?:code|password)|otp|security code|verification code|'
            r'credentials?|card number|cvv|bank details)\b'
            # "Enter your password" is ordinary login-page wording; only card/one-time codes count here.
            r'|\benter\s+(?:your|the)\s+(?:card number|cvv|pin|one[- ]time (?:code|password)|otp|'
            r'security code|verification code|bank details)\b'
            r'|\b(?:sign|log)[ -]?in\s+(?:now\s+)?(?:to|and)\s+(?:verify|confirm|restore|unlock|reactivate|avoid|keep|prevent)\b'
            r'|\b(?:open|use|visit|click|follow)\s+the\s+(?:secure\s+)?(?:verification|validation|account[- ]review)\s+(?:page|link|portal|form)\b',
            re.I,
        ),
    ),
    (
        'urgency',
        20,
        'Rushes you with urgency or a short deadline.',
        re.compile(
            r'\b(urgent(?:ly)?|immediately|act now|action required|final warning|'
            r'within\s+\d+\s+(?:minutes?|hours?|days?)|expires? (?:today|soon)|'
            r'as soon as possible|limited time|before it is too late)\b',
            re.I,
        ),
    ),
    (
        'account_threat',
        30,
        'Threatens account suspension, closure, or restricted access.',
        re.compile(
            r'\b(?:your\s+)?(?:account|access|profile|mailbox|subscription|service|membership)\s+'
            r'(?:(?:is|has been|will be|may be|was|will)\s+)?(?:temporarily\s+|permanently\s+)?'
            r'(?:suspended|deactivated|closed|locked|restricted|blocked|disabled|terminated|frozen|expire[ds]?|cancell?ed)\b'
            r'|\b(?:suspend|deactivate|close|lock|restrict|block|disable|terminate|freeze)\w*\s+'
            r'(?:your\s+)?(?:account|access|profile|mailbox)\b',
            re.I,
        ),
    ),
    (
        'threatening_language',
        70,
        'Contains a direct threat of physical harm.',
        re.compile(
            r"\b(?:i|we)(?:\s+(?:will|shall|want to|plan to|intend to|am going to|are going to|"
            r"am gonna|are gonna)|'ll|'m\s+(?:going to|gonna)|'re\s+(?:going to|gonna))\s+"
            r'(?:kill|murder|hurt|harm|attack|shoot|stab|beat(?:\s+up)?|strangle|poison|assault)\s+'
            r'(?:you|him|her|them|your\s+(?:\w+\s+)?(?:family|friends?|kids?|children|son|daughter|wife|'
            r'husband|partner|mother|mom|father|dad|brother|sister|parents?|boss|coworkers?|colleagues?|'
            r'neighbou?rs?|girlfriend|boyfriend|relatives?))\b',
            re.I,
        ),
    ),
    (
        'payment_request',
        15,
        'Mentions payment, card or bank details.',
        re.compile(
            r'\b(credit card|debit card|bank (?:account|details)|payment|wire transfer|'
            r'billing information|gift card|cryptocurrency|social security number|tax id)\b',
            re.I,
        ),
    ),
    (
        'kyc_lure',
        30,
        'Asks for a KYC, PAN, Aadhaar or SIM update, a common Indian banking scam.',
        re.compile(
            r'\b(?:kyc|e-?kyc|pan\s*card|aadha+r|sim\s*card|net\s*banking|yono)\b[^.\n]{0,60}?'
            r'\b(?:update|updation|verify|verification|expired?|pending|blocked|suspended|link(?:ed|ing)?|complete)\b'
            r'|\b(?:update|complete|verify)\s+(?:your\s+)?(?:kyc|e-?kyc|pan|aadha+r)\b',
            re.I,
        ),
    ),
    (
        'prize_lure',
        30,
        'Promises a prize, reward, cashback or refund to get you to act.',
        re.compile(
            r'\b(?:you(?:\s+have|\'ve)?\s+(?:won|been selected)|congratulations|lucky (?:winner|draw)|'
            r'claim (?:your|the) (?:prize|reward|gift|refund|cashback|bonus)|(?:tax|income tax|gst) refund|'
            r'reward points? (?:will )?(?:expire|redeem)|free (?:iphone|gift|recharge))\b',
            re.I,
        ),
    ),
    (
        'delivery_lure',
        20,
        'Claims a parcel or delivery problem that needs a fee or your details.',
        re.compile(
            r'\b(?:parcel|package|shipment|delivery|courier)\b[^.\n]{0,60}?'
            r'\b(?:on hold|held|failed|unable to deliver|could not be delivered|undeliver|customs fee|redelivery|'
            r'address (?:is )?incomplete|reschedule)\b',
            re.I,
        ),
    ),
    (
        'crypto_lure',
        20,
        'Promises crypto or investment profits.',
        re.compile(
            r'\b(?:double your (?:money|bitcoin|crypto|investment)|guaranteed (?:returns?|profits?)|'
            r'(?:bitcoin|crypto|usdt|forex)\b[^.\n]{0,40}\b(?:profit|returns?|investment|giveaway)|'
            r'(?:earn|make)\s+(?:rs\.?|inr|₹|\$)?\s?\d[\d,]*\s*(?:per|a|daily|every)\s*(?:day|week))\b',
            re.I,
        ),
    ),
    (
        'attachment_lure',
        15,
        'Pushes you to open an attachment or download a file.',
        re.compile(
            r'\b(?:open|download|view|see)\s+(?:the\s+)?(?:attached|attachment|enclosed)\b'
            r'|\.(?:html?|zip|iso|exe|apk|scr|js)\b(?:\s|$)',
            re.I,
        ),
    ),
    (
        'generic_greeting',
        10,
        'Uses a generic greeting instead of your name.',
        re.compile(r'^\s*(?:dear|hello|hi)\s+(?:valued\s+|esteemed\s+)?(?:customer|user|client|member|account holder|'
                   r'sir/madam|sir or madam|beneficiary)\b', re.I | re.M),
    ),
)

_LINK_PATTERN = re.compile(r'(?:https?://|www\.)[^\s<>"\']+', re.I)


def find_links(text: str, limit: int = 5) -> List[str]:
    """Links written in a message, in order, without trailing punctuation."""
    links: List[str] = []
    for match in _LINK_PATTERN.findall(text or ''):
        link = match.rstrip('.,);]>\'"')
        if link and link not in links:
            links.append(link)
        if len(links) >= limit:
            break
    return links

_SHORTENERS = {
    'bit.ly', 'bitly.com', 'goo.gl', 'is.gd', 'ow.ly', 't.co', 'tinyurl.com', 'tiny.cc', 'buff.ly',
    'cutt.ly', 'rb.gy', 'shorturl.at', 't.ly', 'rebrand.ly', 'tiny.one', 'v.gd', 'qrco.de', 's.id',
}


def _link_is_suspicious(candidate: str) -> bool:
    import brands
    from feature import registered_domain

    if not re.match(r'https?://', candidate, re.I):
        candidate = 'http://' + candidate
    try:
        host = (urlparse(candidate.rstrip('.,);]')).hostname or '').lower()
    except ValueError:
        return False
    if host.startswith('www.'):
        host = host[4:]
    if not host:
        return False
    domain = registered_domain(host)
    if host in _SHORTENERS or domain in _SHORTENERS:
        return True
    if any(label.startswith('xn--') for label in host.split('.')):
        return True
    if re.fullmatch(r'(?:\d{1,3}\.){3}\d{1,3}', host):
        return True
    if brands.owner_of(domain) is None:
        if host.rsplit('.', 1)[-1] in brands.RISKY_TLDS:
            return True
        if any(not brands.is_official(domain, brand) and brands.host_mention(host, brand) == 'word'
               for brand in brands.brands_in_host(host)):
            return True
        if brands.lookalike_of(domain) or domain in brands.FREE_HOSTING_DOMAINS:
            return True
    return False


def _has_suspicious_link(text: str) -> bool:
    return any(_link_is_suspicious(link) for link in find_links(text, limit=20))


def analyze_text(text: str) -> Dict[str, object]:
    """Return a bounded heuristic risk score and the matched warning signals."""
    findings: List[Dict[str, object]] = []
    score = 0

    for name, weight, description, pattern in _INDICATORS:
        if pattern.search(text):
            findings.append({'name': name, 'description': description, 'weight': weight})
            score += weight

    if _has_suspicious_link(text):
        findings.append({
            'name': 'suspicious_link',
            'description': 'Contains a link to a shortened, disguised or look-alike website address.',
            'weight': 30,
        })
        score += 30

    score = min(score, 100)
    # Same bands as the link check: Phishing >= 60, Suspicious 30-59, Looks safe < 30.
    threatening = any(finding['name'] == 'threatening_language' for finding in findings)
    if score >= 60:
        level = 'high'
        label = 'Threatening message' if threatening else 'Likely phishing'
    elif score >= 30:
        level, label = 'elevated', 'Suspicious'
    else:
        level, label = 'low', 'Looks safe'

    return {'score': score, 'label': label, 'level': level, 'findings': findings, 'links': find_links(text)}
