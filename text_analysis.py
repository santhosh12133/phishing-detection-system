"""Explainable baseline scoring for phishing-like email and message text."""

from __future__ import annotations

import re
from typing import Dict, List
from urllib.parse import urlparse


_INDICATORS = (
    (
        'credential_request',
        25,
        'Requests credentials or asks the recipient to verify an account.',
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
        25,
        'Uses urgency or a short deadline to pressure the recipient.',
        re.compile(
            r'\b(urgent(?:ly)?|immediately|act now|action required|final warning|'
            r'within\s+\d+\s+(?:minutes?|hours?|days?)|expires? (?:today|soon)|'
            r'as soon as possible|limited time|before it is too late)\b',
            re.I,
        ),
    ),
    (
        'account_threat',
        25,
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
        'Mentions payment or sensitive financial details.',
        re.compile(
            r'\b(credit card|debit card|bank (?:account|details)|payment|wire transfer|'
            r'billing information|gift card|cryptocurrency|social security number|tax id)\b',
            re.I,
        ),
    ),
)

_SHORTENERS = {
    'bit.ly', 'bitly.com', 'goo.gl', 'is.gd', 'ow.ly', 't.co', 'tinyurl.com', 'tiny.cc', 'buff.ly',
    'cutt.ly', 'rb.gy', 'shorturl.at', 't.ly', 'rebrand.ly', 'tiny.one', 'v.gd', 'qrco.de', 's.id',
}


def _has_suspicious_link(text: str) -> bool:
    for candidate in re.findall(r'https?://[^\s<>"\']+', text, re.I):
        try:
            host = (urlparse(candidate.rstrip('.,);]')).hostname or '').lower()
        except ValueError:
            continue
        if host.startswith('www.'):
            host = host[4:]
        is_punycode = any(label.startswith('xn--') for label in host.split('.'))
        if host in _SHORTENERS or is_punycode or re.fullmatch(r'(?:\d{1,3}\.){3}\d{1,3}', host):
            return True
    return False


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
            'description': 'Contains a shortened, IP-address, or punycode link destination.',
            'weight': 25,
        })
        score += 25

    score = min(score, 100)
    # Same bands as the live website analyzer: High >= 50, Elevated 25-49, Low < 25.
    if score >= 50:
        label = 'High risk'
        level = 'high'
    elif score >= 25:
        label = 'Elevated risk'
        level = 'elevated'
    else:
        label = 'Low risk'
        level = 'low'

    return {'score': score, 'label': label, 'level': level, 'findings': findings}