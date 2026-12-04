"""Email check: read a saved email (.eml file) and judge whether it is a phishing email.

Looks at
* the sender: SPF, DKIM and DMARC results recorded by the receiving mail server, a Reply-To or
  Return-Path that differs from the sender, and a display name that names a brand
  ("PayPal Support" <alerts@paypa1-help.top>) sent from a domain that brand does not own;
* the body: the message-check wording rules (credential requests, urgency, threats, KYC...);
* every link: its real destination is checked by the address checks, and a link whose visible
  text shows one website while it goes to another is flagged;
* attachments: file types used to deliver phishing pages and malware.

Result: the same 0-100 score and bands as the link check. Save an email as .eml from Gmail
("Show original" > "Download original"), Outlook ("Save as") or any mail app.
"""

from __future__ import annotations

import email
import re
from email import policy
from email.utils import getaddresses, parseaddr
from typing import Dict, List, Optional
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

import brands
import link_check
from feature import registered_domain
from text_analysis import analyze_text

MAX_EMAIL_BYTES = 10 * 1024 * 1024
MAX_LINKS = 25
_RISKY_ATTACHMENTS = {
    "html": "a web page, often a fake login form that works offline",
    "htm": "a web page, often a fake login form that works offline",
    "shtml": "a web page", "svg": "an image that can contain scripts and links",
    "exe": "a program", "scr": "a program", "msi": "an installer", "bat": "a script", "cmd": "a script",
    "js": "a script", "vbs": "a script", "wsf": "a script", "hta": "a script", "ps1": "a script",
    "lnk": "a shortcut that can run commands", "iso": "a disk image (used to slip past filters)",
    "img": "a disk image", "vhd": "a disk image", "apk": "an Android app", "jar": "a Java program",
    "docm": "an Office file with macros", "xlsm": "an Office file with macros", "pptm": "an Office file with macros",
    "one": "a OneNote file (used to hide scripts)",
}
_ARCHIVES = {"zip", "rar", "7z", "gz", "tar", "cab"}


class EmailCheckError(ValueError):
    """The upload cannot be read as an email."""


def _signal(signals: List[Dict], key: str, text: str, points: int, severity: str) -> None:
    if not any(item["key"] == key for item in signals):
        signals.append({"key": key, "text": text, "points": points, "severity": severity})


def _auth_results(message) -> Dict[str, str]:
    """spf/dkim/dmarc results from Authentication-Results (first, i.e. our own server's, header)."""
    results: Dict[str, str] = {}
    for header in message.get_all("Authentication-Results", [])[:1] + message.get_all("ARC-Authentication-Results", [])[:1]:
        for method in ("spf", "dkim", "dmarc"):
            if method not in results:
                match = re.search(r"\b{}=(\w+)".format(method), str(header), re.I)
                if match:
                    results[method] = match.group(1).lower()
    if "spf" not in results:
        received_spf = message.get("Received-SPF")
        if received_spf:
            results["spf"] = str(received_spf).split()[0].lower()
    return results


def _domain_of(address: str) -> str:
    return registered_domain(address.rsplit("@", 1)[-1].lower()) if "@" in address else ""


def _body(message) -> Dict[str, object]:
    texts, links = [], []
    for part in message.walk():
        if part.is_multipart() or part.get_filename():
            continue
        kind = part.get_content_type()
        if kind not in ("text/plain", "text/html"):
            continue
        try:
            content = part.get_content()
        except (LookupError, ValueError):
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if kind == "text/html":
            soup = BeautifulSoup(content, "html.parser")
            for anchor in soup.find_all("a", href=True):
                links.append({"href": anchor["href"].strip(), "text": " ".join(anchor.get_text(" ", strip=True).split())[:200]})
            for element in soup(["script", "style"]):
                element.decompose()
            texts.append(soup.get_text(" ", strip=True))
        else:
            texts.append(content)
            links.extend({"href": url, "text": ""} for url in re.findall(r"https?://[^\s<>\"')\]]+", content))
    return {"text": "\n".join(texts)[:20000], "links": links}


def _attachments(message) -> List[Dict[str, str]]:
    found = []
    for part in message.walk():
        name = part.get_filename()
        if not name:
            continue
        lowered = name.lower().strip()
        extensions = re.findall(r"\.([a-z0-9]{1,5})", lowered)
        extension = extensions[-1] if extensions else ""
        found.append({"name": name[:200], "extension": extension,
                      "double": len(extensions) >= 2 and extensions[-2] in ("pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"),
                      "risk": _RISKY_ATTACHMENTS.get(extension, "an archive that can hide other files" if extension in _ARCHIVES else "")})
    return found


def check_email(data: bytes) -> Dict[str, object]:
    if not data or not data.strip():
        raise EmailCheckError("Choose an email file (.eml).")
    if len(data) > MAX_EMAIL_BYTES:
        raise EmailCheckError("The email is larger than 10 MB.")
    message = email.message_from_bytes(data, policy=policy.default)
    if not (message.get("From") or message.get("Subject")):
        raise EmailCheckError("This file does not look like an email. Save the message as .eml and upload that.")

    signals: List[Dict] = []
    good: List[str] = []
    display_name, sender = parseaddr(str(message.get("From", "")))
    sender = sender.lower()
    sender_domain = _domain_of(sender)
    reply_to = [address.lower() for _, address in getaddresses([str(value) for value in message.get_all("Reply-To", [])])]
    return_path = parseaddr(str(message.get("Return-Path", "")))[1].lower()
    subject = str(message.get("Subject", ""))[:300]

    # ---------------------------------------------------------------- sender
    auth = _auth_results(message)
    if auth.get("dmarc") == "fail":
        _signal(signals, "dmarc_fail", "The sender's domain did not authorise this email (DMARC failed): the "
                "From address is very likely forged.", 45, "danger")
    if auth.get("spf") in ("fail", "softfail"):
        _signal(signals, "spf_fail", "The server that sent this email is not allowed to send for {} (SPF {}).".format(
            sender_domain or "the sender's domain", auth["spf"]), 20, "warning")
    if auth.get("dkim") == "fail":
        _signal(signals, "dkim_fail", "The email's digital signature does not match (DKIM failed).", 20, "warning")
    if auth and all(auth.get(method) == "pass" for method in ("spf", "dkim", "dmarc")):
        good.append("The sender's domain authorised this email (SPF, DKIM and DMARC passed).")
    owner = brands.owner_of(sender_domain) if sender_domain else None
    named = [brand for brand in brands.brands_in_text(display_name + " " + subject) if not brands.is_official(sender_domain, brand)]
    if named and owner is None:
        brand = named[0]
        _signal(signals, "brand_spoof", "The email presents itself as {} but was sent from {}, not {}.".format(
            brand.name, sender_domain or sender or "an unknown address", brand.main_domain), 40, "danger")
    if sender_domain:
        lookalike = brands.lookalike_of(sender_domain)
        if lookalike:
            _signal(signals, "sender_lookalike", "The sender's domain {} imitates {} ({}).".format(
                sender_domain, lookalike[0].name, lookalike[0].main_domain), 40, "danger")
        if sender_domain.rsplit(".", 1)[-1] in brands.RISKY_TLDS and owner is None:
            _signal(signals, "sender_tld", "The sender's domain ends in .{}, a cheap ending that scams use often.".format(
                sender_domain.rsplit(".", 1)[-1]), 10, "warning")
    other_reply = [address for address in reply_to if _domain_of(address) and _domain_of(address) != sender_domain]
    if other_reply:
        _signal(signals, "reply_to", "Replies would go to {}, a different address from the sender.".format(other_reply[0]),
                20, "warning")
    if return_path and _domain_of(return_path) and sender_domain and _domain_of(return_path) != sender_domain and not auth.get("dmarc") == "pass":
        _signal(signals, "return_path", "The bounce address ({}) belongs to a different domain from the sender.".format(
            _domain_of(return_path)), 10, "warning")
    if owner is not None and auth.get("dmarc") == "pass":
        good.append("Sent from {}'s own domain ({}).".format(owner.name, sender_domain))

    # ---------------------------------------------------------------- body
    body = _body(message)
    wording = analyze_text(subject + "\n" + body["text"])
    for finding in wording["findings"]:
        if finding["name"] == "suspicious_link":
            continue  # links are judged one by one below
        _signal(signals, "text_" + finding["name"], finding["description"], min(int(finding["weight"]), 30),
                "danger" if int(finding["weight"]) >= 30 else "warning")

    # ---------------------------------------------------------------- links
    checked_links: List[Dict[str, object]] = []
    seen = set()
    for link in body["links"]:
        href = link["href"]
        if not re.match(r"https?://", href, re.I) or href in seen:
            continue
        seen.add(href)
        if len(checked_links) >= MAX_LINKS:
            break
        try:
            result = link_check.check_link(href, open_page=False)
        except link_check.LinkCheckError:
            continue
        try:
            real_host = (urlsplit(href).hostname or "").lower()
        except ValueError:
            real_host = ""
        shown = re.search(r"((?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,})", link["text"] or "", re.I)
        mismatch = None
        if shown and real_host:
            shown_host = (urlsplit(shown.group(1) if "://" in shown.group(1) else "http://" + shown.group(1)).hostname or "").lower()
            if shown_host and registered_domain(shown_host) != registered_domain(real_host):
                mismatch = shown_host
        checked_links.append({"url": href[:500], "text": link["text"], "level": result["level"], "score": result["score"],
                              "label": result["label"], "domain": result["domain"], "shown_as": mismatch,
                              "reason": result["signals"][0]["text"] if result["signals"] else ""})
    phishing_links = [item for item in checked_links if item["level"] == "high"]
    suspicious_links = [item for item in checked_links if item["level"] == "elevated"]
    if phishing_links:
        _signal(signals, "phishing_link", "{} link{} in the email {} to phishing-like addresses ({}).".format(
            len(phishing_links), "" if len(phishing_links) == 1 else "s", "points" if len(phishing_links) == 1 else "point",
            phishing_links[0]["domain"]), 45, "danger")
    elif suspicious_links:
        _signal(signals, "suspicious_link", "{} link{} in the email {} suspicious.".format(
            len(suspicious_links), "" if len(suspicious_links) == 1 else "s", "looks" if len(suspicious_links) == 1 else "look"),
            20, "warning")
    mismatched = [item for item in checked_links if item["shown_as"]]
    if mismatched:
        _signal(signals, "link_mismatch", "A link shows {} but really goes to {}.".format(
            mismatched[0]["shown_as"], mismatched[0]["domain"]), 30, "danger")

    # ---------------------------------------------------------------- attachments
    attachments = _attachments(message)
    for item in attachments:
        if item["extension"] in ("html", "htm", "shtml", "svg"):
            _signal(signals, "html_attachment", "The attachment {} is {}.".format(item["name"], item["risk"]), 40, "danger")
        elif item["risk"] and item["extension"] not in _ARCHIVES:
            _signal(signals, "risky_attachment", "The attachment {} is {}. Do not open it.".format(item["name"], item["risk"]),
                    40, "danger")
        elif item["extension"] in _ARCHIVES:
            _signal(signals, "archive_attachment", "The attachment {} is {}.".format(item["name"], item["risk"]), 15, "warning")
        if item["double"]:
            _signal(signals, "double_extension", "The attachment {} hides its real type behind a double extension.".format(
                item["name"]), 30, "danger")

    # ---------------------------------------------------------------- score
    dangers = [item for item in signals if item["severity"] == "danger"]
    warnings = [item for item in signals if item["severity"] == "warning"]
    score = sum(item["points"] for item in signals)
    if len(dangers) >= 2:
        score = max(score, 70)
    elif dangers and warnings:
        score = max(score, link_check.PHISHING_FROM)
    elif dangers:
        score = max(score, 40)
    if owner is not None and auth.get("dmarc") == "pass" and not dangers:
        score = min(score, 15)
    score = max(0, min(100, score))
    level = "high" if score >= link_check.PHISHING_FROM else ("elevated" if score >= link_check.SAFE_BELOW else "low")
    signals.sort(key=lambda item: (item["severity"] != "danger", -item["points"]))
    if level == "high":
        headline = "This email shows strong signs of phishing."
        advice = "Don't click its links, open its attachments or reply. Delete it, or report it as phishing in your mail app."
    elif level == "elevated":
        headline = "This email has warning signs."
        advice = "Check with the sender through a channel you already trust before you act on it."
    else:
        headline = "We found no signs of phishing in this email."
        advice = "Still check links before signing in, and never share one-time codes."
    if not auth:
        good_or_note = "The file has no sender-authentication results, so the sender could not be verified."
    else:
        good_or_note = None
    return {
        "score": score, "level": level, "label": link_check.LEVEL_LABELS[level], "headline": headline, "advice": advice,
        "subject": subject, "from_name": display_name[:200], "from_address": sender[:300], "sender_domain": sender_domain,
        "reply_to": reply_to[:3], "auth": auth, "auth_note": good_or_note, "signals": signals, "good_signs": good,
        "links": checked_links, "attachments": attachments, "date": str(message.get("Date", ""))[:100],
    }


def to_summary(result: Dict) -> Dict[str, object]:
    cards = [{"title": "Email check", "status": "done", "level": result["level"],
              "headline": "{}: {} of 100. {}".format(result["label"], result["score"], result["headline"]),
              "details": [item["text"] for item in result["signals"]] or ["No warning signs found."]}]
    return {"overall_level": result["level"], "overall_label": result["label"], "score": result["score"],
            "reasons": [item["text"] for item in result["signals"]], "modules": cards,
            "counts": {name: int(result["level"] == name) for name in ("high", "elevated", "low")}}
