"""Look-alike domain finder: which near-copies of your domain already exist?

Scammers register domains that look like a real one: paypa1.com, hdfcbank-kyc.in, amazon.co.in.top.
For a domain you own, this generates the usual tricks (missing, doubled, swapped or neighbouring
keys, look-alike characters, extra words, other endings), checks which of them exist in DNS, and
scores each existing one with the address model and the known-bad lists.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor, wait
from typing import Callable, Dict, List, Tuple

import address_model
import threat_feeds
from feature import registered_domain

MAX_CANDIDATES = 900
_DNS_DEADLINE_SECONDS = 40
_KEYBOARD = {
    "q": "wa", "w": "qes", "e": "wrd", "r": "etf", "t": "ryg", "y": "tuh", "u": "yij", "i": "uok", "o": "ipl", "p": "ol",
    "a": "qsz", "s": "awdz", "d": "sefx", "f": "drgc", "g": "fthv", "h": "gyjb", "j": "hukn", "k": "jilm", "l": "kop",
    "z": "asx", "x": "zsdc", "c": "xdfv", "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
    "1": "2q", "2": "13w", "3": "24e", "4": "35r", "5": "46t", "6": "57y", "7": "68u", "8": "79i", "9": "80o", "0": "9p",
}
_GLYPHS = {"o": ["0"], "l": ["1", "i"], "i": ["1", "l"], "e": ["3"], "a": ["4"], "s": ["5"], "m": ["rn"], "w": ["vv"],
           "g": ["9", "q"], "b": ["8", "d"], "d": ["b", "cl"], "u": ["v"], "n": ["m"], "rn": ["m"], "vv": ["w"]}
_WORDS = ("login", "secure", "verify", "online", "support", "help", "kyc", "account", "pay", "app", "update", "india",
          "official", "service", "bank", "auth", "care", "reward", "offer")
_TLDS = ("com", "net", "org", "in", "co", "co.in", "info", "io", "app", "online", "site", "shop", "xyz", "top", "live",
         "support", "club", "cc", "me", "biz", "store", "tech", "website", "cloud", "click")


class LookalikeError(ValueError):
    pass


def normalise(value: str) -> str:
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", (value or "").strip().lower()).split("/", 1)[0].split(":", 1)[0]
    value = value[4:] if value.startswith("www.") else value
    try:
        value = value.encode("idna").decode("ascii")
    except UnicodeError as error:
        raise LookalikeError("Enter a valid domain name, e.g. mybank.com") from error
    if not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,}", value):
        raise LookalikeError("Enter a domain name such as mybank.com (without a path).")
    domain = registered_domain(value)
    if domain.split(".", 1)[0] in ("", "www") or len(domain.split(".", 1)[0]) < 3:
        raise LookalikeError("Enter a domain whose name has at least 3 characters.")
    return domain


def generate(domain: str) -> List[Tuple[str, str]]:
    """(candidate domain, technique) pairs, the original excluded."""
    name, suffix = domain.split(".", 1)
    found: Dict[str, str] = {}

    def add(label: str, technique: str, tld: str = suffix) -> None:
        label = label.strip("-")
        if label and re.fullmatch(r"[a-z0-9-]{1,63}", label) and "--" not in label:
            candidate = "{}.{}".format(label, tld)
            if candidate != domain and candidate not in found:
                found[candidate] = technique

    for i in range(len(name)):
        add(name[:i] + name[i + 1:], "missing letter")
        add(name[:i] + name[i] + name[i:], "doubled letter")
        if i < len(name) - 1:
            add(name[:i] + name[i + 1] + name[i] + name[i + 2:], "swapped letters")
        for key in _KEYBOARD.get(name[i], ""):
            add(name[:i] + key + name[i + 1:], "neighbouring key")
            add(name[:i] + key + name[i:], "extra key")
        for original, replacements in _GLYPHS.items():
            if name[i:].startswith(original):
                for replacement in replacements:
                    add(name[:i] + replacement + name[i + len(original):], "look-alike characters")
        if 0 < i < len(name):
            add(name[:i] + "-" + name[i:], "hyphen added")
    for word in _WORDS:
        add(name + word, "extra word")
        add(name + "-" + word, "extra word")
        add(word + name, "extra word")
        add(word + "-" + name, "extra word")
    for tld in _TLDS:
        if tld != suffix:
            add(name, "different ending", tld)
    add(name.replace("-", ""), "hyphen removed")
    add(name + "s", "plural")
    return list(found.items())[:MAX_CANDIDATES]


def _resolve(host: str) -> List[str]:
    try:
        records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    addresses = []
    for record in records:
        address = record[4][0]
        try:
            if ipaddress.ip_address(address.split("%", 1)[0]).is_global and address not in addresses:
                addresses.append(address)
        except ValueError:
            continue
    return addresses[:3]


def search(domain: str, progress: Callable[[int], None], resolve: Callable[[str], List[str]] = None) -> Dict[str, object]:
    resolve = resolve or _resolve
    candidates = generate(domain)
    registered: List[Dict[str, object]] = []
    done = 0
    deadline = time.monotonic() + _DNS_DEADLINE_SECONDS
    with ThreadPoolExecutor(max_workers=32) as pool:
        futures = {pool.submit(resolve, candidate): (candidate, technique) for candidate, technique in candidates}
        pending = set(futures)
        while pending and time.monotonic() < deadline:
            finished, pending = wait(pending, timeout=1)
            for future in finished:
                done += 1
                candidate, technique = futures[future]
                addresses = future.result()
                if addresses:
                    probability = address_model.phishing_probability("https://" + candidate + "/")
                    listed = threat_feeds.lookup("https://" + candidate + "/", candidate, False)
                    registered.append({
                        "domain": candidate, "technique": technique, "addresses": addresses,
                        "address_model": None if probability is None else round(probability, 3),
                        "listed": listed["feed"] if listed else None,
                        "risk": "high" if listed or (probability or 0) >= 0.9 else ("elevated" if (probability or 0) >= 0.5 else "low"),
                    })
            progress(done)
        for future in pending:
            future.cancel()
    order = {"high": 0, "elevated": 1, "low": 2}
    registered.sort(key=lambda row: (order[row["risk"]], row["domain"]))
    return {"domain": domain, "checked": done, "generated": len(candidates), "timed_out": done < len(candidates),
            "registered": registered}
