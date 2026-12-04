"""One-step link check: paste a link, get one verdict with a 0-100 risk score.

What happens for a link:
1. The website is opened once with the safe fetcher (public addresses only, no scripts run,
   bounded size and time). Redirects are followed and the final address is what gets judged.
2. The page's identity is read: title, site name, logo, favicon, copyright line and login wording.
   From that the check works out which brand the page presents itself as.
3. That brand is compared with the brand's official domains, and the page's logo is compared
   with the official logo fetched from the brand's real website.
4. Address warning signs, page warning signs, domain age (WHOIS) and the Gradient Boosting
   URL model are added up into one score with plain-language reasons.

Score bands (shared with the message check): Looks safe 0-29, Suspicious 30-59, Phishing 60-100.
"""

from __future__ import annotations

import base64
import io
import logging
import re
import threading
import time
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import unquote, urljoin, urlsplit

from PIL import Image, UnidentifiedImageError

import address_model
import brands
import threat_feeds
import live_analysis
import scanner
from feature import FeatureExtraction, URLFeatureError, _host_is_ip, registered_domain
from text_analysis import analyze_text

logger = logging.getLogger(__name__)

# Address model cut-offs, chosen on 10,000 held-out links (see README). No genuine link that the
# model scores (not official, not popular) reached 0.98; at 0.95 about 0.2% did, at 0.85 about 1%.
ADDRESS_STRONG = 0.98
ADDRESS_DANGER = 0.95
ADDRESS_WARNING = 0.85
ADDRESS_CAUTION = 0.7

SAFE_BELOW = 30
PHISHING_FROM = 60
LEVEL_LABELS = {"low": "Looks safe", "elevated": "Suspicious", "high": "Phishing"}

_ICON_DEADLINE_SECONDS = 6
_ICON_CACHE_SECONDS = 12 * 60 * 60
_ICON_FAILURE_CACHE_SECONDS = 10 * 60
_LOGO_MATCH_MAX_DISTANCE = 10      # of 64 hash bits
_icon_cache: Dict[str, Tuple[float, Optional[bytes]]] = {}
_icon_lock = threading.Lock()

_SUSPICIOUS_HOST_WORDS = (
    "login", "signin", "logon", "verify", "verification", "secure", "security", "account", "update", "kyc",
    "wallet", "banking", "netbanking", "confirm", "support", "recover", "recovery", "unlock", "billing",
    "webscr", "auth", "reward", "rewards", "bonus", "prize", "refund", "claim", "gift", "helpdesk",
    "suspended", "validate", "authenticate", "password", "customer", "service", "alert", "invoice",
)
_SENSITIVE_FIELD = re.compile(
    r"card.?num|cc.?num|credit.?card|debit.?card|\bcvv\b|\bcvc\b|cvv2|expir|\botp\b|one.?time|\bpin\b|atm.?pin|"
    r"aadha+r|\bpan\b|pan.?card|\bssn\b|social.?security|mpin|upi.?pin|net.?banking|security.?code",
    re.I,
)
_EMAIL_IN_URL = re.compile(r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}", re.I)
_CMS_FOLDER = re.compile(r"/wp-(?:admin|content|includes)/|/administrator/components/|/cgi-bin/.+\.(?:php|html?)", re.I)
_VOWELS = set("aeiou")


_WORDING = {
    "credential_request": "asks you to verify your account or type in private details",
    "urgency": "rushes you with a deadline",
    "account_threat": "threatens to block or close your account",
    "payment_request": "asks about payment or bank details",
    "suspicious_link": "links to hidden or disguised addresses",
    "prize_lure": "promises a prize, reward or refund",
    "kyc_lure": "asks for a KYC, PAN or Aadhaar update",
    "generic_greeting": "uses a generic greeting instead of your name",
    "delivery_lure": "claims a parcel or delivery problem",
    "crypto_lure": "promises crypto or investment profits",
    "attachment_lure": "pushes you to open an attachment or file",
}


def _join_words(parts: List[str]) -> str:
    if len(parts) <= 1:
        return "".join(parts)
    return ", ".join(parts[:-1]) + " and " + parts[-1]


class LinkCheckError(ValueError):
    """The submitted value is not a link that can be checked."""


# ---------------------------------------------------------------------------- small helpers

def _signal(signals: List[Dict], key: str, text: str, points: int, severity: str, area: str) -> None:
    if any(item["key"] == key for item in signals):
        return
    signals.append({"key": key, "text": text, "points": points, "severity": severity, "area": area})


def _looks_random(label: str) -> bool:
    """A machine-generated looking domain label such as 4169e1 or tzsverjrzduo52siy."""
    if len(label) < 5:
        return False
    digits = sum(char.isdigit() for char in label)
    if digits / len(label) >= 0.5 and len(label) >= 5:
        return True
    letters = [char for char in label if char.isalpha()]
    if len(label) >= 10 and letters:
        # "y" counts as a vowel: adventisthealthsystem is words, not noise.
        vowel_share = sum(char in _VOWELS or char == "y" for char in letters) / len(letters)
        longest_run = max((len(run) for run in re.findall(r"[^aeiouy0-9-]+", label)), default=0)
        if vowel_share < 0.2 or longest_run >= 6 or (digits >= 2 and vowel_share < 0.35):
            return True
    return False


def _domain_label(domain: str) -> str:
    return domain.split(".", 1)[0]


def _tld(host: str) -> str:
    return host.rsplit(".", 1)[-1] if "." in host else ""


def _days_since(moment: Optional[datetime], now: datetime) -> Optional[int]:
    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return max(0, (now - moment).days)


# ---------------------------------------------------------------------------- logos

def _image_from_bytes(body: bytes) -> Optional[Image.Image]:
    try:
        image = Image.open(io.BytesIO(body))
        if image.size[0] * image.size[1] > 20_000_000:
            return None
        image.load()
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError, SyntaxError):
        return None
    background = Image.new("RGBA", image.size, (255, 255, 255, 255))
    return Image.alpha_composite(background, image.convert("RGBA")).convert("RGB")


def _dhash(image: Image.Image) -> int:
    small = image.convert("L").resize((9, 8), Image.LANCZOS)
    pixels = list(small.getdata())
    value = 0
    for row in range(8):
        for column in range(8):
            value = (value << 1) | (pixels[row * 9 + column] > pixels[row * 9 + column + 1])
    return value


def _mean_colour(image: Image.Image) -> Tuple[float, float, float]:
    small = image.resize((16, 16), Image.BILINEAR)
    pixels = list(small.getdata())
    return tuple(sum(pixel[channel] for pixel in pixels) / len(pixels) for channel in range(3))


def compare_logos(first: bytes, second: bytes) -> Optional[Dict[str, object]]:
    """Perceptual comparison of two logo images. None when either cannot be decoded."""
    image_a, image_b = _image_from_bytes(first), _image_from_bytes(second)
    if image_a is None or image_b is None:
        return None
    distance = bin(_dhash(image_a) ^ _dhash(image_b)).count("1")
    colour_a, colour_b = _mean_colour(image_a), _mean_colour(image_b)
    colour_gap = sum((a - b) ** 2 for a, b in zip(colour_a, colour_b)) ** 0.5
    similarity = max(0, round(100 * (1 - distance / 64) - min(30, colour_gap / 6)))
    return {
        "similarity": similarity,
        "match": distance <= _LOGO_MATCH_MAX_DISTANCE and colour_gap < 60,
    }


def _official_icon_bytes(brand: brands.Brand) -> Optional[bytes]:
    """Fetch (and cache) the brand's real favicon from its official website."""
    now = time.monotonic()
    with _icon_lock:
        cached = _icon_cache.get(brand.key)
        if cached and now - cached[0] < (_ICON_CACHE_SECONDS if cached[1] else _ICON_FAILURE_CACHE_SECONDS):
            return cached[1]
    body = None
    candidates = [brand.official_icon_url]
    fallback = "https://{}/favicon.ico".format(brand.main_domain)
    if fallback not in candidates:
        candidates.append(fallback)
    deadline = time.monotonic() + _ICON_DEADLINE_SECONDS
    for url in candidates:
        try:
            resource = live_analysis._fetch_resource(url, live_analysis._MAX_IMAGE_BYTES, deadline)
        except live_analysis.LiveAnalysisError:
            continue
        if resource.status == 200 and resource.body and _image_from_bytes(resource.body) is not None:
            body = resource.body
            break
    with _icon_lock:
        if len(_icon_cache) > 256:
            _icon_cache.clear()
        _icon_cache[brand.key] = (time.monotonic(), body)
    return body


_warm_pid: Optional[int] = None


def warm_official_icons() -> None:
    """Download every brand's official logo once, in the background, so checks never wait for it."""
    global _warm_pid
    import os

    if _warm_pid == os.getpid() or os.environ.get("THREAT_FEEDS", "1") == "0":
        return  # tests and offline runs (THREAT_FEEDS=0) make no network requests
    _warm_pid = os.getpid()

    def run():
        for brand in brands.BRANDS:
            try:
                _official_icon_bytes(brand)
            except Exception:
                logger.debug("Could not pre-load the %s logo", brand.name, exc_info=True)

    threading.Thread(target=run, name="logo-warmup", daemon=True).start()


def _data_uri(body: bytes) -> Optional[str]:
    try:
        with Image.open(io.BytesIO(body)) as image:
            mime = live_analysis._LOGO_FORMATS.get(image.format)
    except (UnidentifiedImageError, OSError, ValueError, SyntaxError):
        return None
    if not mime:
        return None
    return "data:{};base64,{}".format(mime, base64.b64encode(body).decode("ascii"))


def _bytes_from_data_uri(uri: Optional[str]) -> Optional[bytes]:
    if not uri or ";base64," not in uri:
        return None
    try:
        return base64.b64decode(uri.split(";base64,", 1)[1])
    except ValueError:
        return None


# ---------------------------------------------------------------------------- page identity

def _meta(soup, *names: str) -> str:
    for name in names:
        tag = soup.find("meta", attrs={"property": name}) or soup.find("meta", attrs={"name": name})
        if tag and tag.get("content"):
            return " ".join(tag["content"].split())[:200]
    return ""


def _filename(url: str) -> str:
    try:
        return unquote(urlsplit(url).path.rsplit("/", 1)[-1])
    except ValueError:
        return ""


def read_identity(soup, page_url: str, page_text: str) -> Dict[str, object]:
    """What the page says it is. Returns title, site name and brand-claim evidence per brand."""
    title = " ".join(soup.title.get_text(" ", strip=True).split())[:200] if soup.title else ""
    site_name = _meta(soup, "og:site_name", "application-name", "apple-mobile-web-app-title")
    claims: Dict[str, Dict[str, object]] = {}

    def claim(text: str, points: int, where: str) -> None:
        for brand in brands.brands_in_text(text):
            entry = claims.setdefault(brand.key, {"points": 0, "evidence": []})
            if where not in entry["evidence"]:
                entry["points"] += points
                entry["evidence"].append(where)

    claim(title, 2, "page title")
    claim(site_name, 3, "site name")
    claim(_meta(soup, "og:title", "twitter:title"), 1, "page title")

    def claim_hotlink(reference: str) -> None:
        # A logo or tab icon loaded straight from a brand's own servers (paypalobjects.com, ...).
        try:
            host = (urlsplit(urljoin(page_url, reference)).hostname or "").lower()
        except ValueError:
            return
        owner = brands.owner_of(registered_domain(host)) if host else None
        if owner is not None:
            entry = claims.setdefault(owner.key, {"points": 0, "evidence": []})
            label = "logo loaded from {}'s servers".format(owner.name)
            if label not in entry["evidence"]:
                entry["points"] += 3
                entry["evidence"].append(label)

    for image in soup.find_all("img")[:60]:
        hints = " ".join([image.get("alt", ""), image.get("id", ""), " ".join(image.get("class", [])),
                          image.get("src", "") or ""]).lower()
        if "logo" in hints or "brand" in hints:
            claim(" ".join([image.get("alt", ""), _filename(image.get("src", "") or "")]), 3, "logo")
            claim_hotlink(image.get("src", "") or "")
    for link in soup.find_all("link", href=True):
        rel = " ".join(link.get("rel", [])).lower()
        if "icon" in rel:
            claim(_filename(link["href"]), 2, "browser-tab icon")
            claim_hotlink(link["href"])

    copyright_match = re.search(r"(?:©|\(c\)|copyright)\s*(?:\d{4}(?:\s*[-–]\s*\d{4})?)?\s*([^.|\n]{2,60})", page_text, re.I)
    if copyright_match:
        claim(copyright_match.group(1), 2, "copyright line")

    headings = " ".join(tag.get_text(" ", strip=True) for tag in soup.find_all(["h1", "h2"])[:6])
    claim(headings, 1, "headings")

    for brand in brands.BRANDS:
        names = "|".join(re.escape(value) for value in {brand.name.lower(), *brand.tokens})
        if re.search(r"(?:sign|log)\s*-?in\s+(?:to|with)\s+(?:your\s+)?(?:{0})\b|\b(?:{0})\s+(?:account|login|log in|sign in|id|"
                     r"banking|netbanking|wallet|password)\b".format(names), page_text, re.I):
            entry = claims.setdefault(brand.key, {"points": 0, "evidence": []})
            if "login wording" not in entry["evidence"]:
                entry["points"] += 2
                entry["evidence"].append("login wording")
        mentions = len(re.findall(r"\b(?:{})\b".format(names), page_text, re.I))
        if mentions >= 3 and brand.key in claims:
            claims[brand.key]["points"] += 1
            claims[brand.key]["evidence"].append("mentioned {} times".format(mentions))

    return {"title": title, "site_name": site_name, "claims": claims}


def _claimed_brand(identity: Dict, domain: str) -> Tuple[Optional[brands.Brand], List[str]]:
    owner = brands.owner_of(domain)
    claims = identity["claims"]
    if not claims:
        return None, []
    # A page whose own site name is not a catalogue brand needs stronger evidence to "claim" one,
    # so that a news article about PayPal does not count as a PayPal page.
    site_name = (identity.get("site_name") or "").lower()
    own_name = site_name and not brands.brands_in_text(site_name)
    needed = 6 if own_name else 4
    ranked = sorted(claims.items(), key=lambda item: (item[1]["points"], owner is not None and item[0] == owner.key),
                    reverse=True)
    if owner is not None and owner.key in claims and claims[owner.key]["points"] >= 2:
        return owner, list(claims[owner.key]["evidence"])
    key, entry = ranked[0]
    if entry["points"] >= needed:
        return brands.BY_KEY[key], list(entry["evidence"])
    return None, []


# ---------------------------------------------------------------------------- main check

def _failing_fetch(error: Exception) -> Callable:
    def fetch(_url, _max_bytes):
        raise error
    return fetch


def check_link(url: str, now: Optional[datetime] = None, use_feeds: bool = True,
               open_page: bool = True) -> Dict[str, object]:
    """Check one link end to end. Raises LinkCheckError for input that is not a link.

    open_page=False judges the address only (no page, logo or WHOIS): about a millisecond, used
    for the many links in an email or a bulk check.
    """
    now = now or datetime.now(timezone.utc)
    url = (url or "").strip()
    if not url:
        raise LinkCheckError("Paste a link to check.")
    if re.search(r"\s", url):
        raise LinkCheckError("That doesn't look like a single link. Paste just the link, without spaces.")
    try:
        FeatureExtraction._prepare_url(url)
    except URLFeatureError as error:
        raise LinkCheckError(str(error)) from error

    warm_official_icons()
    threat_feeds.start()
    captured: Dict[str, object] = {}

    def page_hook(submitted_url, page):
        try:
            extraction = FeatureExtraction(submitted_url, fetch=lambda _url, _max: page, now=now)
            captured["extraction"] = extraction
            return scanner.assess_url(extraction)[0]
        except Exception:  # The model must never break the link check.
            logger.exception("URL model step of the link check failed")
            return None

    live, fetch_error = None, None
    if open_page:
        try:
            live = live_analysis.analyze_live_website(url, page_hook=page_hook)
        except live_analysis.LiveAnalysisError as error:
            fetch_error = error

    extraction = captured.get("extraction")
    prediction = live.get("url_model") if live else None
    if extraction is None:
        try:
            error = fetch_error or live_analysis.LiveAnalysisError("The page was not opened.", 502, "not_opened")
            extraction = FeatureExtraction(url, fetch=_failing_fetch(error), now=now,
                                           whois=None if open_page else (lambda _domain: None))
        except URLFeatureError as error:
            raise LinkCheckError(str(error)) from error
    if prediction is None:
        try:
            prediction = scanner.assess_url(extraction)[0]
        except Exception:
            logger.exception("URL model failed during the link check")
            prediction = None

    result = _judge(url, extraction, live, fetch_error, prediction, now, use_feeds)
    result["page_opened_requested"] = open_page
    return result


def _judge(url, extraction, live, fetch_error, prediction, now, use_feeds=True) -> Dict[str, object]:
    signals: List[Dict] = []
    good: List[str] = []

    final_url = live["final_url"] if live else extraction.url
    try:
        final_host = (urlsplit(final_url).hostname or extraction.host).lower().rstrip(".")
    except ValueError:
        final_host = extraction.host
    final_domain = registered_domain(final_host)
    is_ip = _host_is_ip(final_host)
    owner = None if is_ip else brands.owner_of(final_domain)
    user_content = brands.is_user_content_host(final_host)
    free_hosting = brands.is_hosted_page(final_host, final_domain) or any(
        final_host.endswith("." + item) for item in brands.FREE_HOSTING_DOMAINS)
    popular = not is_ip and brands.is_popular(final_host, final_domain)

    # ------------------------------------------------------------------ the address
    authority = extraction.url.split("://", 1)[-1].split("/", 1)[0]
    if "@" in authority:
        _signal(signals, "at_sign", "The link hides its real destination behind an '@' sign.", 30, "danger", "address")
    if extraction.values.get("StatsReport") == -1:
        _signal(signals, "reported", "This host is on a list of reported phishing sites.", 50, "danger", "address")
    if extraction.tls_error or (fetch_error is not None and getattr(fetch_error, "reason", "") == "tls_verify"):
        # A broken certificate is common on old or neglected genuine sites (phishing kits usually have a
        # free valid one), so it is a warning, not proof: seen live on owk-aqua.ru and adventisthealthsystem.com.
        _signal(signals, "tls", "The site's security certificate is not valid, so the connection cannot be trusted.",
                25, "warning", "address")

    for host in dict.fromkeys([extraction.host, final_host]):
        if _host_is_ip(host):
            continue
        host_domain = registered_domain(host)
        for brand in brands.brands_in_host(host):
            if brands.is_official(host_domain, brand):
                continue
            # "paypal-login.xyz" names the brand outright. A name hidden inside a longer word
            # ("netflixtechblog.com") is only a strong sign together with other scam patterns.
            label = _domain_label(host_domain)
            everyday_word = bool(set(brand.tokens) & brands.COMMON_WORD_TOKENS)
            scam_context = (("-" in label and not everyday_word) or _tld(host) in brands.RISKY_TLDS
                            or host_domain in brands.FREE_HOSTING_DOMAINS
                            or any(word in host.replace(".", "") for word in _SUSPICIOUS_HOST_WORDS if len(word) >= 5))
            strong_word = brands.host_mention(host, brand) == "word" and not everyday_word
            if strong_word or scam_context:
                _signal(signals, "brand_in_address",
                        "The address uses the name '{}' but the website is {}, not {}'s official {}.".format(
                            brand.name, host_domain, brand.name, brand.main_domain),
                        35, "danger", "address")
            else:
                _signal(signals, "brand_in_name",
                        "The website name contains '{}', but {} is not {}'s official website.".format(
                            brand.name, host_domain, brand.name),
                        15, "warning", "address")
            break
        lookalike = brands.lookalike_of(registered_domain(host))
        if lookalike:
            _signal(signals, "lookalike",
                    "The domain {} imitates {} ({}) using swapped or extra letters.".format(
                        registered_domain(host), lookalike[0].name, lookalike[0].main_domain),
                    40, "danger", "address")

    same_owner = owner is not None and brands.owner_of(extraction.domain) is owner
    if extraction.domain != final_domain and live and not is_ip and not same_owner:
        _signal(signals, "redirect_other", "The link sends you on to a different website: {}.".format(final_domain),
                10, "warning", "address")
    if extraction.domain in live_analysis_shorteners() or extraction.host in live_analysis_shorteners():
        _signal(signals, "shortener", "The link is shortened, which hides where it really goes.", 15, "warning", "address")
    if is_ip:
        _signal(signals, "ip", "The link uses a bare IP address instead of a website name.", 25, "warning", "address")
    elif "." not in final_host:
        _signal(signals, "no_domain", "The link has no proper website name (no domain ending).", 20, "warning", "address")
    if any(label.startswith("xn--") for label in final_host.split(".")):
        _signal(signals, "punycode", "The website name uses special characters that can imitate normal letters.",
                20, "warning", "address")
    if extraction.values.get("NonStdPort") == -1:
        _signal(signals, "port", "The link uses an unusual network port.", 10, "warning", "address")
    if not is_ip and _tld(final_host) in brands.RISKY_TLDS and owner is None:
        _signal(signals, "risky_tld",
                "The website ends in .{}, a cheap domain ending that scams use often.".format(_tld(final_host)),
                10, "warning", "address")
    if free_hosting and owner is None:
        _signal(signals, "free_hosting",
                "The site is on a free website-hosting service ({}), where anyone can publish a page in minutes.".format(
                    final_domain), 15, "warning", "address")
    elif user_content:
        _signal(signals, "user_content",
                "The page is on {}, where anyone can upload content, so the big-name domain proves nothing.".format(
                    final_host), 15, "warning", "address")

    if owner is None and not is_ip:
        host_words = set(brands.words(final_host.replace(final_domain, _domain_label(final_domain))))
        risky_words = [word for word in _SUSPICIOUS_HOST_WORDS if word in host_words or (
            len(word) >= 6 and word in final_host.replace(".", "").replace("-", ""))]
        if risky_words:
            _signal(signals, "host_words",
                    "The website name contains words scammers use: {}.".format(", ".join(risky_words[:4])),
                    10 if len(risky_words) == 1 else 15, "warning", "address")
        label = _domain_label(final_domain)
        if label.count("-") >= 2 or len(label) > 24:
            _signal(signals, "long_domain", "The website name is unusually long or full of hyphens.", 10, "warning", "address")
        if _looks_random(label):
            _signal(signals, "random_domain", "The website name looks randomly generated.", 15, "warning", "address")
        extra_labels = len((final_host[4:] if final_host.startswith("www.") else final_host).split(".")) - len(
            final_domain.split("."))
        if extra_labels >= 3:
            _signal(signals, "subdomains", "The address stacks many sub-names in front of the real domain.", 10,
                    "warning", "address")

    path_and_query = final_url.split(final_host, 1)[-1] if final_host in final_url else ""
    decoded_path = unquote(path_and_query)
    if _EMAIL_IN_URL.search(decoded_path):
        _signal(signals, "email_in_link",
                "The link carries an email address, a trick used to pre-fill your login on a fake page.",
                15, "warning", "address")
    if not any(item["key"] == "brand_in_address" for item in signals) and owner is None:
        path_brands = [brand for brand in brands.brands_in_text(decoded_path) if not brands.is_official(final_domain, brand)]
        login_like = re.search(r"log.?in|sign.?in|verify|account|secure|update|auth|webscr|\.(?:html?|php)\b",
                               decoded_path, re.I)
        if path_brands and login_like:
            _signal(signals, "brand_in_path",
                    "The link mentions {} in its path, but the website is {}.".format(path_brands[0].name, final_domain),
                    15, "warning", "address")
    if _CMS_FOLDER.search(decoded_path) and re.search(r"\.(?:html?|php)\b", decoded_path, re.I):
        _signal(signals, "cms_folder",
                "The page is buried inside a website's system folders, which is typical of hacked sites.",
                15, "warning", "address")
    if decoded_path.find("//") > 0:
        _signal(signals, "double_slash", "The link contains a hidden '//' redirect.", 10, "warning", "address")
    if len(final_url) > 120:
        _signal(signals, "long_url", "The link is very long, which can hide where it goes.", 5, "warning", "address")

    uses_https = urlsplit(final_url).scheme == "https"
    if not uses_https:
        _signal(signals, "no_https", "The site does not use a secure (HTTPS) connection.", 15, "warning", "address")

    # Domain age from WHOIS (only when the lookup answered).
    whois_result = extraction.whois_result
    created = getattr(whois_result, "creation_date", None) if whois_result is not None else None
    age_days = _days_since(created, now)
    if free_hosting or user_content:
        # The age of weebly.com or github.io says nothing about the page someone published there.
        created, age_days = None, None
    if age_days is not None:
        if age_days < 30:
            _signal(signals, "new_domain", "The website was registered only {} day{} ago.".format(
                age_days, "" if age_days == 1 else "s"), 30, "danger", "address")
        elif age_days < 180:
            _signal(signals, "young_domain", "The website was registered recently ({} days ago).".format(age_days),
                    15, "warning", "address")

    # ------------------------------------------------------------------ the page
    identity = {"title": live["title"] if live else "", "site_name": "", "claims": {}}
    claimed, claim_evidence = None, []
    password_forms = sensitive_form = False
    soup = extraction.soup
    if soup is not None:
        page_text = live["page_text"] if live else ""
        identity = read_identity(soup, extraction.page_url, page_text)
        claimed, claim_evidence = _claimed_brand(identity, final_domain)

        forms = soup.find_all("form")
        inputs = soup.find_all("input")
        password_forms = soup.find("input", attrs={"type": re.compile("^password$", re.I)}) is not None
        for field in inputs:
            descriptor = " ".join(str(field.get(attr, "")) for attr in ("name", "id", "placeholder", "aria-label",
                                                                         "autocomplete"))
            if _SENSITIVE_FIELD.search(descriptor) or (field.get("autocomplete") or "").startswith("cc-"):
                sensitive_form = True
                break
        if live and live.get("external_password_form_count"):
            _signal(signals, "password_offsite",
                    "The password box sends what you type to a different website.", 35, "danger", "page")
        if password_forms and not uses_https:
            _signal(signals, "password_http", "The page asks for a password over an insecure connection.", 30,
                    "danger", "page")
        for form in forms:
            if (form.get("action") or "").strip().lower().startswith("mailto:"):
                _signal(signals, "mailto_form", "A form on the page emails what you type to someone.", 25, "danger", "page")
        official_page = owner is not None and not user_content and (claimed is None or claimed.key == owner.key)
        if password_forms and not official_page:
            _signal(signals, "password_form", "The page asks for a password.", 15, "warning", "page")
        if sensitive_form and not official_page:
            _signal(signals, "sensitive_form",
                    "The page asks for card numbers, PINs, one-time codes or ID numbers.", 20, "warning", "page")

        text_result = analyze_text(page_text)
        wording = [finding for finding in text_result["findings"] if finding["name"] != "threatening_language"]
        if wording and not official_page:
            _signal(signals, "page_wording",
                    "The page text " + _join_words([_WORDING.get(finding["name"], finding["description"].rstrip(".").lower())
                                                    for finding in wording]) + ".",
                    min(25, sum(int(finding["weight"]) for finding in wording)), "warning", "page")
        if len(page_text) < 200 and (password_forms or sensitive_form):
            _signal(signals, "thin_page", "The page is almost empty apart from a form to fill in.", 10, "warning", "page")
        refresh = soup.find("meta", attrs={"http-equiv": re.compile("^refresh$", re.I)})
        if refresh and "url=" in (refresh.get("content") or "").lower():
            target = refresh["content"].split("=", 1)[-1].strip(" '\"")
            if extraction._is_external(target):
                _signal(signals, "meta_refresh", "The page automatically forwards you to another website.", 10,
                        "warning", "page")
        if extraction.values.get("IframeRedirection") == -1:
            _signal(signals, "hidden_iframe", "The page contains a hidden frame.", 10, "warning", "page")
        if extraction.values.get("DisableRightClick") == -1:
            _signal(signals, "right_click", "The page blocks right-clicking, a trick to stop inspection.", 5,
                    "warning", "page")

    # ------------------------------------------------------------------ brand and logo comparison
    brand_source = "page" if claimed else None
    brand = claimed
    if brand is None:
        for host in (final_host, extraction.host):
            found = [item for item in brands.brands_in_host(host) if not brands.is_official(registered_domain(host), item)
                     and any(sig["key"] == "brand_in_address" for sig in signals)]
            look = brands.lookalike_of(registered_domain(host))
            if found or look:
                brand = found[0] if found else look[0]
                brand_source = "address"
                break
    if brand is None and owner is not None:
        brand, brand_source = owner, "domain"

    official = brand is not None and brands.is_official(final_domain, brand) and not user_content
    impersonation = claimed is not None and not official

    if impersonation:
        # Blogs, resellers and partner pages also use a brand's name. It is impersonation when the page
        # asks for private details, or the address itself is built to look like the brand.
        address_fakes_brand = any(item["key"] in ("brand_in_address", "lookalike") for item in signals)
        if password_forms or sensitive_form or address_fakes_brand:
            _signal(signals, "impersonation",
                    "This page presents itself as {} (from its {}), but it is not on {}'s website ({}).".format(
                        claimed.name, ", ".join(claim_evidence[:3]), claimed.name, claimed.main_domain),
                    45, "danger", "brand")
        else:
            _signal(signals, "brand_claim",
                    "The page uses {}'s name but is not on {}. Fine for a blog or partner site, but don't sign in "
                    "to {} from here.".format(claimed.name, claimed.main_domain, claimed.name),
                    15, "warning", "brand")

    logo = live["logo"] if live else None
    page_logo_bytes = _bytes_from_data_uri(logo.get("image_data_uri") if logo else None)
    logo_compare = None
    if brand is not None and not official:
        official_bytes = None
        try:
            official_bytes = _official_icon_bytes(brand)
        except Exception:
            logger.exception("Fetching the official logo failed")
        comparison = compare_logos(page_logo_bytes, official_bytes) if page_logo_bytes and official_bytes else None
        logo_compare = {
            "official_logo": _data_uri(official_bytes) if official_bytes else None,
            "official_source": brand.official_icon_url,
            "similarity": comparison["similarity"] if comparison else None,
            "match": bool(comparison and comparison["match"]),
            "note": None if comparison else (
                "The page shows no logo we could read." if not page_logo_bytes
                else "The official logo could not be downloaded for comparison."),
        }
        if logo_compare["match"] and claimed is not None and not any(item["key"] == "impersonation" for item in signals):
            signals[:] = [item for item in signals if item["key"] != "brand_claim"]
            _signal(signals, "impersonation",
                    "This page presents itself as {} (from its {}), but it is not on {}'s website ({}).".format(
                        claimed.name, ", ".join(claim_evidence[:3]), claimed.name, claimed.main_domain),
                    45, "danger", "brand")
        if logo_compare["match"]:
            _signal(signals, "logo_copied",
                    "The page uses {}'s real logo ({}% match) on a website {} does not own.".format(
                        brand.name, comparison["similarity"], brand.name),
                    30, "danger", "brand")

    # The same fact ("uses the brand's name") must not be counted twice.
    if any(item["key"] == "brand_claim" for item in signals):
        signals[:] = [item for item in signals if item["key"] != "brand_in_name"]

    # ------------------------------------------------------------------ model
    model = None
    if prediction:
        probability = float(prediction["phishing_probability"])
        model = {"probability": probability, "profile": prediction.get("profile_description", "")}
        points = round(40 * probability)
        if points >= 5:
            _signal(signals, "model",
                    "Our machine-learning model rates the site {:.0f}% likely to be phishing.".format(probability * 100),
                    points, "danger" if probability >= 0.8 else "warning", "model")

    # ------------------------------------------------------------------ known-bad lists
    listed = None
    if use_feeds:
        established = bool(official or popular or owner is not None)
        try:
            listed = (threat_feeds.lookup(final_url, final_host, established)
                      or threat_feeds.lookup(extraction.url, extraction.host,
                                             bool(brands.owner_of(extraction.domain)) or brands.is_popular(
                                                 extraction.host, extraction.domain)))
        except Exception:
            logger.exception("Threat feed lookup failed")
        if listed:
            what = "malware links" if listed["feed"] == "URLhaus" else "phishing sites"
            where = "This link" if listed["match"] == "link" else "This website"
            _signal(signals, "known_bad",
                    "{} is on {}, a public list of reported {}.".format(where, listed["feed"], what),
                    70, "danger", "address")

    # ------------------------------------------------------------------ address model
    # Trained on 400,000 real links. Established sites (official brand domains, the 100,000 most
    # visited sites) are not scored by it: a login path there is normal.
    address_probability = None
    if not official and not popular and owner is None:
        try:
            address_probability = address_model.phishing_probability(final_url)
        except Exception:
            logger.exception("Address model failed")
        if address_probability is not None:
            percent = round(address_probability * 100)
            text = "Our address model, trained on 400,000 real links, rates this address {}% likely to be phishing.".format(percent)
            if address_probability >= ADDRESS_STRONG:
                _signal(signals, "address_model", text, 60, "danger", "model")
            elif address_probability >= ADDRESS_DANGER:
                _signal(signals, "address_model", text, 40, "danger", "model")
            elif address_probability >= ADDRESS_WARNING:
                _signal(signals, "address_model", text, 25, "warning", "model")
            elif address_probability >= ADDRESS_CAUTION:
                _signal(signals, "address_model", text, 15, "warning", "model")

    # ------------------------------------------------------------------ good signs
    if official:
        good.append("This is {}'s official website ({}).".format(brand.name, final_domain))
    elif popular:
        good.append("{} is one of the 100,000 most visited websites.".format(final_domain))
    if uses_https and live and live.get("uses_https") and not any(item["key"] == "tls" for item in signals):
        good.append("The connection is encrypted (valid HTTPS certificate). Note that many scam sites have one too.")
    if age_days is not None and age_days >= 730:
        good.append("The website has existed for {} years.".format(age_days // 365))
    if soup is not None and not password_forms and not sensitive_form:
        good.append("The page does not ask for passwords or payment details.")

    # ------------------------------------------------------------------ score
    # A "good sign" next to proof of impersonation only confuses, so strong warnings drop the weak ones.
    if any(item["severity"] == "danger" for item in signals):
        good = [text for text in good if "machine-learning" not in text and "HTTPS" not in text]

    dangers = [item for item in signals if item["severity"] == "danger"]
    warnings = [item for item in signals if item["severity"] == "warning"]
    score = sum(item["points"] for item in signals)
    if age_days is not None and age_days >= 730:
        score -= 10
    if len(dangers) >= 2:
        score = max(score, 70)
    elif dangers and warnings:
        score = max(score, PHISHING_FROM)
    elif dangers:
        score = max(score, 40)
    if impersonation and (password_forms or sensitive_form or (logo_compare and logo_compare["match"])):
        score = max(score, 85)
    if official and not dangers:
        score = min(score, 10)
    elif popular and not dangers:
        score = min(score, 20)
    score = max(0, min(100, score))

    level = "high" if score >= PHISHING_FROM else ("elevated" if score >= SAFE_BELOW else "low")
    signals.sort(key=lambda item: (item["severity"] != "danger", -item["points"]))

    impersonated = claimed if any(item["key"] == "impersonation" for item in signals) else None
    if listed and impersonated is None:
        headline_override = "This link is on a public list of reported {}.".format(
            "malware links" if listed["feed"] == "URLhaus" else "phishing sites")
    else:
        headline_override = None
    headline, advice = _explain(level, signals, impersonated, official and brand, fetch_error)
    if headline_override:
        headline = headline_override
    return {
        "url": extraction.url,
        "final_url": final_url,
        "host": final_host,
        "domain": final_domain,
        "score": score,
        "level": level,
        "label": LEVEL_LABELS[level],
        "headline": headline,
        "advice": advice,
        "fetched": live is not None,
        "fetch_error": str(fetch_error) if fetch_error and live is None else None,
        "http_status": live["http_status"] if live else None,
        "site": {
            "title": identity.get("title") or (live["title"] if live else ""),
            "site_name": identity.get("site_name", ""),
            "logo": logo.get("image_data_uri") if logo else None,
            "uses_https": uses_https,
            "domain_age_days": age_days,
            "registered": created.date().isoformat() if isinstance(created, datetime) else None,
            "redirected": extraction.domain != final_domain,
            "has_password_form": password_forms,
        },
        "brand": None if brand is None else {
            "key": brand.key,
            "name": brand.name,
            "main_domain": brand.main_domain,
            "domains": list(brand.domains[:6]),
            "official": official,
            "source": brand_source,
            "evidence": claim_evidence,
        },
        "logo_compare": logo_compare,
        "signals": signals,
        "good_signs": good,
        "model": model,
        "address_model": None if address_probability is None else round(address_probability, 4),
        "listed": listed,
        "checked_at": now.isoformat(timespec="seconds"),
    }


def live_analysis_shorteners():
    from feature import _SHORTENERS
    return _SHORTENERS


def _explain(level, signals, impersonated, official_brand, fetch_error) -> Tuple[str, str]:
    if impersonated is not None:
        headline = "This page pretends to be {} but is not {}'s real website.".format(impersonated.name, impersonated.name)
    elif level == "high":
        headline = "This link shows strong signs of phishing."
    elif level == "elevated":
        headline = "This link has warning signs. Be careful."
    elif official_brand:
        headline = "This is {}'s official website.".format(official_brand.name)
    else:
        headline = "We found no signs of phishing."

    if level == "high":
        advice = "Do not enter passwords, card details or codes on this site. Close it and open the real website yourself."
    elif level == "elevated":
        advice = "Don't sign in or pay from this link. If it claims to be a company you use, type their address yourself."
    else:
        advice = "Still check the address before signing in, and never share one-time codes."
    if fetch_error is not None:
        advice = "We could not open the page ({}), so this result is based on the link alone. ".format(
            str(fetch_error).rstrip(".").lower()) + advice
    return headline, advice


def to_summary(result: Dict) -> Dict[str, object]:
    """History/API summary in the shared {overall_level, overall_label, modules, counts} shape."""
    level = result["level"]
    cards = [{
        "title": "Risk score",
        "status": "done",
        "level": level,
        "headline": "{}: {} of 100. {}".format(result["label"], result["score"], result["headline"]),
        "details": [item["text"] for item in result["signals"]] or ["No warning signs found."],
    }]
    brand = result.get("brand")
    if brand:
        compare = result.get("logo_compare") or {}
        if brand["official"]:
            brand_line, brand_level = "Official {} website ({}).".format(brand["name"], result["domain"]), "low"
        else:
            brand_line = "Looks like {} but is on {}, not {}.".format(brand["name"], result["domain"], brand["main_domain"])
            brand_level = "high" if brand["source"] == "page" or compare.get("match") else "elevated"
        details = []
        if brand.get("evidence"):
            details.append("Brand seen in: {}.".format(", ".join(brand["evidence"])))
        if compare.get("similarity") is not None:
            details.append("Logo similarity to the official {} logo: {}%.".format(brand["name"], compare["similarity"]))
        elif compare.get("note"):
            details.append(compare["note"])
        cards.append({"title": "Brand and logo comparison", "status": "done", "level": brand_level,
                      "headline": brand_line, "details": details})
    if result.get("good_signs"):
        cards.append({"title": "Good signs", "status": "done", "level": "low",
                      "headline": "{} good sign{}".format(len(result["good_signs"]), "" if len(result["good_signs"]) == 1 else "s"),
                      "details": list(result["good_signs"])})
    return {
        "overall_level": level,
        "overall_label": result["label"],
        "score": result["score"],
        "reasons": [item["text"] for item in result["signals"]],
        "modules": cards,
        "counts": {name: sum(1 for card in cards if card["level"] == name) for name in ("high", "elevated", "low")},
    }
