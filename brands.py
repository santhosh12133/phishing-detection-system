"""Known brands, their official domains, and how to recognise them in an address or on a page.

Phishing pages copy a well-known brand's name and logo but cannot live on that brand's own
domain. This catalogue lets the link check compare "what the page says it is" with "where it
really is". Official domains are registrable domains (eTLD+1), compared with feature.registered_domain.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, Optional, Tuple


@dataclass(frozen=True)
class Brand:
    key: str
    name: str
    domains: Tuple[str, ...]          # official registrable domains; the first is the main website
    tokens: Tuple[str, ...]           # lower-case words that name the brand in addresses and text
    icon_url: Optional[str] = None    # where the official favicon is fetched from for logo comparison

    @property
    def main_domain(self) -> str:
        return self.domains[0]

    @property
    def official_icon_url(self) -> str:
        return self.icon_url or "https://www.{}/favicon.ico".format(self.main_domain)


def _brand(key, name, domains, tokens=None, icon_url=None) -> Brand:
    return Brand(key, name, tuple(domains.split()), tuple((tokens or key).split()), icon_url)


BRANDS: Tuple[Brand, ...] = (
    _brand("paypal", "PayPal", "paypal.com paypal.me paypalobjects.com paypal-community.com"),
    _brand("apple", "Apple", "apple.com icloud.com apple.co me.com mzstatic.com", "apple icloud itunes appleid"),
    _brand("microsoft", "Microsoft", "microsoft.com live.com office.com outlook.com microsoftonline.com "
           "office365.com onedrive.com hotmail.com msn.com bing.com xbox.com skype.com windows.com azure.com "
           "sharepoint.com", "microsoft outlook office365 onedrive hotmail msoffice"),
    _brand("google", "Google", "google.com google.co.in gmail.com youtube.com googleusercontent.com gstatic.com "
           "withgoogle.com googleapis.com googlevideo.com googletagmanager.com google-analytics.com "
           "googlesyndication.com googleadservices.com doubleclick.net googleblog.com blogger.com android.com "
           "chrome.com youtu.be ytimg.com goo.gl g.co", "google gmail"),
    _brand("amazon", "Amazon", "amazon.com amazon.in amazon.co.uk amazon.de amazon.ca amazon.com.au amazon.co.jp "
           "amazon.fr amazon.it amazon.es amazon.ae amazon.sa amazon.com.br amazonaws.com amazonpay.in media-amazon.com "
           "primevideo.com amazon-adsystem.com a2z.com ssl-images-amazon.com", "amazon amazonprime"),
    _brand("netflix", "Netflix", "netflix.com nflxext.com"),
    _brand("facebook", "Facebook", "facebook.com fb.com fb.me messenger.com meta.com fbcdn.net facebookmail.com", "facebook"),
    _brand("instagram", "Instagram", "instagram.com cdninstagram.com"),
    _brand("whatsapp", "WhatsApp", "whatsapp.com whatsapp.net wa.me"),
    _brand("linkedin", "LinkedIn", "linkedin.com licdn.com"),
    _brand("twitter", "X (Twitter)", "x.com twitter.com twimg.com", "twitter"),
    _brand("telegram", "Telegram", "telegram.org t.me telegram.me"),
    _brand("dropbox", "Dropbox", "dropbox.com dropboxusercontent.com db.tt"),
    _brand("docusign", "DocuSign", "docusign.com docusign.net"),
    _brand("adobe", "Adobe", "adobe.com adobelogin.com"),
    _brand("yahoo", "Yahoo", "yahoo.com yahoo.co.in yimg.com"),
    _brand("ebay", "eBay", "ebay.com ebay.in ebay.co.uk ebayimg.com"),
    _brand("steam", "Steam", "steampowered.com steamcommunity.com", "steam steampowered steamcommunity",
           "https://store.steampowered.com/favicon.ico"),
    _brand("spotify", "Spotify", "spotify.com scdn.co"),
    _brand("github", "GitHub", "github.com github.io githubusercontent.com", "github",
           "https://github.com/favicon.ico"),
    _brand("coinbase", "Coinbase", "coinbase.com"),
    _brand("binance", "Binance", "binance.com"),
    _brand("metamask", "MetaMask", "metamask.io"),
    _brand("chase", "Chase", "chase.com jpmorganchase.com"),
    _brand("wellsfargo", "Wells Fargo", "wellsfargo.com wf.com"),
    _brand("bankofamerica", "Bank of America", "bankofamerica.com bofa.com", "bankofamerica"),
    _brand("hsbc", "HSBC", "hsbc.com hsbc.co.in hsbc.co.uk"),
    _brand("citi", "Citibank", "citi.com citibank.com", "citibank"),
    _brand("amex", "American Express", "americanexpress.com aexp.com", "americanexpress amex"),
    _brand("dhl", "DHL", "dhl.com dhl.de"),
    _brand("fedex", "FedEx", "fedex.com"),
    _brand("usps", "USPS", "usps.com"),
    _brand("ups", "UPS", "ups.com"),
    _brand("sbi", "State Bank of India", "sbi.co.in onlinesbi.sbi onlinesbi.com sbicard.com sbi.bank.in "
           "bank.sbi", "sbi onlinesbi yonosbi sbicard", "https://sbi.co.in/favicon.ico"),
    _brand("hdfc", "HDFC Bank", "hdfcbank.com hdfc.com hdfcbank.net", "hdfc hdfcbank"),
    _brand("icici", "ICICI Bank", "icicibank.com icici.com", "icici icicibank"),
    _brand("axis", "Axis Bank", "axisbank.com", "axisbank"),
    _brand("kotak", "Kotak Mahindra Bank", "kotak.com kotak811.com", "kotak"),
    _brand("pnb", "Punjab National Bank", "pnbindia.in netpnb.com", "pnbindia netpnb"),
    _brand("paytm", "Paytm", "paytm.com paytmbank.com paytm.in"),
    _brand("phonepe", "PhonePe", "phonepe.com"),
    _brand("gpay", "Google Pay", "google.com", "googlepay gpay"),
    _brand("irctc", "IRCTC", "irctc.co.in", "irctc", "https://www.irctc.co.in/favicon.ico"),
    _brand("flipkart", "Flipkart", "flipkart.com"),
    _brand("airtel", "Airtel", "airtel.in airtel.com"),
    _brand("jio", "Jio", "jio.com"),
    _brand("uidai", "UIDAI (Aadhaar)", "uidai.gov.in", "uidai aadhaar aadhar", "https://uidai.gov.in/favicon.ico"),
    _brand("incometax", "Income Tax Department", "incometax.gov.in", "incometax efiling",
           "https://www.incometax.gov.in/favicon.ico"),
    _brand("epfo", "EPFO", "epfindia.gov.in", "epfo epfindia", "https://www.epfindia.gov.in/favicon.ico"),
    _brand("indiapost", "India Post", "indiapost.gov.in", "indiapost"),
)

BY_KEY: Dict[str, Brand] = {brand.key: brand for brand in BRANDS}

# token -> brand
_TOKEN_INDEX: Dict[str, Brand] = {}
for _b in BRANDS:
    for _token in _b.tokens:
        _TOKEN_INDEX.setdefault(_token, _b)

# Tokens short or common enough that they only count as a whole word, never inside a longer word.
_WHOLE_WORD_ONLY: FrozenSet[str] = frozenset(
    "sbi ups dhl usps hsbc citi amex jio pnb gpay chase steam apple adobe yahoo ebay icici hdfc kotak axis "
    "paytm airtel irctc uidai epfo".split()
)

# Brand names that are also everyday words: in a site name they say little on their own
# (star-telegram.com is a newspaper, steam-cleaning.com a cleaner).
COMMON_WORD_TOKENS: FrozenSet[str] = frozenset(
    "telegram chase steam apple ups axis citi jio adobe kotak spotify ebay amex dhl".split()
)

# Hosts on official domains where anyone can publish content, so being "on google.com" or
# "on amazonaws.com" proves nothing about who made the page.
USER_CONTENT_HOSTS: Tuple[str, ...] = (
    "sites.google.com", "docs.google.com", "forms.gle", "storage.googleapis.com", "firebasestorage.googleapis.com",
    "googleusercontent.com", "amazonaws.com", "github.io", "githubusercontent.com", "sharepoint.com",
    "onedrive.live.com", "1drv.ms", "dropboxusercontent.com", "forms.office.com", "web.core.windows.net",
    "blob.core.windows.net", "azurewebsites.net",
)

# Free website builders and hosting platforms that phishing kits are often uploaded to.
FREE_HOSTING_DOMAINS: FrozenSet[str] = frozenset(
    """000webhostapp.com weebly.com weeblysite.com wixsite.com wix.com webflow.io firebaseapp.com web.app
    pages.dev workers.dev netlify.app vercel.app herokuapp.com glitch.me repl.co replit.app replit.dev
    blogspot.com wordpress.com godaddysites.com square.site carrd.co yolasite.com jimdosite.com
    myshopify.com webnode.page ngrok.io ngrok-free.app ngrok.app trycloudflare.com surge.sh
    github.io gitlab.io azurewebsites.net onrender.com fly.dev firebaseapp.com framer.website
    mystrikingly.com site123.me wuaze.com rf.gd epizy.com infinityfreeapp.com 42web.io""".split()
)

# Top-level domains that are cheap or free and heavily used for phishing (Spamhaus / APWG reports).
RISKY_TLDS: FrozenSet[str] = frozenset(
    """xyz top tk ml ga cf gq icu buzz rest cam monster click link work live support zip mov
    country kim cyou sbs cfd bond lol shop online site website space fun pw cc ws su
    loan win bid men date review stream download racing quest beauty hair makeup""".split()
)

_HOMOGLYPHS = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"), ("5", "s"),
               ("7", "t"), ("8", "b"), ("9", "g"), ("$", "s"), ("@", "a"), ("!", "i"), ("|", "l"))


def words(text: str) -> List[str]:
    return [word for word in re.split(r"[^a-z0-9]+", (text or "").lower()) if word]


def _deglyph(value: str) -> str:
    value = value.lower()
    for fake, real in _HOMOGLYPHS:
        value = value.replace(fake, real)
    return value


def _distance_at_most_one(first: str, second: str) -> bool:
    """True when the strings differ by at most one insertion, deletion or substitution."""
    if abs(len(first) - len(second)) > 1:
        return False
    if len(first) > len(second):
        first, second = second, first
    index_first = index_second = edits = 0
    while index_first < len(first) and index_second < len(second):
        if first[index_first] != second[index_second]:
            edits += 1
            if edits > 1:
                return False
            if len(first) == len(second):
                index_first += 1
            index_second += 1
        else:
            index_first += 1
            index_second += 1
    return edits + (len(second) - index_second) <= 1


# Global brands that run a local site in almost every country (google.com.hk, amazon.de, apple.co.in).
# For these, <name>.<country> and <name>.<com|co|...>.<country> count as official. Regional brands
# (Indian banks, government sites) are matched only on the exact domains listed above.
_COUNTRY_SITE_LABELS: FrozenSet[str] = frozenset(
    """google youtube amazon apple microsoft bing paypal netflix facebook instagram whatsapp yahoo ebay
    dhl fedex hsbc citi citibank americanexpress linkedin spotify adobe dropbox""".split()
)
_COUNTRY_SECOND_LEVELS: FrozenSet[str] = frozenset("com co org net ne or ac gov edu".split())


def _country_site_of(domain: str, brand: Brand) -> bool:
    labels = domain.lower().split(".")
    if len(labels) not in (2, 3) or labels[0] not in _COUNTRY_SITE_LABELS:
        return False
    if labels[0] not in {official.split(".", 1)[0] for official in brand.domains}:
        return False
    country = labels[-1]
    if len(country) != 2 or not country.isalpha():
        return False
    return len(labels) == 2 or labels[1] in _COUNTRY_SECOND_LEVELS


def is_official(domain: str, brand: Brand) -> bool:
    return domain in brand.domains or _country_site_of(domain, brand)


def owner_of(domain: str) -> Optional[Brand]:
    """The brand that owns this registrable domain, if it is one of the catalogue's official domains."""
    for brand in BRANDS:
        if is_official(domain, brand):
            return brand
    return None


def host_mention(host: str, brand: Brand) -> Optional[str]:
    """How the brand's name appears in a host: 'word' (paypal-login.xyz), 'part' (securepaypal.top) or None."""
    labels = host.lower().split(".")
    host_words = set()
    for label in labels:
        host_words.update(words(label))
    joined = "".join(labels)
    for token in brand.tokens:
        if token in host_words:
            return "word"
    for token in brand.tokens:
        if token not in _WHOLE_WORD_ONLY and len(token) >= 5 and token in joined:
            return "part"
    return None


def is_user_content_host(host: str) -> bool:
    host = host.lower()
    return any(host == item or host.endswith("." + item) for item in USER_CONTENT_HOSTS)


def brands_in_text(text: str) -> List[Brand]:
    """Brands named in a piece of text, in order of first mention. Whole words only for short names."""
    found: List[Brand] = []
    lowered = (text or "").lower()
    compact = re.sub(r"[^a-z0-9]", "", lowered)
    tokens = set(words(lowered))
    for brand in BRANDS:
        for token in brand.tokens:
            if token in tokens or (token not in _WHOLE_WORD_ONLY and len(token) >= 5 and token in compact):
                found.append(brand)
                break
    # Multi-word names ("bank of america", "wells fargo") as written on pages.
    for brand in BRANDS:
        if brand not in found and len(brand.name.split()) > 1 and brand.name.lower() in lowered:
            found.append(brand)
    return found


def brands_in_host(host: str) -> List[Brand]:
    """Brands whose name appears in the host name, e.g. 'paypal' in paypal-login.example.xyz."""
    found: List[Brand] = []
    labels = host.lower().split(".")
    host_words = set()
    for label in labels:
        host_words.update(words(label))
    joined = "".join(labels)
    for brand in BRANDS:
        for token in brand.tokens:
            if token in host_words or (token not in _WHOLE_WORD_ONLY and len(token) >= 5 and token in joined):
                found.append(brand)
                break
    return found


# Real words and brands that sit one letter away from a catalogue name.
_NOT_LOOKALIKES: FrozenSet[str] = frozenset("finance aircel amazing googly goggles github gitlab spotty".split())


def lookalike_of(domain: str) -> Optional[Tuple[Brand, str]]:
    """A brand whose name this domain imitates with swapped letters, e.g. paypa1.com or arnazon.in.

    Returns (brand, imitated_token) or None. A domain the brand owns is never a look-alike.
    """
    label = domain.split(".", 1)[0].lower()
    if len(label) < 4:
        return None
    if owner_of(domain):
        return None
    cleaned = _deglyph(label)
    parts = [part for part in re.split(r"[-_]", cleaned) if part]
    for brand in BRANDS:
        for token in brand.tokens:
            if len(token) < 5:
                continue
            for part in parts + [cleaned.replace("-", "")]:
                if part == token:
                    if part != label.replace("-", "") and part not in words(label):
                        return brand, token  # matched only after undoing letter swaps (paypa1 -> paypal)
                    continue
                if (len(token) >= 6 and len(part) >= 5 and part not in _NOT_LOOKALIKES
                        and _distance_at_most_one(part, token)):
                    return brand, token
    return None


# ---------------------------------------------------------------------------- data-driven lists

_MODEL_DIR = __import__("pathlib").Path(__file__).resolve().parent / "model"


def _load_list(name: str) -> FrozenSet[str]:
    path = _MODEL_DIR / name
    if not path.exists():
        return frozenset()
    with path.open(encoding="utf-8") as handle:
        return frozenset(line.strip().lower() for line in handle if line.strip() and not line.startswith("#"))


# Registered domains that host many different phishing sites (anyone can publish there).
HOSTING_PLATFORMS: FrozenSet[str] = _load_list("hosting_platforms.txt") | FREE_HOSTING_DOMAINS
# The 100,000 most visited sites, with the hosting platforms above removed.
POPULAR_DOMAINS: FrozenSet[str] = _load_list("popular_domains.txt") - HOSTING_PLATFORMS


def is_hosted_page(host: str, domain: str) -> bool:
    """A page on someone's own sub-site of a hosting platform, e.g. name.github.io or x.workers.dev."""
    return domain in HOSTING_PLATFORMS and host.lower() not in (domain, "www." + domain)


def is_popular(host: str, domain: str) -> bool:
    """An established, widely visited website (and not a page hosted on a platform)."""
    return domain in POPULAR_DOMAINS and not is_hosted_page(host, domain) and not is_user_content_host(host)
