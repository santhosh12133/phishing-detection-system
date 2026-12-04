"""URL and page features for the Gradient Boosting URL model.

Every feature follows the definitions of the UCI "Phishing Websites" dataset that the model is
trained on (Mohammad, Thabtah and McCluskey), using the dataset's encoding:
1 = legitimate-looking, 0 = suspicious, -1 = phishing-looking.

A feature that cannot be measured is recorded as ``None`` ("unavailable") instead of being filled
with a made-up value. The model layer (url_model.py) then uses a model that was trained without
that feature, so the prediction never depends on a guess.

The page is retrieved with the same bounded, public-address-only fetcher as the live analyzer, so
this module cannot be used to reach internal networks.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

import live_analysis
import whois_lookup

FEATURE_NAMES: Tuple[str, ...] = (
    "UsingIP", "LongURL", "ShortURL", "Symbol@", "Redirecting//", "PrefixSuffix-", "SubDomains",
    "HTTPS", "DomainRegLen", "Favicon", "NonStdPort", "HTTPSDomainURL", "RequestURL", "AnchorURL",
    "LinksInScriptTags", "ServerFormHandler", "InfoEmail", "AbnormalURL", "WebsiteForwarding",
    "StatusBarCust", "DisableRightClick", "UsingPopupWindow", "IframeRedirection", "AgeofDomain",
    "DNSRecording", "WebsiteTraffic", "PageRank", "GoogleIndex", "LinksPointingToPage", "StatsReport",
)

FEATURE_LABELS: Dict[str, str] = {
    "UsingIP": "IP address used as the host",
    "LongURL": "URL length",
    "ShortURL": "URL shortening service",
    "Symbol@": "'@' symbol in the URL",
    "Redirecting//": "'//' redirect inside the path",
    "PrefixSuffix-": "Hyphen in the domain name",
    "SubDomains": "Number of subdomains",
    "HTTPS": "HTTPS with a verified certificate",
    "DomainRegLen": "Domain registration length",
    "Favicon": "Favicon loaded from another domain",
    "NonStdPort": "Non-standard port",
    "HTTPSDomainURL": "'https' token inside the domain name",
    "RequestURL": "Share of images/media loaded from other domains",
    "AnchorURL": "Share of links that leave the site or go nowhere",
    "LinksInScriptTags": "Share of scripts/stylesheets from other domains",
    "ServerFormHandler": "Where forms submit their data",
    "InfoEmail": "Form that submits to an email address",
    "AbnormalURL": "Host name missing from the WHOIS record",
    "WebsiteForwarding": "Number of redirects",
    "StatusBarCust": "Status-bar customisation (onmouseover)",
    "DisableRightClick": "Right-click disabled",
    "UsingPopupWindow": "Pop-up or prompt window",
    "IframeRedirection": "Invisible iframe",
    "AgeofDomain": "Domain age of at least six months",
    "DNSRecording": "WHOIS/DNS record exists",
    "WebsiteTraffic": "Website traffic rank",
    "PageRank": "PageRank",
    "GoogleIndex": "Indexed by Google",
    "LinksPointingToPage": "Links pointing to the page",
    "StatsReport": "Host or IP on the dataset's blocklist",
}

# Signals that depend on services which no longer exist (Alexa rank, PageRank) or need a paid
# search/backlink API. They are never guessed.
_EXTERNAL_SERVICE_FEATURES = ("WebsiteTraffic", "PageRank", "GoogleIndex", "LinksPointingToPage")

_SHORTENERS = frozenset(
    """bit.ly bitly.com goo.gl shorte.st go2l.ink x.co ow.ly t.co tinyurl.com tr.im is.gd cli.gs
    yfrog.com migre.me ff.im tiny.cc url4.eu twit.ac su.pr twurl.nl snipurl.com short.to budurl.com
    ping.fm post.ly just.as bkite.com snipr.com fic.kr loopt.us doiop.com short.ie kl.am wp.me
    rubyurl.com om.ly to.ly bit.do lnkd.in db.tt qr.ae adf.ly cur.lv ity.im q.gs po.st bc.vc
    twitthis.com u.to j.mp buzurl.com cutt.us u.bb yourls.org prettylinkpro.com scrnch.me
    filoops.info vzturl.com qr.net 1url.com tweez.me v.gd link.zip.net cutt.ly rb.gy shorturl.at
    t.ly rebrand.ly tiny.one buff.ly s.id qrco.de""".split()
)

# Hosts and IP addresses listed in the dataset's "statistical report" feature.
_REPORTED_DOMAINS = frozenset(
    "at.ua usa.cc baltazarpresentes.com.br pe.hu esy.es hol.es sweddy.com myjino.ru 96.lt ow.ly".split()
)
_REPORTED_IPS = frozenset(
    """146.112.61.108 213.174.157.151 121.50.168.88 192.185.217.116 78.46.211.158 181.174.165.13
    46.242.145.103 121.50.168.40 83.125.22.219 46.242.145.98 107.151.148.44 107.151.148.107
    64.70.19.203 199.184.144.27 107.151.148.108 107.151.148.109 119.28.52.61 54.83.43.69
    52.69.166.231 216.58.192.225 118.184.25.86 67.208.74.71 23.253.126.58 104.239.157.210
    175.126.123.219 141.8.224.221 10.10.10.10 43.229.108.32 103.232.215.140 69.172.201.153
    216.218.185.162 54.225.104.146 103.243.24.98 199.59.243.120 31.170.160.61 213.19.128.77
    62.113.226.131 208.100.26.234 195.16.127.102 195.16.127.157 34.196.13.28 103.224.212.222
    172.217.4.225 54.72.9.51 192.64.147.141 198.200.56.183 23.253.164.103 52.48.191.26
    52.214.197.72 87.98.255.18 209.99.17.27 216.38.62.18 104.130.124.96 47.89.58.141
    54.86.225.156 54.82.156.19 37.157.192.102 204.11.56.48 110.34.231.42""".split()
)

# Common two-part public suffixes, so "example.co.in" is treated like "example.com".
_MULTI_PART_SUFFIXES = frozenset(
    """co.uk ac.uk gov.uk org.uk me.uk net.uk ltd.uk plc.uk com.au net.au org.au edu.au gov.au
    co.in net.in org.in gov.in ac.in edu.in nic.in res.in firm.in gen.in ind.in co.jp ne.jp or.jp
    ac.jp go.jp com.br net.br org.br gov.br com.cn net.cn org.cn gov.cn com.mx org.mx gob.mx co.za
    org.za gov.za co.nz org.nz govt.nz com.sg edu.sg gov.sg com.my gov.my com.tr gov.tr com.sa
    gov.sa co.kr or.kr go.kr com.hk gov.hk com.tw gov.tw com.pk gov.pk com.ng gov.ng co.id go.id
    co.th go.th com.ar com.co com.pe com.ph com.vn com.eg com.bd com.np com.lk co.ke co.il ac.il
    com.ua co.ua""".split()
)

_MAX_PAGE_BYTES = 1_000_000


class URLFeatureError(ValueError):
    """The submitted value cannot be analyzed as a website URL."""


def _host_is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # Integer ("3232235521"), hex ("0xC0A80001") and dotted hex/octal forms that browsers accept.
    if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}", host, re.I):
        return True
    return False


def registered_domain(host: str) -> str:
    """Approximate the registrable domain (eTLD+1), e.g. mail.google.co.in -> google.co.in."""
    host = host.lower().rstrip(".")
    if not host or _host_is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if ".".join(labels[-2:]) in _MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _ratio_band(part: int, total: int, low: float, high: float) -> int:
    """Map a percentage of risky items to 1 (< low), 0 (low..high) or -1 (>= high)."""
    if total == 0:
        return 1
    percentage = part * 100.0 / total
    if percentage < low:
        return 1
    if percentage < high:
        return 0
    return -1


class FeatureExtraction:
    """Extract the dataset's 30 features for one submitted URL.

    ``fetch`` and ``whois`` are injectable for testing. ``fetch(url)`` must behave like
    ``live_analysis._fetch_resource`` and ``whois(domain)`` like ``whois_lookup.lookup``.
    """

    def __init__(
        self,
        url: str,
        fetch: Optional[Callable[[str], "live_analysis._FetchedResource"]] = None,
        whois: Optional[Callable[[str], Optional[whois_lookup.WhoisResult]]] = None,
        now: Optional[datetime] = None,
    ) -> None:
        self.url = self._prepare_url(url)
        parsed = urlsplit(self.url)
        try:
            self.port = parsed.port
        except ValueError as error:
            raise URLFeatureError("The URL contains an invalid port number.") from error
        self.scheme = parsed.scheme.lower()
        self.host = (parsed.hostname or "").lower().rstrip(".")
        if not self.host:
            raise URLFeatureError("Enter a URL with a valid website host name.")
        try:
            self.host = self.host.encode("idna").decode("ascii") if not _host_is_ip(self.host) else self.host
        except UnicodeError as error:
            raise URLFeatureError("The website host name is invalid.") from error
        self.domain = registered_domain(self.host)
        self.now = now or datetime.now(timezone.utc)

        self.page: Optional[live_analysis._FetchedResource] = None
        self.page_error: Optional[str] = None
        self.tls_error = False
        self.soup: Optional[BeautifulSoup] = None
        self.html = ""
        self._fetch_page(fetch or live_analysis._fetch_resource)

        self.whois_result: Optional[whois_lookup.WhoisResult] = None
        self.whois_error: Optional[str] = None
        self._lookup_whois(whois or whois_lookup.lookup)

        self.values: Dict[str, Optional[int]] = {name: None for name in FEATURE_NAMES}
        self._compute()
        self.features: List[Optional[int]] = [self.values[name] for name in FEATURE_NAMES]

    # ----------------------------------------------------------------- inputs

    @staticmethod
    def _prepare_url(url: str) -> str:
        value = (url or "").strip()
        if not value or len(value) > 2048 or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise URLFeatureError("Enter a valid website URL.")
        if "://" not in value:
            value = "https://" + value
        scheme = value.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            raise URLFeatureError("Only HTTP and HTTPS website links can be analyzed.")
        return value

    def _fetch_page(self, fetch: Callable) -> None:
        if self.port is not None and self.port not in (80, 443):
            self.page_error = "The page was not fetched because the URL uses a non-standard port."
            return
        try:
            page = fetch(self.url, _MAX_PAGE_BYTES)
        except live_analysis.LiveAnalysisError as error:
            self.page_error = str(error)
            self.tls_error = getattr(error, "reason", "") == "tls_verify"
            return
        self.page = page
        content_type = page.content_type.split(";", 1)[0].strip().lower()
        if content_type not in ("text/html", "application/xhtml+xml"):
            self.page_error = "The link did not return an HTML page, so page-content checks were skipped."
            return
        if not 200 <= page.status < 300:
            self.page_error = "The website answered with HTTP {}, so page-content checks were skipped.".format(
                page.status
            )
            return
        self.html = page.body.decode("utf-8", errors="replace")
        self.soup = BeautifulSoup(self.html, "html.parser")

    def _lookup_whois(self, lookup: Callable) -> None:
        if _host_is_ip(self.host):
            self.whois_error = "WHOIS is not available for an IP address."
            return
        try:
            self.whois_result = lookup(self.domain)
        except Exception:  # A lookup must never break the URL check.
            self.whois_result = None
        if self.whois_result is None:
            self.whois_error = "The WHOIS lookup was unavailable or timed out."

    # ------------------------------------------------------------- helpers

    @property
    def page_url(self) -> str:
        return self.page.url if self.page else self.url

    def _is_external(self, reference: str) -> bool:
        """True when a link/resource points to a different registrable domain."""
        reference = (reference or "").strip()
        if not reference:
            return False
        try:
            absolute = urljoin(self.page_url, reference)
            target = urlsplit(absolute)
            target_host = (target.hostname or "").lower()
        except ValueError:
            return True
        if target.scheme.lower() not in ("http", "https"):
            return False
        return bool(target_host) and registered_domain(target_host) != registered_domain(
            urlsplit(self.page_url).hostname or self.host
        )

    # ------------------------------------------------------------ features

    def _compute(self) -> None:
        values = self.values
        url = self.url

        values["UsingIP"] = -1 if _host_is_ip(self.host) else 1
        values["LongURL"] = 1 if len(url) < 54 else (0 if len(url) <= 75 else -1)
        values["ShortURL"] = -1 if self.domain in _SHORTENERS or self.host in _SHORTENERS else 1
        values["Symbol@"] = -1 if "@" in url else 1
        values["Redirecting//"] = -1 if url.rfind("//") > 6 else 1
        domain_label = self.domain.split(".", 1)[0]
        values["PrefixSuffix-"] = -1 if "-" in domain_label else 1
        values["SubDomains"] = self._subdomains()
        values["HTTPS"] = self._https()
        values["NonStdPort"] = -1 if self.port is not None and self.port not in (80, 443) else 1
        values["HTTPSDomainURL"] = -1 if "https" in self.host else 1
        values["StatsReport"] = self._stats_report()

        if self.page is not None:
            values["WebsiteForwarding"] = 0 if self.page.redirects <= 1 else 1
        if self.soup is not None:
            values["Favicon"] = self._favicon()
            values["RequestURL"] = self._request_url()
            values["AnchorURL"] = self._anchor_url()
            values["LinksInScriptTags"] = self._links_in_tags()
            values["ServerFormHandler"] = self._server_form_handler()
            values["InfoEmail"] = self._info_email()
            values["StatusBarCust"] = self._status_bar()
            values["DisableRightClick"] = self._right_click()
            values["UsingPopupWindow"] = self._popup()
            values["IframeRedirection"] = self._iframe()

        if self.whois_result is not None:
            values["DNSRecording"] = 1 if self.whois_result.found else -1
            values["AgeofDomain"] = self._age_of_domain()
            values["DomainRegLen"] = self._registration_length()
            values["AbnormalURL"] = self._abnormal_url()

        for name in _EXTERNAL_SERVICE_FEATURES:
            values[name] = None

    def _subdomains(self) -> int:
        if _host_is_ip(self.host):
            return -1
        host = self.host[4:] if self.host.startswith("www.") else self.host
        extra_labels = max(0, len(host.split(".")) - len(self.domain.split(".")))
        if extra_labels == 0:
            return 1
        if extra_labels == 1:
            return 0
        return -1

    def _https(self) -> int:
        # The dataset's feature is the *final* SSL state, so follow redirects when the page was fetched.
        if self.page is not None:
            final_scheme = urlsplit(self.page.url).scheme.lower()
            if final_scheme == "https":
                return 1 if self.page.tls_verified else 0
            return -1
        if self.scheme != "https":
            return -1
        if self.tls_error:
            return 0  # HTTPS offered, but the certificate is not trusted.
        return 1

    def _stats_report(self) -> int:
        if self.domain in _REPORTED_DOMAINS or self.host in _REPORTED_IPS:
            return -1
        addresses = self.page.addresses if self.page is not None else []
        if any(address in _REPORTED_IPS for address in addresses):
            return -1
        return 1

    def _favicon(self) -> int:
        for link in self.soup.find_all("link", href=True):
            rel = " ".join(link.get("rel", [])).lower()
            if "icon" in rel and self._is_external(link["href"]):
                return -1
        return 1

    def _request_url(self) -> int:
        sources = [
            tag.get("src", "")
            for tag in self.soup.find_all(["img", "audio", "video", "embed", "iframe", "source"], src=True)
        ]
        external = sum(1 for source in sources if self._is_external(source))
        # The dataset only uses 1 and -1 here: under 22% external is legitimate.
        return 1 if _ratio_band(external, len(sources), 22.0, 61.0) == 1 else -1

    def _anchor_url(self) -> int:
        anchors = [anchor.get("href", "").strip() for anchor in self.soup.find_all("a", href=True)]
        if not anchors:
            return 0  # Script-rendered pages often have no anchors in their HTML: suspicious, not proof.
        unsafe = 0
        for href in anchors:
            lowered = href.lower()
            if (
                not href
                or lowered.startswith("#")
                or lowered.startswith("javascript:")
                or lowered.startswith("mailto:")
                or self._is_external(href)
            ):
                unsafe += 1
        return _ratio_band(unsafe, len(anchors), 31.0, 67.0)

    def _links_in_tags(self) -> int:
        references = [tag.get("href", "") for tag in self.soup.find_all("link", href=True)]
        references += [tag.get("src", "") for tag in self.soup.find_all("script", src=True)]
        external = sum(1 for reference in references if self._is_external(reference))
        return _ratio_band(external, len(references), 17.0, 81.0)

    def _server_form_handler(self) -> int:
        forms = self.soup.find_all("form")
        if not forms:
            return 1
        worst = 1
        for form in forms:
            action = (form.get("action") or "").strip().lower()
            if action in ("", "about:blank"):
                return -1
            if self._is_external(action):
                worst = 0
        return worst

    def _info_email(self) -> int:
        for form in self.soup.find_all("form"):
            if (form.get("action") or "").strip().lower().startswith("mailto:"):
                return -1
        if re.search(r"\bmail\s*\(", self.html):
            return -1
        return 1

    def _status_bar(self) -> int:
        if re.search(r"window\.status\s*=|onmouseover\s*=\s*[\"'][^\"']*status", self.html, re.I):
            return -1
        return 1

    def _right_click(self) -> int:
        if re.search(r"event\.button\s*==\s*2|oncontextmenu\s*=\s*[\"']\s*return\s+false", self.html, re.I):
            return -1
        return 1

    def _popup(self) -> int:
        if re.search(r"\bwindow\.open\s*\(|\bprompt\s*\(", self.html):
            return -1
        return 1

    def _iframe(self) -> int:
        for frame in self.soup.find_all(["iframe", "frame"]):
            style = (frame.get("style") or "").replace(" ", "").lower()
            if (
                str(frame.get("frameborder", "")).strip() == "0"
                or "display:none" in style
                or "visibility:hidden" in style
                or str(frame.get("width", "")).strip() in ("0", "0px")
                or str(frame.get("height", "")).strip() in ("0", "0px")
            ):
                return -1
        return 1

    def _months_since(self, moment: Optional[datetime]) -> Optional[int]:
        if moment is None:
            return None
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        return (self.now.year - moment.year) * 12 + (self.now.month - moment.month)

    def _age_of_domain(self) -> Optional[int]:
        if not self.whois_result.found:
            return -1
        age = self._months_since(self.whois_result.creation_date)
        if age is None:
            return None
        return 1 if age >= 6 else -1

    def _registration_length(self) -> Optional[int]:
        if not self.whois_result.found:
            return -1
        remaining = self._months_since(self.whois_result.expiration_date)
        if remaining is None:
            return None
        return 1 if -remaining > 12 else -1

    def _abnormal_url(self) -> Optional[int]:
        if not self.whois_result.found:
            return -1
        names = [name.lower().rstrip(".") for name in self.whois_result.domain_names]
        if not names:
            return None
        return 1 if self.domain in names else -1

    # ------------------------------------------------------------- outputs

    def getFeaturesList(self) -> List[Optional[int]]:
        """The 30 features in dataset order; ``None`` marks an unavailable feature."""
        return list(self.features)

    def as_dict(self) -> Dict[str, Optional[int]]:
        return dict(self.values)
