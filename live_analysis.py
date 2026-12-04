"""Bounded live-page inspection for the separate website analysis page."""

import base64
import http.client
import ipaddress
import io
import re
import socket
import ssl
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import quote, urljoin, urlsplit, urlunsplit

from bs4 import BeautifulSoup
from PIL import Image, UnidentifiedImageError

from logo_detection import LogoAnalysisError, analyze_logo
from text_analysis import analyze_text


_MAX_HTML_BYTES = 1_000_000
_MAX_IMAGE_BYTES = 1_000_000
_MAX_REDIRECTS = 4
_TIMEOUT_SECONDS = 4
_TOTAL_DEADLINE_SECONDS = 25
_MAX_TEXT_CHARS = 5000
_READ_CHUNK_BYTES = 65536
_REDIRECT_STATUSES = (301, 302, 303, 307, 308)
_LOGO_FORMATS = {"PNG": "image/png", "JPEG": "image/jpeg", "WEBP": "image/webp", "GIF": "image/gif", "ICO": "image/x-icon"}


class LiveAnalysisError(ValueError):
    """A safe, user-facing error raised while inspecting a submitted website."""

    def __init__(self, message: str, status_code: int = 400, reason: str = "") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.reason = reason


@dataclass
class _FetchedResource:
    url: str
    status: int
    content_type: str
    body: bytes
    addresses: List[str]
    location: Optional[str] = None
    redirects: int = 0
    tls_verified: bool = False


def _normalize_url(value: str) -> Tuple[str, str, int]:
    value = value.strip()
    if not value or len(value) > 2048 or any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise LiveAnalysisError("Enter a valid website URL.")

    if "://" not in value:
        value = "https://" + value

    try:
        parsed = urlsplit(value)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https"):
            raise LiveAnalysisError("Only HTTP and HTTPS website links can be analyzed.")
        if parsed.username is not None or parsed.password is not None:
            raise LiveAnalysisError("Website links must not contain a username or password.")
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise LiveAnalysisError("Enter a valid website URL.") from error

    if not hostname or "%" in hostname:
        raise LiveAnalysisError("Enter a valid website hostname.")

    try:
        try:
            normalized_host = str(ipaddress.ip_address(hostname))
        except ValueError:
            normalized_host = hostname.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise LiveAnalysisError("The website hostname is invalid.") from error

    if not normalized_host or len(normalized_host) > 253:
        raise LiveAnalysisError("The website hostname is invalid.")

    expected_port = 443 if scheme == "https" else 80
    if port is not None and port != expected_port:
        raise LiveAnalysisError("Only standard HTTP and HTTPS ports can be analyzed.")

    host_for_url = "[{}]".format(normalized_host) if ":" in normalized_host else normalized_host
    path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parsed.query, safe="/?%:@!$&'()*+,;=-._~")
    normalized_url = urlunsplit((scheme, host_for_url, path, query, ""))
    return normalized_url, normalized_host, expected_port


def _resolve_public_addresses(hostname: str, port: int) -> List[str]:
    try:
        literal_ip = ipaddress.ip_address(hostname)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if not literal_ip.is_global:
            raise LiveAnalysisError("This website resolves to a non-public address and cannot be analyzed.")
        return [str(literal_ip)]

    try:
        records = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as error:
        raise LiveAnalysisError("The website hostname could not be resolved.", 502) from error

    addresses = []
    for record in records:
        address = record[4][0].split("%", 1)[0]
        try:
            parsed_address = ipaddress.ip_address(address)
        except ValueError as error:
            raise LiveAnalysisError("The website returned an invalid network address.", 502) from error
        if not parsed_address.is_global:
            raise LiveAnalysisError("This website resolves to a non-public address and cannot be analyzed.")
        normalized_address = str(parsed_address)
        if normalized_address not in addresses:
            addresses.append(normalized_address)

    if not addresses:
        raise LiveAnalysisError("The website hostname has no usable public address.", 502)
    return addresses[:8]


def _remaining(deadline: Optional[float]) -> float:
    if deadline is None:
        return float(_TIMEOUT_SECONDS)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise LiveAnalysisError("The website took too long to respond.", 504, "timeout")
    return min(float(_TIMEOUT_SECONDS), remaining)


def _request_once(url: str, max_bytes: int, deadline: Optional[float] = None) -> _FetchedResource:
    normalized_url, hostname, port = _normalize_url(url)
    parsed = urlsplit(normalized_url)
    addresses = _resolve_public_addresses(hostname, port)
    last_error = None
    connection = None
    # Connect only to an address that passed the public-address check (pins the DNS answer).
    for address in addresses:
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        candidate = socket.socket(family, socket.SOCK_STREAM)
        candidate.settimeout(_remaining(deadline))
        try:
            candidate.connect((address, port))
            connection = candidate
            break
        except OSError as error:
            last_error = error
            candidate.close()

    if connection is None:
        raise LiveAnalysisError("The website could not be reached.", 502, "unreachable") from last_error

    tls_verified = False
    if parsed.scheme == "https":
        try:
            connection = ssl.create_default_context().wrap_socket(connection, server_hostname=hostname)
            tls_verified = True
        except ssl.SSLCertVerificationError as error:
            connection.close()
            raise LiveAnalysisError(
                "The website's security certificate could not be verified.", 502, "tls_verify"
            ) from error
        except (OSError, ssl.SSLError) as error:
            connection.close()
            raise LiveAnalysisError(
                "A secure connection to the website could not be established.", 502, "tls"
            ) from error

    host_header = "[{}]".format(hostname) if ":" in hostname else hostname
    request_target = parsed.path or "/"
    if parsed.query:
        request_target += "?" + parsed.query
    request_bytes = (
        "GET {} HTTP/1.1\r\n"
        "Host: {}\r\n"
        "User-Agent: PhishingResearchLiveAnalyzer/1.1\r\n"
        "Accept: text/html,application/xhtml+xml,image/*;q=0.8,*/*;q=0.1\r\n"
        "Accept-Encoding: identity\r\n"
        "Connection: close\r\n\r\n"
    ).format(request_target, host_header).encode("ascii")

    response = None
    try:
        connection.settimeout(_remaining(deadline))
        connection.sendall(request_bytes)
        response = http.client.HTTPResponse(connection)
        response.begin()
        content_length = response.getheader("Content-Length")
        if content_length:
            try:
                declared_length = int(content_length)
            except ValueError:
                declared_length = 0
            if declared_length > max_bytes and response.status not in _REDIRECT_STATUSES:
                raise LiveAnalysisError("The page is larger than the allowed analysis limit.", 413)

        if response.status in _REDIRECT_STATUSES:
            return _FetchedResource(
                normalized_url,
                response.status,
                response.getheader("Content-Type", "") or "",
                b"",
                addresses,
                response.getheader("Location"),
                tls_verified=tls_verified,
            )

        content_encoding = (response.getheader("Content-Encoding") or "identity").lower()
        if content_encoding not in ("", "identity"):
            raise LiveAnalysisError("The website returned an unsupported compressed response.", 502)

        # Read in chunks so the overall deadline also bounds slow ("drip-fed") responses.
        chunks = []
        received = 0
        while True:
            connection.settimeout(_remaining(deadline))
            chunk = response.read(_READ_CHUNK_BYTES)
            if not chunk:
                break
            received += len(chunk)
            if received > max_bytes:
                raise LiveAnalysisError("The page is larger than the allowed analysis limit.", 413)
            chunks.append(chunk)
        return _FetchedResource(
            normalized_url,
            response.status,
            response.getheader("Content-Type", "") or "",
            b"".join(chunks),
            addresses,
            tls_verified=tls_verified,
        )
    except LiveAnalysisError:
        raise
    except socket.timeout as error:
        raise LiveAnalysisError("The website took too long to respond.", 504, "timeout") from error
    except (OSError, ssl.SSLError, http.client.HTTPException, UnicodeError) as error:
        raise LiveAnalysisError("The website response could not be read.", 502) from error
    finally:
        if response is not None:
            response.close()
        connection.close()


def _fetch_resource(
    url: str,
    max_bytes: int,
    deadline: Optional[float] = None,
    same_origin_only: bool = False,
) -> _FetchedResource:
    """Fetch one resource, revalidating every redirect hop before connecting to it."""
    if deadline is None:
        deadline = time.monotonic() + _TOTAL_DEADLINE_SECONDS
    current_url, _, _ = _normalize_url(url)
    first_origin = _origin(current_url)
    for redirect_count in range(_MAX_REDIRECTS + 1):
        resource = _request_once(current_url, max_bytes, deadline)
        if resource.status not in _REDIRECT_STATUSES:
            resource.redirects = redirect_count
            return resource
        if redirect_count == _MAX_REDIRECTS:
            raise LiveAnalysisError("The website redirected too many times.", 502)

        location = resource.location
        if not location:
            raise LiveAnalysisError("The website returned an invalid redirect.", 502)
        current_url = _safe_join(resource.url, location.strip())
        if not current_url:
            raise LiveAnalysisError("The website returned an invalid redirect.", 502)
        if same_origin_only and _origin(current_url) != first_origin:
            raise LiveAnalysisError("The resource redirected to a different website.", 502, "cross_origin")
    raise LiveAnalysisError("The website could not be analyzed.", 502)


def _same_origin(first_url: str, second_url: str) -> bool:
    try:
        return _origin(first_url) == _origin(second_url)
    except ValueError:
        return False


def _safe_join(base_url: str, reference: str) -> str:
    try:
        return urljoin(base_url, reference)
    except ValueError:
        return ""


def _logo_candidates(soup: BeautifulSoup, page_url: str) -> List[str]:
    candidates = []
    for link in soup.find_all("link", href=True):
        rel = " ".join(link.get("rel", [])).lower()
        if "icon" in rel or "apple-touch-icon" in rel:
            candidates.append(_safe_join(page_url, link["href"]))

    for image in soup.find_all("img", src=True):
        hints = " ".join(
            [
                image.get("alt", ""),
                image.get("id", ""),
                " ".join(image.get("class", [])),
                image.get("src", ""),
            ]
        ).lower()
        if "logo" in hints or "brand" in hints:
            candidates.append(_safe_join(page_url, image["src"]))

    unique = []
    for candidate in candidates:
        if candidate and candidate not in unique and _same_origin(page_url, candidate):
            unique.append(candidate)
    return unique[:3]


def _decode_logo(body: bytes) -> Tuple[Optional[str], Optional[str]]:
    """Return (format, error). Dimensions are checked before any pixel data is decoded."""
    try:
        with Image.open(io.BytesIO(body)) as image:
            image_format = image.format
            width, height = image.size
            if image_format not in _LOGO_FORMATS:
                return None, "The logo image format is not supported (PNG, JPEG, WEBP, GIF or ICO)."
            if width * height > 20_000_000:
                return None, "The logo image dimensions are too large to analyze."
            image.verify()
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError, SyntaxError):
        return None, "A logo-like image could not be safely decoded."
    return image_format, None


def _analyze_logo(soup: BeautifulSoup, page_url: str, deadline: Optional[float] = None) -> Dict[str, object]:
    fetch_error = None
    image_error = None
    candidates = _logo_candidates(soup, page_url)
    # Browsers fall back to /favicon.ico when a page declares no icon.
    default_icon = _safe_join(page_url, "/favicon.ico")
    if default_icon and default_icon not in candidates:
        candidates.append(default_icon)
    for candidate_url in candidates[:3]:
        try:
            resource = _fetch_resource(candidate_url, _MAX_IMAGE_BYTES, deadline, same_origin_only=True)
        except LiveAnalysisError as error:
            fetch_error = str(error)
            continue
        if resource.status != 200:
            fetch_error = "The logo URL returned HTTP {}.".format(resource.status)
            continue
        content_type = resource.content_type.lower()
        if "svg" in content_type:
            image_error = "The site logo is an SVG drawing, which the image model cannot score."
            continue
        if not content_type.startswith("image/") and "octet-stream" not in content_type:
            image_error = "A logo-like URL did not return an image."
            continue

        image_format, decode_error = _decode_logo(resource.body)
        if decode_error:
            image_error = decode_error
            continue

        image_data = base64.b64encode(resource.body).decode("ascii")
        result = {
            "image_data_uri": "data:{};base64,{}".format(_LOGO_FORMATS[image_format], image_data),
            "image_url": candidate_url,
            "analysis": None,
            "analysis_error": None,
        }
        try:
            result["analysis"] = analyze_logo(io.BytesIO(resource.body))
        except LogoAnalysisError as error:
            result["analysis_error"] = str(error)
        return result

    return {
        "image_data_uri": None,
        "image_url": None,
        "analysis": None,
        "analysis_error": (
            image_error
            or ("Logo retrieval failed: {}".format(fetch_error) if fetch_error else None)
            or "No accessible same-site logo or favicon image was found."
        ),
    }


def _is_web_link(href: str) -> bool:
    scheme = urlsplit(href).scheme.lower() if ":" in href.split("/", 1)[0] else ""
    return scheme in ("", "http", "https")


def _origin(url: str) -> Tuple[str, str, int]:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        return "", "", -1
    return (
        parsed.scheme,
        (parsed.hostname or "").lower(),
        port or (443 if parsed.scheme == "https" else 80),
    )


def analyze_live_website(submitted_url: str, page_hook=None) -> Dict[str, object]:
    """Fetch one public landing page and return a bounded, explainable risk screen."""
    normalized_url, hostname, _ = _normalize_url(submitted_url)
    deadline = time.monotonic() + _TOTAL_DEADLINE_SECONDS
    page = _fetch_resource(normalized_url, _MAX_HTML_BYTES, deadline)
    content_type = page.content_type.split(";", 1)[0].strip().lower()
    if content_type not in ("text/html", "application/xhtml+xml"):
        raise LiveAnalysisError("The submitted link did not return an HTML page.", 415)

    soup = BeautifulSoup(page.body, "html.parser")
    title = soup.title.get_text(" ", strip=True) if soup.title else "No page title found"
    description_tag = soup.find("meta", attrs={"name": re.compile("^description$", re.I)})
    description = description_tag.get("content", "").strip() if description_tag else ""
    for non_text_element in soup(["script", "style", "noscript"]):
        non_text_element.decompose()
    page_text = soup.get_text(" ", strip=True)[:_MAX_TEXT_CHARS]
    forms = soup.find_all("form")
    password_forms = []
    external_password_forms = []
    for form in forms:
        has_password = form.find("input", attrs={"type": re.compile("^password$", re.I)}) is not None
        if has_password:
            password_forms.append(form)
            action = _safe_join(page.url, form.get("action") or page.url)
            if _origin(action) != _origin(page.url):
                external_password_forms.append(form)

    images = []
    for image in soup.find_all("img", src=True)[:10]:
        images.append(
            {
                "alt": image.get("alt", "").strip() or "No alt text",
                "source": _safe_join(page.url, image["src"]),
            }
        )
    external_links = sum(
        1
        for link in soup.find_all("a", href=True)
        if _is_web_link(link["href"].strip())
        and _origin(_safe_join(page.url, link["href"].strip())) != _origin(page.url)
    )
    logo = _analyze_logo(soup, page.url, deadline)

    notes = []
    if not 200 <= page.status < 300:
        notes.append(
            "The website answered with HTTP status {}, so this may be an error page rather than "
            "the site's real content. Treat the score with extra caution.".format(page.status)
        )

    evidence = []
    score = 0

    def add_evidence(name: str, points: int) -> None:
        nonlocal score
        points = min(points, 100 - score)
        if points <= 0:
            return
        evidence.append({"name": name, "points": points})
        score += points

    parsed_host = urlsplit(page.url).hostname or hostname
    try:
        ipaddress.ip_address(parsed_host)
        add_evidence("The website uses a direct IP address instead of a domain name.", 20)
    except ValueError:
        if any(label.startswith("xn--") for label in parsed_host.split(".")):
            add_evidence("The domain contains an internationalized (punycode) label.", 20)

    if urlsplit(page.url).scheme != "https":
        add_evidence("The page is not using HTTPS.", 10)
    if password_forms:
        add_evidence("The page contains a password-entry form.", 20)
    if external_password_forms:
        add_evidence("A password form submits to a different website.", 30)

    text_result = analyze_text(page_text)
    relevant_findings = [
        finding
        for finding in text_result["findings"]
        if finding["name"] != "threatening_language"
    ]
    if relevant_findings:
        # "Requests credentials." + "Uses urgency." -> "requests credentials; uses urgency."
        descriptions = "; ".join(
            finding["description"][:1].lower() + finding["description"][1:].rstrip(".")
            for finding in relevant_findings
        )
        add_evidence(
            "Page text contains phishing-like language: {}.".format(descriptions),
            min(30, sum(int(finding["weight"]) for finding in relevant_findings)),
        )

    logo_analysis = logo["analysis"]
    if logo_analysis and float(logo_analysis["fake_probability"]) >= 0.5:
        add_evidence("The existing logo classifier flagged the extracted site logo.", 20)

    score = min(score, 100)
    if score >= 50:
        level, label = "high", "Higher phishing risk"
    elif score >= 25:
        level, label = "elevated", "Some phishing warning signs"
    else:
        level, label = "low", "Fewer configured warning signs"

    return {
        "submitted_url": normalized_url,
        "final_url": page.url,
        "hostname": urlsplit(page.url).hostname or hostname,
        "resolved_addresses": page.addresses,
        "http_status": page.status,
        "uses_https": urlsplit(page.url).scheme == "https",
        "title": title[:300],
        "description": description[:500],
        "page_text": page_text,
        "form_count": len(forms),
        "password_form_count": len(password_forms),
        "external_password_form_count": len(external_password_forms),
        "external_link_count": external_links,
        "images": images,
        "logo": logo,
        "score": score,
        "label": label,
        "level": level,
        "evidence": evidence,
        "notes": notes,
        "url_model": page_hook(normalized_url, page) if page_hook and 200 <= page.status < 300 else None,
    }
