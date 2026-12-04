"""REST API (JSON) for other apps, scripts or a browser extension.

Authentication: send an API key in the ``X-API-Key`` header (or ``Authorization: Bearer <key>``).
Keys are configured with PHISHING_API_KEYS, a comma-separated list of ``name:key`` pairs
(or bare keys). The API is switched off until at least one key is set.

    python -c "import secrets; print(secrets.token_urlsafe(32))"     # make a key
    PHISHING_API_KEYS=extension:<key1>,reports:<key2>
"""

from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from flask import Blueprint, abort, current_app, g, jsonify, request

import history
import link_check
import scanner
from ratelimit import rate_limiter
from feature import FeatureExtraction, URLFeatureError
from live_analysis import LiveAnalysisError, analyze_live_website
from logo_detection import LogoAnalysisError, analyze_logo
from text_analysis import analyze_text

bp = Blueprint("api", __name__, url_prefix="/api/v1")

_MAX_MESSAGE_CHARS = 20000
_IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".ico"}


def _configured_keys() -> List[Tuple[str, bytes]]:
    """[(name, sha256(key))] parsed from PHISHING_API_KEYS."""
    keys = []
    for index, entry in enumerate(os.environ.get("PHISHING_API_KEYS", "").split(",")):
        entry = entry.strip()
        if not entry:
            continue
        name, _, key = entry.partition(":") if ":" in entry else ("key{}".format(index + 1), ":", entry)
        if len(key) < 16:
            continue  # refuse weak keys
        keys.append((name.strip() or "key{}".format(index + 1), hashlib.sha256(key.encode("utf-8")).digest()))
    return keys


def api_enabled() -> bool:
    return bool(_configured_keys())


def _supplied_key() -> str:
    key = request.headers.get("X-API-Key", "").strip()
    if not key:
        authorization = request.headers.get("Authorization", "")
        if authorization.lower().startswith("bearer "):
            key = authorization[7:].strip()
    return key


@bp.before_request
def authenticate():
    if request.endpoint == "api.health":
        return None
    keys = _configured_keys()
    if not keys:
        abort(503, description="The API is disabled. Set PHISHING_API_KEYS to enable it.")
    supplied = _supplied_key()
    if not supplied:
        abort(401, description="Missing API key. Send it in the X-API-Key header.")
    digest = hashlib.sha256(supplied.encode("utf-8")).digest()
    for name, expected in keys:
        if hmac.compare_digest(digest, expected):
            g.api_key_name = name
            break
    else:
        abort(401, description="Invalid API key.")

    limit = int(os.environ.get("RATE_LIMIT_API", "60"))
    if current_app.config.get("RATE_LIMIT_ENABLED", True) and not rate_limiter.allow("api", g.api_key_name, limit, 60.0):
        abort(429, description="Too many API requests. The limit is {} per minute per key.".format(limit))
    return None


def _payload() -> Dict:
    if request.is_json:
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            abort(400, description="Send a JSON object.")
        return data
    return request.form.to_dict()


def _string_field(data: Dict, name: str, limit: int) -> str:
    value = data.get(name, "")
    if value is None:
        return ""
    if not isinstance(value, str):
        abort(400, description="'{}' must be a string.".format(name))
    value = value.strip()
    if len(value) > limit:
        abort(400, description="'{}' is too long (maximum {} characters).".format(name, limit))
    return value


def _image_from_request():
    image = request.files.get("image")
    if image is None or not image.filename:
        return None, None
    name = Path(image.filename).name
    if Path(name).suffix.lower() not in _IMAGE_EXTENSIONS:
        abort(400, description="The image must be JPG, PNG, WEBP, GIF or ICO.")
    return image.stream, name


def _strip_images(value):
    """Drop embedded images (data: URIs) so API answers stay small."""
    if isinstance(value, dict):
        return {key: _strip_images(item) for key, item in value.items() if key != "image_data_uri"}
    if isinstance(value, list):
        return [_strip_images(item) for item in value]
    if isinstance(value, str) and value.startswith("data:image/"):
        return None
    return value


def _save(kind: str, inputs: Dict, summary: Dict, details: Optional[Dict]) -> Optional[str]:
    return history.record(kind, "api:" + g.get("api_key_name", "unknown"), inputs, summary, details)


def _respond(scan_id: Optional[str], kind: str, summary: Dict, result: Dict, status: int = 200):
    body = {
        "scan_id": scan_id,
        "kind": kind,
        "overall": {"level": summary["overall_level"], "label": summary["overall_label"]},
        "reasons": summary["reasons"],
        "modules": summary["modules"],
        "result": _strip_images(result),
    }
    return jsonify(body), status


# ------------------------------------------------------------------ endpoints

@bp.get("/health")
def health():
    return jsonify({"status": "ok", "api_enabled": api_enabled(), "version": "1"})


@bp.post("/check")
def check_link():
    """One-step link check: brand and logo comparison, warning signs and a 0-100 risk score."""
    url = _string_field(_payload(), "url", 2048)
    if not url:
        abort(400, description="Send 'url'.")
    try:
        result = link_check.check_link(url)
    except link_check.LinkCheckError as error:
        abort(400, description=str(error))
    summary = link_check.to_summary(result)
    scan_id = _save("link", {"url": url}, summary, result)
    body = {
        "scan_id": scan_id,
        "kind": "link",
        "verdict": result["label"],
        "level": result["level"],
        "score": result["score"],
        "headline": result["headline"],
        "advice": result["advice"],
        "reasons": [{"text": item["text"], "severity": item["severity"], "points": item["points"]}
                    for item in result["signals"]],
        "good_signs": result["good_signs"],
        "result": _strip_images(result),
    }
    return jsonify(body), 200


@bp.post("/scan")
def scan_everything():
    data = _payload()
    url = _string_field(data, "url", 2048)
    message = _string_field(data, "message", _MAX_MESSAGE_CHARS)
    image, image_name = _image_from_request()
    if not (url or message or image):
        abort(400, description="Send at least one of: url, message, image.")
    try:
        summary = scanner.full_scan(url, message, image)
    except URLFeatureError as error:
        abort(400, description=str(error))
    inputs = {"url": url, "message": message}
    if image_name:
        inputs["image_name"] = image_name
    details = summary.get("details", {})
    scan_id = _save("full", inputs, summary, details)
    return _respond(scan_id, "full", summary, details)


@bp.post("/url")
def scan_url():
    url = _string_field(_payload(), "url", 2048)
    if not url:
        abort(400, description="Send 'url'.")
    try:
        extraction = FeatureExtraction(url)
    except URLFeatureError as error:
        abort(400, description=str(error))
    prediction, rows = scanner.assess_url(extraction)
    summary = scanner.summarize([scanner.url_card(prediction)])
    result = {"url": extraction.url, "prediction": prediction, "features": rows}
    scan_id = _save("url", {"url": extraction.url}, summary, result)
    return _respond(scan_id, "url", summary, result)


@bp.post("/text")
def scan_text():
    message = _string_field(_payload(), "message", _MAX_MESSAGE_CHARS)
    if not message:
        abort(400, description="Send 'message'.")
    result = analyze_text(message)
    summary = scanner.summarize([scanner.text_card(result)])
    scan_id = _save("text", {"message": message}, summary, result)
    return _respond(scan_id, "text", summary, result)


@bp.post("/live")
def scan_live():
    url = _string_field(_payload(), "url", 2048)
    if not url:
        abort(400, description="Send 'url'.")
    try:
        result = analyze_live_website(url, page_hook=scanner.url_model_for_page)
    except LiveAnalysisError as error:
        abort(error.status_code if error.status_code in (400, 413, 502, 504) else 502, description=str(error))
    cards = [scanner.live_card(result)]
    if result.get("url_model"):
        cards.insert(0, scanner.url_card(result["url_model"]))
    summary = scanner.summarize(cards)
    scan_id = _save("live", {"url": url}, summary, result)
    return _respond(scan_id, "live", summary, result)


@bp.post("/logo")
def scan_logo():
    image, image_name = _image_from_request()
    if image is None:
        abort(400, description="Upload the image as multipart form field 'image'.")
    try:
        result = analyze_logo(image)
    except LogoAnalysisError as error:
        status = 503 if "TensorFlow" in str(error) else 400
        abort(status, description=str(error))
    summary = scanner.summarize([scanner.logo_card(result)])
    scan_id = _save("logo", {"image_name": image_name}, summary, result)
    return _respond(scan_id, "logo", summary, result)


@bp.get("/scans")
def list_scans():
    try:
        limit = int(request.args.get("limit", "20"))
        offset = int(request.args.get("offset", "0"))
    except ValueError:
        abort(400, description="'limit' and 'offset' must be numbers.")
    items, total = history.search(
        request.args.get("kind", ""), request.args.get("level", ""), request.args.get("q", ""), limit, offset
    )
    return jsonify({"total": total, "items": items})


@bp.get("/scans/<scan_id>")
def get_scan(scan_id):
    scan = history.get(scan_id)
    if scan is None:
        abort(404, description="No scan with that id.")
    return jsonify(scan)


@bp.delete("/scans/<scan_id>")
def delete_scan(scan_id):
    if not history.delete(scan_id):
        abort(404, description="No scan with that id.")
    return jsonify({"deleted": scan_id})
