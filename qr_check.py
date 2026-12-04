"""QR code check: read the QR codes in a photo or screenshot and explain what each one does.

* A web link gets the full link check.
* A UPI payment code (upi://pay?...) is explained in plain words: scanning it and entering your
  PIN SENDS money to the payee. "Scan this QR to receive money" is a common scam in India, so the
  check says so plainly and flags payees and notes that look like refunds, prizes or KYC.
* Anything else (Wi-Fi details, plain text, phone numbers) is shown as it is.

Decoding uses OpenCV's QR detector (opencv-python-headless), imported on first use.
"""

from __future__ import annotations

import io
import re
from typing import Dict, List
from urllib.parse import parse_qs, unquote, urlsplit

import numpy as np
from PIL import Image, ImageOps, UnidentifiedImageError

MAX_IMAGE_BYTES = 8 * 1024 * 1024
MAX_PIXELS = 30_000_000
_SCAM_NOTE = re.compile(r"refund|cash ?back|prize|reward|lottery|winner|kyc|verify|verification|claim|"
                        r"gift|bonus|receive|return|customer care|helpline|electricity|bill", re.I)


class QRCheckError(ValueError):
    """The upload cannot be read as a picture of a QR code."""


def _load(data: bytes) -> np.ndarray:
    if not data:
        raise QRCheckError("Choose a photo or screenshot of the QR code.")
    if len(data) > MAX_IMAGE_BYTES:
        raise QRCheckError("The image is larger than 8 MB.")
    try:
        with Image.open(io.BytesIO(data)) as image:
            if image.size[0] * image.size[1] > MAX_PIXELS:
                raise QRCheckError("The image dimensions are too large.")
            image = ImageOps.exif_transpose(image)
            if image.mode in ("RGBA", "LA", "PA") or (image.mode == "P" and "transparency" in image.info):
                # Transparent pixels are often stored as black: put the code on white first.
                rgba = image.convert("RGBA")
                background = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
                image = Image.alpha_composite(background, rgba)
            image = image.convert("RGB")
            return np.asarray(image)[:, :, ::-1].copy()  # RGB -> BGR for OpenCV
    except QRCheckError:
        raise
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError, SyntaxError) as error:
        raise QRCheckError("The file could not be read as an image (use PNG, JPG or WEBP).") from error


def decode(data: bytes) -> List[str]:
    """Every distinct QR code payload in the image, in reading order."""
    import cv2

    image = _load(data)
    detector = cv2.QRCodeDetector()
    found: List[str] = []
    gray = cv2.cvtColor(image, cv2.COLOR_BGR2GRAY)
    height, width = gray.shape[:2]
    if max(height, width) > 1600:
        # Phone photos are 3000-4000 px: a 1,600 px copy decodes just as well and about 6x faster.
        scale = 1600 / max(height, width)
        working = cv2.resize(gray, None, fx=scale, fy=scale, interpolation=cv2.INTER_AREA)
    else:
        working = gray
    attempts = [working]
    if max(working.shape[:2]) < 600:  # small screenshots decode better when enlarged
        attempts.append(cv2.resize(working, None, fx=3, fy=3, interpolation=cv2.INTER_NEAREST))
    attempts.append(cv2.threshold(working, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)[1])
    attempts.append(255 - working)  # dark-mode codes: light squares on a dark background
    if working is not gray:
        attempts.append(gray)  # last resort: tiny codes in a big photo need the full resolution
    for attempt in attempts:
        try:
            ok, texts, points, _codes = detector.detectAndDecodeMulti(attempt)
        except cv2.error:
            ok, texts, points = False, (), None
        if ok:
            # Reading order: top to bottom, then left to right.
            decoded = [(text, corners) for text, corners in zip(texts, points if points is not None else [None] * len(texts)) if text]
            decoded.sort(key=lambda item: (round(float(item[1][:, 1].min()) / 100), float(item[1][:, 0].min()))
                         if item[1] is not None else (0, 0))
            found.extend(text for text, _corners in decoded if text not in found)
        if not found:
            text, _points, _code = detector.detectAndDecode(attempt)
            if text and text not in found:
                found.append(text)
        if found:
            break
    return found


def classify(payload: str) -> Dict[str, object]:
    """What a QR payload is and what scanning it would do."""
    text = payload.strip()
    lowered = text.lower()
    if lowered.startswith("upi://"):
        return _upi(text)
    if re.match(r"^(https?://|www\.)", lowered) or re.match(r"^[a-z0-9-]+(\.[a-z0-9-]+)+(/\S*)?$", lowered):
        return {"kind": "link", "url": text if "://" in text else "https://" + text}
    if lowered.startswith("wifi:"):
        fields = dict(re.findall(r"([A-Z]):((?:\\.|[^;])*);", text[5:]))
        return {"kind": "wifi", "network": fields.get("S", ""), "security": fields.get("T", "open") or "open",
                "summary": "Joins the Wi-Fi network \"{}\".".format(fields.get("S", ""))}
    if lowered.startswith(("tel:", "sms:", "smsto:", "mailto:")):
        return {"kind": "contact", "summary": "Opens your phone or messages app: {}".format(text[:200])}
    return {"kind": "text", "summary": text[:500]}


def _upi(text: str) -> Dict[str, object]:
    query = parse_qs(urlsplit(text).query)
    get = lambda key: unquote(query.get(key, [""])[0]).strip()  # noqa: E731
    payee, name, amount, note = get("pa"), get("pn"), get("am"), get("tn")
    warnings = []
    if amount:
        warnings.append("This code asks you to PAY ₹{}. You never need to scan a QR or enter your UPI PIN "
                        "to RECEIVE money.".format(amount))
    else:
        warnings.append("Scanning this code and entering your UPI PIN SENDS money to the payee. "
                        "You never need a QR or your PIN to receive money.")
    if note and _SCAM_NOTE.search(note):
        warnings.append("The payment note (\"{}\") talks about a refund, prize, KYC or bill: a common "
                        "scam pattern.".format(note[:80]))
    if name and payee and _SCAM_NOTE.search(name):
        warnings.append("The payee name (\"{}\") sounds like a refund, helpline or prize service.".format(name[:80]))
    if payee and not re.fullmatch(r"[\w.\-]{2,256}@[a-zA-Z]{2,64}", payee):
        warnings.append("The payee address (\"{}\") is not a normal UPI ID.".format(payee[:80]))
    level = "high" if (amount and len(warnings) > 1) or len(warnings) > 2 else "elevated"
    return {"kind": "upi", "payee": payee, "name": name, "amount": amount, "note": note, "warnings": warnings,
            "level": level, "summary": "UPI payment to {}{}".format(name or payee or "an unknown payee",
                                                                    " for ₹" + amount if amount else "")}
