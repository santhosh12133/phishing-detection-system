"""Shared scanning logic used by both the web pages (app.py) and the REST API (api.py).

Every module result is also turned into a "card": {title, status, level, headline, details}.
Single-module scans and the full scan therefore share one shape, which the history,
report pages and API all use.
"""

from __future__ import annotations

import logging
from typing import Dict, List, Optional

import url_model
from feature import FeatureExtraction, URLFeatureError  # noqa: F401 (re-exported for callers)
from live_analysis import LiveAnalysisError, analyze_live_website
from logo_detection import LogoAnalysisError, analyze_logo
from text_analysis import analyze_text
from warning_signs import combined_verdict, find_warning_signs

logger = logging.getLogger(__name__)

url_classifier = url_model.URLModel(url_model.load_or_train())

LEVEL_RANK = {"low": 0, "elevated": 1, "high": 2}
OVERALL_LABELS = {
    "high": "Likely phishing: do not trust this",
    "elevated": "Suspicious: verify before trusting",
    "low": "No strong phishing signs found",
}


# ----------------------------------------------------------------- single modules

def assess_url(extraction):
    """URL model + warning signs for an extraction. Returns (prediction, feature_rows)."""
    values = extraction.as_dict()
    prediction = url_classifier.predict(values)
    prediction["page_error"] = extraction.page_error
    prediction["whois_error"] = extraction.whois_error
    prediction["warning_signs"] = find_warning_signs(extraction)
    prediction["verdict"] = combined_verdict(prediction["phishing_probability"], prediction["warning_signs"])
    return prediction, url_model.feature_rows(values, prediction["used_features"])


def url_model_for_page(submitted_url, page):
    """Run the URL model on a page the live analyzer already fetched (no second request)."""
    try:
        extraction = FeatureExtraction(submitted_url, fetch=lambda _url, _max_bytes: page)
        prediction, _ = assess_url(extraction)
        return prediction
    except Exception:
        logger.exception("URL model step of the live analysis failed")
        return None


def logo_level(result: Dict) -> str:
    return "high" if result["fake_probability"] >= 0.5 else "low"


# ----------------------------------------------------------------- cards

def url_card(prediction: Dict) -> Dict:
    return {
        "title": "URL model (Gradient Boosting)",
        "status": "done",
        "level": prediction["verdict"]["level"],
        "headline": "{} (model estimate {:.0f}% phishing)".format(
            prediction["verdict"]["label"], prediction["phishing_probability"] * 100
        ),
        "details": [sign["text"] for sign in prediction["warning_signs"]]
        + ["Model inputs: {}.".format(prediction["profile_description"])],
    }


def live_card(live: Dict) -> Dict:
    return {
        "title": "Live website analysis",
        "status": "done",
        "level": live["level"],
        "headline": "{} (rule score {} of 100)".format(live["label"], live["score"]),
        "details": [item["name"] for item in live["evidence"]] + list(live.get("notes", [])),
    }


def text_card(result: Dict, title: str = "Message text") -> Dict:
    return {
        "title": title,
        "status": "done",
        "level": result["level"],
        "headline": "{} (rule score {} of 100)".format(result["label"], result["score"]),
        "details": [finding["description"] for finding in result["findings"]] or ["No phishing wording found."],
    }


def logo_card(result: Dict, title: str = "Uploaded logo", note: Optional[str] = None) -> Dict:
    return {
        "title": title,
        "status": "done",
        "level": logo_level(result),
        "headline": "{} ({:.0f}% fake-logo score)".format(result["label"], result["fake_probability"] * 100),
        "details": [note] if note else [],
    }


def error_card(title: str, headline: str, message: str) -> Dict:
    return {"title": title, "status": "error", "level": None, "headline": headline, "details": [message]}


def summarize(cards: List[Dict]) -> Dict:
    """Combine cards: the overall level is the most serious level any module reported."""
    scored = [card for card in cards if card["status"] == "done"]
    if scored:
        overall_level = max((card["level"] for card in scored), key=LEVEL_RANK.get)
        overall_label = OVERALL_LABELS[overall_level]
    else:
        overall_level, overall_label = None, "No module could produce a result"
    return {
        "overall_level": overall_level,
        "overall_label": overall_label,
        "reasons": [
            "{}: {}".format(card["title"], card["headline"])
            for card in scored
            if LEVEL_RANK[card["level"]] >= 1
        ],
        "modules": cards,
        "counts": {level: sum(1 for card in scored if card["level"] == level) for level in LEVEL_RANK},
    }


# ----------------------------------------------------------------- full scan

def _failing_fetch(error):
    def fetch(_url, _max_bytes):
        raise error
    return fetch


def full_scan(url: str, message: str, image_stream=None) -> Dict:
    """Run every module once. Returns {summary..., 'details': raw module results}.

    Raises URLFeatureError for an invalid URL. The website is fetched a single time.
    """
    cards: List[Dict] = []
    details: Dict[str, object] = {}
    site_logo = None

    if url:
        live, live_error = None, None
        try:
            live = analyze_live_website(url, page_hook=url_model_for_page)
        except LiveAnalysisError as error:
            live_error = error

        prediction = None
        if live is not None:
            cards.append(live_card(live))
            details["live"] = live
            site_logo = live.get("logo")
            prediction = live.get("url_model")
        else:
            cards.append(error_card("Live website analysis", "Page not analyzed", str(live_error)))

        if prediction is None:
            # Score the URL without the page, reusing the error so the site is not contacted again.
            fetch = _failing_fetch(live_error or LiveAnalysisError("The page could not be analyzed.", 502))
            prediction, _ = assess_url(FeatureExtraction(url, fetch=fetch))
        details["url"] = prediction
        cards.insert(0, url_card(prediction))

    if message:
        text_result = analyze_text(message)
        details["text"] = text_result
        cards.append(text_card(text_result))

    if image_stream is not None:
        try:
            logo_result = analyze_logo(image_stream)
            details["logo"] = logo_result
            cards.append(logo_card(logo_result))
        except LogoAnalysisError as error:
            cards.append(error_card("Uploaded logo", "Logo not analyzed", str(error)))
    elif site_logo and site_logo.get("analysis"):
        cards.append(logo_card(site_logo["analysis"], "Website logo", "Logo taken from the website itself."))

    summary = summarize(cards)
    summary["details"] = details
    return summary
