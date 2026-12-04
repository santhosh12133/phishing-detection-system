"""Gradient Boosting URL models, one for each set of features that can actually be measured.

Why several models: some signals need the page (it may be offline) or WHOIS (it may time out).
Filling a missing signal with a fixed value would push every such site toward one class, so the
app instead uses a model trained only on the features that are available for that request.

Features left out of every model, and why:
- WebsiteTraffic, PageRank, GoogleIndex, LinksPointingToPage: need discontinued (Alexa,
  PageRank) or paid services, so they cannot be measured honestly.
- ShortURL, Redirecting//, DomainRegLen, HTTPSDomainURL, AbnormalURL: in the training data
  their values point the opposite way to the published feature definitions, so a correctly
  measured value would push predictions in the wrong direction.

Training also removes the 5,205 exact duplicate rows of the original CSV, which otherwise
appear in both the training and test split and inflate the reported accuracy.
"""

from __future__ import annotations

import json
import logging
import os
import pickle
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

import numpy as np

from feature import FEATURE_NAMES

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent
DATASET_PATH = PROJECT_ROOT / "model" / "phishing.csv"
MODEL_PATH = PROJECT_ROOT / "model.pkl"
METRICS_PATH = PROJECT_ROOT / "model" / "url_model_metrics.json"
BUNDLE_FORMAT = "phishing-url-model-bundle/2"

URL_FEATURES: Tuple[str, ...] = (
    "UsingIP", "LongURL", "Symbol@", "PrefixSuffix-", "SubDomains", "HTTPS", "NonStdPort", "StatsReport",
)
PAGE_FEATURES: Tuple[str, ...] = (
    "Favicon", "RequestURL", "AnchorURL", "LinksInScriptTags", "ServerFormHandler", "InfoEmail",
    "WebsiteForwarding", "StatusBarCust", "DisableRightClick", "UsingPopupWindow", "IframeRedirection",
)
WHOIS_FEATURES: Tuple[str, ...] = ("AgeofDomain", "DNSRecording")

PROFILES: Dict[str, Tuple[str, ...]] = {
    "url+page+whois": URL_FEATURES + PAGE_FEATURES + WHOIS_FEATURES,
    "url+page": URL_FEATURES + PAGE_FEATURES,
    "url+whois": URL_FEATURES + WHOIS_FEATURES,
    "url": URL_FEATURES,
}
PROFILE_DESCRIPTIONS = {
    "url+page+whois": "URL, page content and WHOIS domain age",
    "url+page": "URL and page content (WHOIS unavailable)",
    "url+whois": "URL and WHOIS domain age (page unavailable)",
    "url": "URL text only (page and WHOIS unavailable)",
}
EXCLUDED_FEATURES = {
    "WebsiteTraffic": "needs the discontinued Alexa rank service",
    "PageRank": "public PageRank no longer exists",
    "GoogleIndex": "needs a paid search API; scraping Google is unreliable",
    "LinksPointingToPage": "needs a paid backlink API",
    "ShortURL": "training data encodes it opposite to its definition",
    "Redirecting//": "training data encodes it opposite to its definition",
    "DomainRegLen": "training data encodes it opposite to its definition",
    "HTTPSDomainURL": "training data encodes it opposite to its definition",
    "AbnormalURL": "training data encodes it opposite to its definition",
}

# Chosen by 5-fold grid search in train_url_model.py; used when retraining at start-up.
DEFAULT_PARAMS = {"n_estimators": 300, "learning_rate": 0.1, "max_depth": 4, "random_state": 42}


def load_dataset():
    import pandas as pd

    frame = pd.read_csv(DATASET_PATH)
    columns = list(FEATURE_NAMES) + ["class"]
    missing = [name for name in columns if name not in frame.columns]
    if missing:
        raise RuntimeError("phishing.csv is missing columns: {}".format(", ".join(missing)))
    deduplicated = frame[columns].drop_duplicates().reset_index(drop=True)
    return frame, deduplicated


def _sklearn_version() -> str:
    import sklearn

    return sklearn.__version__


def train_bundle(param_overrides: Optional[Dict[str, Dict]] = None) -> Dict:
    """Train every profile with fixed parameters (fast; used on start-up when no model fits)."""
    from sklearn.ensemble import GradientBoostingClassifier
    from sklearn.model_selection import train_test_split

    _, data = load_dataset()
    labels = data["class"].to_numpy()
    train_index, _ = train_test_split(
        np.arange(len(data)), test_size=0.2, random_state=42, stratify=labels
    )
    models = {}
    for profile, columns in PROFILES.items():
        params = dict(DEFAULT_PARAMS)
        params.update((param_overrides or {}).get(profile, {}))
        model = GradientBoostingClassifier(**params)
        model.fit(data.loc[train_index, list(columns)].to_numpy(), labels[train_index])
        models[profile] = model
    return {
        "format": BUNDLE_FORMAT,
        "sklearn_version": _sklearn_version(),
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "profiles": {name: list(columns) for name, columns in PROFILES.items()},
        "models": models,
    }


def save_bundle(bundle: Dict, path: Path = MODEL_PATH) -> None:
    """Write atomically so a parallel worker never reads a half-written file."""
    handle, temporary = tempfile.mkstemp(dir=str(path.parent), prefix=".model-", suffix=".tmp")
    os.chmod(temporary, 0o644)
    try:
        with os.fdopen(handle, "wb") as output:
            pickle.dump(bundle, output, protocol=4)
        os.replace(temporary, path)
    except Exception:
        if os.path.exists(temporary):
            os.remove(temporary)
        raise


def _bundle_is_usable(bundle) -> bool:
    return (
        isinstance(bundle, dict)
        and bundle.get("format") == BUNDLE_FORMAT
        and bundle.get("sklearn_version") == _sklearn_version()
        and set(bundle.get("models", {})) == set(PROFILES)
        and bundle.get("profiles") == {name: list(columns) for name, columns in PROFILES.items()}
    )


def _tuned_params() -> Dict[str, Dict]:
    try:
        metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
        return {name: info["params"] for name, info in metrics.get("profiles", {}).items() if "params" in info}
    except (OSError, ValueError, KeyError, TypeError):
        return {}


def load_or_train(path: Path = MODEL_PATH) -> Dict:
    """Load model.pkl; retrain (seconds) if it is missing or from another scikit-learn version."""
    try:
        with path.open("rb") as model_file:
            bundle = pickle.load(model_file)
        if _bundle_is_usable(bundle):
            return bundle
        logger.warning("model.pkl was built for a different format or scikit-learn version; retraining.")
    except FileNotFoundError:
        logger.warning("model.pkl not found; training the URL models from model/phishing.csv.")
    except Exception as error:  # Old pickles reference modules that newer scikit-learn removed.
        logger.warning("model.pkl could not be loaded (%s); retraining.", error.__class__.__name__)

    bundle = train_bundle(_tuned_params())
    try:
        save_bundle(bundle, path)
    except OSError as error:
        logger.warning("Could not save the retrained model (%s); using it in memory.", error)
    return bundle


def choose_profile(values: Dict[str, Optional[int]]) -> str:
    page_ok = all(values.get(name) is not None for name in PAGE_FEATURES)
    whois_ok = all(values.get(name) is not None for name in WHOIS_FEATURES)
    if page_ok and whois_ok:
        return "url+page+whois"
    if page_ok:
        return "url+page"
    if whois_ok:
        return "url+whois"
    return "url"


class URLModel:
    def __init__(self, bundle: Dict) -> None:
        self.bundle = bundle

    @property
    def trained_at(self) -> str:
        return self.bundle.get("trained_at", "")

    def predict(self, values: Dict[str, Optional[int]]) -> Dict:
        """Return the phishing probability using the best model for the available features."""
        profile = choose_profile(values)
        columns: Sequence[str] = self.bundle["profiles"][profile]
        model = self.bundle["models"][profile]
        vector = np.array([[values[name] for name in columns]], dtype=float)
        probabilities = model.predict_proba(vector)[0]
        classes = list(model.classes_)
        phishing_probability = float(probabilities[classes.index(-1)])
        return {
            "profile": profile,
            "profile_description": PROFILE_DESCRIPTIONS[profile],
            "phishing_probability": phishing_probability,
            "legitimate_probability": 1.0 - phishing_probability,
            "used_features": list(columns),
        }


def feature_rows(values: Dict[str, Optional[int]], used: Sequence[str]) -> List[Dict]:
    """Rows for the result table: every dataset feature, its value and whether the model used it."""
    from feature import FEATURE_LABELS

    meaning = {1: "Legitimate-looking", 0: "Suspicious", -1: "Phishing-looking"}
    rows = []
    for name in FEATURE_NAMES:
        value = values.get(name)
        if name in used:
            status = "Used by the model"
        elif name in EXCLUDED_FEATURES:
            status = "Not used: " + EXCLUDED_FEATURES[name]
        else:
            status = "Not used: could not be measured for this URL"
        reading = meaning.get(value, "Unavailable") if value is not None else "Unavailable"
        if name == "WebsiteForwarding" and value is not None:
            # This dataset column uses 0 = at most one redirect (normal) and 1 = several redirects.
            reading = "Legitimate-looking" if value == 0 else "Suspicious"
        rows.append({
            "name": name,
            "label": FEATURE_LABELS[name],
            "value": value,
            "meaning": reading,
            "used": name in used,
            "status": status,
        })
    return rows
