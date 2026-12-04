"""Address model: how phishing-like a link's text is, learned from hundreds of thousands of real links.

A logistic regression over hashed character 3-5-grams of the link without its scheme. It needs no
network access and runs in about a millisecond, so it works even when a site cannot be opened.
The weights live in model/address_model.npz (written by train_address_model.py); the vectoriser is
stateless, so loading needs only NumPy and scikit-learn's HashingVectorizer.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Optional

import numpy as np

MODEL_PATH = Path(__file__).resolve().parent / "model" / "address_model.npz"
N_FEATURES = 2 ** 20
NGRAMS = (3, 5)


def normalise(url: str) -> str:
    """The text the model reads: lower case, no scheme, no leading www."""
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", (url or "").strip(), flags=re.I).lower()
    return text[4:] if text.startswith("www.") else text


def vectoriser():
    from sklearn.feature_extraction.text import HashingVectorizer

    return HashingVectorizer(analyzer="char", ngram_range=NGRAMS, n_features=N_FEATURES,
                             alternate_sign=False, norm="l2", lowercase=False)


@lru_cache(maxsize=1)
def _load():
    if not MODEL_PATH.exists():
        return None
    data = np.load(MODEL_PATH)
    return vectoriser(), data["coef"].astype(np.float64), float(data["intercept"])


def available() -> bool:
    return _load() is not None


def phishing_probability(url: str) -> Optional[float]:
    """Probability (0-1) that the link is phishing, judged from its text alone. None without a model."""
    loaded = _load()
    if loaded is None:
        return None
    vectors, coef, intercept = loaded
    features = vectors.transform([normalise(url)])
    logit = float(features.dot(coef)[0]) + intercept
    return float(1.0 / (1.0 + np.exp(-logit)))
