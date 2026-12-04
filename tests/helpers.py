"""Shared test helpers: no network, no TensorFlow, no WHOIS."""

import os
import tempfile

os.environ.setdefault("URL_CHECK_WHOIS", "0")
os.environ["THREAT_FEEDS"] = "0"  # never download lists in tests
# Keep test scans out of the real history database.
os.environ["PHISHING_APP_DB"] = os.path.join(tempfile.mkdtemp(prefix="phishing-tests-"), "scans.db")

import numpy as np  # noqa: E402

CSRF = "test-csrf-token"


class StubLogoModel:
    def __init__(self, output=(0.8, 0.2)):
        self.output = output

    def __call__(self, image, training=False):
        if image.shape != (1, 65, 65, 3):
            raise AssertionError("Unexpected image input shape: {}".format(image.shape))
        if training:
            raise AssertionError("Logo inference must run with training disabled.")
        return np.array([self.output], dtype=np.float32)


def prepare_client(flask_app):
    flask_app.config["RATE_LIMIT_ENABLED"] = False
    client = flask_app.test_client()
    with client.session_transaction() as session:
        session["_csrf_token"] = CSRF
    return client


def post(client, path, data=None, **kwargs):
    payload = dict(data or {})
    payload.setdefault("csrf_token", CSRF)
    return client.post(path, data=payload, **kwargs)


def sign_in(client):
    response = post(client, "/login", {"uname": "admin", "pwd": "admin"})
    with client.session_transaction() as session:
        session["_csrf_token"] = CSRF
    return response
