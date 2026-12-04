import io
import json
import os
import unittest
from unittest.mock import patch

from PIL import Image

from helpers import StubLogoModel, post, prepare_client, sign_in

import app
import history
import live_analysis

API_KEY = "test-key-0123456789abcdef"
KEYS = {"PHISHING_API_KEYS": "tester:" + API_KEY}


def _offline(url, _max_bytes, *args, **kwargs):
    raise live_analysis.LiveAnalysisError("The website could not be reached.", 502)


class HistoryTests(unittest.TestCase):
    def setUp(self):
        history.clear()
        self.client = prepare_client(app.app)
        sign_in(self.client)

    def test_every_web_scan_is_saved_and_listed(self):
        with patch("live_analysis._fetch_resource", side_effect=_offline):
            post(self.client, "/full-scan", {"url": "http://paypal.com.verify-login.xyz/", "message": "Urgent: verify your password"})
            post(self.client, "/posts", {"url": "https://example.com/"})
        post(self.client, "/text-analysis", {"message": "See you tomorrow."})
        items, total = history.search()
        self.assertEqual(total, 3)
        self.assertEqual({item["kind"] for item in items}, {"full", "url", "text"})
        page = self.client.get("/history")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"paypal.com.verify-login.xyz", page.data)
        self.assertIn(b"See you tomorrow.", page.data)

    def test_result_pages_link_to_saved_scan(self):
        result = post(self.client, "/text-analysis", {"message": "Urgent: verify your password now"})
        self.assertIn(b"Saved to history", result.data)
        self.assertIn(b"Printable report", result.data)

    def test_detail_report_json_and_delete(self):
        post(self.client, "/text-analysis", {"message": "Please send us your OTP to get a refund."})
        scan_id = history.search()[0][0]["id"]
        detail = self.client.get("/history/" + scan_id)
        self.assertEqual(detail.status_code, 200)
        self.assertIn(b"Please send us your OTP", detail.data)
        report = self.client.get("/history/{}/report".format(scan_id))
        self.assertEqual(report.status_code, 200)
        self.assertIn(b"Print / Save as PDF", report.data)
        self.assertIn(b"Module results", report.data)
        download = self.client.get("/history/{}.json".format(scan_id))
        self.assertEqual(download.status_code, 200)
        self.assertEqual(json.loads(download.data)["id"], scan_id)
        self.assertIn("attachment", download.headers["Content-Disposition"])
        post(self.client, "/history/{}/delete".format(scan_id))
        self.assertEqual(self.client.get("/history/" + scan_id).status_code, 404)

    def test_filters_and_clear(self):
        post(self.client, "/text-analysis", {"message": "I will kill you."})
        post(self.client, "/text-analysis", {"message": "Lunch at noon?"})
        self.assertEqual(history.search(level="high")[1], 1)
        self.assertEqual(history.search(query="Lunch")[1], 1)
        page = self.client.get("/history?level=low")
        self.assertIn(b"Lunch at noon?", page.data)
        self.assertNotIn(b"I will kill you.", page.data)
        post(self.client, "/history/clear")
        self.assertEqual(history.search()[1], 0)

    def test_invalid_ids_and_login_required(self):
        self.assertEqual(self.client.get("/history/not-a-real-id").status_code, 404)
        guest = prepare_client(app.app)
        self.assertEqual(guest.get("/history").status_code, 302)

    def test_images_are_not_stored_and_messages_are_capped(self):
        scan_id = history.record("text", "web", {"message": "x" * 5000},
                                 {"overall_level": "low", "overall_label": "ok", "modules": [], "reasons": [],
                                  "counts": {"high": 0, "elevated": 0, "low": 0}},
                                 {"logo": {"image_data_uri": "data:image/png;base64,AAAA", "label": "x"}})
        stored = history.get(scan_id)
        self.assertEqual(len(stored["inputs"]["message"]), 2000)
        self.assertNotIn("image_data_uri", json.dumps(stored))

    def test_history_can_be_disabled(self):
        with patch.dict(os.environ, {"HISTORY_ENABLED": "0"}):
            result = post(self.client, "/text-analysis", {"message": "hello"})
        self.assertNotIn(b"Saved to history", result.data)
        self.assertEqual(history.search()[1], 0)


class APITests(unittest.TestCase):
    def setUp(self):
        history.clear()
        self.client = app.app.test_client()
        app.app.config["RATE_LIMIT_ENABLED"] = False

    def call(self, method, path, key=API_KEY, **kwargs):
        headers = kwargs.pop("headers", {})
        if key:
            headers["X-API-Key"] = key
        return getattr(self.client, method)(path, headers=headers, **kwargs)

    def test_health_needs_no_key(self):
        response = self.client.get("/api/v1/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["status"], "ok")

    def test_api_is_off_without_keys(self):
        with patch.dict(os.environ, {"PHISHING_API_KEYS": ""}):
            response = self.call("post", "/api/v1/text", json={"message": "hi"})
        self.assertEqual(response.status_code, 503)
        self.assertIn("PHISHING_API_KEYS", response.get_json()["error"]["message"])

    def test_missing_and_wrong_keys_are_rejected_with_json(self):
        with patch.dict(os.environ, KEYS):
            self.assertEqual(self.call("post", "/api/v1/text", key=None, json={"message": "hi"}).status_code, 401)
            wrong = self.call("post", "/api/v1/text", key="wrong-key-but-long-enough", json={"message": "hi"})
        self.assertEqual(wrong.status_code, 401)
        self.assertEqual(wrong.get_json()["error"]["message"], "Invalid API key.")

    def test_bearer_token_and_text_endpoint(self):
        with patch.dict(os.environ, KEYS):
            response = self.client.post("/api/v1/text", json={"message": "Urgent: verify your password or your account will be suspended."},
                                        headers={"Authorization": "Bearer " + API_KEY})
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(body["overall"]["level"], "high")
        self.assertEqual(body["kind"], "text")
        stored = history.get(body["scan_id"])
        self.assertEqual(stored["source"], "api:tester")

    def test_full_scan_endpoint_without_csrf_or_session(self):
        with patch.dict(os.environ, KEYS), patch("live_analysis._fetch_resource", side_effect=_offline):
            response = self.call("post", "/api/v1/scan", json={"url": "http://sbi-kyc-update.in/login", "message": "hello"})
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(body["overall"]["level"], "high")
        titles = [module["title"] for module in body["modules"]]
        self.assertIn("URL model (Gradient Boosting)", titles)
        self.assertIn("Message text", titles)

    def test_url_endpoint_returns_features(self):
        with patch.dict(os.environ, KEYS), patch("live_analysis._fetch_resource", side_effect=_offline):
            response = self.call("post", "/api/v1/url", json={"url": "https://example.com"})
        body = response.get_json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(body["result"]["features"]), 30)
        self.assertIn("phishing_probability", body["result"]["prediction"])

    def test_live_endpoint_strips_embedded_images(self):
        page = live_analysis._FetchedResource("https://example.com/", 200, "text/html",
                                              b"<html><title>x</title><body>hi</body></html>", ["93.184.216.34"], tls_verified=True)
        with patch.dict(os.environ, KEYS), patch("live_analysis._fetch_resource", return_value=page):
            response = self.call("post", "/api/v1/live", json={"url": "https://example.com"})
        self.assertEqual(response.status_code, 200)
        self.assertNotIn("image_data_uri", response.get_data(as_text=True))

    def test_live_endpoint_reports_unreachable_sites(self):
        with patch.dict(os.environ, KEYS):
            response = self.call("post", "/api/v1/live", json={"url": "http://127.0.0.1/"})
        self.assertEqual(response.status_code, 400)
        self.assertIn("non-public", response.get_json()["error"]["message"])

    @patch("logo_detection._load_model", return_value=StubLogoModel((0.2, 0.8)))
    def test_logo_endpoint(self, _model):
        buffer = io.BytesIO()
        Image.new("RGB", (40, 40)).save(buffer, format="PNG")
        buffer.seek(0)
        with patch.dict(os.environ, KEYS):
            response = self.call("post", "/api/v1/logo", data={"image": (buffer, "logo.png")}, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["overall"]["level"], "low")

    def test_bad_input(self):
        with patch.dict(os.environ, KEYS):
            self.assertEqual(self.call("post", "/api/v1/scan", json={}).status_code, 400)
            self.assertEqual(self.call("post", "/api/v1/text", json={"message": 5}).status_code, 400)
            self.assertEqual(self.call("post", "/api/v1/url", json={"url": "ftp://x"}).status_code, 400)
            self.assertEqual(self.call("post", "/api/v1/text", data="not json", content_type="application/json").status_code, 400)
            self.assertEqual(self.call("get", "/api/v1/nothing-here").status_code, 404)

    def test_scan_listing_get_and_delete(self):
        with patch.dict(os.environ, KEYS):
            scan_id = self.call("post", "/api/v1/text", json={"message": "hello there"}).get_json()["scan_id"]
            listing = self.call("get", "/api/v1/scans?kind=text").get_json()
            self.assertEqual(listing["total"], 1)
            self.assertEqual(self.call("get", "/api/v1/scans/" + scan_id).get_json()["inputs"]["message"], "hello there")
            self.assertEqual(self.call("delete", "/api/v1/scans/" + scan_id).status_code, 200)
            self.assertEqual(self.call("get", "/api/v1/scans/" + scan_id).status_code, 404)

    def test_api_rate_limit(self):
        app.app.config["RATE_LIMIT_ENABLED"] = True
        app.rate_limiter.reset()
        try:
            with patch.dict(os.environ, dict(KEYS, RATE_LIMIT_API="3")):
                codes = [self.call("get", "/api/v1/scans").status_code for _ in range(4)]
        finally:
            app.app.config["RATE_LIMIT_ENABLED"] = False
            app.rate_limiter.reset()
        self.assertEqual(codes, [200, 200, 200, 429])

    def test_docs_page(self):
        client = prepare_client(app.app)
        sign_in(client)
        page = client.get("/api-docs")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"/api/v1/scan", page.data)


if __name__ == "__main__":
    unittest.main()
