import io
import os
import unittest
from unittest.mock import patch

from PIL import Image

from helpers import CSRF, StubLogoModel, post, prepare_client, sign_in  # noqa: F401 (sets env first)

import app
import live_analysis


def _live_result(**overrides):
    result = {
        "submitted_url": "https://example.com/",
        "final_url": "https://example.com/",
        "hostname": "example.com",
        "resolved_addresses": ["93.184.216.34"],
        "http_status": 200,
        "uses_https": True,
        "title": "Example",
        "description": "",
        "page_text": "Example page",
        "form_count": 0,
        "password_form_count": 0,
        "external_password_form_count": 0,
        "external_link_count": 0,
        "images": [],
        "logo": {"image_data_uri": None, "image_url": None, "analysis": None, "analysis_error": "No logo found."},
        "score": 0,
        "label": "Fewer configured warning signs",
        "level": "low",
        "evidence": [],
        "notes": [],
    }
    result.update(overrides)
    return result


class AnalysisRouteTests(unittest.TestCase):
    def setUp(self):
        self.client = prepare_client(app.app)

    def sign_in(self):
        return sign_in(self.client)

    # --------------------------------------------------------- access control

    def test_existing_home_and_url_prediction_pages_remain_available(self):
        home = self.client.get("/")
        self.assertEqual(home.status_code, 200)
        self.assertIn(b"Paste a link", home.data)
        self.assertIn(b"Brand and logo comparison", home.data)
        self.assertIn(b"Messages too", home.data)
        self.assertEqual(self.client.get("/index").status_code, 302)
        self.sign_in()
        self.assertEqual(self.client.get("/index").status_code, 200)

    def test_login_and_logout_control_private_pages(self):
        protected = ("/index", "/text-analysis", "/logo-analysis", "/live-analysis", "/performance", "/chart", "/upload")
        for path in protected:
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 302)

        response = self.sign_in()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/")
        self.assertEqual(self.client.get("/text-analysis").status_code, 200)

        response = post(self.client, "/logout")
        self.assertEqual(response.status_code, 302)
        self.assertEqual(self.client.get("/text-analysis").status_code, 302)

    def test_invalid_login_is_rejected(self):
        response = post(self.client, "/login", {"uname": "admin", "pwd": "wrong"})
        self.assertEqual(response.status_code, 401)
        self.assertIn(b"incorrect", response.data)

    def test_non_ascii_credentials_are_rejected_without_crashing(self):
        response = post(self.client, "/login", {"uname": "admïn", "pwd": "päss"})
        self.assertEqual(response.status_code, 401)

    def test_login_redirect_rejects_other_sites(self):
        for target in ("//evil.example/", "https://evil.example/", "/\\evil.example", "/\t/evil.example"):
            with self.subTest(target=target):
                self.client = prepare_client(app.app)
                response = post(self.client, "/login", {"uname": "admin", "pwd": "admin", "next": target})
                self.assertEqual(response.headers["Location"], "/")

    def test_password_hash_login_is_supported(self):
        from werkzeug.security import generate_password_hash

        with patch.object(app, "AUTH_PASSWORD_HASH", generate_password_hash("s3cret-pass")):
            self.assertEqual(post(self.client, "/login", {"uname": "admin", "pwd": "admin"}).status_code, 401)
            self.assertEqual(post(self.client, "/login", {"uname": "admin", "pwd": "s3cret-pass"}).status_code, 302)

    def test_post_without_csrf_token_is_rejected(self):
        response = self.client.post("/login", data={"uname": "admin", "pwd": "admin"})
        self.assertEqual(response.status_code, 400)
        self.assertIn(b"form expired", response.data)

    def test_login_attempts_are_rate_limited(self):
        app.app.config["RATE_LIMIT_ENABLED"] = True
        app.rate_limiter.reset()
        try:
            codes = [post(self.client, "/login", {"uname": "admin", "pwd": "wrong"}).status_code for _ in range(12)]
        finally:
            app.app.config["RATE_LIMIT_ENABLED"] = False
            app.rate_limiter.reset()
        self.assertEqual(codes[:10], [401] * 10)
        self.assertEqual(codes[-1], 429)

    def test_security_headers_are_sent(self):
        response = self.client.get("/")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")

    def test_health_check_is_public(self):
        response = self.client.get("/healthz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["status"], "ok")

    def test_unknown_page_uses_error_template(self):
        response = self.client.get("/does-not-exist")
        self.assertEqual(response.status_code, 404)
        self.assertIn(b"does not exist", response.data)

    def test_production_config_rejects_demo_credentials(self):
        with patch.dict(os.environ, {"FLASK_SECRET_KEY": ""}, clear=False):
            with self.assertRaises(RuntimeError):
                app.validate_production_config()
        with patch.dict(os.environ, {"FLASK_SECRET_KEY": "x" * 64}), \
                patch.object(app, "AUTH_PASSWORD", "a-long-unique-password"):
            app.validate_production_config()

    # ------------------------------------------------------------- navigation

    def test_guest_header_only_offers_home_and_sign_in(self):
        for path, expect_sign_in in (("/", True), ("/login", False)):
            with self.subTest(path=path):
                response = self.client.get(path)
                header = response.data.split(b'<header class="guest-bar">', 1)[1].split(b"</header>", 1)[0]
                self.assertIn(b'class="wordmark" href="/"', header)
                self.assertEqual(b"Sign in" in header, expect_sign_in)
                for hidden in (b"Check a message", b"Combined scan", b"URL model", b"Page inspection", b"Logo", b"Performance", b"Datasets", b"History", b"Upload", b"Log out"):
                    self.assertNotIn(hidden, header)

    def test_authenticated_navigation_shows_tools_on_every_page(self):
        self.sign_in()
        pages = ("/", "/full-scan", "/index", "/live-analysis", "/text-analysis", "/logo-analysis", "/performance", "/chart", "/upload", "/posts")
        expected = (b"Check a link", b"Check a message", b"History", b"Combined scan", b"URL model only", b"Page inspection",
                    b"Logo image check", b"Performance", b"Datasets", b"API")
        for path in pages:
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                nav = response.data.split(b"<nav", 1)[1].split(b"</nav>", 1)[0]
                for option in expected:
                    self.assertIn(option, nav)
                self.assertIn(b"Log out", response.data)
                self.assertNotIn(b">Login<", nav)
                self.assertNotIn(b"Upload", nav)

    def test_performance_and_charts_show_computed_metrics(self):
        self.sign_in()
        performance = self.client.get("/performance")
        charts = self.client.get("/chart")
        self.assertEqual(performance.status_code, 200)
        self.assertIn(b"URL detection: Gradient Boosting", performance.data)
        self.assertIn(b"duplicate rows", performance.data)
        self.assertIn(b"Text analysis: rule set", performance.data)
        self.assertIn(b"Logo detection", performance.data)
        self.assertEqual(charts.status_code, 200)
        self.assertIn(b"Real logos", charts.data)
        self.assertIn(b"Fake logos", charts.data)
        self.assertIn(b"Training data classes", charts.data)

    def test_text_and_logo_have_separate_pages(self):
        self.sign_in()
        text_page = self.client.get("/text-analysis")
        logo_page = self.client.get("/logo-analysis")
        legacy = self.client.get("/analysis", follow_redirects=False)
        self.assertIn(b'id="message"', text_page.data)
        self.assertNotIn(b'id="image"', text_page.data)
        self.assertIn(b'id="image"', logo_page.data)
        self.assertNotIn(b'id="message"', logo_page.data)
        self.assertEqual(legacy.status_code, 302)
        self.assertEqual(legacy.headers["Location"], "/text-analysis")

    # ------------------------------------------------------------- text

    def test_text_analysis_route(self):
        self.sign_in()
        result = post(self.client, "/text-analysis", {"message": "Urgent: verify your password or your account will be suspended."})
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"Likely phishing", result.data)

    def test_text_analysis_route_surfaces_single_signal_for_review(self):
        self.sign_in()
        result = post(self.client, "/text-analysis", {"message": "Your account is blocked."})
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"Suspicious", result.data)
        self.assertIn(b"Threatens account suspension", result.data)

    def test_text_analysis_route_flags_direct_threat_language(self):
        self.sign_in()
        result = post(self.client, "/text-analysis", {"message": "I will kill you for this."})
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"Threatening message", result.data)
        self.assertIn(b"Contains a direct threat of physical harm.", result.data)
        self.assertIn(b"If you feel unsafe", result.data)
        self.assertIn(b"explainable rules", result.data)

    def test_overlong_message_is_rejected(self):
        self.sign_in()
        result = post(self.client, "/text-analysis", {"message": "a" * 20001})
        self.assertEqual(result.status_code, 400)

    # ------------------------------------------------------------- CSV preview

    def test_csv_upload_renders_dataset_preview(self):
        self.sign_in()
        result = post(
            self.client, "/preview",
            {"datasetfile": (io.BytesIO(b"Id,label\n1,legitimate\n2,phishing\n"), "sample.csv")},
            content_type="multipart/form-data",
        )
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"CSV preview", result.data)
        self.assertIn(b"legitimate", result.data)

    def test_csv_without_id_column_is_previewed(self):
        self.sign_in()
        result = post(
            self.client, "/preview",
            {"datasetfile": (io.BytesIO(b"a,b\n1,2\n"), "x.csv")},
            content_type="multipart/form-data",
        )
        self.assertEqual(result.status_code, 200)

    def test_csv_preview_rejects_non_csv_and_empty_files(self):
        self.sign_in()
        for payload, name in ((b"hello", "notes.txt"), (b"", "empty.csv")):
            with self.subTest(name=name):
                result = post(
                    self.client, "/preview", {"datasetfile": (io.BytesIO(payload), name)},
                    content_type="multipart/form-data",
                )
                self.assertEqual(result.status_code, 400)

    def test_csv_preview_escapes_html(self):
        self.sign_in()
        result = post(
            self.client, "/preview",
            {"datasetfile": (io.BytesIO(b"name\n<script>alert(1)</script>\n"), "x.csv")},
            content_type="multipart/form-data",
        )
        self.assertNotIn(b"<script>alert(1)</script>", result.data)

    # ------------------------------------------------------------- URL check

    def test_url_result_renders_both_model_signal_states(self):
        self.sign_in()
        with patch("app.FeatureExtraction") as extraction, patch.object(app.url_classifier, "predict") as predict, \
                patch("scanner.find_warning_signs", return_value=[]):
            extraction.return_value.as_dict.return_value = {}
            extraction.return_value.url = "https://example.com"
            extraction.return_value.page_error = None
            extraction.return_value.whois_error = None
            predict.return_value = {
                "profile": "url+page", "profile_description": "URL and page content",
                "phishing_probability": 0.2, "legitimate_probability": 0.8, "used_features": [],
            }
            lower = post(self.client, "/posts", {"url": "https://example.com"})
            self.assertEqual(lower.status_code, 200)
            self.assertIn(b"Lower phishing signal", lower.data)
            self.assertIn(b"80% lower-risk", lower.data)

            predict.return_value = dict(predict.return_value, phishing_probability=0.8, legitimate_probability=0.2)
            higher = post(self.client, "/posts", {"url": "https://example.org"})
            self.assertIn(b"Potential phishing signal", higher.data)
            self.assertIn(b"80% phishing", higher.data)

    def test_url_check_runs_end_to_end_with_a_fetched_page(self):
        self.sign_in()
        page = live_analysis._FetchedResource(
            "https://example.com/", 200, "text/html",
            b'<html><head><link rel="icon" href="/favicon.ico"></head><body>'
            b'<a href="/about">About</a><a href="/contact">Contact</a></body></html>',
            ["93.184.216.34"], tls_verified=True,
        )
        with patch("live_analysis._fetch_resource", return_value=page):
            result = post(self.client, "/posts", {"url": "https://example.com/"})
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"URL and page content", result.data)
        self.assertIn(b"Show the 30 measured features", result.data)

    def test_url_check_does_not_fetch_private_addresses(self):
        self.sign_in()
        with patch("socket.socket") as raw_socket:
            result = post(self.client, "/posts", {"url": "http://192.168.0.1/login"})
            raw_socket.assert_not_called()
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"non-public address", result.data)
        self.assertIn(b"URL text only", result.data)

    def test_url_check_rejects_invalid_input(self):
        self.sign_in()
        for value in ("", "ftp://example.com/file", "javascript:alert(1)"):
            with self.subTest(value=value):
                result = post(self.client, "/posts", {"url": value})
                self.assertEqual(result.status_code, 400)

    # ------------------------------------------------------------- logo

    def test_logo_route_rejects_non_image(self):
        self.sign_in()
        result = post(
            self.client, "/logo-analysis", {"image": (io.BytesIO(b"not an image"), "logo.png")},
            content_type="multipart/form-data",
        )
        self.assertEqual(result.status_code, 400)
        self.assertIn(b"not a readable image", result.data)

    def test_logo_route_rejects_decompression_bomb(self):
        self.sign_in()
        buffer = io.BytesIO()
        Image.new("1", (20000, 20000)).save(buffer, "PNG")
        buffer.seek(0)
        result = post(
            self.client, "/logo-analysis", {"image": (buffer, "big.png")}, content_type="multipart/form-data"
        )
        self.assertEqual(result.status_code, 400)
        self.assertIn(b"too large", result.data)

    @patch("logo_detection._load_model", return_value=StubLogoModel())
    def test_logo_route_resizes_and_renders_model_result(self, _load_model):
        self.sign_in()
        buffer = io.BytesIO()
        Image.new("RGB", (200, 100), color=(100, 150, 200)).save(buffer, format="PNG")
        buffer.seek(0)
        result = post(self.client, "/logo-analysis", {"image": (buffer, "logo.png")}, content_type="multipart/form-data")
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"Potentially fake or impersonated logo", result.data)
        self.assertIn(b"80.0%", result.data)

    # ------------------------------------------------------------- live analysis

    def test_live_analysis_page_is_separate_and_renders_result(self):
        self.sign_in()
        page = self.client.get("/live-analysis")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Inspect a website link", page.data)
        with patch("app.analyze_live_website", return_value=_live_result()) as analyzer:
            result = post(self.client, "/live-analysis", {"url": "https://example.com"})
        analyzer.assert_called_once_with("https://example.com", page_hook=app.scanner.url_model_for_page)
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"Fewer configured warning signs", result.data)
        self.assertIn(b"93.184.216.34", result.data)

    def test_live_analysis_shows_status_note(self):
        self.sign_in()
        note = "The website answered with HTTP status 404"
        with patch("app.analyze_live_website", return_value=_live_result(http_status=404, notes=[note])):
            result = post(self.client, "/live-analysis", {"url": "https://example.com"})
        self.assertIn(note.encode(), result.data)


if __name__ == "__main__":
    unittest.main()
