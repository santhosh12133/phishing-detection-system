import io
import unittest
from unittest.mock import patch

from PIL import Image

from helpers import StubLogoModel, post, prepare_client, sign_in

import app
import live_analysis

PAGE = live_analysis._FetchedResource(
    "https://example.com/", 200, "text/html",
    b"<html><head><title>Example</title></head><body><p>Hello</p><a href='/a'>a</a></body></html>",
    ["93.184.216.34"], tls_verified=True,
)


def _offline(url, _max_bytes, *args, **kwargs):
    raise live_analysis.LiveAnalysisError("The website could not be reached.", 502)


class FullScanTests(unittest.TestCase):
    def setUp(self):
        self.client = prepare_client(app.app)
        sign_in(self.client)

    def test_page_and_navigation(self):
        page = self.client.get("/full-scan")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"Run full scan", page.data)
        self.assertIn(b"Combined scan", page.data.split(b"<nav", 1)[1].split(b"</nav>", 1)[0])

    def test_requires_some_input(self):
        result = post(self.client, "/full-scan", {"url": "", "message": ""})
        self.assertEqual(result.status_code, 400)

    def test_safe_site_and_message_are_low(self):
        with patch("live_analysis._fetch_resource", return_value=PAGE) as fetch:
            result = post(self.client, "/full-scan", {"url": "https://example.com/", "message": "See you at the meeting tomorrow."})
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"No strong phishing signs found", result.data)
        for title in (b"URL model (Gradient Boosting)", b"Live website analysis", b"Message text"):
            self.assertIn(title, result.data)
        # The page is fetched once; the URL model reuses it.
        page_fetches = [call for call in fetch.call_args_list if call.args[0] == "https://example.com/"]
        self.assertEqual(len(page_fetches), 1)

    def test_any_high_module_makes_the_overall_result_high(self):
        with patch("live_analysis._fetch_resource", side_effect=_offline):
            result = post(self.client, "/full-scan", {
                "url": "http://paypal.com.verify-login.xyz/signin",
                "message": "Urgent: verify your password or your account will be suspended.",
            })
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"Likely phishing", result.data)
        self.assertIn(b"Page not analyzed", result.data)
        self.assertIn(b"paypal", result.data)

    def test_private_address_is_scored_without_being_fetched(self):
        with patch("socket.socket") as raw_socket:
            result = post(self.client, "/full-scan", {"url": "http://192.168.0.1/login"})
            raw_socket.assert_not_called()
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"non-public address", result.data)

    def test_message_only(self):
        result = post(self.client, "/full-scan", {"message": "I will kill you."})
        self.assertIn(b"Likely phishing", result.data)
        self.assertNotIn(b"Live website analysis</p>", result.data)

    @patch("logo_detection._load_model", return_value=StubLogoModel((0.9, 0.1)))
    def test_uploaded_logo_is_included(self, _model):
        buffer = io.BytesIO()
        Image.new("RGB", (64, 64), color=(1, 2, 3)).save(buffer, format="PNG")
        buffer.seek(0)
        result = post(self.client, "/full-scan", {"image": (buffer, "logo.png")}, content_type="multipart/form-data")
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"Uploaded logo", result.data)
        self.assertIn(b"90% fake-logo score", result.data)

    def test_invalid_url_is_reported(self):
        result = post(self.client, "/full-scan", {"url": "ftp://example.com/file"})
        self.assertEqual(result.status_code, 400)


if __name__ == "__main__":
    unittest.main()
