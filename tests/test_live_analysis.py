import io
import time
import unittest
from unittest.mock import patch

from PIL import Image

import helpers  # noqa: F401
import live_analysis


class LiveWebsiteAnalysisTests(unittest.TestCase):
    def test_domain_without_scheme_is_normalized_to_https(self):
        normalized, hostname, port = live_analysis._normalize_url("example.com/path")

        self.assertEqual(normalized, "https://example.com/path")
        self.assertEqual(hostname, "example.com")
        self.assertEqual(port, 443)

    def test_private_ip_is_rejected_before_connection(self):
        with self.assertRaises(live_analysis.LiveAnalysisError):
            live_analysis._resolve_public_addresses("127.0.0.1", 80)

    def test_redirect_to_private_ip_is_rejected(self):
        calls = []

        def fake_request(url, _max_bytes, *_args):
            calls.append(url)
            if len(calls) == 1:
                return live_analysis._FetchedResource(
                    url=url,
                    status=302,
                    content_type="text/html",
                    body=b"",
                    addresses=["203.0.113.10"],
                    location="http://127.0.0.1/",
                )
            _, host, port = live_analysis._normalize_url(url)
            live_analysis._resolve_public_addresses(host, port)
            raise AssertionError("Private redirect should have been rejected.")

        with patch("live_analysis._request_once", side_effect=fake_request):
            with self.assertRaises(live_analysis.LiveAnalysisError):
                live_analysis._fetch_resource("https://example.com", 1000)

        self.assertEqual(len(calls), 2)

    @patch("live_analysis.analyze_logo", return_value={
        "label": "No fake-logo signal detected",
        "fake_probability": 0.1,
        "confidence": 0.9,
        "class_index": 1,
    })
    @patch("live_analysis._fetch_resource")
    def test_page_analysis_reports_page_and_external_password_form(self, fetch_resource, _logo_model):
        logo_buffer = io.BytesIO()
        Image.new("RGB", (20, 20), color=(20, 80, 120)).save(logo_buffer, format="PNG")
        logo_bytes = logo_buffer.getvalue()
        page_html = (
            '<html><head><title>Account sign in</title>'
            '<link rel="icon" href="/logo.png"></head>'
            '<body><p>Verify your password immediately.</p>'
            '<form action="https://other.example/collect">'
            '<input type="password"></form></body></html>'
        ).encode("utf-8")
        fetch_resource.side_effect = [
            live_analysis._FetchedResource(
                "https://example.com/",
                200,
                "text/html; charset=utf-8",
                page_html,
                ["93.184.216.34"],
            ),
            live_analysis._FetchedResource(
                "https://example.com/logo.png",
                200,
                "image/png",
                logo_bytes,
                ["93.184.216.34"],
            ),
        ]

        result = live_analysis.analyze_live_website("https://example.com")

        self.assertEqual(result["title"], "Account sign in")
        self.assertEqual(result["password_form_count"], 1)
        self.assertEqual(result["external_password_form_count"], 1)
        self.assertEqual(result["level"], "high")
        self.assertTrue(result["logo"]["image_data_uri"].startswith("data:image/png;base64,"))
        self.assertTrue(any("different website" in item["name"] for item in result["evidence"]))


    def test_logo_redirect_to_another_site_is_refused(self):
        def fake_request(url, _max_bytes, *_args):
            return live_analysis._FetchedResource(
                url, 302, "", b"", ["93.184.216.34"], location="https://cdn.elsewhere.example/logo.png"
            )

        with patch("live_analysis._request_once", side_effect=fake_request):
            with self.assertRaises(live_analysis.LiveAnalysisError) as raised:
                live_analysis._fetch_resource("https://example.com/logo.png", 1000, same_origin_only=True)
        self.assertEqual(raised.exception.reason, "cross_origin")

    def test_expired_deadline_stops_the_request(self):
        with patch("live_analysis._resolve_public_addresses", return_value=["93.184.216.34"]):
            with self.assertRaises(live_analysis.LiveAnalysisError) as raised:
                live_analysis._request_once("https://example.com/", 1000, time.monotonic() - 1)
        self.assertEqual(raised.exception.status_code, 504)

    def test_redirect_count_is_recorded(self):
        responses = [
            live_analysis._FetchedResource("https://example.com/", 301, "", b"", ["93.184.216.34"], location="/a"),
            live_analysis._FetchedResource("https://example.com/a", 200, "text/html", b"ok", ["93.184.216.34"]),
        ]
        with patch("live_analysis._request_once", side_effect=responses):
            resource = live_analysis._fetch_resource("https://example.com/", 1000)
        self.assertEqual(resource.redirects, 1)
        self.assertEqual(resource.url, "https://example.com/a")

    @patch("live_analysis.analyze_logo", return_value={
        "label": "No fake-logo signal detected", "fake_probability": 0.1, "confidence": 0.9, "class_index": 1,
    })
    @patch("live_analysis._fetch_resource")
    def test_ico_favicon_error_status_and_link_counting(self, fetch_resource, _logo_model):
        icon = io.BytesIO()
        Image.new("RGB", (32, 32), color=(10, 10, 10)).save(icon, format="ICO")
        page_html = (
            b'<html><head><title>Login</title><link rel="icon" href="/favicon.ico"></head><body>'
            b'<p>Welcome back. Enter your password to sign in.</p>'
            b'<a href="javascript:void(0)">x</a><a href="mailto:a@example.com">m</a>'
            b'<a href="https://other.example/">o</a><form><input type="password"></form></body></html>'
        )
        fetch_resource.side_effect = [
            live_analysis._FetchedResource("https://example.com/", 404, "text/html", page_html, ["93.184.216.34"]),
            live_analysis._FetchedResource("https://example.com/favicon.ico", 200, "image/x-icon", icon.getvalue(), ["93.184.216.34"]),
        ]
        result = live_analysis.analyze_live_website("https://example.com")
        self.assertEqual(result["external_link_count"], 1)
        self.assertTrue(result["logo"]["image_data_uri"].startswith("data:image/x-icon;base64,"))
        self.assertTrue(any("404" in note for note in result["notes"]))
        # A normal sign-in page (same-site form, ordinary wording) stays below "elevated".
        self.assertEqual(result["level"], "low")
        self.assertEqual(result["score"], 20)


if __name__ == "__main__":
    unittest.main()
