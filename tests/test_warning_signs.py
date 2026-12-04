import os
import tempfile
import unittest
from unittest.mock import patch

from helpers import post, prepare_client, sign_in

import app
import live_analysis
from envfile import load_env_file
from feature import FeatureExtraction
from warning_signs import combined_verdict, find_warning_signs


def _offline(url, _max_bytes):
    raise live_analysis.LiveAnalysisError("The website could not be reached.", 502)


def _signs(url, html=None, page_url=None):
    def fetch(target, _max_bytes):
        if html is None:
            return _offline(target, _max_bytes)
        return live_analysis._FetchedResource(page_url or target, 200, "text/html", html.encode(), ["93.184.216.34"], tls_verified=True)

    return [sign["severity"] for sign in find_warning_signs(FeatureExtraction(url, fetch=fetch, whois=lambda d: None))]


class WarningSignTests(unittest.TestCase):
    def test_brand_names_in_unrelated_domains_are_strong_warnings(self):
        for url in ("https://paypal.com.verify-login.xyz/", "https://sbi-kyc-update.in/", "https://secure-hdfc.top/"):
            with self.subTest(url=url):
                self.assertIn("strong", _signs(url))

    def test_official_brand_domains_and_lookalike_words_are_not_flagged(self):
        for url in ("https://www.paypal.com/in/home", "https://onlinesbi.sbi/", "https://mail.google.com/",
                    "https://www.hdfcbank.com/", "https://applebees.com/", "https://example.com/"):
            with self.subTest(url=url):
                self.assertEqual(_signs(url), [])

    def test_password_form_sending_to_another_site(self):
        html = '<form action="https://collector.example.net/p"><input type="password"></form>'
        self.assertIn("strong", _signs("https://example.com/", html))

    def test_password_form_without_https(self):
        html = '<form action="/login"><input type="password"></form>'
        self.assertIn("strong", _signs("http://example.com/", html, page_url="http://example.com/"))

    def test_cautions(self):
        self.assertEqual(_signs("https://bit.ly/x"), ["caution"])
        self.assertEqual(_signs("https://www.xn--pple-43d.com/"), ["caution"])

    def test_combined_verdict(self):
        self.assertEqual(combined_verdict(0.9, [])["level"], "high")
        self.assertEqual(combined_verdict(0.1, [{"text": "x", "severity": "strong"}])["level"], "high")
        self.assertEqual(combined_verdict(0.1, [{"text": "x", "severity": "caution"}])["level"], "elevated")
        self.assertEqual(combined_verdict(0.1, [])["level"], "low")


class IntegrationTests(unittest.TestCase):
    def setUp(self):
        self.client = prepare_client(app.app)
        sign_in(self.client)

    def test_url_result_shows_overall_verdict_and_warnings(self):
        with patch("live_analysis._fetch_resource", side_effect=_offline):
            result = post(self.client, "/posts", {"url": "https://paypal.com.verify-login.xyz/"})
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"Suspicious: strong warning signs found", result.data)
        self.assertIn(b"Strong warning", result.data)

    def test_live_analysis_includes_url_model_without_a_second_fetch(self):
        page = live_analysis._FetchedResource(
            "https://example.com/", 200, "text/html",
            b"<html><head><title>Hi</title></head><body><a href='/a'>a</a></body></html>",
            ["93.184.216.34"], tls_verified=True,
        )
        with patch("live_analysis._fetch_resource", return_value=page) as fetch:
            result = post(self.client, "/live-analysis", {"url": "https://example.com/"})
        self.assertEqual(result.status_code, 200)
        self.assertIn(b"URL model on this page", result.data)
        fetched_urls = [call.args[0] for call in fetch.call_args_list]
        self.assertEqual(fetched_urls.count("https://example.com/"), 1)

    def test_logo_page_explains_missing_tensorflow(self):
        with patch("app.logo_model_available", return_value=False):
            page = self.client.get("/logo-analysis")
        self.assertIn(b"requirements-logo.txt", page.data)


class EnvFileTests(unittest.TestCase):
    def test_env_file_values_do_not_override_real_environment(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, ".env")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("# comment\nTEST_ENVFILE_A=from-file\nexport TEST_ENVFILE_B='quoted'\nTEST_ENVFILE_C=file\n")
            with patch.dict(os.environ, {"TEST_ENVFILE_C": "real"}):
                load_env_file(path)
                self.assertEqual(os.environ["TEST_ENVFILE_A"], "from-file")
                self.assertEqual(os.environ["TEST_ENVFILE_B"], "quoted")
                self.assertEqual(os.environ["TEST_ENVFILE_C"], "real")


if __name__ == "__main__":
    unittest.main()
