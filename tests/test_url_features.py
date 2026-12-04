import unittest
from datetime import datetime, timezone

import helpers  # noqa: F401 (disables WHOIS for tests)

import feature
import live_analysis
import url_model
import whois_lookup
from feature import FeatureExtraction, URLFeatureError, registered_domain


def _page(html, url="https://shop.example.com/", status=200, redirects=0, tls=True, content_type="text/html"):
    resource = live_analysis._FetchedResource(url, status, content_type, html.encode(), ["93.184.216.34"], tls_verified=tls)
    resource.redirects = redirects
    return resource


def _extract(submitted, html=None, whois=None, **page_kwargs):
    def fetch(target, _max_bytes):
        if html is None:
            raise live_analysis.LiveAnalysisError("The website could not be reached.", 502)
        return _page(html, **page_kwargs)

    return FeatureExtraction(submitted, fetch=fetch, whois=lambda domain: whois,
                             now=datetime(2026, 12, 1, tzinfo=timezone.utc))


CLEAN_PAGE = (
    '<html><head><link rel="icon" href="/favicon.ico"><script src="/app.js"></script></head><body>'
    '<img src="/logo.png"><a href="/a">A</a><a href="/b">B</a><a href="https://shop.example.com/c">C</a>'
    '<form action="/search"><input name="q"></form></body></html>'
)
PHISHING_PAGE = (
    '<html><head><link rel="icon" href="https://cdn.other.net/f.ico">'
    '<script src="https://cdn.other.net/a.js"></script><script src="https://x.other.org/b.js"></script></head>'
    '<body oncontextmenu="return false"><img src="https://cdn.other.net/1.png"><img src="https://cdn.other.net/2.png">'
    '<a href="#">x</a><a href="javascript:void(0)">y</a><a href="https://other.net/">z</a>'
    '<form action="mailto:collect@other.net"><input type="password"></form>'
    '<iframe src="https://other.net/" width="0" height="0" frameborder="0"></iframe>'
    '<script>window.status="Secure"; prompt("PIN")</script></body></html>'
)


class URLFeatureTests(unittest.TestCase):
    def test_all_thirty_dataset_features_are_reported_in_order(self):
        extraction = _extract("https://shop.example.com/", CLEAN_PAGE)
        self.assertEqual(len(extraction.getFeaturesList()), 30)
        self.assertEqual(tuple(extraction.as_dict()), feature.FEATURE_NAMES)

    def test_clean_page_reads_as_legitimate(self):
        values = _extract("https://shop.example.com/", CLEAN_PAGE).as_dict()
        for name in ("Favicon", "RequestURL", "AnchorURL", "LinksInScriptTags", "ServerFormHandler",
                     "InfoEmail", "StatusBarCust", "DisableRightClick", "UsingPopupWindow", "IframeRedirection",
                     "HTTPS", "UsingIP", "Symbol@"):
            with self.subTest(feature=name):
                self.assertEqual(values[name], 1)

    def test_phishing_page_signals_point_to_phishing(self):
        values = _extract("https://shop.example.com/", PHISHING_PAGE).as_dict()
        for name in ("Favicon", "RequestURL", "AnchorURL", "LinksInScriptTags", "InfoEmail",
                     "StatusBarCust", "DisableRightClick", "UsingPopupWindow", "IframeRedirection"):
            with self.subTest(feature=name):
                self.assertEqual(values[name], -1)

    def test_ip_host_is_detected_from_the_host_not_the_whole_url(self):
        for url in ("http://192.168.0.1/login", "http://3232235521/", "http://0xC0A80001/", "http://[2001:db8::1]/"):
            with self.subTest(url=url):
                self.assertEqual(_extract(url).as_dict()["UsingIP"], -1)
        self.assertEqual(_extract("https://example.com/").as_dict()["UsingIP"], 1)

    def test_shortener_check_matches_whole_domains_only(self):
        self.assertEqual(_extract("https://bit.ly/abc").as_dict()["ShortURL"], -1)
        # The old substring check flagged "t.co" inside microsoft.com.
        self.assertEqual(_extract("https://www.microsoft.com/").as_dict()["ShortURL"], 1)

    def test_subdomains_are_counted_on_the_host(self):
        self.assertEqual(_extract("https://www.example.com/a.b.c.d").as_dict()["SubDomains"], 1)
        self.assertEqual(_extract("https://mail.example.co.in/").as_dict()["SubDomains"], 0)
        self.assertEqual(_extract("https://a.b.example.com/").as_dict()["SubDomains"], -1)

    def test_registered_domain_handles_two_part_suffixes(self):
        self.assertEqual(registered_domain("mail.google.co.in"), "google.co.in")
        self.assertEqual(registered_domain("www.example.com"), "example.com")
        self.assertEqual(registered_domain("10.0.0.1"), "10.0.0.1")

    def test_https_uses_final_page_and_certificate_state(self):
        self.assertEqual(_extract("http://example.com/", CLEAN_PAGE, url="https://example.com/").as_dict()["HTTPS"], 1)
        self.assertEqual(_extract("https://example.com/", CLEAN_PAGE, url="http://example.com/").as_dict()["HTTPS"], -1)

        def tls_failure(target, _max_bytes):
            raise live_analysis.LiveAnalysisError("bad cert", 502, "tls_verify")

        extraction = FeatureExtraction("https://example.com/", fetch=tls_failure, whois=lambda d: None)
        self.assertEqual(extraction.as_dict()["HTTPS"], 0)

    def test_missing_scheme_defaults_to_https(self):
        self.assertTrue(_extract("example.com").url.startswith("https://"))

    def test_unreachable_page_marks_page_features_unavailable(self):
        values = _extract("https://example.com/").as_dict()
        for name in url_model.PAGE_FEATURES:
            with self.subTest(feature=name):
                self.assertIsNone(values[name])

    def test_non_standard_port_is_flagged_and_not_fetched(self):
        def fetch(*_args):
            raise AssertionError("must not fetch a non-standard port")

        extraction = FeatureExtraction("http://example.com:8080/", fetch=fetch, whois=lambda d: None)
        self.assertEqual(extraction.as_dict()["NonStdPort"], -1)
        self.assertIn("non-standard port", extraction.page_error)

    def test_external_service_features_are_never_guessed(self):
        values = _extract("https://example.com/", CLEAN_PAGE).as_dict()
        for name in ("WebsiteTraffic", "PageRank", "GoogleIndex", "LinksPointingToPage"):
            self.assertIsNone(values[name])

    def test_whois_features(self):
        young = whois_lookup.WhoisResult(True, datetime(2026, 10, 1), datetime(2027, 3, 1), ["example.com"])
        old = whois_lookup.WhoisResult(True, datetime(2010, 1, 1), datetime(2030, 1, 1), ["example.com"])
        missing = whois_lookup.WhoisResult(False)
        self.assertEqual(_extract("https://example.com/", whois=old).as_dict()["AgeofDomain"], 1)
        self.assertEqual(_extract("https://example.com/", whois=old).as_dict()["DNSRecording"], 1)
        self.assertEqual(_extract("https://example.com/", whois=young).as_dict()["AgeofDomain"], -1)
        self.assertEqual(_extract("https://example.com/", whois=missing).as_dict()["DNSRecording"], -1)
        self.assertIsNone(_extract("https://example.com/", whois=None).as_dict()["AgeofDomain"])

    def test_invalid_urls_raise_a_user_facing_error(self):
        for value in ("", "ftp://example.com", "http://", "http://exa mple.com:99999/"):
            with self.subTest(value=value):
                with self.assertRaises(URLFeatureError):
                    _extract(value)


class URLModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = url_model.URLModel(url_model.load_or_train())

    def test_profile_follows_available_features(self):
        clean = _extract("https://shop.example.com/", CLEAN_PAGE).as_dict()
        self.assertEqual(url_model.choose_profile(clean), "url+page")
        offline = _extract("https://example.com/").as_dict()
        self.assertEqual(url_model.choose_profile(offline), "url")

    def test_prediction_is_a_probability_and_uses_only_measured_features(self):
        values = _extract("https://shop.example.com/", CLEAN_PAGE).as_dict()
        prediction = self.model.predict(values)
        self.assertAlmostEqual(prediction["phishing_probability"] + prediction["legitimate_probability"], 1.0)
        self.assertTrue(all(values[name] is not None for name in prediction["used_features"]))

    def test_phishing_page_scores_higher_than_clean_page(self):
        clean = self.model.predict(_extract("https://shop.example.com/", CLEAN_PAGE).as_dict())
        phishing = self.model.predict(
            _extract("http://secure-login.example-verify.com/@account", PHISHING_PAGE, url="http://secure-login.example-verify.com/", tls=False).as_dict()
        )
        self.assertGreater(phishing["phishing_probability"], clean["phishing_probability"])
        self.assertGreater(phishing["phishing_probability"], 0.5)
        self.assertLess(clean["phishing_probability"], 0.5)

    def test_incompatible_model_file_is_retrained(self):
        import pickle
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "model.pkl"
            path.write_bytes(pickle.dumps({"format": "old"}))
            bundle = url_model.load_or_train(path)
            self.assertEqual(bundle["format"], url_model.BUNDLE_FORMAT)
            self.assertTrue(path.exists())

    def test_excluded_features_are_documented(self):
        rows = url_model.feature_rows(_extract("https://example.com/", CLEAN_PAGE).as_dict(), ["UsingIP"])
        statuses = {row["name"]: row["status"] for row in rows}
        self.assertIn("Alexa", statuses["WebsiteTraffic"])
        self.assertEqual(statuses["UsingIP"], "Used by the model")


class WhoisTests(unittest.TestCase):
    def test_lookup_disabled_returns_none(self):
        self.assertIsNone(whois_lookup.lookup("example.com"))


if __name__ == "__main__":
    unittest.main()
