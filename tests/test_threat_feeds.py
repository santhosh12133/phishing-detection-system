import os
import unittest
from unittest.mock import patch

import helpers  # noqa: F401  (test settings)

import threat_feeds
from test_link_check import check, keys


class ThreatFeedTests(unittest.TestCase):
    def setUp(self):
        threat_feeds._lists.hosts.clear()
        threat_feeds._lists.urls.clear()
        threat_feeds.load("Phishing.Database", "hosts", "# comment\nevil-login.example\nwww.bad-bank.example\n")
        threat_feeds.load("OpenPhish", "urls", "https://shared-host.example/acct/login.php\n"
                                               "http://www.paypal.com/some/hacked/page\n")
        self.env = patch.dict(os.environ, {"THREAT_FEEDS": "1"})
        self.env.start()
        threat_feeds._started_pid = os.getpid()  # no background download in tests

    def tearDown(self):
        self.env.stop()
        threat_feeds._lists.hosts.clear()
        threat_feeds._lists.urls.clear()

    def test_lookup_by_host_and_by_link(self):
        self.assertEqual(threat_feeds.lookup("https://evil-login.example/x", "evil-login.example", False)["match"], "site")
        self.assertEqual(threat_feeds.lookup("https://bad-bank.example/", "www.bad-bank.example", False)["feed"],
                         "Phishing.Database")
        self.assertEqual(threat_feeds.lookup("https://shared-host.example/acct/login.php", "shared-host.example",
                                             False)["feed"], "OpenPhish")
        self.assertIsNone(threat_feeds.lookup("https://fine.example/", "fine.example", False))

    def test_established_sites_need_an_exact_link_match(self):
        self.assertIsNone(threat_feeds.lookup("https://www.paypal.com/signin", "www.paypal.com", True))
        self.assertEqual(threat_feeds.lookup("https://www.paypal.com/some/hacked/page", "www.paypal.com", True)["match"],
                         "link")

    def test_listed_link_is_phishing_in_the_link_check(self):
        result = check("https://evil-login.example/verify")
        self.assertIn("known_bad", keys(result))
        self.assertEqual(result["level"], "high")
        self.assertIn("public list", result["headline"])
        self.assertNotIn("known_bad", keys(check("https://www.paypal.com/signin")))

    def test_switched_off(self):
        with patch.dict(os.environ, {"THREAT_FEEDS": "0"}):
            self.assertIsNone(threat_feeds.lookup("https://evil-login.example/", "evil-login.example", False))

    def test_urlhaus_needs_a_key(self):
        with patch("threat_feeds._download", return_value="") as download, \
                patch.dict(os.environ, {"URLHAUS_AUTH_KEY": ""}):
            with patch("threat_feeds.time.sleep"):
                threat_feeds.refresh_once()
            self.assertFalse(any("urlhaus" in call.args[0] for call in download.call_args_list))
        with patch("threat_feeds._download", return_value="") as download, \
                patch.dict(os.environ, {"URLHAUS_AUTH_KEY": "abc123"}), patch("threat_feeds.time.sleep"):
            threat_feeds.refresh_once()
            self.assertIn("https://urlhaus-api.abuse.ch/v2/files/exports/abc123/urls_online.txt",
                          [call.args[0] for call in download.call_args_list])

    def test_parse_handles_comments_and_bad_lines(self):
        hosts, urls = threat_feeds.parse("urls", "# x\n\nhttps://a.example/p\nnot a url ::\n")
        self.assertIn("a.example/p", urls)
        self.assertIn("a.example", hosts)


if __name__ == "__main__":
    unittest.main()
