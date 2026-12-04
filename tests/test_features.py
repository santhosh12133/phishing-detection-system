"""QR code, email, feedback, bulk check, look-alike domains, Telegram bot and extension."""

import io
import os
import time
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from helpers import post, prepare_client, sign_in

import app
import bulk_check
import email_check
import history
import jobs
import lookalikes
import qr_check
import telegram_bot
from test_link_check import PAYPAL_ICON, fake_fetch

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def fixture(name):
    return (FIXTURES / name).read_bytes()


def wait_for(job_id, kind):
    for _ in range(200):
        job = jobs.get(job_id, kind)
        if job["status"] != "running":
            return job
        time.sleep(0.05)
    raise AssertionError("job did not finish")


class QRTests(unittest.TestCase):
    def test_decode_link_upi_wifi_and_photo(self):
        self.assertEqual(qr_check.decode(fixture("qr_link.png")), ["https://paypal-secure-login.xyz/signin"])
        self.assertEqual(qr_check.decode(fixture("qr_photo.jpg")), ["https://paypal-secure-login.xyz/signin"])
        self.assertEqual(qr_check.classify(qr_check.decode(fixture("qr_wifi.png"))[0])["kind"], "wifi")

    def test_dark_mode_transparent_and_multiple_codes(self):
        link = "https://paypal-secure-login.xyz/signin"
        self.assertEqual(qr_check.decode(fixture("qr_dark.png")), [link])
        self.assertEqual(qr_check.decode(fixture("qr_transparent.png")), [link])
        self.assertEqual(qr_check.decode(fixture("qr_two.png")), [link, "upi://pay?pa=shop@okaxis&pn=Shop"])

    def test_upi_payment_codes_are_explained(self):
        scam = qr_check.classify(qr_check.decode(fixture("qr_upi_scam.png"))[0])
        self.assertEqual(scam["kind"], "upi")
        self.assertEqual(scam["amount"], "4999")
        self.assertEqual(scam["level"], "high")
        self.assertIn("PAY", scam["warnings"][0])
        shop = qr_check.classify(qr_check.decode(fixture("qr_upi_shop.png"))[0])
        self.assertEqual(shop["level"], "elevated")
        self.assertEqual(shop["name"], "Ramesh Store")

    def test_bad_uploads(self):
        for data in (b"", b"not an image"):
            with self.assertRaises(qr_check.QRCheckError):
                qr_check.decode(data)
        blank = io.BytesIO()
        from PIL import Image
        Image.new("RGB", (200, 200), "white").save(blank, "PNG")
        self.assertEqual(qr_check.decode(blank.getvalue()), [])

    def test_page(self):
        client = prepare_client(app.app)
        sign_in(client)
        with patch("live_analysis._fetch_resource", side_effect=fake_fetch), \
                patch("link_check._official_icon_bytes", return_value=PAYPAL_ICON):
            page = post(client, "/qr", {"image": (io.BytesIO(fixture("qr_link.png")), "qr.png")},
                        content_type="multipart/form-data")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"This QR code opens", page.data)
        self.assertIn(b"score-card--high", page.data)
        upi = post(client, "/qr", {"image": (io.BytesIO(fixture("qr_upi_scam.png")), "qr.png")},
                   content_type="multipart/form-data")
        self.assertIn("₹4999".encode(), upi.data)
        self.assertIn(b"Customer Refund Desk", upi.data)
        missing = post(client, "/qr", {}, content_type="multipart/form-data")
        self.assertEqual(missing.status_code, 400)


class EmailTests(unittest.TestCase):
    def test_phishing_email(self):
        result = email_check.check_email(fixture("phish_paypal.eml"))
        keys = {item["key"] for item in result["signals"]}
        self.assertEqual(result["level"], "high")
        self.assertTrue({"dmarc_fail", "brand_spoof", "sender_lookalike", "link_mismatch", "html_attachment",
                         "double_extension", "reply_to", "phishing_link"} <= keys)
        self.assertEqual(result["links"][0]["shown_as"], "www.paypal.com")

    def test_genuine_emails(self):
        bank = email_check.check_email(fixture("genuine_bank.eml"))
        self.assertEqual(bank["level"], "low")
        self.assertEqual(bank["auth"], {"spf": "pass", "dkim": "pass", "dmarc": "pass"})
        self.assertEqual(email_check.check_email(fixture("newsletter.eml"))["level"], "low")

    def test_not_an_email(self):
        for data in (b"", b"just some words without headers"):
            with self.assertRaises(email_check.EmailCheckError):
                email_check.check_email(data)

    def test_page_upload_and_paste(self):
        client = prepare_client(app.app)
        sign_in(client)
        page = post(client, "/email", {"eml": (io.BytesIO(fixture("phish_paypal.eml")), "m.eml")},
                    content_type="multipart/form-data")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b"DMARC", page.data)
        self.assertIn(b"Shown as www.paypal.com", page.data)
        pasted = post(client, "/email", {"source": fixture("genuine_bank.eml").decode()})
        self.assertIn(b"score-card--low", pasted.data)


class FeedbackTests(unittest.TestCase):
    def test_feedback_is_saved_shown_and_exported(self):
        history.clear()
        client = prepare_client(app.app)
        sign_in(client)
        post(client, "/text-analysis", {"message": "Your account is blocked. Sign in to restore access."})
        scan_id = history.search(kind="text")[0][0]["id"]
        self.assertIn(b"Was this result right?", client.get("/history/" + scan_id).data)
        response = post(client, "/history/{}/feedback".format(scan_id), {"verdict": "wrong"})
        self.assertEqual(response.status_code, 302)
        self.assertEqual(history.get(scan_id)["feedback"], "wrong")
        self.assertIn(b"you marked this result as wrong", client.get("/history/" + scan_id).data)
        self.assertIn(",wrong,", client.get("/history.csv").data.decode())
        self.assertEqual(history.feedback_counts()["wrong"], 1)
        self.assertEqual(post(client, "/history/{}/feedback".format(scan_id), {"verdict": "maybe"}).status_code, 404)
        self.assertEqual(post(client, "/history/{}/feedback".format("0" * 32), {"verdict": "correct"}).status_code, 404)


class BulkTests(unittest.TestCase):
    def test_parse_links(self):
        text = "https://a.example/x\nwww.b.example\nsee c.example/path, and https://a.example/x again"
        self.assertEqual(bulk_check.parse_links(text), ["https://a.example/x", "www.b.example", "c.example/path"])
        csv_bytes = b"id,url,note\n1,https://d.example/,x\n2,e.example,y\n"
        self.assertEqual(bulk_check.parse_links("", csv_bytes), ["https://d.example/", "e.example"])

    def test_quick_bulk_job_and_csv(self):
        client = prepare_client(app.app)
        sign_in(client)
        links = "https://paypa1-login.top/verify\nhttps://www.paypal.com/signin\nhttps://en.wikipedia.org/wiki/Phishing"
        response = post(client, "/bulk", {"links": links, "mode": "quick"})
        self.assertEqual(response.status_code, 302)
        job_id = response.headers["Location"].rsplit("/", 1)[-1]
        job = wait_for(job_id, "bulk")
        self.assertEqual(job["result"]["counts"]["high"], 1)
        self.assertEqual(job["result"]["rows"][0]["url"], "https://paypa1-login.top/verify")
        self.assertIn(b"Download CSV", client.get("/bulk/" + job_id).data)
        csv_text = client.get("/bulk/{}.csv".format(job_id)).data.decode()
        self.assertTrue(csv_text.startswith("link,verdict,risk_score,domain,main_reason"))
        self.assertIn("Phishing", csv_text)

    def test_limits_and_errors(self):
        client = prepare_client(app.app)
        sign_in(client)
        self.assertEqual(post(client, "/bulk", {"links": "no links here"}).status_code, 400)
        many = "\n".join("https://site{}.example/".format(i) for i in range(bulk_check.MAX_FULL + 1))
        self.assertEqual(post(client, "/bulk", {"links": many, "mode": "full"}).status_code, 400)
        self.assertEqual(client.get("/bulk/" + "0" * 32).status_code, 404)


class LookalikeTests(unittest.TestCase):
    def test_generation(self):
        candidates = dict(lookalikes.generate("paypal.com"))
        for domain in ("paypa1.com", "paypall.com", "papyal.com", "paypal-login.com", "paypal.co.in", "paypal.xyz",
                       "paypai.com"):
            self.assertIn(domain, candidates)
        self.assertNotIn("paypal.com", candidates)
        self.assertEqual(lookalikes.normalise("https://www.HDFCBank.com/login"), "hdfcbank.com")
        for bad in ("", "not a domain", "a.b"):
            with self.assertRaises(lookalikes.LookalikeError):
                lookalikes.normalise(bad)

    def test_search_with_fake_dns(self):
        registered = {"paypa1.com": ["203.0.113.7"], "paypal-login.com": ["198.51.100.2"]}
        result = lookalikes.search("paypal.com", lambda done: None, resolve=lambda host: registered.get(host, []))
        self.assertEqual({row["domain"] for row in result["registered"]}, set(registered))
        self.assertFalse(result["timed_out"])

    def test_page(self):
        client = prepare_client(app.app)
        sign_in(client)
        with patch("lookalikes._resolve", side_effect=lambda host: ["203.0.113.7"] if host == "paypa1.com" else []):
            response = post(client, "/lookalikes", {"domain": "paypal.com"})
            self.assertEqual(response.status_code, 302)
            job_id = response.headers["Location"].rsplit("/", 1)[-1]
            wait_for(job_id, "lookalikes")
        page = client.get("/lookalikes/" + job_id).data
        self.assertIn(b"paypa1.com", page)
        self.assertIn(b"look-alike characters", page)
        self.assertEqual(post(client, "/lookalikes", {"domain": "nope"}).status_code, 400)


class TelegramAndExtensionTests(unittest.TestCase):
    def test_reply_texts(self):
        with patch("live_analysis._fetch_resource", side_effect=fake_fetch), \
                patch("link_check._official_icon_bytes", return_value=PAYPAL_ICON):
            reply = telegram_bot.reply_for("Is this ok? https://paypal-secure-login.xyz/signin")
        self.assertIn("Phishing", reply)
        self.assertIn("paypal-secure-login.xyz", reply)
        self.assertIn("Suspicious", telegram_bot.reply_for("Your account is blocked."))

    def test_webhook_needs_configuration_and_secret(self):
        client = app.app.test_client()
        self.assertEqual(client.post("/telegram/webhook", json={}).status_code, 404)
        env = {"TELEGRAM_BOT_TOKEN": "123:abc", "TELEGRAM_WEBHOOK_SECRET": "s" * 24}
        with patch.dict(os.environ, env), patch("telegram_bot.call") as call:
            self.assertEqual(client.post("/telegram/webhook", json={}, headers={
                "X-Telegram-Bot-Api-Secret-Token": "wrong"}).status_code, 403)
            ok = client.post("/telegram/webhook", json={"message": {"chat": {"id": 5}, "text": "/start"}},
                             headers={"X-Telegram-Bot-Api-Secret-Token": "s" * 24})
            self.assertEqual(ok.status_code, 200)
            time.sleep(0.2)
            self.assertEqual(call.call_args[0][0], "sendMessage")

    def test_extension_download_and_page(self):
        client = prepare_client(app.app)
        sign_in(client)
        archive = zipfile.ZipFile(io.BytesIO(client.get("/extension.zip").data))
        names = archive.namelist()
        self.assertIn("phishing-detection-extension/manifest.json", names)
        self.assertIn("phishing-detection-extension/background.js", names)
        page = client.get("/integrations").data
        self.assertIn(b"Chrome extension", page)
        self.assertIn(b"Telegram bot", page)


if __name__ == "__main__":
    unittest.main()
