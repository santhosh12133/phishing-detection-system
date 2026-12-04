"""Telegram bot: forward a suspicious message or link to the bot and get the verdict back.

Setup (one time):
1. In Telegram, talk to @BotFather, send /newbot, and copy the token it gives you.
2. Set on the server: TELEGRAM_BOT_TOKEN=<token> and TELEGRAM_WEBHOOK_SECRET=<any long random text>.
3. Open the Extension and bot page in the app and press "Connect bot" (it registers the webhook).

How it answers: links in the message get the full link check (page opened) and the reply lists
each verdict; text without links gets the message check. Telegram expects an answer to the webhook
within seconds, so the check runs in the background and the reply is sent with sendMessage.
"""

from __future__ import annotations

import hmac
import json
import logging
import os
import threading
import urllib.request
from typing import Dict, List, Optional

from flask import Blueprint, abort, jsonify, request

logger = logging.getLogger(__name__)
bp = Blueprint("telegram", __name__, url_prefix="/telegram")
_API = "https://api.telegram.org/bot{token}/{method}"
_MAX_LINKS = 3


def token() -> str:
    return os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()


def secret() -> str:
    return os.environ.get("TELEGRAM_WEBHOOK_SECRET", "").strip()


def configured() -> bool:
    return bool(token() and len(secret()) >= 16)


def call(method: str, payload: Dict[str, object]) -> Dict[str, object]:
    request_ = urllib.request.Request(_API.format(token=token(), method=method), data=json.dumps(payload).encode(),
                                      headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request_, timeout=20) as response:  # noqa: S310 (fixed Telegram API host)
        return json.loads(response.read(1_000_000))


def register_webhook(base_url: str) -> Dict[str, object]:
    return call("setWebhook", {"url": base_url.rstrip("/") + "/telegram/webhook", "secret_token": secret(),
                               "allowed_updates": ["message"], "drop_pending_updates": True})


_EMOJI = {"high": "🔴", "elevated": "🟠", "low": "🟢"}


def reply_for(text: str) -> str:
    """The bot's answer to one message (also used by tests)."""
    import link_check
    from text_analysis import analyze_text, find_links

    links = find_links(text, limit=_MAX_LINKS)
    if not links and not text.strip():
        return "Send me a suspicious link or forward a message, and I'll check it."
    parts: List[str] = []
    for link in links:
        try:
            result = link_check.check_link(link)
        except link_check.LinkCheckError as error:
            parts.append("⚪ {}\n{}".format(link, error))
            continue
        reasons = "".join("\n• " + signal["text"] for signal in result["signals"][:3])
        parts.append("{} {} ({}/100)\n{}\n{}{}\n{}".format(
            _EMOJI[result["level"]], result["label"], result["score"], link, result["headline"], reasons, result["advice"]))
    if not links:
        result = analyze_text(text)
        reasons = "".join("\n• " + finding["description"] for finding in result["findings"][:4])
        parts.append("{} {} ({}/100)\n{}".format(_EMOJI[result["level"]], result["label"], result["score"],
                                                 reasons.strip() or "No common scam tricks found in this message."))
    return "\n\n".join(parts)[:4000]


def _answer(chat_id: int, text: str, message_id: Optional[int]) -> None:
    try:
        call("sendMessage", {"chat_id": chat_id, "text": reply_for(text), "reply_to_message_id": message_id,
                             "disable_web_page_preview": True})
    except Exception:
        logger.exception("Telegram reply failed")


@bp.post("/webhook")
def webhook():
    if not configured():
        abort(404)
    supplied = request.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
    if not hmac.compare_digest(supplied.encode(), secret().encode()):
        abort(403)
    update = request.get_json(silent=True) or {}
    message = update.get("message") or {}
    chat = message.get("chat") or {}
    text = (message.get("text") or message.get("caption") or "")[:20000]
    if chat.get("id") is None:
        return jsonify(ok=True)
    if text.strip().startswith("/start"):
        threading.Thread(target=lambda: call("sendMessage", {
            "chat_id": chat["id"], "text": "Hi! Send or forward me a suspicious link or message and I'll tell you "
                                           "whether it looks safe, suspicious or like phishing."}), daemon=True).start()
        return jsonify(ok=True)
    threading.Thread(target=_answer, args=(chat["id"], text, message.get("message_id")), daemon=True).start()
    return jsonify(ok=True)
