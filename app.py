"""Flask application: one-step link check, message check, and the advanced URL/live/logo tools."""

from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
from pathlib import Path
from typing import Dict, Optional

import pandas as pd
from flask import Flask, abort, redirect, render_template, request, session, url_for
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash

from envfile import load_env_file

load_env_file()

import api  # noqa: E402
import bulk_check  # noqa: E402
import email_check  # noqa: E402
import jobs  # noqa: E402
import lookalikes  # noqa: E402
import qr_check  # noqa: E402
import telegram_bot  # noqa: E402
import history  # noqa: E402
import link_check  # noqa: E402
import live_eval  # noqa: E402
import threat_feeds  # noqa: E402
import ratelimit  # noqa: E402
import scanner  # noqa: E402
import url_model  # noqa: E402
from feature import FeatureExtraction, URLFeatureError  # noqa: E402
from live_analysis import LiveAnalysisError, analyze_live_website  # noqa: E402
from logo_detection import LogoAnalysisError, analyze_logo, logo_model_available, logo_tool_installed  # noqa: E402
from text_analysis import analyze_text  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_USERNAME = "admin"
DEFAULT_PASSWORD = "admin"


def _env_flag(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


APP_ENV = os.environ.get("PHISHING_APP_ENV", "development").strip().lower()
IS_PRODUCTION = APP_ENV == "production"

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger("phishing_app")

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=8 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=_env_flag("SESSION_COOKIE_SECURE", IS_PRODUCTION),
    PERMANENT_SESSION_LIFETIME=int(os.environ.get("SESSION_LIFETIME_SECONDS", str(8 * 60 * 60))),
)
if _env_flag("TRUST_PROXY_HEADERS"):
    # Only enable behind a reverse proxy (nginx, a load balancer) that sets X-Forwarded-* itself.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

AUTH_USERNAME = os.environ.get("PHISHING_APP_USERNAME", DEFAULT_USERNAME)
AUTH_PASSWORD = os.environ.get("PHISHING_APP_PASSWORD", DEFAULT_PASSWORD)
AUTH_PASSWORD_HASH = os.environ.get("PHISHING_APP_PASSWORD_HASH", "")

url_classifier = scanner.url_classifier
app.register_blueprint(api.bp)
app.register_blueprint(telegram_bot.bp)


def validate_production_config() -> None:
    """Refuse to serve in production with demo credentials or a throwaway session key."""
    problems = []
    if not os.environ.get("FLASK_SECRET_KEY") or len(os.environ.get("FLASK_SECRET_KEY", "")) < 32:
        problems.append("set FLASK_SECRET_KEY to a random value of at least 32 characters")
    if not AUTH_PASSWORD_HASH and AUTH_PASSWORD == DEFAULT_PASSWORD:
        problems.append("set PHISHING_APP_PASSWORD_HASH (recommended) or PHISHING_APP_PASSWORD")
    if AUTH_USERNAME == DEFAULT_USERNAME and not AUTH_PASSWORD_HASH and AUTH_PASSWORD == DEFAULT_PASSWORD:
        problems.append("change the default admin/admin sign-in")
    if problems:
        raise RuntimeError("Unsafe production configuration: " + "; ".join(problems) + ".")


# ------------------------------------------------------------------ rate limiting

rate_limiter = ratelimit.rate_limiter
RATE_LIMITS = {
    "login": (int(os.environ.get("RATE_LIMIT_LOGIN", "10")), 300.0),
    "analysis": (int(os.environ.get("RATE_LIMIT_ANALYSIS", "30")), 60.0),
}


def _client_key() -> str:
    return request.remote_addr or "unknown"


def _check_rate_limit(bucket: str) -> None:
    if not app.config.get("RATE_LIMIT_ENABLED", True):
        return
    limit, window = RATE_LIMITS[bucket]
    if not rate_limiter.allow(bucket, _client_key(), limit, window):
        abort(429)


# ------------------------------------------------------------------ CSRF protection

def csrf_token() -> str:
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


app.jinja_env.globals["csrf_token"] = csrf_token


@app.context_processor
def inject_current_user():
    return {
        "current_user": AUTH_USERNAME if session.get("authenticated") else None,
        "logo_tool": logo_tool_installed(),
    }


@app.before_request
def protect_post_requests():
    if request.method != "POST" or not app.config.get("CSRF_ENABLED", True):
        return None
    if request.blueprint in ("api", "telegram"):
        return None  # API calls use an API key and Telegram a webhook secret, not a browser session
    expected = session.get("_csrf_token", "")
    supplied = request.form.get("csrf_token", "")
    if not expected or not supplied or not hmac.compare_digest(expected.encode(), supplied.encode()):
        abort(400, description="The form expired or was submitted from another site. Reload the page and try again.")
    return None


@app.before_request
def require_login():
    public_endpoints = {"first", "login", "logout", "static", "healthz", "favicon"}
    if request.endpoint is None or request.endpoint in public_endpoints or request.blueprint in ("api", "telegram"):
        return None
    if session.get("authenticated"):
        return None
    destination = request.full_path if request.query_string else request.path
    return redirect(url_for("login", next=destination))


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault(
        "Content-Security-Policy",
        # All fonts, icons, scripts and styles are served from this app; inline style attributes
        # are only used for data-driven widths (score meters and balance bars).
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'; "
        "object-src 'none'",
    )
    if app.config["SESSION_COOKIE_SECURE"]:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    if session.get("authenticated"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


# ------------------------------------------------------------------ error pages

@app.errorhandler(HTTPException)
def handle_http_error(error: HTTPException):
    if request.path.startswith("/api/"):
        description = error.description if error.description and "browser (or proxy)" not in error.description \
            else error.name
        return {"error": {"status": error.code, "message": description}}, error.code
    messages = {
        400: error.description if error.description and "browser (or proxy)" not in error.description
        else "The request could not be processed.",
        404: "That page does not exist.",
        405: "That action is not allowed on this page.",
        413: "The upload is too large. The limit is 8 MB.",
        429: "Too many requests. Please wait a minute and try again.",
    }
    message = messages.get(error.code, error.description or "The request could not be processed.")
    return render_template("error.html", code=error.code, message=message), error.code


@app.errorhandler(Exception)
def handle_unexpected_error(error: Exception):
    if isinstance(error, HTTPException):
        return handle_http_error(error)
    logger.exception("Unhandled error on %s", request.path)
    if request.path.startswith("/api/"):
        return {"error": {"status": 500, "message": "Internal server error. The error has been logged."}}, 500
    return render_template(
        "error.html", code=500, message="Something went wrong on the server. The error has been logged."
    ), 500


# ------------------------------------------------------------------ authentication

def _credentials_match(username: str, password: str) -> bool:
    user_ok = hmac.compare_digest(username.encode("utf-8"), AUTH_USERNAME.encode("utf-8"))
    if AUTH_PASSWORD_HASH:
        password_ok = check_password_hash(AUTH_PASSWORD_HASH, password)
    else:
        password_ok = hmac.compare_digest(password.encode("utf-8"), AUTH_PASSWORD.encode("utf-8"))
    return user_ok and password_ok


def _login_destination(target: str) -> str:
    if (
        target
        and target.startswith("/")
        and not target.startswith("//")
        and "\\" not in target
        and not any(ord(char) < 33 or ord(char) == 127 for char in target)
    ):
        return target
    return url_for("first")


def _home(**context):
    context.setdefault("result", None)
    context.setdefault("check_error", None)
    context.setdefault("submitted_url", "")
    context.setdefault("scan_id", None)
    if context["result"] is None:
        context.setdefault("recent", history.search(limit=6)[0])
        context.setdefault("overview", history.dashboard(7))
    return render_template("first.html", **context)



@app.route("/first")
@app.route("/")
def first():
    if session.get("authenticated"):
        return _home(submitted_url=request.args.get("url", "")[:2048])
    return redirect(url_for("login"))


@app.route("/check", methods=["GET", "POST"])
def check():
    """The main feature: paste one link, get one verdict with a score."""
    if request.method != "POST":
        return redirect(url_for("first"))
    _check_rate_limit("analysis")
    url = request.form.get("url", "").strip()[:2048]
    try:
        result = link_check.check_link(url)
    except link_check.LinkCheckError as error:
        return _home(check_error=str(error), submitted_url=url), 400
    scan_id = _save("link", {"url": url}, link_check.to_summary(result), result)
    logger.info("Link check level=%s score=%s fetched=%s", result["level"], result["score"], result["fetched"])
    return _home(result=result, submitted_url=url, scan_id=scan_id)


# ------------------------------------------------------------------ QR code, email, feedback

_MAX_UPLOAD_BYTES = 10 * 1024 * 1024


def _upload_bytes(field: str) -> bytes:
    upload = request.files.get(field)
    if upload is None or not upload.filename:
        return b""
    return upload.stream.read(_MAX_UPLOAD_BYTES + 1)


@app.route("/qr", methods=["GET", "POST"])
def qr():
    """Read a QR code from a photo or screenshot and explain what it does."""
    if request.method == "GET":
        return render_template("qr.html", codes=None, qr_error=None, scan_id=None)
    _check_rate_limit("analysis")
    data = _upload_bytes("image")
    try:
        payloads = qr_check.decode(data)
    except qr_check.QRCheckError as error:
        return render_template("qr.html", codes=None, qr_error=str(error), scan_id=None), 400
    if not payloads:
        return render_template("qr.html", codes=None, scan_id=None,
                               qr_error="No QR code was found. Take a sharper, straight-on photo with the whole code visible."), 422
    codes = []
    scan_id = None
    for payload in payloads[:3]:
        code = qr_check.classify(payload)
        code["payload"] = payload[:1000]
        if code["kind"] == "link":
            try:
                code["result"] = link_check.check_link(code["url"])
                if scan_id is None:
                    scan_id = _save("link", {"url": code["url"]}, link_check.to_summary(code["result"]), code["result"])
            except link_check.LinkCheckError as error:
                code["error"] = str(error)
        codes.append(code)
    return render_template("qr.html", codes=codes, qr_error=None, scan_id=scan_id)


@app.route("/email", methods=["GET", "POST"])
def email_page():
    """Check a saved email (.eml) for phishing."""
    if request.method == "GET":
        return render_template("email.html", result=None, email_error=None, scan_id=None)
    _check_rate_limit("analysis")
    data = _upload_bytes("eml") or request.form.get("source", "").encode("utf-8")[:_MAX_UPLOAD_BYTES]
    try:
        result = email_check.check_email(data)
    except email_check.EmailCheckError as error:
        return render_template("email.html", result=None, email_error=str(error), scan_id=None), 400
    target = result["subject"] or result["from_address"] or "(email)"
    scan_id = _save("email", {"message": "Email: {} (from {})".format(target, result["from_address"])},
                    email_check.to_summary(result), {k: v for k, v in result.items()})
    return render_template("email.html", result=result, email_error=None, scan_id=scan_id)


@app.route("/history/<scan_id>/feedback", methods=["POST"])
def history_feedback(scan_id):
    verdict = request.form.get("verdict", "")
    if not history.set_feedback(scan_id, verdict):
        abort(404)
    target = request.form.get("next", "")
    if target.startswith("/") and not target.startswith("//") and "\\" not in target:
        return redirect(target + "#feedback")
    return redirect(url_for("history_detail", scan_id=scan_id))


# ------------------------------------------------------------------ bulk check and look-alike domains

@app.route("/bulk", methods=["GET", "POST"])
def bulk():
    if request.method == "GET":
        return render_template("bulk.html", bulk_error=None, text="")
    _check_rate_limit("analysis")
    text = request.form.get("links", "")[:200_000]
    links = bulk_check.parse_links(text, _upload_bytes("file"))
    open_pages = request.form.get("mode") == "full"
    limit = bulk_check.MAX_FULL if open_pages else bulk_check.MAX_QUICK
    if not links:
        return render_template("bulk.html", bulk_error="No links found. Paste one link per line or upload a CSV file.",
                               text=text), 400
    if len(links) > limit:
        return render_template("bulk.html", text=text, bulk_error="{} links found; the limit is {} in this mode.".format(
            len(links), limit)), 400
    job_id = jobs.start("bulk", AUTH_USERNAME, len(links),
                        lambda progress: bulk_check.run(links, open_pages, progress), {"open_pages": open_pages})
    return redirect(url_for("bulk_job", job_id=job_id))


@app.route("/bulk/<job_id>")
def bulk_job(job_id):
    job = jobs.get(job_id, "bulk") or abort(404)
    return render_template("bulk_job.html", job=job)


@app.route("/bulk/<job_id>.csv")
def bulk_csv(job_id):
    job = jobs.get(job_id, "bulk") or abort(404)
    if job["status"] != "finished":
        abort(409)
    response = app.response_class(bulk_check.to_csv(job["result"]), mimetype="text/csv")
    response.headers["Content-Disposition"] = 'attachment; filename="bulk-check.csv"'
    return response


@app.route("/lookalikes", methods=["GET", "POST"])
def lookalikes_page():
    if request.method == "GET":
        return render_template("lookalikes.html", lookalike_error=None, domain="")
    _check_rate_limit("analysis")
    value = request.form.get("domain", "")[:300]
    try:
        domain = lookalikes.normalise(value)
    except lookalikes.LookalikeError as error:
        return render_template("lookalikes.html", lookalike_error=str(error), domain=value), 400
    total = len(lookalikes.generate(domain))
    job_id = jobs.start("lookalikes", AUTH_USERNAME, total, lambda progress: lookalikes.search(domain, progress),
                        {"domain": domain})
    return redirect(url_for("lookalike_job", job_id=job_id))


@app.route("/lookalikes/<job_id>")
def lookalike_job(job_id):
    job = jobs.get(job_id, "lookalikes") or abort(404)
    return render_template("lookalike_job.html", job=job)


# ------------------------------------------------------------------ browser extension and Telegram bot

@app.route("/integrations", methods=["GET", "POST"])
def integrations():
    message = None
    if request.method == "POST":
        if not telegram_bot.configured():
            abort(400)
        try:
            answer = telegram_bot.register_webhook(request.host_url)
            message = ("success", "The bot is connected. Open it in Telegram and send /start.") if answer.get("ok") else \
                ("error", "Telegram refused: {}".format(answer.get("description", "unknown error")))
        except Exception as error:
            logger.warning("Telegram webhook registration failed: %s", error)
            message = ("error", "Telegram could not be reached. Check TELEGRAM_BOT_TOKEN and try again.")
    return render_template("integrations.html", api_enabled=api.api_enabled(), telegram=telegram_bot.configured(),
                           message=message, base_url=request.host_url.rstrip("/"))


@app.route("/extension.zip")
def extension_zip():
    import io
    import zipfile

    buffer = io.BytesIO()
    folder = PROJECT_ROOT / "extension"
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(folder.iterdir()):
            if path.is_file():
                archive.write(path, "phishing-detection-extension/" + path.name)
    response = app.response_class(buffer.getvalue(), mimetype="application/zip")
    response.headers["Content-Disposition"] = 'attachment; filename="phishing-detection-extension.zip"'
    return response


@app.route("/favicon.ico")
def favicon():
    return "", 204


@app.route("/healthz")
def healthz():
    # Must answer within Render's 5-second limit even when the server is busy: no work here.
    feeds = threat_feeds.status()
    return {"status": "ok", "url_model_trained_at": url_classifier.trained_at,
            "threat_feeds": {"enabled": feeds["enabled"], "entries": feeds["counts"]}}


@app.before_request
def start_background_loading():
    # The known-bad lists and brand logos load in the background once a person uses the app.
    if request.endpoint not in (None, "healthz", "static"):
        threat_feeds.start()
        link_check.warm_official_icons()


@app.route("/evaluation", methods=["GET", "POST"])
def evaluation():
    """Live accuracy test on held-out links, run on this server."""
    message = None
    if request.method == "POST":
        try:
            size = int(request.form.get("size", "0"))
        except ValueError:
            size = 0
        if size not in live_eval.SIZES:
            abort(400)
        message = "Started." if live_eval.start(size) else "A test is already running."
        return redirect(url_for("evaluation"))
    return render_template("evaluation.html", run=live_eval.state(), sizes=live_eval.SIZES, message=message,
                           feeds=threat_feeds.status())


@app.route("/login", methods=["GET", "POST"])
def login():
    next_target = request.values.get("next", "")
    if request.method == "POST":
        _check_rate_limit("login")
        username = request.form.get("uname", "")
        password = request.form.get("pwd", "")
        if _credentials_match(username, password):
            session.clear()
            session.permanent = True
            session["authenticated"] = True
            csrf_token()
            return redirect(_login_destination(next_target))
        logger.info("Failed sign-in from %s", _client_key())
        return render_template(
            "login.html", login_error="The username or password is incorrect.", next_target=next_target
        ), 401

    if session.get("authenticated"):
        return redirect(_login_destination(next_target))
    return render_template("login.html", login_error=None, next_target=next_target)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("first"))


# ------------------------------------------------------------------ reports

def _read_json(path: Path) -> Optional[dict]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _model_reports() -> dict:
    return {
        "url": _read_json(url_model.METRICS_PATH),
        "text": _read_json(PROJECT_ROOT / "model" / "text_rules_metrics.json"),
        "logo": _read_json(PROJECT_ROOT / "model" / "logo_metrics.json"),
    }


def _dataset_distributions() -> dict:
    distributions = {}
    try:
        raw, data = url_model.load_dataset()
        counts = data["class"].value_counts()
        distributions["url"] = {
            "phishing": int(counts.get(-1, 0)),
            "legitimate": int(counts.get(1, 0)),
            "duplicates_removed": int(len(raw) - len(data)),
        }
    except Exception:
        distributions["url"] = None
    image_types = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp"}
    logo_counts = {}
    for folder in ("Fake", "Real"):
        directory = PROJECT_ROOT / "Dataset" / folder
        logo_counts[folder.lower()] = (
            sum(1 for item in directory.iterdir() if item.suffix.lower() in image_types)
            if directory.is_dir() else 0
        )
    distributions["logo"] = logo_counts if sum(logo_counts.values()) else None
    try:
        text_frame = pd.read_csv(PROJECT_ROOT / "model" / "text_bert_synthetic.csv")
        distributions["text"] = {str(k): int(v) for k, v in text_frame["label"].value_counts().items()}
    except Exception:
        distributions["text"] = None
    return distributions


@app.route("/performance")
def performance():
    return render_template("performance.html", reports=_model_reports())


@app.route("/chart")
def chart():
    return render_template("chart.html", distributions=_dataset_distributions())


# ------------------------------------------------------------------ CSV preview

_PREVIEW_ROWS = 200


@app.route("/upload")
def upload():
    return render_template("upload.html", upload_error=None)


@app.route("/preview", methods=["POST"])
def preview():
    dataset = request.files.get("datasetfile")
    if not dataset or not dataset.filename or not dataset.filename.lower().endswith(".csv"):
        return render_template("upload.html", upload_error="Choose a .csv file to preview."), 400
    try:
        frame = pd.read_csv(dataset, encoding="utf-8", encoding_errors="replace", nrows=50000, on_bad_lines="skip")
    except TypeError:  # pandas < 1.3 has no encoding_errors argument
        dataset.stream.seek(0)
        frame = pd.read_csv(dataset, encoding="latin-1", nrows=50000)
    except (ValueError, UnicodeDecodeError, pd.errors.ParserError, pd.errors.EmptyDataError):
        return render_template("upload.html", upload_error="The file could not be read as CSV."), 400
    if frame.empty or len(frame.columns) == 0:
        return render_template("upload.html", upload_error="The CSV file has no rows to preview."), 400
    if "Id" in frame.columns and frame["Id"].is_unique:
        frame = frame.set_index("Id")
    total_rows = len(frame)
    return render_template(
        "preview.html", df_view=frame.head(_PREVIEW_ROWS), total_rows=total_rows, preview_rows=_PREVIEW_ROWS
    )


# ------------------------------------------------------------------ URL check

def _save(kind: str, inputs: Dict, summary: Dict, details: Optional[Dict] = None) -> Optional[str]:
    return history.record(kind, "web", inputs, summary, details)


@app.route("/index")
def index():
    return render_template("index.html", url_error=None, submitted_url="")


@app.route("/posts", methods=["GET", "POST"])
def posts():
    if request.method != "POST":
        return render_template("result.html", url=None, prediction=None, feature_rows=[], scan_id=None)

    _check_rate_limit("analysis")
    url = request.form.get("url", "").strip()
    try:
        extraction = FeatureExtraction(url)
    except URLFeatureError as error:
        return render_template("index.html", url_error=str(error), submitted_url=url), 400

    prediction, rows = scanner.assess_url(extraction)
    scan_id = _save("url", {"url": extraction.url}, scanner.summarize([scanner.url_card(prediction)]),
                    {"url": prediction, "features": rows})
    logger.info("URL check profile=%s p_phishing=%.3f", prediction["profile"], prediction["phishing_probability"])
    return render_template(
        "result.html",
        url=extraction.url,
        prediction=prediction,
        feature_rows=rows,
        scan_id=scan_id,
    )


# ------------------------------------------------------------------ text, logo, live

@app.route("/analysis")
def analysis():
    return redirect(url_for("text_analysis"))


_MAX_MESSAGE_CHARS = 20000
_IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".ico"}


@app.route("/text-analysis", methods=["GET", "POST"])
def text_analysis():
    if request.method == "GET":
        return render_template("text_analysis.html", text_result=None, text_value="", text_error=None)

    _check_rate_limit("analysis")
    text = request.form.get("message", "").strip()
    if not text:
        return render_template(
            "text_analysis.html", text_result=None, text_value=text, text_error="Enter an email or message to analyze."
        ), 400
    if len(text) > _MAX_MESSAGE_CHARS:
        return render_template(
            "text_analysis.html", text_result=None, text_value=text[:_MAX_MESSAGE_CHARS],
            text_error="The message is too long. Paste at most 20,000 characters.",
        ), 400
    result = analyze_text(text)
    scan_id = _save("text", {"message": text}, scanner.summarize([scanner.text_card(result)]), {"text": result})
    return render_template("text_analysis.html", text_result=result, text_value=text, text_error=None, scan_id=scan_id)


@app.route("/logo-analysis", methods=["GET", "POST"])
def logo_analysis():
    if request.method == "GET":
        return render_template(
            "logo_detection.html", logo_result=None, logo_error=None, logo_available=logo_model_available()
        )

    _check_rate_limit("analysis")
    image = request.files.get("image")
    image_name = Path(image.filename or "").name if image else ""
    if not image or not image_name or Path(image_name).suffix.lower() not in _IMAGE_EXTENSIONS:
        return render_template(
            "logo_detection.html", logo_result=None, logo_error="Choose a JPG, PNG, WEBP, GIF or ICO image."
        ), 400
    try:
        result = analyze_logo(image.stream)
    except LogoAnalysisError as error:
        return render_template("logo_detection.html", logo_result=None, logo_error=str(error)), 400
    scan_id = _save("logo", {"image_name": image_name}, scanner.summarize([scanner.logo_card(result)]), {"logo": result})
    return render_template("logo_detection.html", logo_result=result, logo_error=None, scan_id=scan_id)


@app.route("/live-analysis", methods=["GET", "POST"])
def live_website_analysis():
    if request.method == "GET":
        return render_template("live_analysis.html", live_result=None, live_error=None, submitted_url="")

    _check_rate_limit("analysis")
    submitted_url = request.form.get("url", "").strip()
    if not submitted_url:
        return render_template(
            "live_analysis.html", live_result=None, live_error="Enter a website URL to analyze.", submitted_url=""
        ), 400
    try:
        result = analyze_live_website(submitted_url, page_hook=scanner.url_model_for_page)
    except LiveAnalysisError as error:
        return render_template(
            "live_analysis.html", live_result=None, live_error=str(error), submitted_url=submitted_url
        ), error.status_code
    cards = [scanner.live_card(result)]
    if result.get("url_model"):
        cards.insert(0, scanner.url_card(result["url_model"]))
    scan_id = _save("live", {"url": submitted_url}, scanner.summarize(cards), {"live": result})
    return render_template(
        "live_analysis.html", live_result=result, live_error=None, submitted_url=submitted_url, scan_id=scan_id
    )


# ------------------------------------------------------------------ full scan (all modules at once)

@app.route("/full-scan", methods=["GET", "POST"])
def full_scan():
    form = {"url": "", "message": ""}
    if request.method == "GET":
        return render_template("full_scan.html", scan=None, scan_error=None, form=form)

    _check_rate_limit("analysis")
    form = {"url": request.form.get("url", "").strip(), "message": request.form.get("message", "").strip()}
    image = request.files.get("image")
    if image is not None and not image.filename:
        image = None
    if image is not None and Path(image.filename).suffix.lower() not in _IMAGE_EXTENSIONS:
        return render_template("full_scan.html", scan=None, form=form,
                               scan_error="Choose a JPG, PNG, WEBP, GIF or ICO logo image."), 400
    if not (form["url"] or form["message"] or image):
        return render_template("full_scan.html", scan=None, form=form,
                               scan_error="Enter a URL, a message, or a logo image (any combination)."), 400
    if len(form["message"]) > _MAX_MESSAGE_CHARS:
        return render_template("full_scan.html", scan=None, form=form,
                               scan_error="The message is too long. Paste at most 20,000 characters."), 400
    try:
        scan = scanner.full_scan(form["url"], form["message"], image.stream if image else None)
    except URLFeatureError as error:
        return render_template("full_scan.html", scan=None, form=form, scan_error=str(error)), 400
    inputs = dict(form)
    if image is not None:
        inputs["image_name"] = Path(image.filename).name
    scan_id = _save("full", inputs, scan, scan.get("details"))
    logger.info("Full scan overall=%s modules=%d", scan["overall_level"], len(scan["modules"]))
    return render_template("full_scan.html", scan=scan, scan_error=None, form=form, scan_id=scan_id)


# ------------------------------------------------------------------ history and reports

_HISTORY_PAGE_SIZE = 25


@app.route("/history")
def scan_history():
    kind = request.args.get("kind", "")
    level = request.args.get("level", "")
    query = request.args.get("q", "").strip()[:200]
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1
    items, total = history.search(kind, level, query, _HISTORY_PAGE_SIZE, (page - 1) * _HISTORY_PAGE_SIZE)
    pages = max(1, (total + _HISTORY_PAGE_SIZE - 1) // _HISTORY_PAGE_SIZE)
    return render_template(
        "history.html", items=items, total=total, page=page, pages=pages, stats=history.stats(),
        filters={"kind": kind, "level": level, "q": query}, kinds=history.KINDS, history_enabled=history.enabled(),
    )


def _stored_scan_or_404(scan_id: str) -> Dict:
    scan = history.get(scan_id)
    if scan is None:
        abort(404)
    return scan


@app.route("/history.csv")
def history_csv():
    """All saved scans as a spreadsheet-friendly CSV file."""
    import csv
    import io

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["date_utc", "type", "checked", "verdict", "risk_score", "level", "user_feedback", "source", "id"])
    labels = {"high": "Phishing", "elevated": "Suspicious", "low": "Looks safe"}
    for item in history.export_rows():
        target = item["target"]
        if target[:1] in ("=", "+", "-", "@"):
            target = "'" + target  # stop spreadsheet apps from running it as a formula
        writer.writerow([item["created_at"], item["kind_label"], target, labels.get(item["level"], ""),
                         "" if item["score"] is None else item["score"], item["level"] or "",
                         {"correct": "right", "wrong": "wrong"}.get(item.get("feedback"), ""), item["source"], item["id"]])
    response = app.response_class(buffer.getvalue(), mimetype="text/csv")
    response.headers["Content-Disposition"] = 'attachment; filename="phishing-checks.csv"'
    return response


@app.route("/history/<scan_id>")
def history_detail(scan_id):
    return render_template("history_detail.html", scan=_stored_scan_or_404(scan_id))


@app.route("/history/<scan_id>/report")
def history_report(scan_id):
    return render_template("report.html", scan=_stored_scan_or_404(scan_id), username=AUTH_USERNAME)


@app.route("/history/<scan_id>.json")
def history_json(scan_id):
    scan = _stored_scan_or_404(scan_id)
    response = app.response_class(json.dumps(scan, indent=2), mimetype="application/json")
    response.headers["Content-Disposition"] = 'attachment; filename="scan-{}.json"'.format(scan_id)
    return response


@app.route("/history/<scan_id>/delete", methods=["POST"])
def history_delete(scan_id):
    history.delete(scan_id)
    return redirect(url_for("scan_history"))


@app.route("/history/clear", methods=["POST"])
def history_clear():
    history.clear()
    return redirect(url_for("scan_history"))


@app.route("/api-docs")
def api_docs():
    return render_template("api_docs.html", api_enabled=api.api_enabled(), base_url=request.host_url.rstrip("/"))


if __name__ == "__main__":
    # Development server only. In production run: gunicorn -c gunicorn.conf.py wsgi:app
    app.run(
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "5000")),
        debug=_env_flag("FLASK_DEBUG", False),
    )
