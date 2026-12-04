"""Gunicorn settings (Linux/macOS). On Windows use: waitress-serve --listen=127.0.0.1:8000 wsgi:app"""

import os

bind = os.environ.get("BIND", "0.0.0.0:8000")
workers = int(os.environ.get("WEB_CONCURRENCY", "2"))
threads = int(os.environ.get("GUNICORN_THREADS", "4"))
# Live analysis is bounded to ~25 s per request (page plus logos); leave headroom.
timeout = int(os.environ.get("GUNICORN_TIMEOUT", "60"))
graceful_timeout = 30
keepalive = 5
# Load (and if needed train) the URL model once before forking workers.
preload_app = True
accesslog = "-"
errorlog = "-"
loglevel = os.environ.get("LOG_LEVEL", "info").lower()
limit_request_line = 4094
limit_request_fields = 100
