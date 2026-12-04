"""Production entry point: gunicorn -c gunicorn.conf.py wsgi:app"""

import os

from envfile import load_env_file

load_env_file()
os.environ.setdefault("PHISHING_APP_ENV", "production")

from app import app, validate_production_config  # noqa: E402

if os.environ.get("PHISHING_APP_ENV", "production").lower() == "production":
    validate_production_config()
