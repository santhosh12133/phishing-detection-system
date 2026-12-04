FROM python:3.11-slim

# Set INSTALL_LOGO=0 for a small image (about 400 MB instead of about 2.5 GB) without the logo check.
ARG INSTALL_LOGO=1
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PHISHING_APP_ENV=production

WORKDIR /app
COPY requirements.txt requirements-logo.txt ./
RUN pip install --upgrade pip \
 && if [ "$INSTALL_LOGO" = "1" ]; then pip install -r requirements.txt -r requirements-logo.txt; \
    else pip install -r requirements.txt; fi

COPY . .
# Rebuild the URL models with the exact scikit-learn installed above (tuned settings, a few seconds).
RUN python -c "import url_model; url_model.save_bundle(url_model.train_bundle(url_model._tuned_params()))" \
 && mkdir -p /app/data \
 && useradd --create-home --uid 10001 appuser && chown -R appuser /app
USER appuser

VOLUME ["/app/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s \
  CMD python -c "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('PORT', '8000'), timeout=4)"
CMD ["sh", "-c", "exec gunicorn -c gunicorn.conf.py --bind 0.0.0.0:${PORT:-8000} wsgi:app"]
