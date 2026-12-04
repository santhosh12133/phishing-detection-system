#!/usr/bin/env bash
# One-command local start for macOS and Linux: ./run.sh
set -euo pipefail
cd "$(dirname "$0")"

PYTHON_BIN="${PYTHON:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "Python 3.9 or newer was not found. Install it from https://www.python.org/downloads/"; exit 1
fi
if [ ! -x .venv/bin/python ]; then
  echo "Creating a virtual environment..."
  "$PYTHON_BIN" -m venv .venv
fi
VPY=.venv/bin/python
if [ ! -f .venv/installed.txt ]; then
  echo "Installing the app requirements..."
  "$VPY" -m pip install --upgrade pip
  "$VPY" -m pip install -r requirements.txt
  echo "Installing optional logo-model support (TensorFlow, about 500 MB)..."
  if ! "$VPY" -m pip install -r requirements.txt -r requirements-logo.txt; then
    echo "Logo check skipped: TensorFlow is not available for this Python version. Everything else works."
  fi
  echo installed > .venv/installed.txt
fi
exec "$VPY" serve.py --open "$@"
