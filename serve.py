"""Run the app with the Waitress production server (Windows, macOS and Linux).

    python serve.py                 # http://127.0.0.1:5000  (settings from .env if present)
    python serve.py --host 0.0.0.0 --port 8000
"""

import argparse
import os
import threading
import webbrowser

from envfile import load_env_file


def main() -> None:
    load_env_file()
    parser = argparse.ArgumentParser(description="Serve the phishing detection app with Waitress.")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "5000")))
    parser.add_argument("--threads", type=int, default=int(os.environ.get("WAITRESS_THREADS", "8")))
    parser.add_argument("--open", action="store_true", help="open the browser when the server is ready")
    arguments = parser.parse_args()

    from waitress import serve

    from app import IS_PRODUCTION, app, validate_production_config

    if IS_PRODUCTION:
        validate_production_config()
    local_address = "127.0.0.1" if arguments.host in ("0.0.0.0", "::") else arguments.host
    url = "http://{}:{}/".format(local_address, arguments.port)
    print("\n  Phishing Detection is running at  {}".format(url), flush=True)
    if not IS_PRODUCTION:
        print("  Development sign-in: admin / admin   (set a real password in .env before sharing it)", flush=True)
    print("  Press Ctrl+C to stop.\n", flush=True)
    if arguments.open:
        threading.Timer(1.5, webbrowser.open, args=(url,)).start()
    serve(app, host=arguments.host, port=arguments.port, threads=arguments.threads, channel_timeout=90)


if __name__ == "__main__":
    main()
