"""Cerberus AI Cybershield — entry point.

This file is intentionally minimal.  All application logic lives inside
the ``cerberus`` package; this file only starts the server.

Run in development::

    python app.py --debug

Run in production (Waitress WSGI)::

    python app.py
"""
from __future__ import annotations

import argparse
import os

from dotenv import load_dotenv

load_dotenv()

from cerberus import create_app  # noqa: E402  (after load_dotenv)

app = create_app()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the Cerberus Malware Detection System")
    parser.add_argument(
        "--debug",
        action="store_true",
        default=os.environ.get("FLASK_DEBUG", "").lower() == "true",
    )
    parser.add_argument("--host", default=os.environ.get("FLASK_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("FLASK_PORT", 5000)))
    args = parser.parse_args()

    if args.debug:
        import logging
        logging.getLogger().warning("Starting in DEBUG mode — never use in production")

        # Force stat-based reloader instead of fsevents/watchdog so that
        # file changes inside monitored directories don't restart Flask.
        try:
            import werkzeug._reloader as _wr
            _wr.reloader_loops["auto"] = _wr.StatReloaderLoop
        except Exception:
            pass

        # Exclude runtime dirs from the file reloader so uploading a file
        # doesn't restart the server and kill the in-flight request.
        # Use [/\\\\] so the regex works on both Windows (backslash) and Unix (forward slash).
        _s = r"[/\\]"
        app.run(
            debug=True,
            host=args.host,
            port=args.port,
            exclude_patterns=[
                f".*{_s}uploads{_s}.*",
                f".*{_s}results{_s}.*",
                f".*{_s}batch_uploads{_s}.*",
                f".*{_s}batch_results{_s}.*",
                r".*\.log$",
                f".*{_s}test_samples{_s}.*",
            ],
        )
    else:
        from waitress import serve
        import logging
        logging.getLogger(__name__).info(
            "Starting production server on %s:%s", args.host, args.port
        )
        serve(app, host=args.host, port=args.port, threads=10)
