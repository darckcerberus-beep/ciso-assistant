#!/usr/bin/env python3
"""Standalone runner for the CISO Assistant Web UI."""

import argparse
import os
import webbrowser

from web import create_app


def main():
    parser = argparse.ArgumentParser(description="Run the CISO Assistant Web UI.")
    parser.add_argument("--host", default="0.0.0.0", help="Host interface to bind to (default: 0.0.0.0).")
    parser.add_argument("--port", type=int, default=5000, help="Port to listen on (default: 5000).")
    parser.add_argument(
        "--auth-mode",
        choices=["auto", "session", "api_key"],
        default=os.getenv("ORCHESTRATOR_AUTH_MODE", "auto"),
        help=(
            "Authentication mode: 'auto' (per-user CISO Assistant session when proxied/authenticated, "
            "loopback API key fallback for local dev), 'session' (strict per-user CISO Assistant session "
            "for local login & Entra ID SSO), or 'api_key' (legacy static API key)."
        ),
    )
    parser.add_argument(
        "--trust-proxy-host",
        action="store_true",
        default=os.getenv("ORCHESTRATOR_TRUST_PROXY_HOST", "").strip().lower() in ("1", "true", "yes", "on"),
        help="Trust X-Forwarded-Host for CSRF origin validation (enable only behind a trusted reverse proxy like Caddy).",
    )
    parser.add_argument("--debug", action="store_true", help="Enable Flask debug mode.")
    parser.add_argument("--open", action="store_true", help="Automatically open browser on launch.")
    args = parser.parse_args()

    app = create_app({"AUTH_MODE": args.auth_mode, "TRUST_PROXY_HOST": args.trust_proxy_host})
    browser_host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    browser_url = f"http://{browser_host}:{args.port}"

    if args.open:
        webbrowser.open(browser_url)

    print(f"\n* Starting CISO Assistant Web UI at {browser_url} (bound to {args.host}:{args.port})")
    print(f"* Auth mode: {args.auth_mode} (supports both local accounts & Entra ID SSO via CISO Assistant session)")
    from classes import utils as _utils
    print(f"* When proxied via Caddy: {_utils.get_public_base_url().rstrip('/')}/orchestrator/")
    print("* Press Ctrl+C to stop the server\n")
    app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":
    main()
