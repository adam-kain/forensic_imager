#!/usr/bin/env python3
"""
Forensic Storage Media Imager
==============================
A professional tool for physical acquisition (bitstream imaging) of storage media.
Supports DD (raw) and E01 (Expert Witness Format) with forensic-grade verification.

Runs as a web-only application with a browser in kiosk mode as the UI.

Requirements:
    - Python 3.8+
    - flask
    - root privileges (sudo)
    - ewfacquire (for E01 format)
    - dd (for DD format, usually pre-installed)
    - chromium / firefox (for browser UI)

Usage:
    sudo python3 forensic_imager.py                  # Web UI (auto-opens browser)
    sudo python3 forensic_imager.py --port 9090      # Custom port
    sudo python3 forensic_imager.py --no-browser     # Headless (no browser)
    sudo python3 forensic_imager.py --host 127.0.0.1 # Bind to localhost only

Author: Forensic Tools Suite
License: MIT
"""

import sys
import os
import argparse
import logging
import subprocess
import threading
import time
from pathlib import Path

# Ensure core modules are in path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from utils.logger import setup_logging

logger = logging.getLogger(__name__)


def _find_browser_cmd():
    """Find an available browser binary for kiosk mode.

    Returns a tuple of (command_list, browser_name) or (None, None) if
    no suitable browser is found.
    """
    # Candidates in order of preference for kiosk mode
    candidates = [
        # Chromium-based (best kiosk support)
        ("chromium-browser", ["chromium-browser"]),
        ("chromium", ["chromium"]),
        ("google-chrome", ["google-chrome"]),
        ("google-chrome-stable", ["google-chrome-stable"]),
        # Firefox (supports kiosk via --kiosk)
        ("firefox", ["firefox"]),
    ]

    for name, cmd in candidates:
        try:
            result = subprocess.run(
                ["which", name],
                capture_output=True, timeout=3
            )
            if result.returncode == 0:
                return cmd, name
        except Exception:
            continue

    return None, None


def _build_browser_args(cmd, url, browser_name):
    """Build the full argument list for launching the browser in windowed mode."""
    args = list(cmd)
    if "chromium" in browser_name or "chrome" in browser_name:
        args.extend([
            "--noerrdialogs",
            "--disable-infobars",
            "--disable-session-crash-bubble",
            "--disable-restore-session-state",
            "--no-first-run",
            "--disable-features=TranslateUI",
            "--overscroll-history-navigation=0",
            url,
        ])
    else:
        # Firefox or fallback: just open the URL
        args.append(url)
    return args


def _launch_browser(host, port):
    """Launch a browser in windowed mode pointing at the web UI.

    Returns the subprocess.Popen object, or None if no browser was found.
    """
    # If bound to 0.0.0.0, use localhost for the browser
    browser_host = "localhost" if host == "0.0.0.0" else host
    url = f"http://{browser_host}:{port}"

    cmd, browser_name = _find_browser_cmd()
    if cmd is None:
        logger.warning("No browser found. Open manually: %s", url)
        print(f"\n  No browser found. Open your browser and navigate to:\n")
        print(f"    {url}\n")
        return None

    args = _build_browser_args(cmd, url, browser_name)
    logger.info(f"Launching browser: {browser_name} -> {url}")

    try:
        # Start browser as a subprocess (non-blocking)
        proc = subprocess.Popen(
            args,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            # Detach from our process group so browser survives our exit
            preexec_fn=os.setpgrp if hasattr(os, 'setpgrp') else None,
        )
        return proc
    except Exception as e:
        logger.warning(f"Failed to launch browser: {e}")
        print(f"\n  Failed to launch browser. Open manually:\n")
        print(f"    {url}\n")
        return None


def run_web_mode(host='0.0.0.0', port=8080, open_browser=True):
    """Start the Flask web server interface, optionally opening a browser."""
    from web.app import run_web_server

    browser_host = "localhost" if host == "0.0.0.0" else host
    url = f"http://{browser_host}:{port}"

    print(f"\n{'='*56}")
    print(f"  Forensic Storage Imager — Web Interface")
    print(f"  URL: {url}")
    if open_browser:
        print(f"  Opening browser...")
    print(f"{'='*56}\n")

    browser_proc = None
    if open_browser:
        # Small delay so the web server is ready before browser opens
        def _delayed_launch():
            time.sleep(1.5)
            nonlocal browser_proc
            browser_proc = _launch_browser(host, port)

        launch_thread = threading.Thread(target=_delayed_launch, daemon=True)
        launch_thread.start()

    try:
        logging.info(f"Forensic Imager Web Mode starting on http://{host}:{port}")
        run_web_server(host=host, port=port)
    finally:
        # Clean up browser process if we started one
        if browser_proc and browser_proc.poll() is None:
            logger.info("Closing browser...")
            browser_proc.terminate()


def main():
    parser = argparse.ArgumentParser(
        description='Forensic Storage Media Imager',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  sudo python3 forensic_imager.py                   # Web UI + browser
  sudo python3 forensic_imager.py --port 9090       # Custom port
  sudo python3 forensic_imager.py --no-browser      # Headless (no browser)
  sudo python3 forensic_imager.py --host 127.0.0.1  # Bind to localhost only
        """
    )
    parser.add_argument('--host', default='0.0.0.0',
                        help='Web server bind address (default: 0.0.0.0)')
    parser.add_argument('--port', type=int, default=8080,
                        help='Web server port (default: 8080)')
    parser.add_argument('--no-browser', action='store_true',
                        help='Do not open a browser (headless mode)')

    args = parser.parse_args()

    # Check root privileges
    if os.geteuid() != 0:
        print("ERROR: This tool must be run with root privileges (sudo).")
        print("Usage: sudo python3 forensic_imager.py [--no-browser] [--port PORT]")
        sys.exit(1)

    # Setup logging
    setup_logging()
    logging.info("Forensic Imager started (web-only mode)")

    run_web_mode(
        host=args.host,
        port=args.port,
        open_browser=not args.no_browser,
    )


if __name__ == "__main__":
    main()
