#!/usr/bin/env python3
"""Launcher for the SecureCode code learner.

Frozen with PyInstaller into a single .exe. All it does is put the bundled
page somewhere stable and open it in the default browser.

Why "somewhere stable": a PyInstaller one-file build unpacks to a new
temporary directory on every run, so the page would get a different file://
path each time and the browser would treat it as a different site. Your
progress is kept in that site's localStorage, so it would vanish between runs.
Writing the page next to the .exe gives it one address for good.
"""

from __future__ import annotations

import os
import sys
import webbrowser
from pathlib import Path

PAGE = "SecureCode-Code-Learner.html"


def bundled(name: str) -> Path:
    """Path to a file inside the frozen bundle, or beside this script."""
    base = getattr(sys, "_MEIPASS", None)
    return Path(base if base else os.path.dirname(os.path.abspath(__file__))) / name


def install_dir() -> Path:
    """Where the .exe itself lives, falling back to the current directory."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def main() -> int:
    source = bundled(PAGE)
    if not source.exists():
        print(f"The bundled page is missing: {source}")
        return 2

    target = install_dir() / PAGE
    try:
        if not target.exists() or target.stat().st_mtime < source.stat().st_mtime:
            target.write_bytes(source.read_bytes())
    except OSError as exc:
        # A read-only folder (a Downloads sandbox, a network share) is not
        # fatal: fall back to the copy inside the bundle. Progress then
        # resets between runs, so say so rather than letting it look broken.
        print(f"Could not write beside the program ({exc}).")
        print("Opening the bundled copy instead; progress will not be kept.")
        target = source

    print("SecureCode code learner")
    print(f"  opening {target}")
    print("  294 units across 15 files. Use Next, or the arrow keys.")
    print("  Progress is saved in your browser, so you can close this window.")

    opened = False
    try:
        opened = webbrowser.open(target.as_uri())
    except Exception:
        opened = False

    if not opened:
        print("\nCould not open a browser automatically.")
        print("Open this file yourself:")
        print(f"  {target}")
        input("\nPress Enter to close.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
