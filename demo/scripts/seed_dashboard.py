#!/usr/bin/env python3
"""Populate the dashboard with real scans before a demonstration.

The dashboard reads the API's scan history. On a fresh server that history is
empty, so the page shows a handful of findings over a few hundred lines, and
an interface that is fine looks like a toy. The fix is not more interface. It
is scanning something real first.

    python demo/scripts/seed_dashboard.py <directory> [...]

With no directory it scans this project's own `src`, which is a real codebase
and produces honest numbers. Point it at anything you have locally:

    python demo/scripts/seed_dashboard.py C:/code/some-django-app
    python demo/scripts/seed_dashboard.py --per-dir 6 ~/corpus/*

Every scan is a real analysis through the real endpoint. Nothing is faked and
nothing is written that a normal scan would not write.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
import urllib.error
import urllib.request
from pathlib import Path

LANGUAGES = {".py": "python", ".js": "javascript", ".jsx": "tsx",
             ".ts": "typescript", ".tsx": "tsx"}

SKIP = {"node_modules", ".git", "__pycache__", ".venv", "venv", "dist",
        "build", ".next", "coverage", "site-packages", ".pytest_cache",
        "vendor", ".mypy_cache"}

MAX_BYTES = 200_000


def source_files(root: Path) -> list[Path]:
    out: list[Path] = []
    for path in root.rglob("*"):
        if path.suffix not in LANGUAGES or not path.is_file():
            continue
        if SKIP & set(path.parts):
            continue
        out.append(path)
    return out


def post(api: str, payload: dict, timeout: float) -> dict | None:
    request = urllib.request.Request(
        f"{api.rstrip('/')}/api/v1/scan",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read())
    except urllib.error.URLError as exc:
        print(f"  could not reach the API: {exc.reason}", file=sys.stderr)
        return None
    except Exception as exc:  # noqa: BLE001 - seeding must not die on one file
        print(f"  scan failed: {type(exc).__name__}", file=sys.stderr)
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directories", nargs="*", default=None,
                        help="directories to scan (default: this project's src/)")
    parser.add_argument("--api", default="http://127.0.0.1:8000",
                        help="API base URL (default: %(default)s)")
    parser.add_argument("--per-dir", type=int, default=25,
                        help="files to scan per directory (default: %(default)s)")
    parser.add_argument("--seed", type=int, default=7,
                        help="shuffle seed, so a reseed picks the same files")
    parser.add_argument("--timeout", type=float, default=60.0)
    args = parser.parse_args(argv)

    roots = [Path(d) for d in (args.directories or [])]
    if not roots:
        roots = [Path(__file__).resolve().parents[2] / "src"]

    # Check the server is up before doing any work, so a forgotten API is one
    # clear message rather than a wall of connection errors.
    try:
        with urllib.request.urlopen(f"{args.api.rstrip('/')}/health", timeout=10) as r:
            health = json.loads(r.read())
        print(f"API {health.get('status')} -- engine {health.get('engine')}\n")
    except Exception:
        print(f"No API at {args.api}. Start it with:\n"
              f"  python -m uvicorn src.api.main:app --port 8000", file=sys.stderr)
        return 2

    rng = random.Random(args.seed)
    scans = findings = lines = failed = 0

    for root in roots:
        if not root.is_dir():
            print(f"skipped, not a directory: {root}", file=sys.stderr)
            continue
        files = source_files(root)
        rng.shuffle(files)
        chosen = files[: args.per_dir]
        print(f"{root}  ({len(files)} source files, scanning {len(chosen)})")

        for path in chosen:
            try:
                code = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if not code.strip() or len(code) > MAX_BYTES:
                continue
            result = post(args.api, {
                "code": code,
                "language": LANGUAGES[path.suffix],
                "file_path": str(path.relative_to(root)).replace("\\", "/"),
            }, args.timeout)
            if result is None:
                failed += 1
                continue
            scans += 1
            findings += len(result.get("findings", []))
            lines += result.get("lines_scanned", 0) or 0

    print(f"\n{scans} scans, {findings} findings, {lines:,} lines analysed"
          + (f", {failed} failed" if failed else ""))
    print("Open the dashboard to see them.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
