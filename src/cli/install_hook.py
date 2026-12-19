"""Install the SecureCode pre-push hook into a git repository.

Exposed as the `securecode-install-hook` command so the scanner can be put in
front of `git push` on any project, not only this one:

    cd ~/some-other-project
    securecode-install-hook

The hook is copied rather than symlinked, so the target repository keeps
working if this checkout moves or is deleted.
"""

from __future__ import annotations

import argparse
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

HOOK_NAME = "pre-push"
MARKER = "SecureCode pre-push hook"


def hook_source() -> Path:
    """The packaged hook script."""
    return Path(__file__).resolve().parents[2] / "hooks" / HOOK_NAME


def git_dir(start: Path) -> Path | None:
    """The .git directory for `start`, following worktrees."""
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--git-dir"],
            cwd=start, capture_output=True, text=True, timeout=15,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    path = Path(out.stdout.strip())
    return path if path.is_absolute() else (start / path).resolve()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="securecode-install-hook",
        description="Install the SecureCode pre-push hook into a git repository.",
    )
    parser.add_argument(
        "repository", nargs="?", default=".",
        help="repository to install into (default: the current directory)",
    )
    parser.add_argument(
        "--fail-on", choices=["critical", "high", "medium", "low"],
        help="severity that refuses a push (stored in git config)",
    )
    parser.add_argument(
        "--force", action="store_true",
        help="replace an existing hook that SecureCode did not write",
    )
    parser.add_argument(
        "--uninstall", action="store_true", help="remove the hook again"
    )
    args = parser.parse_args(argv)

    target_repo = Path(args.repository).resolve()
    directory = git_dir(target_repo)
    if directory is None:
        print(f"securecode: {target_repo} is not a git repository.", file=sys.stderr)
        return 2

    hooks = directory / "hooks"
    hooks.mkdir(parents=True, exist_ok=True)
    destination = hooks / HOOK_NAME

    if args.uninstall:
        if not destination.exists():
            print("securecode: no hook installed.")
            return 0
        if MARKER not in destination.read_text(encoding="utf-8", errors="replace"):
            print("securecode: the installed hook is not ours; leaving it alone.",
                  file=sys.stderr)
            return 1
        destination.unlink()
        print(f"securecode: removed {destination}")
        return 0

    source = hook_source()
    if not source.exists():
        print(f"securecode: the hook script is missing at {source}", file=sys.stderr)
        return 2

    # Never clobber a hook somebody else wrote without being told to.
    if destination.exists():
        existing = destination.read_text(encoding="utf-8", errors="replace")
        if MARKER not in existing and not args.force:
            print(f"securecode: {destination} already exists and was not written by "
                  f"SecureCode.\n            Re-run with --force to replace it.",
                  file=sys.stderr)
            return 1

    shutil.copyfile(source, destination)
    # Git will not run a hook that is not executable.
    mode = os.stat(destination).st_mode
    os.chmod(destination, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    if args.fail_on:
        subprocess.run(
            ["git", "config", "securecode.failon", args.fail_on],
            cwd=target_repo, capture_output=True, timeout=15,
        )

    severity = args.fail_on or "high"
    print(f"securecode: installed {destination}")
    print(f"            pushes are refused on findings at or above {severity}")
    print("            skip once with: git push --no-verify")
    print("            disable with:   git config securecode.enabled false")
    return 0


if __name__ == "__main__":
    sys.exit(main())
