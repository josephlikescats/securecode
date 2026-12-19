"""Choosing which files a run looks at.

Two modes. A full scan walks the tree. A diff scan asks git which files
changed against a base ref, which is what makes the tool usable on a pull
request: the gate then fails only on code the author touched, and a thirty
year old finding in a vendored file does not block a typo fix.

Every git call here is hardened the same way, and the reasons are not
hypothetical -- each cost hours during corpus acquisition:

* ``GIT_TERMINAL_PROMPT=0`` and ``stdin=DEVNULL``. Without both, a git
  command that wants credentials blocks forever with no output. In CI that
  presents as a hung job, not an error.
* An explicit ``timeout``, and the call is never trusted to be fast because
  the repository is local.
* No ``--filter``/size-listing combinations. Nothing here fetches.

A failure to resolve the base ref is an error, never an empty selection.
Returning "no files changed" when git could not answer would turn a broken
CI configuration into a passing security gate, which is the worst available
outcome.
"""

from __future__ import annotations

import os
import subprocess
from typing import Iterable, Optional

from src.analysis.engine import iter_source_files, language_for

# git can block indefinitely: a repository with a credential-requiring remote
# will sit at a password prompt forever when stdin is inherited. Every call
# here is bounded and runs with prompting disabled.
GIT_TIMEOUT = 60


class SelectionError(RuntimeError):
    """Raised when the requested scope cannot be determined."""


def _git(args: list[str], cwd: str) -> str:
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env.setdefault("GIT_OPTIONAL_LOCKS", "0")
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=GIT_TIMEOUT,
        )
    except FileNotFoundError as exc:
        raise SelectionError(
            "git is not on PATH, so a diff-scoped scan cannot be computed"
        ) from exc
    except subprocess.TimeoutExpired as exc:
        raise SelectionError(f"git {' '.join(args)} timed out after {GIT_TIMEOUT}s") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip().splitlines()
        first = detail[0] if detail else f"exit {completed.returncode}"
        raise SelectionError(f"git {' '.join(args)} failed: {first}")
    return completed.stdout


# The fork point, not the tip of the base branch.
#
# Diffing against the tip would report every change that landed on main since
# this branch started as though the branch had made it, so a developer would
# be gated on other people's commits. `git merge-base` gives the commit the
# branch actually diverged from.
def _merge_base(base: str, cwd: str) -> Optional[str]:
    """The fork point, so a scan does not flag findings from the base branch.

    ``git diff base...HEAD`` means "changes on this branch since it diverged",
    which is what a reviewer is looking at. Plain ``git diff base HEAD`` also
    reports changes the base branch made since, and in a long-lived branch
    that means scanning files the author never touched.

    Returns None when no common ancestor exists -- a shallow clone, or two
    unrelated histories. The caller then falls back to a two-dot diff and the
    report says so, because silently scanning more than asked is better than
    silently scanning less.
    """
    try:
        return _git(["merge-base", base, "HEAD"], cwd).strip() or None
    except SelectionError:
        return None


# Files changed since the fork point. Deleted files are dropped: a path that
# no longer exists cannot be scanned, and treating its absence as an error
# would fail builds for ordinary cleanups.
def changed_files(root: str, base: str) -> tuple[list[str], list[str]]:
    """Source files changed against ``base``.

    Returns (paths, notes). Paths are absolute and filtered to languages the
    engine supports; notes record anything that changed the meaning of the
    selection, for the report.
    """
    notes: list[str] = []
    merge_base = _merge_base(base, root)
    if merge_base is None:
        notes.append(
            f"no common ancestor between {base} and HEAD (shallow clone?); "
            f"compared the two commits directly instead of since the fork point"
        )
        spec = base
    else:
        spec = merge_base

    # A for status letters: added, copied, modified, renamed. Deletions are
    # excluded for the obvious reason, and a deleted file's findings are
    # gone from the gate because the code is gone.
    raw = _git(
        ["diff", "--name-only", "--diff-filter=ACMR", spec, "--"], root
    )
    tracked = [line.strip() for line in raw.splitlines() if line.strip()]

    # Uncommitted work counts too: running the scan locally before committing
    # is the point of a pre-commit hook.
    staged = _git(["diff", "--name-only", "--diff-filter=ACMR", "--cached"], root)
    unstaged = _git(["diff", "--name-only", "--diff-filter=ACMR"], root)
    untracked = _git(
        ["ls-files", "--others", "--exclude-standard"], root
    )
    candidates = set(tracked)
    for block in (staged, unstaged, untracked):
        candidates.update(line.strip() for line in block.splitlines() if line.strip())

    paths = []
    skipped_language = 0
    for relative in sorted(candidates):
        absolute = os.path.join(root, relative)
        if not os.path.isfile(absolute):
            continue
        if language_for(relative) is None:
            skipped_language += 1
            continue
        paths.append(absolute)
    if skipped_language:
        notes.append(
            f"{skipped_language} changed file(s) are in languages this engine "
            f"does not analyse and were not scanned"
        )
    return paths, notes


# Turn the paths the user gave into the concrete list to analyse, and record
# how that decision was made.
#
# The notes this returns end up in the report, which matters more than it
# looks: a clean result from a diff-scoped scan means "clean in the files you
# changed", not "clean". A report that does not say which it was invites the
# stronger reading.
def select_files(
    roots: Iterable[str], diff_base: Optional[str] = None
) -> tuple[list[str], str, list[str]]:
    """Resolve the scan scope.

    Returns (files, root, notes). ``root`` is the directory paths in the
    report are relative to.
    """
    roots = [os.path.abspath(r) for r in roots] or [os.getcwd()]
    for candidate in roots:
        if not os.path.exists(candidate):
            raise SelectionError(f"{candidate}: no such file or directory")

    primary = roots[0] if os.path.isdir(roots[0]) else os.path.dirname(roots[0])

    if diff_base:
        if len(roots) != 1 or not os.path.isdir(roots[0]):
            raise SelectionError(
                "--diff-base needs exactly one directory to scan, because the "
                "diff is computed against that repository"
            )
        files, notes = changed_files(roots[0], diff_base)
        return files, primary, notes

    files: list[str] = []
    notes: list[str] = []
    for candidate in roots:
        if os.path.isdir(candidate):
            files.extend(iter_source_files(candidate))
        elif language_for(candidate) is not None:
            files.append(candidate)
        else:
            notes.append(
                f"{candidate}: extension is not one this engine analyses, skipped"
            )
    return sorted(set(files)), primary, notes
