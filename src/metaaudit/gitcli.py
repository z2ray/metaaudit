"""git command line helpers: read remote refs without cloning."""

from __future__ import annotations

import subprocess

from metaaudit.http import FetchError

__all__ = ["ls_remote"]


def ls_remote(url: str, *, timeout: float = 60.0) -> list[str]:
    """Ref names announced by a remote (``refs/tags/v1.0.0``, ``refs/heads/main``...).

    This is the unauthenticated fallback used when the GitHub API refuses a
    request because of a rate limit. It never downloads repository contents.
    """
    command = ["git", "ls-remote", url]
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise FetchError(f"git ls-remote failed: {exc}") from exc
    if completed.returncode != 0:
        lines = completed.stderr.strip().splitlines()
        detail = lines[-1] if lines else "no output"
        raise FetchError(f"git ls-remote failed ({completed.returncode}): {detail[:200]}")
    refs: list[str] = []
    for line in completed.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and parts[1]:
            refs.append(parts[1].removesuffix("^{}"))
    return list(dict.fromkeys(refs))
