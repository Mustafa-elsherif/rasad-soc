"""The two pinned sources: OTRF's recorded attacks and SigmaHQ's rules, each at one commit.

Both are fetched with git, which checks every object against the commit's hash, so a changed
file cannot pass as the pinned one. Only the folders used are checked out.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

SOURCES = {
    "Security-Datasets": ("https://github.com/OTRF/Security-Datasets.git",
                          "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87",
                          ["datasets/atomic/_metadata", "datasets/atomic/windows"]),
    "sigma": ("https://github.com/SigmaHQ/sigma.git",
              "7e5653f48a85fd2e12f79f2ead7451776e49dce0", ["rules/windows"]),
}  # fmt: skip


def _git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True,  # noqa: S603, S607
                          timeout=1800).stdout.strip()  # fmt: skip


def fetch(folder: Path) -> dict[str, Path]:
    """Clone each source at its commit into folder, or check an existing clone is at it."""
    folder.mkdir(parents=True, exist_ok=True)
    out = {}
    for name, (url, commit, paths) in SOURCES.items():
        target = folder / name
        if not (target / ".git").exists():
            _git("init", "-q", str(target))
            _git("remote", "add", "origin", url, cwd=target)
            _git("sparse-checkout", "set", *paths, cwd=target)
            _git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", commit, cwd=target)
            _git("checkout", "-q", commit, cwd=target)
        head = _git("rev-parse", "HEAD", cwd=target)
        if head != commit:
            raise RuntimeError(f"{name} is at {head}, not the pinned {commit}")
        out[name] = target
    return out
