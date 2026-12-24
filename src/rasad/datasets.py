"""OTRF's metadata: what each recording is, which ATT&CK techniques it shows, which files hold it."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

PREFIX = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/"


@dataclass(frozen=True)
class Recording:
    id: str
    title: str
    techniques: frozenset[str]  # "T1003" and "T1003.001" forms
    tactics: tuple[str, ...]
    files: tuple[Path, ...]  # host logs only


def techniques_of(mappings: list[dict] | None) -> tuple[frozenset[str], tuple[str, ...]]:
    found, tactics = set(), []
    for m in mappings or []:
        t = str(m.get("technique", "")).upper()
        if not t.startswith("T"):
            continue
        found.add(t)
        sub = m.get("sub-technique")
        if sub:
            found.add(f"{t}.{str(sub).zfill(3)}")
        tactics += [str(x) for x in m.get("tactics") or []]
    return frozenset(found), tuple(dict.fromkeys(tactics))


def load(root: Path) -> list[Recording]:
    """Windows recordings with host logs present on disk, in id order."""
    out = []
    for path in sorted((root / "datasets" / "atomic" / "_metadata").glob("*.yaml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if "Windows" not in (doc.get("platform") or []):
            continue
        files = []
        for f in doc.get("files") or []:
            link = str(f.get("link", ""))
            if f.get("type") == "Host" and link.startswith(PREFIX):
                local = root / link[len(PREFIX) :]
                if local.exists():
                    files.append(local)
        techniques, tactics = techniques_of(doc.get("attack_mappings"))
        if files and techniques:
            out.append(Recording(doc["id"], doc["title"], techniques, tactics, tuple(files)))
    return out


def matches(rule_techniques: set[str], truth: frozenset[str]) -> bool:
    """A rule names the recording's technique: the same T number, sub-technique or not."""
    return bool({t.split(".")[0] for t in rule_techniques} & {t.split(".")[0] for t in truth})
