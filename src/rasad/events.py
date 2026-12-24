"""Read the recorded attacks of OTRF's Security-Datasets: zip or tar.gz files of JSON lines.

Two shapes occur. Newer files are flat, with Sigma's field names at the top. Older ones come
from Winlogbeat, with log_name, event_id and the fields nested in event_data; they are
flattened to the newer shape. Resource-fork files that macOS adds to some archives are skipped.
"""

from __future__ import annotations

import io
import json
import tarfile
import zipfile
from collections.abc import Iterator
from pathlib import Path

from .sigma import Event

MAX_LINE = 8_000_000  # bytes; a longer line is not an event


def normalise(raw: dict) -> Event:
    if "Channel" in raw or "log_name" not in raw:
        return raw
    e = {k: v for k, v in raw.items() if k != "event_data"}
    e.update(raw.get("event_data") or {})
    e["Channel"] = raw.get("log_name")
    e["EventID"] = raw.get("event_id")
    e["Hostname"] = raw.get("computer_name")
    return e


def _members(path: Path) -> Iterator[tuple[str, io.BufferedIOBase]]:
    if path.name.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                if (
                    name.endswith(".json")
                    and "__MACOSX" not in name
                    and not name.split("/")[-1].startswith("._")
                ):
                    with z.open(name) as f:
                        yield name, f
    elif path.name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(path, "r:gz") as t:
            for m in t.getmembers():
                if (
                    m.isfile()
                    and m.name.endswith(".json")
                    and "__MACOSX" not in m.name
                    and not m.name.split("/")[-1].startswith("._")
                ):
                    f = t.extractfile(m)
                    if f is not None:
                        yield m.name, f
    else:
        raise ValueError(f"not an archive: {path.name}")


def read(path: Path) -> Iterator[Event]:
    """Every event in one archive, in file order. Lines that are not JSON objects are skipped."""
    for _, f in _members(path):
        for line in io.TextIOWrapper(f, encoding="utf-8", errors="replace"):
            if not line.strip() or len(line) > MAX_LINE:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(raw, dict):
                yield normalise(raw)
