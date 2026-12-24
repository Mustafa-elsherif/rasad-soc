"""Run every Windows Sigma rule over every recording; write data/alerts.json.

For each recording: each rule that fired, how many events it fired on, and the first event's
time. About ten minutes on two CPU cores; the result is cached for evaluate.py and the page.
"""

from __future__ import annotations

import json
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from rasad import datasets, events, source
from rasad.engine import RuleSet

ROOT = Path(__file__).resolve().parent.parent
_RULES: RuleSet | None = None


def _init(rules_dir: str) -> None:
    global _RULES
    _RULES = RuleSet.load(Path(rules_dir))


def _one(rec: datasets.Recording) -> dict:
    assert _RULES is not None
    fired, first, n = Counter(), {}, 0
    for path in rec.files:
        evs = list(events.read(path))
        n += len(evs)
        for rule, e in _RULES.alerts(evs):
            fired[rule.id] += 1
            first.setdefault(rule.id, str(e.get("@timestamp") or e.get("UtcTime") or ""))
    return {"id": rec.id, "title": rec.title, "events": n, "techniques": sorted(rec.techniques),
            "tactics": list(rec.tactics), "fired": dict(fired), "first": first}  # fmt: skip


if __name__ == "__main__":
    started = time.perf_counter()
    paths = source.fetch(ROOT / "data")
    rules_dir = paths["sigma"] / "rules" / "windows"
    rules = RuleSet.load(rules_dir)
    recordings = datasets.load(paths["Security-Datasets"])
    print(
        f"{len(rules.rules)} rules, {sum(rules.refused.values())} refused; {len(recordings)} recordings",
        flush=True,
    )
    workers = int(sys.argv[1]) if len(sys.argv) > 1 else 2
    with ProcessPoolExecutor(workers, initializer=_init, initargs=(str(rules_dir),)) as pool:
        results = list(pool.map(_one, recordings))
    meta = {r.id: {"title": r.title, "level": r.level, "status": r.status, "techniques": sorted(r.techniques),
                   "source": ":".join(next(k for k, v in rules.by_source.items() if r in v))}
            for r in rules.rules}  # fmt: skip
    out = {"rules": meta, "refused": dict(rules.refused), "recordings": results,
           "seconds": round(time.perf_counter() - started)}  # fmt: skip
    (ROOT / "data").mkdir(exist_ok=True)
    (ROOT / "data" / "alerts.json").write_text(json.dumps(out) + "\n")
    print(f"{sum(len(r['fired']) for r in results)} rule firings in {out['seconds']} s")
