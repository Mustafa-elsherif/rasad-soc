"""rasad fetch | scan

    rasad fetch                                 # OTRF's recordings and SigmaHQ's rules, pinned
    rasad scan events.zip --rules sigma/rules/windows [--top 20] [--min-level medium] [--json]

scan runs the rules over a recording (a zip, a tar.gz or a file of JSON lines) and lists the
rules that fired in the order an analyst should read them: Sigma level first, then how rarely
the rule fired across the 99 OTRF recordings. --min-level medium drops low and informational
rules, which halved the alerts and lost one of 65 caught recordings in the evaluation.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from importlib import resources
from pathlib import Path

from . import events, source
from .engine import RuleSet

LEVELS = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}


def rarity() -> dict:
    return json.loads(resources.files("rasad").joinpath("rarity.json").read_text())


def read_any(path: Path):
    if path.name.endswith((".zip", ".tar.gz", ".tgz")):
        yield from events.read(path)
        return
    with path.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(raw, dict):
                yield events.normalise(raw)


def scan(path: Path, rules_dir: Path, min_level: str = "informational") -> list[dict]:
    floor = LEVELS[min_level]
    rules = RuleSet.load(rules_dir).keep(lambda r: LEVELS.get(r.level, 0) >= floor)
    fired, by_id = Counter(), {}
    for rule, _ in rules.alerts(read_any(path)):
        fired[rule.id] += 1
        by_id[rule.id] = rule
    base = rarity()
    rows = [{"rule": by_id[i].title, "id": i, "level": by_id[i].level, "alerts": n,
             "techniques": sorted(by_id[i].techniques),
             "fired_in": f"{base['fired_in'].get(i, 0)} of {base['recordings']} recordings"}
            for i, n in fired.items()]  # fmt: skip
    rows.sort(
        key=lambda r: (-LEVELS.get(r["level"], 0), base["fired_in"].get(r["id"], 0), r["rule"])
    )
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="rasad", description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    f = sub.add_parser("fetch", help="clone the pinned sources")
    f.add_argument("--into", type=Path, default=Path("data"))
    s = sub.add_parser("scan", help="run the rules over one recording")
    s.add_argument("file", type=Path)
    s.add_argument("--rules", type=Path, default=Path("data/sigma/rules/windows"))
    s.add_argument("--top", type=int, default=20)
    s.add_argument("--min-level", choices=list(LEVELS)[::-1], default="informational")
    s.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "fetch":
            for name, path in source.fetch(args.into).items():
                print(f"{name}: {path}")
            return 0
        if not args.file.is_file():
            raise FileNotFoundError(f"no such file: {args.file}")
        if not args.rules.is_dir():
            raise FileNotFoundError(f"no rules folder at {args.rules}; run `rasad fetch`")
        rows = scan(args.file, args.rules, args.min_level)[: max(args.top, 0)]
        if args.json:
            print(json.dumps(rows, indent=1))
        else:
            for i, r in enumerate(rows, 1):
                print(
                    f"{i:>3}. {r['level']:<13} {r['rule']}  ({r['alerts']} alerts, {r['fired_in']}, {', '.join(r['techniques']) or 'no technique'})"
                )
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"rasad: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
