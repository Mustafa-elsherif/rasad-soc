"""Load a folder of Sigma rules and run them over events."""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import yaml

from . import logsource
from .sigma import Event, Rule, Unsupported, compile_rule


@dataclass
class RuleSet:
    by_source: dict[tuple[str, str], list[Rule]]
    rules: list[Rule]
    refused: Counter  # reason -> number of rules

    @classmethod
    def load(cls, folder: Path, statuses: set[str] | None = None) -> RuleSet:
        by_source, rules, refused = defaultdict(list), [], Counter()
        for path in sorted(folder.rglob("*.yml")):
            try:
                docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
            except yaml.YAMLError:
                refused["not YAML"] += 1
                continue
            for doc in docs:
                if not isinstance(doc, dict) or "detection" not in doc:
                    continue
                if statuses and doc.get("status") not in statuses:
                    refused[f"status {doc.get('status')}"] += 1
                    continue
                key = logsource.for_rule(doc.get("logsource") or {})
                if key is None:
                    refused["no events of its log source"] += 1
                    continue
                try:
                    rule = compile_rule(doc)
                except Unsupported as exc:
                    refused[str(exc).split(":")[0]] += 1
                    continue
                except (ValueError, TypeError) as exc:
                    refused[f"malformed: {type(exc).__name__}"] += 1
                    continue
                by_source[key].append(rule)
                rules.append(rule)
        return cls(dict(by_source), rules, refused)

    def keep(self, test) -> RuleSet:
        """A rule set with only the rules for which test(rule) is true."""
        by_source = {k: [r for r in v if test(r)] for k, v in self.by_source.items()}
        return RuleSet({k: v for k, v in by_source.items() if v},
                       [r for r in self.rules if test(r)], self.refused)  # fmt: skip

    def alerts(self, events: Iterable[Event]) -> Iterable[tuple[Rule, Event]]:
        for e in events:
            for source in logsource.sources(e):
                rules = self.by_source.get(source)
                if not rules:
                    continue
                view = logsource.view(e, source)
                for rule in rules:
                    if rule.match(view):
                        yield rule, e
