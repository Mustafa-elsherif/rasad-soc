"""What the rules catch, and which alert an analyst should read first. Writes docs/results.json.

Reads data/alerts.json from run_rules.py. A recording counts as detected when a rule that fired
names one of its ATT&CK techniques. Triage orders the rules that fired in a recording; the
score is where the first rule naming the right technique lands.
"""

from __future__ import annotations

import json
import statistics
from collections import Counter
from pathlib import Path

from rasad.datasets import matches

ROOT = Path(__file__).resolve().parent.parent
LEVELS = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
TACTICS = {"TA0002": "Execution", "TA0003": "Persistence", "TA0004": "Privilege escalation",
           "TA0005": "Defense evasion", "TA0006": "Credential access", "TA0007": "Discovery",
           "TA0008": "Lateral movement", "TA0009": "Collection"}  # fmt: skip


def expected_rank(keys: list[tuple], good: list[bool]) -> float:
    """1-based position of the first good item when sorted by key, ties broken at random."""
    best = min(k for k, g in zip(keys, good, strict=True) if g)
    better = sum(k < best for k in keys)
    tied_good = sum(k == best and g for k, g in zip(keys, good, strict=True))
    tied_bad = sum(k == best and not g for k, g in zip(keys, good, strict=True))
    return better + 1 + tied_bad / (tied_good + 1)


def main() -> None:
    data = json.loads((ROOT / "data" / "alerts.json").read_text())
    rules, recs = data["rules"], data["recordings"]
    seen_in = Counter(rid for r in recs for rid in r["fired"])
    n = len(recs)
    orders = {
        "Sigma level": lambda rid, rec: (-LEVELS.get(rules[rid]["level"], 0),),
        "Rarity": lambda rid, rec: (seen_in[rid] - 1,),
        "Level, then rarity": lambda rid, rec: (
            -LEVELS.get(rules[rid]["level"], 0),
            seen_in[rid] - 1,
        ),
        "Rarity, then level": lambda rid, rec: (
            seen_in[rid] - 1,
            -LEVELS.get(rules[rid]["level"], 0),
        ),
        "Most alerts first": lambda rid, rec: (-rec["fired"][rid],),
    }
    per, ranks = [], {k: [] for k in orders}
    for rec in recs:
        truth = frozenset(rec["techniques"])
        fired = list(rec["fired"])
        good = [matches(set(rules[rid]["techniques"]), truth) for rid in fired]
        row = {"id": rec["id"], "title": rec["title"], "events": rec["events"], "techniques": rec["techniques"],
               "tactics": rec["tactics"], "rules_fired": len(fired), "alerts": sum(rec["fired"].values()),
               "detected": any(good),
               "matching_rules": sorted({rules[rid]["title"] for rid, g in zip(fired, good, strict=True) if g})}  # fmt: skip
        if any(good):
            for name, key in orders.items():
                r = expected_rank([key(rid, rec) for rid in fired], good)
                row[f"rank: {name}"] = round(r, 2)
                ranks[name].append(r)
        per.append(row)
    detected = [r for r in per if r["detected"]]
    triage = {
        name: {"recordings": len(v), "first": round(sum(x < 1.5 for x in v) / len(v), 4) if v else 0,
               "top_3": round(sum(x <= 3 for x in v) / len(v), 4) if v else 0,
               "median_rank": round(statistics.median(v), 2) if v else None,
               "mrr": round(statistics.fmean(1 / x for x in v), 4) if v else 0}
        for name, v in ranks.items()
    }  # fmt: skip
    by_tactic = {}
    for code, name in TACTICS.items():
        rows = [r for r in per if code in r["tactics"]]
        if rows:
            by_tactic[name] = {
                "recordings": len(rows),
                "detected": sum(r["detected"] for r in rows),
            }
    # How often a firing of each level names the attack it fired on, and which rule statuses fire.
    by_level = {}
    for level in LEVELS:
        hits = [matches(set(rules[rid]["techniques"]), frozenset(rec["techniques"]))
                for rec in recs for rid in rec["fired"] if rules[rid]["level"] == level]  # fmt: skip
        if hits:
            by_level[level] = {
                "firings": len(hits),
                "name_the_attack": sum(hits),
                "share": round(sum(hits) / len(hits), 4),
            }
    statuses = Counter(r["status"] for r in rules.values())
    status_fired = Counter(rules[rid]["status"] for rid in seen_in)
    by_status = {s: {"rules": statuses[s], "fired": status_fired.get(s, 0)} for s in statuses}
    # The same question for a team that deploys only some statuses or levels.
    subsets = {"stable only": lambda r: r["status"] == "stable",
               "stable and test": lambda r: r["status"] in ("stable", "test"),
               "high and critical only": lambda r: r["level"] in ("high", "critical"),
               "medium and above": lambda r: r["level"] in ("medium", "high", "critical")}  # fmt: skip
    deployed = {}
    for name, keep in subsets.items():
        caught_n = sum(any(matches(set(rules[rid]["techniques"]), frozenset(rec["techniques"]))
                           for rid in rec["fired"] if keep(rules[rid])) for rec in recs)  # fmt: skip
        alerts = statistics.median(
            sum(c for rid, c in rec["fired"].items() if keep(rules[rid])) for rec in recs
        )
        deployed[name] = {
            "rules": sum(keep(r) for r in rules.values()),
            "caught": caught_n,
            "median_alerts": alerts,
        }
    noisy = sorted(((c, rid) for rid, c in seen_in.items() if c >= n / 2), reverse=True)
    out = {
        "recordings": n, "events": sum(r["events"] for r in per),
        "rules_loaded": len(rules), "rules_refused": data["refused"],
        "rules_that_fired": len(seen_in),
        "detected": len(detected), "detected_share": round(len(detected) / n, 4),
        "median_rules_fired": statistics.median(r["rules_fired"] for r in per),
        "median_alerts": statistics.median(r["alerts"] for r in per),
        "noisy_rules": [{"title": rules[rid]["title"], "level": rules[rid]["level"], "recordings": c} for c, rid in noisy],
        "triage": triage, "by_tactic": by_tactic, "by_level": by_level, "by_status": by_status, "deployed": deployed,
        "per_recording": per,
    }  # fmt: skip
    # What the page shows for each recording: every rule that fired, with what it needs to rank.
    site = [{"id": rec["id"], "title": rec["title"], "techniques": rec["techniques"], "tactics": rec["tactics"],
             "fired": [[rules[rid]["title"], rules[rid]["level"], seen_in[rid] - 1, cnt,
                        matches(set(rules[rid]["techniques"]), frozenset(rec["techniques"])),
                        rules[rid]["techniques"]] for rid, cnt in rec["fired"].items()]}
            for rec in recs]  # fmt: skip
    (ROOT / "docs" / "site").mkdir(parents=True, exist_ok=True)
    (ROOT / "docs" / "site" / "recordings.json").write_text(
        json.dumps(site, separators=(",", ":")) + "\n"
    )
    # How often each rule fired across the recordings, shipped for `rasad scan` to rank by.
    rarity = {"recordings": n, "fired_in": dict(sorted(seen_in.items()))}
    (ROOT / "src" / "rasad" / "rarity.json").write_text(json.dumps(rarity, indent=0) + "\n")
    (ROOT / "docs").mkdir(exist_ok=True)
    (ROOT / "docs" / "results.json").write_text(json.dumps(out, indent=1) + "\n")
    print(f"detected {len(detected)} of {n}; median {out['median_rules_fired']} rules fired")
    for name, t in triage.items():
        print(
            f"{name:20s} first {t['first']:.0%}  top 3 {t['top_3']:.0%}  median rank {t['median_rank']}  MRR {t['mrr']:.2f}"
        )
    print(by_tactic)
    print("noisy:", [(x["title"], x["recordings"]) for x in out["noisy_rules"][:8]])


if __name__ == "__main__":
    main()
