import importlib.util
import json
from pathlib import Path

import pytest

from rasad import cli

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("evaluate", ROOT / "scripts" / "evaluate.py")
evaluate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluate)


@pytest.mark.parametrize(("keys", "good", "rank"), [
    ([(0,), (1,), (2,)], [True, False, False], 1),
    ([(0,), (1,), (2,)], [False, False, True], 3),
    ([(0,), (0,), (1,)], [True, False, False], 1.5),       # a tie with one wrong rule: half a place lost
    ([(0,), (0,), (0,), (0,)], [True, True, False, False], 1 + 2 / 3),
])  # fmt: skip
def test_expected_rank_breaks_ties_at_random(keys, good, rank):
    assert evaluate.expected_rank(keys, good) == pytest.approx(rank)


def test_scan_lists_rules_by_level_then_rarity(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    for name, level, rid in (
        ("a", "low", "r-common"),
        ("b", "high", "r-high"),
        ("c", "low", "r-rare"),
    ):
        (rules / f"{name}.yml").write_text(f"""title: {name}
id: {rid}
level: {level}
status: test
tags: [attack.t1059.001]
logsource: {{product: windows, category: process_creation}}
detection:
  sel: {{'CommandLine|contains': 'evil'}}
  condition: sel
""")
    log = tmp_path / "events.json"
    log.write_text(json.dumps({"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1,
                               "CommandLine": "run EVIL now"}) + "\n" + "not json\n")  # fmt: skip
    base = {"recordings": 10, "fired_in": {"r-common": 9, "r-rare": 1, "r-high": 5}}
    original = cli.rarity
    cli.rarity = lambda: base
    try:
        rows = cli.scan(log, rules)
    finally:
        cli.rarity = original
    assert [r["id"] for r in rows] == ["r-high", "r-rare", "r-common"]
    assert rows[0]["techniques"] == ["T1059", "T1059.001"]


def test_scan_refuses_missing_files(capsys):
    assert cli.main(["scan", "nowhere.zip"]) == 2
    assert "no such file" in capsys.readouterr().err
