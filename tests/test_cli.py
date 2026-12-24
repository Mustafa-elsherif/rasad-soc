import json

from rasad import cli

RULE = """title: {title}
id: {rid}
level: {level}
tags: [attack.{tag}]
logsource: {{product: windows, category: process_creation}}
detection:
  sel: {{'Image|endswith': {image}}}
  condition: sel
"""


def setup(tmp_path):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a.yml").write_text(
        RULE.format(title="Noisy", rid="n", level="low", tag="t1033", image="whoami.exe")
    )
    (rules / "b.yml").write_text(
        RULE.format(title="Dump", rid="d", level="high", tag="t1003.001", image="procdump.exe")
    )
    log = tmp_path / "events.json"
    rows = [{"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "Image": f"c:\\\\{n}"}
            for n in ("whoami.exe", "whoami.exe", "procdump.exe")]  # fmt: skip
    log.write_text("\n".join(json.dumps(r) for r in rows) + "\nnot json\n")
    return rules, log


def test_scan_orders_by_level_and_counts_alerts(tmp_path):
    rules, log = setup(tmp_path)
    rows = cli.scan(log, rules)
    assert [(r["rule"], r["alerts"]) for r in rows] == [("Dump", 1), ("Noisy", 2)]
    assert rows[0]["techniques"] == ["T1003", "T1003.001"]


def test_min_level_drops_lower_rules(tmp_path):
    rules, log = setup(tmp_path)
    assert [r["rule"] for r in cli.scan(log, rules, "medium")] == ["Dump"]


def test_main_reports_missing_files_without_a_traceback(tmp_path, capsys):
    assert cli.main(["scan", str(tmp_path / "none.zip")]) == 2
    assert "no such file" in capsys.readouterr().err


def test_main_prints_json(tmp_path, capsys):
    rules, log = setup(tmp_path)
    assert cli.main(["scan", str(log), "--rules", str(rules), "--json", "--min-level", "high"]) == 0
    assert [r["id"] for r in json.loads(capsys.readouterr().out)] == ["d"]
