from rasad.engine import RuleSet

RULE = """title: {title}
id: {rid}
status: {status}
level: high
logsource: {{product: windows, {source}}}
detection:
{detection}
"""


def write(folder, name, **kw):
    (folder / f"{name}.yml").write_text(RULE.format(**kw))


def test_rules_are_indexed_by_source_and_refusals_counted(tmp_path):
    write(
        tmp_path,
        "a",
        title="a",
        rid="1",
        status="test",
        source="category: process_creation",
        detection="  sel: {Image: x}\n  condition: sel",
    )
    write(
        tmp_path,
        "b",
        title="b",
        rid="2",
        status="test",
        source="service: security",
        detection="  sel: {EventID: 4625}\n  condition: sel | count() > 5",
    )
    write(
        tmp_path,
        "c",
        title="c",
        rid="3",
        status="stable",
        source="category: lnx_thing",
        detection="  sel: {X: 1}\n  condition: sel",
    )
    (tmp_path / "d.yml").write_text("title: [broken")
    rs = RuleSet.load(tmp_path)
    assert [r.id for r in rs.rules] == ["1", "3"]
    assert rs.refused["aggregation in the condition"] == 1 and rs.refused["not YAML"] == 1


def test_statuses_filter_rules(tmp_path):
    write(
        tmp_path,
        "a",
        title="a",
        rid="1",
        status="test",
        source="category: process_creation",
        detection="  sel: {Image: x}\n  condition: sel",
    )
    write(
        tmp_path,
        "b",
        title="b",
        rid="2",
        status="stable",
        source="category: process_creation",
        detection="  sel: {Image: x}\n  condition: sel",
    )
    assert [r.id for r in RuleSet.load(tmp_path, {"stable"}).rules] == ["2"]


def test_alerts_only_meet_rules_of_their_source(tmp_path):
    write(
        tmp_path,
        "a",
        title="a",
        rid="1",
        status="test",
        source="category: process_creation",
        detection="  sel: {'Image|endswith': cmd.exe}\n  condition: sel",
    )
    rs = RuleSet.load(tmp_path)
    sysmon = {
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 1,
        "Image": "c:\\\\cmd.exe",
    }
    other = {
        "Channel": "Microsoft-Windows-Sysmon/Operational",
        "EventID": 11,
        "Image": "c:\\\\cmd.exe",
    }
    sec = {"Channel": "Security", "EventID": 4688, "NewProcessName": "c:\\\\cmd.exe"}
    assert [e["EventID"] for _, e in rs.alerts([sysmon, other, sec])] == [1, 4688]
