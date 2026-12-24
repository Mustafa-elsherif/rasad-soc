import io
import json
import tarfile
import zipfile

from rasad import events, logsource


def test_old_winlogbeat_events_are_flattened():
    raw = {"log_name": "Microsoft-Windows-Sysmon/Operational", "event_id": 1, "computer_name": "WKS1",
           "event_data": {"Image": "C:\\w\\cmd.exe", "CommandLine": "cmd /c whoami"}}  # fmt: skip
    e = events.normalise(raw)
    assert (e["Channel"], e["EventID"], e["Image"], e["Hostname"]) == (
        raw["log_name"],
        1,
        "C:\\w\\cmd.exe",
        "WKS1",
    )
    flat = {"Channel": "Security", "EventID": 4688}
    assert events.normalise(flat) is flat


def test_archives_are_read_and_macos_junk_is_skipped(tmp_path):
    lines = (
        "\n".join(json.dumps({"Channel": "Security", "EventID": i}) for i in range(3))
        + "\nnot json\n"
    )
    z = tmp_path / "a.zip"
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("a.json", lines)
        f.writestr("__MACOSX/._a.json", b"\x00\x05\x16\x07 Mac OS X")
    assert [e["EventID"] for e in events.read(z)] == [0, 1, 2]
    t = tmp_path / "b.tar.gz"
    with tarfile.open(t, "w:gz") as f:
        data = lines.encode()
        info = tarfile.TarInfo("b.json")
        info.size = len(data)
        f.addfile(info, io.BytesIO(data))
    assert len(list(events.read(t))) == 3


def test_sources_follow_sigma_conventions():
    assert ("category", "process_access") in logsource.sources(
        {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 10}
    )
    assert ("service", "sysmon") in logsource.sources(
        {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 10}
    )
    sec = logsource.sources({"Channel": "Security", "EventID": 4688})
    assert ("category", "process_creation") in sec and ("service", "security") in sec
    assert ("category", "ps_script") in logsource.sources(
        {"Channel": "Microsoft-Windows-PowerShell/Operational", "EventID": "4104"}
    )
    assert ("category", "registry_set") in logsource.sources(
        {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 13}
    )
    assert logsource.sources({"Channel": "Something else", "EventID": 1}) == []


def test_security_4688_is_seen_with_sysmon_field_names():
    e = {
        "Channel": "Security",
        "EventID": 4688,
        "NewProcessName": "C:\\w\\cmd.exe",
        "ParentProcessName": "C:\\w\\x.exe",
    }
    v = logsource.view(e, ("category", "process_creation"))
    assert (
        v["Image"] == "C:\\w\\cmd.exe" and v["ParentImage"] == "C:\\w\\x.exe" and "Image" not in e
    )


def test_rules_for_other_products_have_no_source():
    assert logsource.for_rule({"product": "linux", "category": "process_creation"}) is None
    assert logsource.for_rule({"product": "windows", "service": "security"}) == (
        "service",
        "security",
    )
