import base64

import pytest
import yaml

from rasad.sigma import Unsupported, compile_rule


def rule(detection: str, **extra):
    doc = {"title": "t", "id": "x", "level": "high", "tags": ["attack.t1003.001", "attack.credential_access"],
           "logsource": {"category": "process_creation", "product": "windows"},
           "detection": yaml.safe_load(detection)} | extra  # fmt: skip
    return compile_rule(doc)


def test_plain_values_match_whole_and_ignore_case():
    r = rule("sel: {Image: 'C:\\Windows\\System32\\cmd.exe'}\ncondition: sel")
    assert r.match({"Image": "c:\\windows\\system32\\CMD.EXE"})
    assert not r.match({"Image": "c:\\windows\\system32\\cmd.exe.bak"})
    assert not r.match({})


@pytest.mark.parametrize(("mod", "value", "yes", "no"), [
    ("contains", "mimikatz", "x MimiKatz y", "mimi"),
    ("startswith", "C:\\Users\\", "c:\\users\\bob\\a.exe", "d:\\c:\\users\\"),
    ("endswith", "\\rundll32.exe", "C:\\x\\RUNDLL32.EXE", "rundll32.exe.mui"),
])  # fmt: skip
def test_the_three_position_modifiers(mod, value, yes, no):
    r = rule(f"sel: {{'CommandLine|{mod}': '{value}'}}\ncondition: sel")
    assert r.match({"CommandLine": yes}) and not r.match({"CommandLine": no})


def test_a_list_is_any_value_and_all_means_every_value():
    any_ = rule("sel: {'CommandLine|contains': [a1, b2]}\ncondition: sel")
    all_ = rule("sel: {'CommandLine|contains|all': [a1, b2]}\ncondition: sel")
    assert any_.match({"CommandLine": "xx b2"}) and not all_.match({"CommandLine": "xx b2"})
    assert all_.match({"CommandLine": "b2 then a1"})


def test_wildcards_and_escaped_wildcards():
    r = rule("sel: {Image: '*\\\\te?t.exe'}\ncondition: sel")
    assert r.match({"Image": "C:\\a\\test.exe"}) and r.match({"Image": "C:\\b\\text.exe"})
    lit = rule("sel: {CommandLine: 'a\\*b'}\ncondition: sel")
    assert lit.match({"CommandLine": "a*b"}) and not lit.match({"CommandLine": "axxb"})


def test_regular_expressions_are_case_sensitive_unless_i():
    r = rule("sel: {'CommandLine|re': '-enc(odedcommand)? [A-Za-z0-9+/=]{20,}'}\ncondition: sel")
    assert r.match({"CommandLine": "powershell -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA"})
    assert not r.match({"CommandLine": "powershell -ENC SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoA"})
    ri = rule("sel: {'CommandLine|re|i': 'mimi.atz'}\ncondition: sel")
    assert ri.match({"CommandLine": "MIMIKATZ"})


def test_windash_accepts_slash_and_unicode_dashes():
    r = rule("sel: {'CommandLine|windash|contains': ' -urlcache '}\ncondition: sel")
    for dash in ("-", "/", "\u2013"):
        assert r.match({"CommandLine": f"certutil {dash}urlcache -f http://x"})


def test_cidr_matches_addresses_inside_the_network():
    r = rule("sel: {'DestinationIp|cidr': '10.0.0.0/8'}\ncondition: sel")
    assert r.match({"DestinationIp": "10.2.3.4"}) and not r.match({"DestinationIp": "11.0.0.1"})
    assert not r.match({"DestinationIp": "not an address"})


def test_base64offset_finds_the_text_at_any_alignment():
    r = rule("sel: {'CommandLine|base64offset|contains': 'http://'}\ncondition: sel")
    for prefix in ("", "a", "ab"):
        encoded = base64.b64encode((prefix + "x http://evil").encode()).decode()
        assert r.match({"CommandLine": f"powershell -e {encoded}"}), prefix


def test_utf16_base64_as_powershell_encodes_it():
    r = rule("sel: {'CommandLine|wide|base64offset|contains': 'IEX ('}\ncondition: sel")
    encoded = base64.b64encode("$a=1; IEX (New-Object Net.WebClient)".encode("utf-16-le")).decode()
    assert r.match({"CommandLine": f"powershell -enc {encoded}"})


def test_null_and_exists():
    r = rule("sel: {OriginalFileName: null}\ncondition: sel")
    assert (
        r.match({"Image": "x"})
        and r.match({"OriginalFileName": ""})
        and not r.match({"OriginalFileName": "a"})
    )
    ex = rule("sel: {'Signature|exists': true}\ncondition: sel")
    assert ex.match({"Signature": "Microsoft"}) and not ex.match({})


def test_conditions_with_not_of_and_parentheses():
    r = rule("""
selection_img: {'Image|endswith': '\\\\rundll32.exe'}
selection_cli: {'CommandLine|contains': 'javascript:'}
filter_main_a: {'ParentImage|endswith': '\\\\msiexec.exe'}
filter_main_b: {User: SYSTEM}
condition: all of selection_* and not 1 of filter_main_*
""")
    base = {"Image": "c:\\w\\rundll32.exe", "CommandLine": "rundll32 javascript:x"}
    assert r.match(base)
    assert not r.match(base | {"User": "system"})
    assert not r.match(base | {"ParentImage": "c:\\w\\msiexec.exe"})
    assert not r.match({"Image": "c:\\w\\rundll32.exe"})
    p = rule("a: {X: 1}\nb: {Y: 2}\nc: {Z: 3}\ncondition: a and (b or c)")
    assert p.match({"X": 1, "Z": 3}) and not p.match({"X": 1}) and not p.match({"Y": 2, "Z": 3})
    them = rule("a: {X: 1}\nb: {Y: 2}\ncondition: 1 of them")
    assert them.match({"Y": "2"})


def test_a_list_of_maps_is_any_map():
    r = rule("sel:\n  - {Image: a.exe}\n  - {OriginalFileName: b.exe}\ncondition: sel")
    assert r.match({"OriginalFileName": "B.EXE"}) and not r.match({"Image": "b.exe"})


def test_keywords_search_every_value():
    r = rule("keywords: [Invoke-Mimikatz, 'sekurlsa::']\ncondition: keywords")
    assert r.match({"ScriptBlockText": "x; invoke-mimikatz -dump"}) and not r.match({"A": "safe"})


def test_numbers_compare_as_text_and_with_lt_gt():
    r = rule("sel: {EventID: 4688}\ncondition: sel")
    assert r.match({"EventID": 4688}) and r.match({"EventID": "4688"})
    g = rule("sel: {'Count|gte': 5}\ncondition: sel")
    assert g.match({"Count": "7"}) and not g.match({"Count": 3}) and not g.match({"Count": "x"})


def test_fieldref_compares_two_fields():
    r = rule("sel: {'ParentImage|fieldref': Image}\ncondition: sel")
    assert r.match({"Image": "a", "ParentImage": "A"}) and not r.match(
        {"Image": "a", "ParentImage": "b"}
    )


def test_cased_respects_case():
    r = rule("sel: {'CommandLine|cased|contains': 'PowerShell'}\ncondition: sel")
    assert r.match({"CommandLine": "x PowerShell"}) and not r.match({"CommandLine": "powershell"})


@pytest.mark.parametrize("detection", [
    "sel: {X: 1}\ncondition: sel | count() > 5",
    "sel: {'X|expand': '%a%'}\ncondition: sel",
    "sel: {X: 1}\ncondition: sel and missing",
    "sel: {X: 1}\ncondition: (sel",
    "sel: {'X|re': '('}\ncondition: sel",
])  # fmt: skip
def test_what_is_not_supported_is_refused_not_guessed(detection):
    with pytest.raises(Unsupported):
        rule(detection)


def test_techniques_come_from_the_tags():
    assert rule("sel: {X: 1}\ncondition: sel").techniques == {"T1003", "T1003.001"}
