from rasad import datasets


def test_techniques_carry_both_forms_and_tactics_in_order():
    t, tactics = datasets.techniques_of([{"technique": "T1003", "sub-technique": "1", "tactics": ["TA0006"]},
                                         {"technique": "t1055", "tactics": ["TA0005", "TA0006"]}])  # fmt: skip
    assert t == {"T1003", "T1003.001", "T1055"} and tactics == ("TA0006", "TA0005")


def test_a_rule_matches_at_the_technique_level():
    truth = frozenset({"T1003", "T1003.001"})
    assert datasets.matches({"T1003.002"}, truth)  # another sub-technique of the same technique
    assert datasets.matches({"T1003"}, truth)
    assert not datasets.matches({"T1055"}, truth)
    assert not datasets.matches(set(), truth)
