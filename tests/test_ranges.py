from haveibeenartexed.engine import Engine
from haveibeenartexed.ranges import MAX_ADDRESSES, check, expand


def test_expand(documentation_is_public):
    addresses, ranges, problems = expand("203.0.113.200/30, 10.0.0.0/8, nonsense")
    assert addresses == ["203.0.113.201", "203.0.113.202"]
    assert ranges == ["203.0.113.200/30"]
    assert len(problems) == 2


def test_cap():
    addresses, _, problems = expand("203.0.0.0/16")
    assert len(addresses) == MAX_ADDRESSES and problems


def test_range_in_operator_blocks_is_only_context(rules, documentation_is_public):
    report = check("203.0.113.200/30", Engine(rules, offline=True))
    assert report.checked == 2 and report.verdict == "not artexed"
