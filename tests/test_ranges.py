from haveibeenartexed.engine import Engine
from haveibeenartexed.ranges import MAX_ADDRESSES, check, expand


def test_expand():
    addresses, ranges, problems = expand("38.11.221.0/30, 10.0.0.0/8, nonsense")
    assert addresses == ["38.11.221.1", "38.11.221.2"]
    assert ranges == ["38.11.221.0/30"]
    assert len(problems) == 2


def test_cap():
    addresses, _, problems = expand("38.0.0.0/16")
    assert len(addresses) == MAX_ADDRESSES and problems


def test_range_in_operator_blocks_is_only_context(rules):
    report = check("38.11.221.0/30", Engine(rules, offline=True))
    assert report.checked == 2 and report.verdict == "not artexed"
