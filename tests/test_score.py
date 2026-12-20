from haveibeenartexed.models import Signal
from haveibeenartexed.score import counts, verdict


def s(weight, family):
    return Signal("x", weight, family, "", "test")


def test_console_fingerprint_is_an_operator():
    assert verdict([s("strong", "infrastructure")])[0] == "artex operator"


def test_strong_exploit_without_a_console_is_likely():
    assert verdict([s("strong", "exploit"), s("medium", "behaviour")])[0] == "likely artex"


def test_same_family_counts_once():
    assert verdict([s("medium", "identity"), s("weak", "identity")])[0] == "possible artex"


def test_medium_plus_a_second_kind_is_likely():
    assert verdict([s("medium", "identity"), s("weak", "exposure")])[0] == "likely artex"


def test_weak_signals_alone_stay_possible():
    assert verdict([s("weak", "exposure"), s("weak", "identity")])[0] == "possible artex"


def test_context_never_moves_the_verdict():
    assert verdict([s("context", "network"), s("context", "reputation")]) == ("no artex signal", 0)


def test_benign_lowers_weak_evidence():
    assert verdict([s("weak", "identity"), s("benign", "reputation")])[0] == "no artex signal"
    assert verdict([s("strong", "intel"), s("benign", "reputation")])[0] == "likely artex"


def test_counts():
    assert counts([s("strong", "exploit"), s("strong", "intel"), s("strong", "infrastructure")]) == "3 strong signals"
    assert counts([s("medium", "identity")]) == "1 medium signal"
