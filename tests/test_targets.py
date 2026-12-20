from haveibeenartexed.targets import classify, split


def test_kinds():
    assert classify("38.11.221.14").kind == "ip"
    assert classify("38[.]11[.]221[.]14").value == "38.11.221.14"
    assert classify("evil.example.com").kind == "unknown"  # host names are refused
    assert classify("hxxps://evil[.]example[.]com/panel").note == "not an IP address, user agent or log"
    assert classify("hxxp://198.51.100[.]7/x").value == "198.51.100.7"  # a URL on an address is
    assert classify("Mozilla/5.0 (compatible; ARTEX/2.1)").kind == "user_agent"
    hashed = classify("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert hashed.kind == "unknown" and hashed.note == "not an IP address, user agent or log"
    assert classify("10.0.0.5").note.startswith("private")


def test_forced_user_agent():
    assert classify("curl/8.0", hint="user_agent").kind == "user_agent"


def test_paste_of_log_is_one_target(attack_log):
    targets = split(attack_log)
    assert [t.kind for t in targets] == ["log"]


def test_paste_of_lines_deduplicates():
    targets = split("1.2.3.4\nexample.org\n1.2.3.4\n")
    assert [t.value for t in targets] == ["1.2.3.4", "example.org"]
