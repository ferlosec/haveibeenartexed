from haveibeenartexed.targets import classify, split


def test_kinds():
    assert classify("203.0.113.14").kind == "ip"
    assert classify("203[.]0[.]113[.]14").value == "203.0.113.14"
    assert classify("evil.example.com").kind == "domain"
    assert classify("evil[.]example[.]com").value == "evil.example.com"
    url = classify("hxxps://evil[.]example[.]com/panel/")
    assert url.kind == "url" and url.value == "https://evil.example.com/panel"
    assert classify("hxxp://198.51.100[.]7/x").value == "http://198.51.100.7/x"
    assert classify("Mozilla/5.0 (compatible; ARTEX/2.1)").kind == "user_agent"
    hashed = classify("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855")
    assert hashed.kind == "hash" and hashed.value.islower() and hashed.note == "SHA-256"
    assert classify("d41d8cd98f00b204e9800998ecf8427e").note == "MD5"
    assert classify("not-a-domain.invalidtld").kind != "domain"
    assert classify("10.0.0.5").note.startswith("private")


def test_forced_user_agent():
    assert classify("curl/8.0", hint="user_agent").kind == "user_agent"


def test_paste_of_log_is_one_target(attack_log):
    targets = split(attack_log)
    assert [t.kind for t in targets] == ["log"]


def test_paste_of_lines_deduplicates():
    targets = split("1.2.3.4\nexample.org\n1.2.3.4\n")
    assert [t.value for t in targets] == ["1.2.3.4", "example.org"]
