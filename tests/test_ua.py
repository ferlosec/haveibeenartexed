from haveibeenartexed.ua import analyse, squash


def names(ua, rules):
    return {s.name for s in analyse(ua, rules)}


def test_framework_name(rules):
    found = analyse("Mozilla/5.0 (compatible; ScopeWeaver/1.4)", rules)
    assert any(s.name == "framework user agent" and s.weight == "medium" for s in found)


def test_disguised_name(rules):
    assert "disguised framework name" in names("4.R.T.3.X-agent/1.0", rules)
    assert squash("4RT3X") == "artex"


def test_tooling_stacks_with_framework(rules):
    found = names("HexStrike python-requests/2.32", rules)
    assert {"framework user agent", "offensive or scripted client"} <= found


def test_agent_library(rules):
    assert "AI agent library" in names("langchain-community/0.3 aiohttp/3.9", rules)


def test_real_browser_is_quiet(rules):
    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    assert analyse(ua, rules) == []
