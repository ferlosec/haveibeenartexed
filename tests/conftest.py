from pathlib import Path

import pytest

from haveibeenartexed.rules import load

ROOT = Path(__file__).resolve().parent.parent


FEED = ROOT / "tests" / "data" / "feed"


@pytest.fixture(autouse=True)
def fixture_feed(monkeypatch, tmp_path):
    """Every test sees the small fixture feed, and an empty cache in a temporary folder."""
    from haveibeenartexed import feed

    monkeypatch.setattr(feed, "BUNDLED", FEED)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("HAVEIBEENARTEXED_NO_UPDATE", "1")
    load.cache_clear()
    yield
    load.cache_clear()


@pytest.fixture
def rules():
    return load(str(ROOT / "rules" / "iocs.toml"))


@pytest.fixture
def attack_log():
    return (ROOT / "src" / "haveibeenartexed" / "data" / "demo" / "u_ex261210.log").read_text()


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Tests never reach a real service."""
    import haveibeenartexed.net as net

    def refuse(*args, **kwargs):
        raise net.SourceError("network disabled in tests")

    monkeypatch.setattr(net, "get", refuse)
    monkeypatch.setattr(net, "post", refuse)
    from haveibeenartexed import config

    for names in config.ENV.values():
        for name in names:
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(config, "_file", lambda: {})
