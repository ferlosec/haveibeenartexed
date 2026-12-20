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


# The shipped rules file names real infrastructure. Tests run on a copy whose addresses are
# moved into the documentation ranges, so no test depends on a live indicator.
SYNTHETIC = {
    '"38.11.221.0/24"': '"203.0.113.192/26"',
    '"38.11.173.0/24"': '"198.51.100.224/27"',
    '"103.96.1.40"': '"192.0.2.40"',
}


@pytest.fixture(scope="session")
def rules_file(tmp_path_factory):
    text = (ROOT / "rules" / "iocs.toml").read_text(encoding="utf-8")
    for real, synthetic in SYNTHETIC.items():
        assert real in text, f"{real} is no longer in rules/iocs.toml: update SYNTHETIC"
        text = text.replace(real, synthetic)
    path = tmp_path_factory.mktemp("rules") / "iocs.toml"
    path.write_text(text, encoding="utf-8")
    return str(path)


@pytest.fixture
def rules(rules_file):
    return load(rules_file)


@pytest.fixture
def documentation_is_public(monkeypatch):
    """Treat the documentation ranges as public addresses, for tests of the online lookups."""
    import ipaddress

    from haveibeenartexed import engine, ranges

    docs = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]

    def public(value: str) -> bool:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        return address.is_global or any(address in n for n in docs)

    monkeypatch.setattr(engine, "public_ip", public)
    monkeypatch.setattr(ranges, "public_network", lambda n: n.is_global or any(n.subnet_of(d) for d in docs))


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


SOURCES = ROOT / "tests" / "data" / "sources"


@pytest.fixture
def every_source(monkeypatch, tmp_path):
    """The fixture feed plus a synthetic copy of every other downloadable source, as if bundled."""
    import shutil

    from haveibeenartexed import feed

    bundle = tmp_path / "bundle"
    shutil.copytree(FEED, bundle)
    shutil.copytree(SOURCES, bundle, dirs_exist_ok=True)
    monkeypatch.setattr(feed, "BUNDLED", bundle)
    load.cache_clear()
    return bundle
