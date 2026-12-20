"""Updating the sources: conditional downloads, validation before keeping, the old copy kept on any
failure, repository discovery, per-source change lines and meta.json. The network is faked."""

import json
from dataclasses import replace

import pytest

from haveibeenartexed import feed, net, registry

from .conftest import FEED, ROOT, SOURCES


class Reply:
    def __init__(self, status=200, data=None, content=b"", headers=None):
        self.status_code, self._data, self.headers = status, data, headers or {}
        self.content = content if content else json.dumps(data).encode() if data is not None else b""
        self.text = self.content.decode()

    def json(self):
        return self._data if self._data is not None else json.loads(self.text)


def source(sid, **changes):
    return replace(registry.get(sid), **changes)


FBI = (SOURCES / "fbi" / "261113.csv").read_bytes()


def serve(monkeypatch, routes, seen=None):
    """routes: url -> Reply or callable(headers) -> Reply."""

    def fake(url, headers=None, params=None, ok=(200,), timeout=None, **kwargs):
        if seen is not None:
            seen.append((url, dict(headers or {})))
        answer = routes.get(url)
        if answer is None:
            raise net.SourceError("HTTP 404")
        answer = answer(headers or {}) if callable(answer) else answer
        if answer.status_code not in ok:
            raise net.SourceError(f"HTTP {answer.status_code}")
        return answer

    monkeypatch.setattr(net, "get", fake)


# ---------------------------------------------------------------- a bulk file


def test_first_download_is_kept_with_meta(monkeypatch):
    fbi = source("fbi", min_rows=1)
    serve(monkeypatch, {fbi.url: Reply(content=FBI, headers={"ETag": '"v1"', "Last-Modified": "Sat, 13 Dec 2026"})})
    line = feed.update_one(fbi)
    assert line.ok and line.changed
    assert line.text.startswith("FBI FLASH-20261113-001 +5 (3 IPs, 2 domains)")
    data = json.loads((feed.cache() / "fbi" / "meta.json").read_text())
    assert data["files"]["261113.csv"] == {"etag": '"v1"', "last_modified": "Sat, 13 Dec 2026"}
    assert data["rows_by_type"] == {"ip": 3, "domain": 2}
    assert data["dropped"] == {"not an indicator (note text)": 1}
    assert data["fetched_at"]


def test_conditional_get_answers_not_modified(monkeypatch):
    fbi = source("fbi", min_rows=1)
    serve(monkeypatch, {fbi.url: Reply(content=FBI, headers={"ETag": '"v1"'})})
    feed.update_one(fbi)
    seen = []
    serve(monkeypatch, {fbi.url: lambda h: Reply(304) if h.get("If-None-Match") == '"v1"' else Reply(content=FBI)},
          seen)  # fmt: skip
    line = feed.update_one(fbi)
    assert line.ok and not line.changed
    assert "not modified" in line.text
    assert seen[0][1].get("If-None-Match") == '"v1"'
    assert (feed.cache() / "fbi" / "261113.csv").read_bytes() == FBI


def test_change_line_counts_by_type(monkeypatch):
    fbi = source("fbi", min_rows=1)
    serve(monkeypatch, {fbi.url: Reply(content=FBI)})
    feed.update_one(fbi)
    more = FBI.replace(b"flash-panel.example.net,Domain\n", b"flash-panel.example.net,Domain\n192.0.2.212,IP Address\n"
                       b"192.0.2.213,IP Address\n")  # fmt: skip
    serve(monkeypatch, {fbi.url: Reply(content=more)})
    assert feed.update_one(fbi).text.startswith("FBI FLASH-20261113-001 +2 IPs")


def test_change_messages():
    old = {("ip", "a")}
    assert feed.change(old, old | {("sha256", "x"), ("sha256", "y"), ("sha256", "z"), ("sha256", "w")}) == "+4 sha256"
    new = old | {("domain", f"d{i}") for i in range(7)} | {("url", f"u{i}") for i in range(5)}
    assert feed.change(old, new) == "+12 (7 domains, 5 urls)"
    assert feed.change(old, old) == "no changes"
    assert feed.change(old, set()) == "-1 IP"


@pytest.mark.parametrize("body, why", [
    (b"<!doctype html><html><body>maintenance</body></html>", "web page"),
    (b"Indicator,Kind\n192.0.2.1,ip\n", "unexpected columns"),
])  # fmt: skip
def test_bad_download_is_rejected_and_the_old_copy_kept(monkeypatch, body, why):
    fbi = source("fbi", min_rows=1)
    serve(monkeypatch, {fbi.url: Reply(content=FBI)})
    feed.update_one(fbi)
    serve(monkeypatch, {fbi.url: Reply(content=body)})
    line = feed.update_one(fbi)
    assert not line.ok and "rejected the download" in line.text and "kept the cached copy" in line.text
    assert (feed.cache() / "fbi" / "261113.csv").read_bytes() == FBI


def test_too_few_rows_is_rejected(monkeypatch):
    fbi = source("fbi", min_rows=50)
    serve(monkeypatch, {fbi.url: Reply(content=FBI)})
    line = feed.update_one(fbi)
    assert not line.ok and "only 5 rows, expected at least 50" in line.text
    assert not (feed.cache() / "fbi").exists()


def test_network_failure_keeps_the_bundled_copy(every_source):
    line = feed.update_one(registry.get("fbi"))  # conftest refuses every request
    assert not line.ok and "kept the bundled copy" in line.text


def test_offline_never_touches_the_network(monkeypatch, capsys):
    from haveibeenartexed import cli

    def boom(*args, **kwargs):
        raise AssertionError("network used with --offline")

    monkeypatch.setattr(net, "get", boom)
    monkeypatch.setattr(net, "post", boom)
    monkeypatch.delenv("HAVEIBEENARTEXED_NO_UPDATE")
    assert feed.auto(offline=True) is None
    assert cli.main(["--offline", "--plain", "198.18.0.5"]) in (0, 1)
    assert "LIKELY ARTEX" in capsys.readouterr().out


# ---------------------------------------------------------------- keyed APIs


def test_keyed_sources_are_skipped_without_a_key(monkeypatch):
    called = []
    monkeypatch.setattr(feed, "update_one", lambda s, *a, **k: called.append(s.id) or feed.Line(s, s.name))
    feed.update()
    assert "threatfox" not in called and "otx" not in called
    assert "fbi" in called and "tor" in called


def test_threatfox_posts_with_the_auth_key(monkeypatch):
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "k-123")
    sent = {}

    def post(url, json=None, data=None, headers=None, timeout=None):
        sent.update(url=url, json=json, headers=headers)
        return Reply(content=(SOURCES / "threatfox" / "response.json").read_bytes())

    monkeypatch.setattr(net, "post", post)
    line = feed.update_one(source("threatfox", min_rows=1))
    assert line.ok, line.text
    assert sent["headers"] == {"Auth-Key": "k-123"} and sent["json"]["tag"] == "ARTEX"
    assert "ThreatFox +8 (3 IPs, 2 domains, 1 URL, 1 MD5, 1 sha256)" in line.text or "ThreatFox +8" in line.text


# ---------------------------------------------------------------- repositories


def tree(*paths):
    return {"sha": "t", "tree": [{"path": p, "type": "blob", "sha": f"blob-{i}"} for i, p in enumerate(paths)]}


def repo_routes(src, files, sha="abc1234" + "0" * 33):
    routes = {src.commits_url: Reply(data={"sha": sha, "commit": {"committer": {"date": "2026-12-18T00:00:00Z"}}},
                                     headers={"ETag": '"c1"'}),
              f"https://api.github.com/repos/{src.repo}/git/trees/{sha}?recursive=1": Reply(data=tree(*files))}  # fmt: skip
    for path, text in files.items():
        routes[f"https://raw.githubusercontent.com/{src.repo}/{sha}/{path}"] = Reply(content=text.encode())
    return routes


def test_repo_discovery_reads_artex_files_at_the_commit(monkeypatch):
    sophos = registry.get("sophos")
    files = {
        "2026/artex-intrusions.txt": "Indicators:\n\n192.0.2.77\nartex-panel[.]example[.]net\n",
        "2026/nemesiis-artex-overlap.txt": "Indicators:\n\n192.0.2.78\n",  # excluded by the registry
        "2026/other-campaign.txt": "Indicators:\n\n192.0.2.79\n",  # not ARTEX
        "2026/artex-image.png": "binary",  # not a text type
    }
    seen = []
    serve(monkeypatch, repo_routes(sophos, files), seen)
    line = feed.update_one(sophos)
    assert line.ok and line.changed, line.text
    assert line.text.startswith("Sophos X-Ops IoCs +2 (1 IP, 1 domain) (upstream abc1234, 2026-12-18)")
    fetched = [u for u, _ in seen if "raw.githubusercontent.com" in u]
    assert fetched == [
        "https://raw.githubusercontent.com/sophoslabs/IoCs/abc1234" + "0" * 33 + "/2026/artex-intrusions.txt"
    ]
    manifest = json.loads((feed.cache() / "sophos" / "manifest.json").read_text())
    assert [f["path"] for f in manifest["files"]] == ["2026/artex-intrusions.txt"]


def test_same_commit_downloads_nothing(monkeypatch):
    talos = registry.get("talos")
    files = {"2026/12/artex.txt": "ARTEX IPs:\n\n192.0.2.80\n"}
    serve(monkeypatch, repo_routes(talos, files))
    feed.update_one(talos)
    seen = []
    serve(monkeypatch, {talos.commits_url: lambda h: Reply(304) if h.get("If-None-Match") == '"c1"' else Reply(500)},
          seen)  # fmt: skip
    line = feed.update_one(talos)
    assert line.ok and not line.changed and "not modified" in line.text
    assert [u for u, _ in seen] == [talos.commits_url]


def test_repo_without_artex_files_says_so(monkeypatch):
    wolf = registry.get("arcticwolf")
    serve(monkeypatch, repo_routes(wolf, {}))
    line = feed.update_one(wolf)
    assert line.ok and line.text.startswith("Arctic Wolf wolf-tools: no ARTEX files yet")


def test_repo_reference_links_and_own_urls_are_not_indicators():
    from haveibeenartexed import parsers

    parsed = parsers.parse(SOURCES / "talos", registry.get("talos"))
    values = {r["value"] for r in parsed.rows}
    assert "blog.talosintelligence.com" not in values
    assert {"192.0.2.230", "192.0.2.231", "192.0.2.232", "192.0.2.233", "c" * 64} <= values


# ---------------------------------------------------------------- loading


def test_bundled_fixture_sources_load(every_source):
    loaded = feed.load()
    assert not loaded.errors
    assert {"ciphercortex", "threatdefence", "aof", "fbi", "talos", "reversinglabs", "threatfox", "urlhaus",
            "malwarebazaar", "otx", "unit42", "tor", "tranco"} <= set(loaded.origin)  # fmt: skip
    assert loaded.tranco["example.org"] == 1 and "198.51.100.50" in loaded.tor


def test_fixture_feed_folder_has_only_synthetic_values():
    import re

    real = re.compile(r"(?<![/\d.])\b(?!(?:192\.0\.2|198\.51\.100|203\.0\.113|198\.1[89])\.)(\d{1,3}\.){3}\d{1,3}\b")
    for path in list(FEED.rglob("*")) + list(SOURCES.rglob("*")):
        if path.is_file() and path.suffix in (".csv", ".txt", ".json", ""):
            assert not real.search(path.read_text(encoding="utf-8")), path


SHIPPED = ROOT / "src" / "haveibeenartexed" / "data" / "feed"


@pytest.mark.parametrize("folder", sorted(p for p in SHIPPED.iterdir() if p.is_dir()), ids=lambda p: p.name)
def test_shipped_snapshots_parse_and_carry_their_licence(folder):
    from haveibeenartexed import parsers

    src = registry.get(folder.name)
    assert src.bundled, f"{src.name} is not marked bundled: its licence does not allow shipping it"
    assert (folder / "LICENSE").read_text(encoding="utf-8").strip()
    assert parsers.parse(folder, src).usable >= src.min_rows
    assert json.loads((folder / "meta.json").read_text())["fetched_at"]
