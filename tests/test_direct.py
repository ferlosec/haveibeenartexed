"""The direct ARTEX feeds: abuse.ch, OTX and the primary files. Saved responses only, no network.

Only addresses and user agents are kept: domains, URLs and file hashes are not checked."""

import json
from pathlib import Path

import pytest
from rich.console import Console

from haveibeenartexed import direct, feed, menu, net
from haveibeenartexed.cli import main
from haveibeenartexed.engine import Engine
from haveibeenartexed.feed import Feed
from haveibeenartexed.indicators import Index
from haveibeenartexed.rules import load

from .conftest import ROOT

DATA = Path(__file__).resolve().parent / "data" / "direct"
ADDRESS = "192.0.2.201"


class Reply:
    def __init__(self, text="", status=200):
        self.text, self.status_code, self.content = text, status, text.encode("utf-8")

    def json(self):
        return json.loads(self.text)


def saved(name):
    return (DATA / name).read_text()


POSTS = {
    "https://threatfox-api.abuse.ch/api/v1/": "threatfox.json",
    "https://urlhaus-api.abuse.ch/v1/tag/": "urlhaus.json",
}
GETS = {
    direct.FBI_URL: "fbi.csv",
    direct.RL_URL: "reversinglabs.csv",
    direct.TALOS_URL: "talos.txt",
    direct.UNIT42_LIST: "unit42_listing.json",
    direct.UNIT42_RAW + "2026-10-30-activity-using-ARTEX-agentic-AI.txt": "unit42_activity.txt",
    direct.UNIT42_RAW + "2026-12-15-ARTEX-use-in-CL-CRI-1331-activity.txt": "unit42_agents.txt",
    feed.OTX_SEARCH: "otx_search.json",
    "https://otx.alienvault.com/api/v1/pulses/pulse-a/indicators": "otx_pulse_a.json",
    "https://otx.alienvault.com/api/v1/pulses/pulse-b/indicators": "otx_pulse_b.json",
}


@pytest.fixture
def upstream(monkeypatch):
    """Serve the saved responses, with keys set; the minimums are lowered for the small samples."""
    calls = []
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "test-key")
    monkeypatch.setenv("OTX_API_KEY", "test-key")
    monkeypatch.setattr(direct, "FBI_MIN", 1)
    monkeypatch.setattr(direct, "RL_MIN", 1)
    monkeypatch.setattr(direct, "TALOS_MIN", 1)

    def post(url, **kwargs):
        calls.append(("post", url, kwargs))
        if url not in POSTS:
            raise net.SourceError("HTTP 404")
        return Reply(saved(POSTS[url]))

    def get(url, **kwargs):
        calls.append(("get", url, kwargs))
        if url not in GETS:
            raise net.SourceError("HTTP 404")
        return Reply(saved(GETS[url]))

    monkeypatch.setattr(net, "post", post)
    monkeypatch.setattr(net, "get", get)
    return calls


def fresh():
    load.cache_clear()
    return load(str(ROOT / "rules" / "iocs.toml"))


def pull(*specs):
    lines = []
    for spec in specs:
        changed, line, reached = feed.update_one(spec)
        assert reached, line
        lines.append(line)
    return lines


def run_menu(answers, rules, monkeypatch):
    replies = iter(answers)
    monkeypatch.setattr(menu, "read_line", lambda prompt: next(replies))
    console = Console(record=True, width=160, color_system=None)
    assert menu.run(console, Engine(rules, offline=True)) == 0
    return console.export_text()


# ---------------------------------------------------------------- ThreatFox


def test_threatfox_keeps_addresses_only():
    rows = {r["value"]: r for r in direct.threatfox(saved("threatfox.json"), "ThreatFox")}
    assert set(rows) == {ADDRESS, "192.0.2.205", "192.0.2.206"}  # domains, URLs and hashes are dropped
    assert rows[ADDRESS]["type"] == "ipv4" and rows[ADDRESS]["port"] == "8787"
    assert rows[ADDRESS]["confidence"] == "high"  # 90
    assert rows["192.0.2.205"]["confidence"] == "high"  # 75 is high
    assert rows["192.0.2.206"]["confidence"] == "low"  # kept, as a weak signal
    assert rows[ADDRESS]["source"] == "doc_reporter"
    assert rows[ADDRESS]["source_url"] == "https://threatfox.abuse.ch/ioc/1700005/"
    assert "first seen 2026-12-05" in rows[ADDRESS]["context"]


def test_threatfox_addresses_are_likely_in_option_1(upstream, monkeypatch):
    pull(feed.THREATFOX)
    out = run_menu(["1", ADDRESS, "1", "192.0.2.205", "q"], fresh(), monkeypatch)
    assert out.count("LIKELY ARTEX") >= 2
    assert "Listed ARTEX indicator  high confidence, doc_reporter via ThreatFox" in out
    assert "framework or agent behaviour" not in out


def test_threatfox_addresses_are_likely_in_json(upstream, capsys):
    pull(feed.THREATFOX)
    fresh()
    main(["--offline", "--json", ADDRESS, "192.0.2.205"])
    results = json.loads(capsys.readouterr().out)["results"]
    assert [r["verdict"] for r in results] == ["likely artex", "likely artex"]
    sources = json.dumps(results)
    assert "doc_reporter via ThreatFox" in sources and "threatfox.abuse.ch/ioc/1700005/" in sources


def test_threatfox_request_uses_the_auth_key(upstream):
    pull(feed.THREATFOX)
    kind, url, kwargs = upstream[0]
    assert kwargs["headers"]["Auth-Key"] == "test-key"
    assert kwargs["json"] == {"query": "taginfo", "tag": "ARTEX", "limit": 1000}


def test_update_line_counts_each_type(upstream):
    assert pull(feed.THREATFOX)[0] == "ThreatFox +3 (3 IPs)"


# ---------------------------------------------------------------- merging across feeds


def test_same_value_in_two_feeds_is_one_indicator_with_both_sources(upstream):
    pull(feed.THREATFOX, feed.URLHAUS)
    index = fresh().index
    ind = index.ip(ADDRESS)
    assert "doc_reporter via ThreatFox" in ind.credit and "doc_reporter via URLhaus" in ind.credit
    assert ind.confidence == "high"
    assert sum(1 for i in index.values("ipv4") if i.value == ADDRESS) == 1


def test_agreement_raises_only_across_independent_origins():
    rows = [
        feed.row(type="ipv4", value="192.0.2.230", confidence="medium", feed="Cisco Talos", origin="talos", boost="1"),
        feed.row(
            type="ipv4",
            value="192.0.2.230",
            confidence="medium",
            feed="ReversingLabs",
            origin="reversinglabs",
            boost="1",
        ),
        feed.row(type="ipv4", value="192.0.2.231", confidence="medium", feed="Cisco Talos", origin="talos", boost="1"),
        feed.row(
            type="ipv4",
            value="192.0.2.231",
            confidence="low",
            feed="CipherCortex artex-iocs",
            source="Cisco Talos IOCs | Shodan (pivot)",
        ),  # the same reporter, re-published
    ]
    index = Index.build(Feed(indicators=rows), {})
    assert index.ip("192.0.2.230").confidence == "high"
    assert index.ip("192.0.2.231").confidence == "medium"
    assert "Cisco Talos IOCs | Shodan (pivot) via CipherCortex artex-iocs" in index.ip("192.0.2.231").credit


def test_otx_two_pulses_make_it_high_and_credit_each_pulse(upstream):
    assert pull(feed.OTX)[0] == "OTX pulses +1 (1 IP)"  # the hostname, email and hash are dropped
    ind = fresh().index.ip("192.0.2.203")
    assert ind.confidence == "high"  # in two ARTEX pulses
    assert "ARTEX agentic intrusions, December by doc_analyst via OTX pulses" in ind.credit
    assert "Agentic framework infrastructure by second_analyst via OTX pulses" in ind.credit
    assert not any("Unrelated" in c for c in ind.credits)


def test_primary_files_parse_and_deduplicate(upstream):
    pull(feed.FBI, feed.REVERSINGLABS, feed.TALOS, feed.UNIT42)
    index = fresh().index
    assert index.ip("192.0.2.210").confidence == "high" and index.ip("192.0.2.210").credit == "FBI FLASH"
    assert index.ip("192.0.2.230").confidence == "high"  # Talos and ReversingLabs agree
    assert index.ip("192.0.2.221").confidence == "medium"  # ReversingLabs alone
    assert index.ip("192.0.2.240").confidence == "high" and index.ip("192.0.2.240").credit == "Unit 42"
    assert index.ip("192.0.2.241")  # written defanged in the same section
    assert index.ip("192.0.2.250") is None  # in the notes, not the indicators
    assert index.get("user_agent", "Mozilla/5.0 (artex-recon)").credit == "Unit 42"
    assert not index.values("domain")


def test_urlhaus_keeps_hosts_that_are_addresses(upstream):
    assert pull(feed.URLHAUS)[0] == "URLhaus +1 (1 IP)"  # files.example.org is a name: dropped
    ind = fresh().index.ip(ADDRESS)
    assert ind.confidence == "medium" and "http://192.0.2.201/i1086/run.sh" in ind.context


def test_empty_abusech_answer_is_valid():
    assert direct.urlhaus('{"query_status": "no_results"}', "URLhaus") == []
    assert direct.threatfox('{"query_status": "no_result"}', "ThreatFox") == []


# ---------------------------------------------------------------- failure, junk and keys


def test_failed_download_keeps_the_old_copy(upstream, monkeypatch):
    pull(feed.THREATFOX)
    before = (feed.cache() / "threatfox" / "indicators.csv").read_text()
    monkeypatch.setattr(net, "post", lambda url, **kwargs: Reply("<html>maintenance</html>"))
    changed, line, _ = feed.update_one(feed.THREATFOX)
    assert not changed and "ThreatFox: kept the cache copy" in line
    assert (feed.cache() / "threatfox" / "indicators.csv").read_text() == before

    def down(url, **kwargs):
        raise net.SourceError("ConnectionError")

    monkeypatch.setattr(net, "post", down)
    changed, line, reached = feed.update_one(feed.THREATFOX)
    assert not changed and not reached and "could not reach it" in line
    assert (feed.cache() / "threatfox" / "indicators.csv").read_text() == before
    assert fresh().index.ip(ADDRESS)  # still loaded


@pytest.mark.parametrize("text", [
    '{"query_status": "unknown_auth_key"}',
    "not json",
    '{"query_status": "ok", "data": "nothing"}',
])  # fmt: skip
def test_threatfox_junk_is_rejected(text):
    with pytest.raises(feed.FeedError):
        direct.threatfox(text, "ThreatFox")


def test_same_content_twice_is_up_to_date(upstream):
    pull(feed.FBI)
    changed, line, _ = feed.update_one(feed.FBI)
    assert not changed and line == "FBI FLASH: already up to date"


def test_without_keys_the_keyed_feeds_are_skipped_quietly(monkeypatch, capsys):
    def boom(url, **kwargs):
        raise AssertionError(f"asked {url} without a key")

    monkeypatch.setattr(net, "post", boom)
    for spec in (feed.THREATFOX, feed.URLHAUS, feed.OTX):
        assert not spec.ready
    result = feed.update()
    assert "ThreatFox" not in result.message and "OTX" not in result.message
    assert main(["--sources", "--plain"]) == 0
    out = capsys.readouterr().out
    assert "feed: ThreatFox: needs ABUSECH_AUTH_KEY" in out
    assert "feed: URLhaus: needs ABUSECH_AUTH_KEY" in out
    assert "MalwareBazaar" not in out
    assert "feed: OTX pulses: needs OTX_API_KEY" in out


def test_a_missing_key_does_not_make_the_cache_stale(monkeypatch):
    for spec in feed.SPECS:
        if spec.ready:
            folder = feed.cache() / spec.id
            folder.mkdir(parents=True, exist_ok=True)
            (folder / "meta.json").write_text(json.dumps({"fetched_at": "2099-01-01T00:00:00+00:00"}))
    assert not feed.stale()


def test_single_feed_hit_headline_names_confidence_and_source(upstream):
    from haveibeenartexed import render
    from haveibeenartexed.targets import classify

    pull(feed.THREATFOX)
    finding = Engine(fresh(), offline=True).check(classify(ADDRESS))
    title, what = render._headline(finding)
    assert title == "Listed ARTEX indicator" and what == "high confidence, doc_reporter via ThreatFox"


def test_fixture_log_is_still_artexed(rules):
    from haveibeenartexed import logs

    text = (ROOT / "tests" / "fixtures" / "u_ex261210_artex_test.log").read_text()
    assert logs.analyse(text, rules, source="fixture").server == "artexed"
