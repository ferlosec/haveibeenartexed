"""The upstream feeds: matching, merging, weights, guards, consoles, validation, caching, offline
behaviour and the port wording rule. Fixtures only: no test reaches the network."""

import io
import json
import shutil
from datetime import date, timedelta

import pytest
from rich.console import Console

from haveibeenartexed import feed, logs, net, render, report, shodan
from haveibeenartexed.engine import Engine
from haveibeenartexed.models import Target
from haveibeenartexed.rules import load
from haveibeenartexed.targets import classify

from .conftest import FEED, ROOT


def check(rules, value, **engine):
    return Engine(rules, offline=engine.pop("offline", True), **engine).check(classify(value))


def shown(finding, *, verbose=False):
    out = io.StringIO()
    console = Console(file=out, width=200, color_system=None, highlight=False)
    render.finding(console, finding, verbose=verbose)
    return out.getvalue()


def at_least_possible(finding):
    return finding.verdict in ("possible artex", "likely artex", "artex operator")


# ---------------------------------------------------------------- user agents: ThreatDefence


def test_norma_is_possible_with_the_caveat(rules):
    f = check(rules, "norma/0.4")
    assert f.verdict == "possible artex"
    text = shown(f)
    assert "default UA of the norma SDK; other norma-based agents send it too" in text
    assert "Wiz Research via ThreatDefence feed" in text


def test_strong_feed_user_agent_is_likely(rules):
    assert check(rules, "artex-enrich/1.0").verdict == "likely artex"


def test_dash_value_is_a_prefix(rules):
    f = check(rules, "artex-canary-ab12cd34")
    assert f.verdict == "likely artex"
    assert any(s.evidence.get("indicator") == "artex-canary-" for s in f.signals)


def test_browser_is_clean(rules):
    chrome = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
    )
    assert check(rules, chrome).verdict == "no artex signal"


def test_weak_local_regex_needs_a_second_signal(rules):
    f = check(rules, "scanner-probe-i42")
    assert f.verdict == "no artex signal"
    assert f.signals and not f.signals[0].alone
    assert check(rules, "artex-recon/1.3").verdict in ("possible artex", "likely artex")


# ---------------------------------------------------------------- user agents: AOF tracker


@pytest.mark.parametrize("ua", ["artex-doris", "ARTEX-FastLane/1.0", "artex-egress-probe/1.0",
                                "Mozilla/5.0 (compatible; ARTEX-F5-FP)"])  # fmt: skip
def test_aof_user_agents_show_their_source(rules, ua):
    f = check(rules, ua)
    assert at_least_possible(f)
    assert "Terrace Networks via AOF User-Agent Tracker" in shown(f)


def test_aof_wildcard_is_an_anchored_pattern(rules):
    f = check(rules, "artex/0.3.16.1")
    assert f.verdict == "likely artex"
    assert any(s.evidence.get("indicator") == "artex/*" for s in f.signals)
    assert check(rules, "xartex/0.3").verdict != "likely artex"  # anchored


def test_plain_chrome_stays_clean_although_listed(rules):
    chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    f = check(rules, chrome)
    assert f.verdict == "no artex signal"


@pytest.mark.parametrize("ua", ["artex-audit/1.0", "ARTEX-worker/1.0", "artex-i21861-canary"])
def test_aws_user_agents_match_from_either_feed(rules, ua):
    f = check(rules, ua)
    assert f.verdict == "likely artex"
    credit = shown(f)
    assert "Datadog Security Labs via ThreatDefence feed" in credit
    assert "Datadog Security Labs via AOF User-Agent Tracker" in credit


def test_heuristic_never_decides_alone(rules):
    f = check(rules, "pentest-recon")
    assert f.verdict == "no artex signal"
    assert any("heuristic" in s.short for s in f.signals)


def test_forks_are_labelled(rules):
    f = check(rules, "antifox-scan/1.0")
    assert f.verdict == "possible artex"
    assert "AntiFox, an ARTEX fork" in shown(f)


def test_other_tools_are_ignored(rules):
    assert check(rules, "hexstrike/1.0").signals == [] or check(rules, "hexstrike/1.0").verdict != "likely artex"


def test_unsafe_feed_regex_falls_back_to_the_wildcard():
    assert feed.safe_pattern("^(a+)+$", "evil-(a+)+*") == feed.wildcard("evil-(a+)+*")
    assert feed.safe_pattern("^artex/[0-9.]+$", "artex/*") == "^artex/[0-9.]+$"


# ---------------------------------------------------------------- CipherCortex and merging


@pytest.mark.parametrize("ip", ["207.5.195.93", "213.111.150.145"])
def test_ciphercortex_addresses_show_their_source(rules, ip):
    f = check(rules, ip)
    assert at_least_possible(f)
    assert "via CipherCortex artex-iocs" in shown(f)


def test_suspected_row_alone_is_at_most_possible(rules):
    assert check(rules, "213.111.150.145").verdict == "possible artex"


def test_feeds_merge_with_the_highest_confidence(rules):
    f = check(rules, "198.18.0.7")  # medium in ThreatDefence, low in CipherCortex
    assert f.verdict == "possible artex"
    assert f.signals[0].evidence["confidence"] == "medium"
    text = shown(f)
    assert "Microsoft via ThreatDefence feed" in text and "Microsoft via CipherCortex artex-iocs" in text


def test_ciphercortex_types_map(rules):
    assert check(rules, "108.181.48.111").verdict == "likely artex"  # ip_port
    assert check(rules, "102.220.162.9").verdict == "possible artex"  # cidr, suspected


def test_generic_client_named_in_a_feed_needs_a_second_signal(rules):
    f = check(rules, "python-requests/2.34.2")
    assert f.verdict == "no artex signal"
    assert check(rules, "python-requests/2.31.0").verdict == "no artex signal"


def test_crawler_is_suppressed(rules):
    assert check(rules, "ArtexeAtlasBot/1.0").verdict == "no artex signal"
    assert check(rules, "ArtexeAtlasBot/1.0").signals == []


def test_local_user_agent_rule(rules):
    f = check(rules, "ARTEX-CredHunter/2.0")
    assert f.verdict == "possible artex"
    assert "thinly sourced" in shown(f)


# ---------------------------------------------------------------- addresses


def test_listed_ip_shows_its_source(rules):
    f = check(rules, "198.18.0.5")
    assert f.verdict == "likely artex"
    text = shown(f)
    assert "Microsoft via ThreatDefence feed" in text
    assert "https://example.com/microsoft" in text
    assert "high confidence" in text


def test_range_rows_match(rules):
    f = check(rules, "198.18.8.44")
    assert f.verdict == "possible artex"
    assert "198.18.8.0/24" in shown(f)


def test_other_frameworks_are_ignored(rules):
    assert check(rules, "198.18.0.66").verdict == "no artex signal"
    assert check(rules, "198.18.0.81").verdict == "no artex signal"  # a hermes console


def test_expired_review_date_is_historical_context(rules):
    f = check(rules, "198.18.0.9")
    assert f.verdict == "no artex signal"
    assert [s.weight for s in f.signals] == ["context"]
    assert "historical: review date 2025-06-01 passed" in shown(f)


@pytest.mark.parametrize(
    "value",
    ["c2.example.net", "dnslog.cn", "a" * 64, "46e6d7b5ed6f14b6d8d4de59d449e8d6", "hxxps://c2[.]example[.]net/panel"],
)
def test_host_names_and_digests_are_refused(rules, value):
    f = check(rules, value)
    assert f.target.kind == "unknown" and f.signals == []
    assert f.target.note == "not an IP address, user agent or log"


def test_feed_domains_urls_and_hashes_are_not_indexed(rules):
    assert not rules.index.values("domain") and not rules.index.values("url")
    assert not any(rules.index.values(k) for k in ("sha256", "sha1", "md5"))


# ---------------------------------------------------------------- console lists


def test_old_console_is_possible(rules):
    f = check(rules, "198.18.0.80")
    assert f.verdict == "possible artex"
    assert "console seen 2025-03-01; hosting IPs get reassigned" in shown(f)
    assert check(rules, "198.18.0.120").verdict == "possible artex"  # a CipherCortex host row, as old


def test_proxy_pool_is_a_console_list(rules):
    assert "ARTEX traffic proxy seen on 2025-03-02" in shown(check(rules, "198.18.0.90"), verbose=True)


class Reply:
    def __init__(self, status=200, data=None, text=""):
        self.status_code, self._data, self.text, self.headers = status, data, text, {}

    def json(self):
        return self._data


QUERIES = "framework,matched_on,title_contains,query\nartex,favicon,,http.favicon.hash:-1898746557\n" \
          "hermes,title,,http.title:Hermes\n"  # fmt: skip


def shodan_hosts(monkeypatch):
    today = date.today()
    matches = [
        {"ip_str": "93.184.216.10", "port": 8787, "timestamp": today.isoformat() + "T01:00:00", "tags": []},
        {"ip_str": "93.184.216.45", "port": 8787, "timestamp": (today - timedelta(days=45)).isoformat(), "tags": []},
        {"ip_str": "93.184.216.66", "port": 8787, "timestamp": today.isoformat(), "tags": ["honeypot"]},
    ]
    calls = []

    def fake(url, **kwargs):
        calls.append((url, kwargs.get("params", {}).get("query")))
        if url == shodan.QUERIES:
            return Reply(text=QUERIES)
        if url == shodan.SEARCH:
            assert kwargs["params"]["key"] == "test"
            return Reply(data={"matches": matches})
        raise net.SourceError("unexpected")

    monkeypatch.setenv("SHODAN_API_KEY", "test")
    monkeypatch.setattr(net, "get", fake)
    return calls


def test_shodan_refresh_and_console_verdicts(monkeypatch):
    calls = shodan_hosts(monkeypatch)
    result = shodan.refresh(sleep=lambda _s: None)
    assert result.ran == 1 and result.new == 3  # only the artex query ran
    assert [q for _, q in calls if q] == ["http.favicon.hash:-1898746557"]
    assert not any("shodan.io/" in u and "api.shodan.io" not in u for u, _ in calls)  # never the website
    load.cache_clear()
    rules = load(str(ROOT / "rules" / "iocs.toml"))
    recent = check(rules, "93.184.216.10")
    assert recent.verdict == "artex operator"
    assert "ARTEX management console seen on this IP on" in shown(recent)
    assert "matched on favicon" in shown(recent)
    assert check(rules, "93.184.216.45").verdict == "possible artex"
    honeypot = check(rules, "93.184.216.66")
    assert honeypot.verdict == "no artex signal"
    assert "listed console is flagged as a honeypot" in shown(honeypot)


def test_shodan_refresh_needs_a_key():
    assert shodan.refresh().problems == ["no Shodan key configured"]


def test_console_list_raises_an_attacker_but_not_a_bystander(monkeypatch):
    shodan_hosts(monkeypatch)
    shodan.refresh(sleep=lambda _s: None)
    load.cache_clear()
    rules = load(str(ROOT / "rules" / "iocs.toml"))
    head = "#Fields: date time c-ip cs-method cs-uri-stem sc-status cs(User-Agent)\n"
    rows = ["2026-12-10 10:00:00 93.184.216.10 GET / 200 Mozilla/5.0+(compatible;+ARTEX/2.1)",
            "2026-12-10 10:00:00 93.184.216.45 GET / 200 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+"
            "(KHTML,+like+Gecko)+Chrome/131.0+Safari/537.36"]  # fmt: skip
    result = logs.analyse(head + "\n".join(rows) + "\n", rules, engine=Engine(rules, offline=True))
    found = {f.target.value: f for f in result.addresses}
    unlisted = rows[0].replace("93.184.216.10", "93.184.216.200")  # the same request from an unlisted address
    alone = logs.analyse(head + unlisted + "\n", rules)
    base = alone.addresses[0].verdict
    assert found["93.184.216.10"].verdict == {"possible artex": "likely artex", "likely artex": "artex operator"}[base]
    assert "93.184.216.45" not in found or found["93.184.216.45"].verdict == "no artex signal"


def test_your_range_on_the_console_list(monkeypatch):
    from haveibeenartexed import ranges

    shodan_hosts(monkeypatch)
    shodan.refresh(sleep=lambda _s: None)
    load.cache_clear()
    rules = load(str(ROOT / "rules" / "iocs.toml"))
    result = ranges.check("93.184.216.8/29", Engine(rules, offline=True))
    assert result.exposed == ["93.184.216.10"]
    assert "an ARTEX console is exposed on your address: 93.184.216.10" in result.notes


# ---------------------------------------------------------------- the port wording rule


def test_port_alone_is_possible_and_never_shown_bare(rules, monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "test")

    def fake(url, **kwargs):
        if "api.shodan.io" in url:
            return Reply(200, {"asn": "AS64500", "data": [{"port": 8787}, {"port": 22}]})
        return Reply(404, {})

    monkeypatch.setattr(net, "get", fake)
    f = Engine(rules).check(Target("ip", "93.184.216.34"))
    assert f.verdict == "possible artex"
    assert "ARTEX management console port open" in shown(f)
    assert "8787" not in shown(f)
    assert "8787" not in f.summary
    assert "8787" not in report.to_html([f])
    assert "port 8787" in shown(f, verbose=True)

    data = json.loads(report.to_json([f], rules.updated))

    def strip(node):
        if isinstance(node, dict):
            return {k: strip(v) for k, v in node.items() if k != "evidence"}
        if isinstance(node, list):
            return [strip(v) for v in node]
        return node

    assert "8787" not in json.dumps(strip(data))
    assert any(s["evidence"].get("port") == 8787 for s in data["results"][0]["signals"])


def test_console_api_routes_in_recorded_html(rules, monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "test")
    page = '<script>fetch("/exploration/graph");fetch("/llm/pool")</script>'

    def fake(url, **kwargs):
        if "api.shodan.io" in url:
            return Reply(200, {"data": [{"port": 443, "http": {"html": page}}]})
        return Reply(404, {})

    monkeypatch.setattr(net, "get", fake)
    assert Engine(rules).check(Target("ip", "93.184.216.34")).verdict == "artex operator"


def test_guide_wording():
    out = io.StringIO()
    render.guide(Console(file=out, width=200, color_system=None))
    assert "one weak signal only, such as an ARTEX management console port open" in out.getvalue()
    assert "8787" not in out.getvalue()


# ---------------------------------------------------------------- logs


def test_log_feed_markers_and_norma_behaviour(rules):
    head = (
        "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) "
        "cs(Referer) sc-status sc-substatus sc-win32-status time-taken\n"
    )
    rows = [f"2026-12-10 10:00:0{i} 10.0.0.1 GET /page{i} - 443 - 192.0.2.44 norma/0.4 - 200 0 0 15" for i in range(4)]
    rows.append("2026-12-10 10:01:00 10.0.0.1 GET /artex/api/v1/tasks - 443 - 192.0.2.55 curl/8.0 - 404 0 0 3")
    rows.append("2026-12-10 10:02:00 10.0.0.1 GET /artex_no_such_zzz_382766 - 443 - 192.0.2.56 Mozilla/5.0 - 404 0 0 3")
    rows.append(
        "2026-12-10 10:03:00 10.0.0.1 POST /login.aspx - 443 ZZZ_no_such_user_81 192.0.2.57 Mozilla/5.0 - 401 0 0 3"
    )
    result = logs.analyse(head + "\n".join(rows) + "\n", rules)
    verdicts = {f.target.value: f for f in result.addresses}
    assert verdicts["192.0.2.44"].verdict == "likely artex"
    assert any(s.name == "norma fetch pattern" for s in verdicts["192.0.2.44"].signals)
    assert any(s.evidence.get("indicator") == "/artex/api/v1/" for s in verdicts["192.0.2.55"].signals)
    assert verdicts["192.0.2.56"].verdict == "likely artex"
    assert any(s.evidence.get("indicator") == "/artex_no_such_zzz_" for s in verdicts["192.0.2.56"].signals)
    assert verdicts["192.0.2.57"].verdict == "likely artex"


def test_norma_with_static_assets_is_not_raised(rules):
    head = "#Fields: date time c-ip cs-method cs-uri-stem sc-status cs(User-Agent)\n"
    paths = ["/", "/app.js", "/site.css", "/logo.png"]
    rows = [f"2026-12-10 10:00:0{i} 192.0.2.44 GET {p} 200 norma/0.4" for i, p in enumerate(paths)]
    result = logs.analyse(head + "\n".join(rows) + "\n", rules)
    assert result.addresses[0].verdict == "possible artex"


# ---------------------------------------------------------------- local overrides


def test_suppress_silences_a_value(tmp_path):
    local = tmp_path / "iocs.toml"
    text = (ROOT / "rules" / "iocs.toml").read_text()
    local.write_text(
        text + '\n[[suppress]]\nvalue = "198.18.0.5"\nreason = "test"\n\n[[suppress]]\nvalue = "NORMA/0.4"\n'
    )
    rules = load(str(local))
    assert check(rules, "198.18.0.5").verdict == "no artex signal"
    assert check(rules, "norma/0.4").verdict == "no artex signal"
    assert check(rules, "artex-enrich/1.0").verdict == "likely artex"


def test_local_entry_wins(tmp_path):
    local = tmp_path / "iocs.toml"
    text = (ROOT / "rules" / "iocs.toml").read_text()
    local.write_text(
        text + '\n[[ip]]\nvalue = "198.18.0.7"\nweight = "strong"\nmeaning = "our own finding"\nsource = "IR team"\n'
    )
    f = check(load(str(local)), "198.18.0.7")
    assert f.verdict == "likely artex"
    assert "IR team (local rules)" in shown(f)


def test_banner_line(rules):
    line = rules.index.describe()
    assert "ARTEX indicators from 3 feeds + local" in line
    assert "console IPs" in line and "user agents" in line
    assert line.endswith("updated 2026-12-18")


# ---------------------------------------------------------------- validation, caching, updating


def td_feed(rows=120):
    header = ",".join(feed.TD_HEADER)
    body = [
        f"ipv4,198.51.100.{i % 250},high,c,a,Microsoft,https://e.com,2026-01-01,2099-01-01,artex" for i in range(rows)
    ]
    return header + "\n" + "\n".join(body) + "\n"


def cc_feed(rows=1200):
    body = [f"ipv4,203.0.113.{i % 250},2026-11-01,https://e.com,Talos,medium,n,2026-12-01" for i in range(rows)]
    return ",".join(feed.CC_HEADER) + "\n" + "\n".join(body) + "\n"


def aof_feed(n=60):
    entries = [{"tool": "artex", "ua": f"artex-x{i}/1.0", "wildcard": False, "heuristic": False, "regex": "",
                "generation": "dynamic", "confidence": "high", "first_seen": "2026-11-01", "source": "s",
                "source_url": "", "notes": ""} for i in range(n)]  # fmt: skip
    return json.dumps({"user_agents": entries})


def test_validation_accepts_good_feeds():
    assert len(feed.validate_indicators(td_feed())) == 120
    assert feed._cc_validate("iocs.csv", cc_feed())
    assert feed._aof_validate("user-agents.json", aof_feed())


@pytest.mark.parametrize("text", [
    td_feed(50),  # truncated: too few rows
    td_feed().replace("type,value", "kind,value"),  # wrong header
    td_feed().replace("198.51.100.7,", "198.51.100.999,", 1),  # bad address
    td_feed() + "sha256,nothex,high,c,a,s,u,r,2099-01-01,artex\n",  # bad hash
])  # fmt: skip
def test_threatdefence_validation_rejects(text):
    with pytest.raises(feed.FeedError):
        feed.validate_indicators(text)


@pytest.mark.parametrize("make", [
    lambda: cc_feed(900),  # under 1,000 rows
    lambda: cc_feed().replace("203.0.113.5,", "203.0.113.500,", 1),
    lambda: cc_feed() + "md5,xyz,,,,confirmed,,\n",
    lambda: cc_feed().replace("type,indicator", "type,value"),
])  # fmt: skip
def test_ciphercortex_validation_rejects(make):
    with pytest.raises(feed.FeedError):
        feed._cc_validate("iocs.csv", make())


def test_aof_validation_rejects():
    with pytest.raises(feed.FeedError):
        feed._aof_validate("user-agents.json", aof_feed(10))
    with pytest.raises(feed.FeedError):
        feed._aof_validate("user-agents.json", "{not json")


GITHUB = tuple(s for s in feed.SPECS if s.repo)  # the three aggregations, checked by commit


def seed_cache():
    for spec in GITHUB:
        shutil.copytree(FEED / spec.id, feed.cache() / spec.id)
        (feed.cache() / spec.id / "meta.json").write_text(
            json.dumps({"sha": "old", "fetched_at": "2026-01-01T00:00:00+00:00"})
        )


def commit(sha="a1b2c3d" + "0" * 33):
    return Reply(data={"sha": sha, "commit": {"committer": {"date": "2026-12-18T03:00:00Z"}}})


def test_truncated_download_keeps_the_old_cache(monkeypatch):
    monkeypatch.setattr(feed, "SPECS", GITHUB)
    seed_cache()
    before = (feed.cache() / "threatdefence" / "indicators.csv").read_text()

    def fake(url, **kwargs):
        if "api.github.com" in url:
            return commit()
        return Reply(text=td_feed()[:400])

    monkeypatch.setattr(net, "get", fake)
    result = feed.update()
    assert not result.changed
    assert "ThreatDefence feed: kept the cache copy" in result.message
    assert (feed.cache() / "threatdefence" / "indicators.csv").read_text() == before


def upstream(monkeypatch, sha="a1b2c3d" + "0" * 33):
    files = {
        feed.TD_RAW + "iocs/indicators.csv": td_feed(),
        feed.TD_RAW + "exposure/consoles.csv": (FEED / "threatdefence" / "consoles.csv").read_text(),
        feed.TD_RAW + "exposure/artex-proxy-pool.csv": (FEED / "threatdefence" / "artex-proxy-pool.csv").read_text(),
        "https://raw.githubusercontent.com/CipherCortex/artex-iocs/main/iocs.csv": cc_feed(),
    }
    seen = []
    monkeypatch.setattr(feed, "SPECS", GITHUB)

    def fake(url, **kwargs):
        seen.append(url)
        if "api.github.com" in url:
            return commit(sha)
        if url == "https://aof.s4.nz/data/user-agents.json":
            raise net.SourceError("HTTP 503")  # the CSV fallback is used
        if url == "https://aof.s4.nz/data/user-agents.csv":
            entries = json.loads(aof_feed())["user_agents"]
            return Reply(text=feed._csv(feed.AOF_CSV, [{**e, "example": ""} for e in entries]))
        return Reply(text=files[url])

    monkeypatch.setattr(net, "get", fake)
    return seen


def test_update_swaps_in_good_feeds_and_summarises(monkeypatch):
    seed_cache()
    upstream(monkeypatch)
    result = feed.update()
    assert result.changed
    lines = result.message.splitlines()
    assert lines[0].startswith("ThreatDefence feed +120 (120 IPs)")
    assert lines[0].endswith("upstream a1b2c3d, 2026-12-18")
    assert lines[1].startswith("AOF User-Agent Tracker +60 (60 user agents)")
    assert lines[2].startswith("CipherCortex artex-iocs ")
    assert (feed.cache() / "aof" / "user-agents.csv").is_file()
    assert not (feed.cache() / "aof" / "user-agents.json").exists()
    assert json.loads((feed.cache() / "threatdefence" / "meta.json").read_text())["sha"].startswith("a1b2c3d")


def test_same_commit_downloads_nothing(monkeypatch):
    seed_cache()
    upstream(monkeypatch)
    feed.update()
    seen = upstream(monkeypatch)
    again = feed.update()
    assert not again.changed
    assert all("already up to date" in line for line in again.message.splitlines())
    assert all("api.github.com" in url for url in seen)


def test_network_failure_keeps_the_cache():
    seed_cache()
    result = feed.update()  # conftest refuses every request
    assert not result.changed and result.failed
    assert "could not reach it" in result.message


def test_offline_never_touches_the_network(monkeypatch, capsys):
    from haveibeenartexed import cli

    def boom(*args, **kwargs):
        raise AssertionError("network used with --offline")

    monkeypatch.setattr(net, "get", boom)
    monkeypatch.setattr(net, "post", boom)
    monkeypatch.delenv("HAVEIBEENARTEXED_NO_UPDATE")  # so a stale cache would otherwise refresh
    assert feed.stale()
    assert feed.auto(offline=True) is None
    assert cli.main(["--offline", "--plain", "198.18.0.5"]) in (0, 1, 2)
    assert "LIKELY ARTEX" in capsys.readouterr().out


def test_diff_counts():
    old = [{"type": "ipv4", "value": "1.1.1.1"}, {"type": "domain", "value": "a.example"}]
    new = [{"type": "ipv4", "value": "1.1.1.1"}, {"type": "ipv4", "value": "2.2.2.2"},
           {"type": "user_agent", "value": "x/1", "review_by": "2020-01-01"}]  # fmt: skip
    assert feed.diff(old, new, "2026-12-18") == "+2 (1 IP, 1 user agent), -1 (1 domain), 1 expired"


BUNDLED = ROOT / "src" / "haveibeenartexed" / "data" / "feed"


@pytest.mark.parametrize("spec", [s for s in feed.SPECS if (BUNDLED / s.id).is_dir()], ids=lambda s: s.id)
def test_bundled_snapshots_are_valid(spec):
    folder = BUNDLED / spec.id
    for name in spec.files:
        assert spec.validate(name, (folder / name).read_text())
    licence = (folder / "LICENSE").read_text()
    assert ("MIT" in licence) if spec.repo else (licence == spec.notice)
    assert spec.normalise(folder)[0] or spec.normalise(folder)[1]


def test_only_licensed_feeds_ship_a_snapshot():
    for spec in feed.SPECS:
        if not spec.ship:
            assert not (BUNDLED / spec.id).exists(), f"{spec.name} must be cache only"
    assert {s.id for s in feed.SPECS if (BUNDLED / s.id).is_dir()} >= {
        "threatdefence",
        "aof",
        "ciphercortex",
        "fbi",
        "talos",
    }


def test_built_index_is_saved_and_reused_until_a_feed_changes(monkeypatch):
    import os

    from haveibeenartexed import feed, rules
    from haveibeenartexed.indicators import Index

    rules_file = str(rules.CANDIDATES[0])
    first = rules.load(rules_file)
    saved = feed.cache() / rules.INDEX_CACHE
    assert saved.is_file()

    built = []
    real_build = Index.build
    monkeypatch.setattr(Index, "build", classmethod(lambda cls, *a, **k: built.append(1) or real_build(*a, **k)))

    rules.load.cache_clear()
    again = rules.load(rules_file)
    assert built == []  # loaded from the saved copy
    assert again.index.describe() == first.index.describe()

    shodan = feed.cache() / feed.SHODAN_CONSOLES
    shodan.parent.mkdir(parents=True, exist_ok=True)
    shodan.write_text("address,first_seen,last_seen\n192.0.2.7,2026-12-01,2026-12-18\n", encoding="utf-8")
    os.utime(shodan)
    rules.load.cache_clear()
    changed = rules.load(rules_file)
    assert built == [1]  # a feed file changed: built again
    assert "192.0.2.7" in changed.index.consoles
