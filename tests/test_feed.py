"""The upstream feeds: matching, merging, weights, guards, consoles, validation, caching, offline
behaviour and the port wording rule. Fixtures only: no test reaches the network."""

import io
import json
from datetime import date, timedelta
from pathlib import Path

import pytest
from rich.console import Console

from haveibeenartexed import feed, logs, net, parsers, render, report, shodan
from haveibeenartexed.engine import Engine
from haveibeenartexed.models import Target
from haveibeenartexed.rules import load
from haveibeenartexed.targets import classify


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
    assert "Wiz Research via ThreatDefence agentic-attack-detections" in text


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
    assert "Terrace Networks via AOF User-Agent Tracker" in shown(f, verbose=True)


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
    assert "Datadog Security Labs via ThreatDefence agentic-attack-detections, AOF User-Agent Tracker" in credit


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
    assert parsers.safe_pattern("^(a+)+$", "evil-(a+)+*") == parsers.wildcard("evil-(a+)+*")
    assert parsers.safe_pattern("^artex/[0-9.]+$", "artex/*") == "^artex/[0-9.]+$"


# ---------------------------------------------------------------- CipherCortex and merging


def test_ciphercortex_addresses_show_their_source(rules):
    f = check(rules, "192.0.2.93")
    assert at_least_possible(f)
    assert "ReversingLabs IOC CSV, Eye Security via CipherCortex artex-iocs" in shown(f)


def test_suspected_rows_are_unconfirmed_leads_and_dropped(rules):
    # CipherCortex files "suspected" rows under "Unconfirmed leads": rule 1 drops them, counted
    assert check(rules, "192.0.2.145").signals == []
    assert check(rules, "198.51.100.130").signals == []
    assert rules.index.feed.meta.get("ciphercortex", {}) is not None


def test_feeds_merge_with_the_highest_confidence(rules):
    f = check(rules, "198.18.0.7")  # medium in ThreatDefence, low in CipherCortex
    assert f.verdict == "possible artex"
    assert f.signals[0].evidence["confidence"] == "medium"
    text = shown(f)
    assert "Microsoft via CipherCortex artex-iocs, ThreatDefence agentic-attack-detections" in text
    assert "(2 reports, 2 feeds)" in text  # one reporter in two feeds: not raised


def test_ciphercortex_types_map(rules):
    f = check(rules, "198.51.100.111")  # ip_port
    assert f.verdict == "likely artex" and "norforge.com via CipherCortex" in shown(f)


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
    assert "Microsoft via ThreatDefence agentic-attack-detections" in text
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


# the queries come from the fixture ThreatDefence copy: tests/data/feed/threatdefence/shodan-queries.csv


def shodan_hosts(monkeypatch):
    today = date.today()
    matches = [
        {"ip_str": "203.0.113.10", "port": 8787, "timestamp": today.isoformat() + "T01:00:00", "tags": []},
        {"ip_str": "203.0.113.45", "port": 8787, "timestamp": (today - timedelta(days=45)).isoformat(), "tags": []},
        {"ip_str": "203.0.113.66", "port": 8787, "timestamp": today.isoformat(), "tags": ["honeypot"]},
    ]
    calls = []

    def fake(url, **kwargs):
        calls.append((url, kwargs.get("params", {}).get("query")))
        if url == shodan.SEARCH:
            assert kwargs["params"]["key"] == "test"
            return Reply(data={"matches": matches})
        raise net.SourceError("unexpected")

    monkeypatch.setenv("SHODAN_API_KEY", "test")
    monkeypatch.setattr(net, "get", fake)
    return calls


def test_shodan_refresh_and_console_verdicts(monkeypatch, rules_file, documentation_is_public):
    calls = shodan_hosts(monkeypatch)
    result = shodan.refresh(sleep=lambda _s: None)
    queries = [q for _, q in calls if q]
    assert result.ran == len(queries) == len(shodan.queries()) and result.new == 3
    assert queries[0] == "http.favicon.hash:-1898746557,81682008,-576220750,-1356779733,-397770841"
    assert "http.title:Hermes" not in queries  # only the artex rows run
    assert not any("shodan.io/" in u and "api.shodan.io" not in u for u, _ in calls)  # never the website
    load.cache_clear()
    rules = load(rules_file)
    recent = check(rules, "203.0.113.10")
    assert recent.verdict == "artex operator"
    assert "ARTEX management console seen on this IP on" in shown(recent)
    assert "matched on favicon" in shown(recent)
    assert check(rules, "203.0.113.45").verdict == "possible artex"
    honeypot = check(rules, "203.0.113.66")
    assert honeypot.verdict == "no artex signal"
    assert "listed console is flagged as a honeypot" in shown(honeypot)


def test_shodan_refresh_needs_a_key():
    assert shodan.refresh().problems == ["no Shodan key configured"]


def test_console_list_raises_an_attacker_but_not_a_bystander(monkeypatch, rules_file, documentation_is_public):
    shodan_hosts(monkeypatch)
    shodan.refresh(sleep=lambda _s: None)
    load.cache_clear()
    rules = load(rules_file)
    head = "#Fields: date time c-ip cs-method cs-uri-stem sc-status cs(User-Agent)\n"
    rows = ["2026-12-10 10:00:00 203.0.113.10 GET / 200 Mozilla/5.0+(compatible;+ARTEX/2.1)",
            "2026-12-10 10:00:00 203.0.113.45 GET / 200 Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+"
            "(KHTML,+like+Gecko)+Chrome/131.0+Safari/537.36"]  # fmt: skip
    result = logs.analyse(head + "\n".join(rows) + "\n", rules, engine=Engine(rules, offline=True))
    found = {f.target.value: f for f in result.addresses}
    unlisted = rows[0].replace("203.0.113.10", "203.0.113.200")  # the same request from an unlisted address
    alone = logs.analyse(head + unlisted + "\n", rules)
    base = alone.addresses[0].verdict
    assert found["203.0.113.10"].verdict == {"possible artex": "likely artex", "likely artex": "artex operator"}[base]
    assert "203.0.113.45" not in found or found["203.0.113.45"].verdict == "no artex signal"


def test_your_range_on_the_console_list(monkeypatch, rules_file, documentation_is_public):
    from haveibeenartexed import ranges

    shodan_hosts(monkeypatch)
    shodan.refresh(sleep=lambda _s: None)
    load.cache_clear()
    rules = load(rules_file)
    result = ranges.check("203.0.113.8/29", Engine(rules, offline=True))
    assert result.exposed == ["203.0.113.10"]
    assert "an ARTEX console is exposed on your address: 203.0.113.10" in result.notes


# ---------------------------------------------------------------- the port wording rule


def test_port_alone_is_possible_and_never_shown_bare(rules, monkeypatch, documentation_is_public):
    monkeypatch.setenv("SHODAN_API_KEY", "test")

    def fake(url, **kwargs):
        if "api.shodan.io" in url:
            return Reply(200, {"asn": "AS64500", "data": [{"port": 8787}, {"port": 22}]})
        return Reply(404, {})

    monkeypatch.setattr(net, "get", fake)
    f = Engine(rules).check(Target("ip", "203.0.113.34"))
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
    assert any(s["evidence"].get("port") == 8787 for s in data["results"][0]["detail"]["signals"])


def test_console_api_routes_in_recorded_html(rules, monkeypatch, documentation_is_public):
    monkeypatch.setenv("SHODAN_API_KEY", "test")
    page = '<script>fetch("/exploration/graph");fetch("/llm/pool")</script>'

    def fake(url, **kwargs):
        if "api.shodan.io" in url:
            return Reply(200, {"data": [{"port": 443, "http": {"html": page}}]})
        return Reply(404, {})

    monkeypatch.setattr(net, "get", fake)
    assert Engine(rules).check(Target("ip", "203.0.113.34")).verdict == "artex operator"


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


def test_suppress_silences_a_value(tmp_path, rules_file):
    local = tmp_path / "iocs.toml"
    text = Path(rules_file).read_text()
    local.write_text(
        text + '\n[[suppress]]\nvalue = "198.18.0.5"\nreason = "test"\n\n[[suppress]]\nvalue = "NORMA/0.4"\n'
    )
    rules = load(str(local))
    assert check(rules, "198.18.0.5").verdict == "no artex signal"
    assert check(rules, "norma/0.4").verdict == "no artex signal"
    assert check(rules, "artex-enrich/1.0").verdict == "likely artex"


def test_local_entry_wins(tmp_path, rules_file):
    local = tmp_path / "iocs.toml"
    text = Path(rules_file).read_text()
    local.write_text(
        text + '\n[[ip]]\nvalue = "198.18.0.7"\nweight = "strong"\nmeaning = "our own finding"\nsource = "IR team"\n'
    )
    f = check(load(str(local)), "198.18.0.7")
    assert f.verdict == "likely artex"
    assert "IR team via local rules" in shown(f)


def test_banner_line(rules):
    line = rules.index.describe()
    assert "ARTEX indicators from 3 sources (" in line
    assert "consoles" in line and "user agents" in line and "1 URL," in line and "1 URLs" not in line
    assert line.endswith("updated 2026-12-18")


def test_built_index_is_saved_and_reused_until_a_feed_changes(monkeypatch, rules_file):
    import os

    from haveibeenartexed import rules
    from haveibeenartexed.indicators import Index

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
