"""Online lookups and scan engines: answer cache, pacing, fingerprints, signals and the privacy gate.

Every network call is mocked. Addresses are documentation ranges and names are example domains.
"""

import json

import pytest

from haveibeenartexed import net as _net

REAL_GET = _net.get  # captured before the no-network fixture swaps it out; requests itself is mocked below


class _Reply:
    def __init__(self, data, status=200):
        self._data, self.status_code, self.headers = data, status, {}
        self.content = json.dumps(data).encode()

    def json(self):
        return self._data


# ---------------------------------------------------------------- net: cache and pacing


def test_answers_are_cached_only_inside_lookups(monkeypatch):
    import requests

    from haveibeenartexed import net

    calls = []

    def fake_get(url, **kwargs):
        calls.append(url)
        return _Reply({"n": len(calls)})

    monkeypatch.setattr(requests, "get", fake_get)
    monkeypatch.setattr(net, "get", REAL_GET)
    monkeypatch.setattr(net, "INTERVAL", {})
    net.get("https://feeds.example.org/a.csv")
    net.get("https://feeds.example.org/a.csv")
    assert len(calls) == 2  # feed downloads are never served from the answer cache
    with net.lookups():
        first = net.get("https://api.example.org/q", params={"q": "x", "key": "secret-1"}).json()
        again = net.get("https://api.example.org/q", params={"q": "x", "key": "secret-2"}).json()
    assert first == again == {"n": 3} and len(calls) == 3


def test_cached_answers_expire_after_a_day(monkeypatch):
    import os
    import time

    import requests

    from haveibeenartexed import net

    calls = []
    monkeypatch.setattr(requests, "get", lambda url, **k: calls.append(url) or _Reply({}))
    monkeypatch.setattr(net, "get", REAL_GET)
    monkeypatch.setattr(net, "INTERVAL", {})
    with net.lookups():
        net.get("https://api.example.org/old")
        path = net._answer_path("GET", "https://api.example.org/old", None, None)
        stale = time.time() - net.ANSWER_TTL - 60
        os.utime(path, (stale, stale))
        net.get("https://api.example.org/old")
    assert len(calls) == 2


def test_key_never_lands_in_the_cache_name():
    from haveibeenartexed import net

    a = net._answer_path("GET", "https://api.example.org/q", {"q": "x", "api-key": "one"}, None)
    b = net._answer_path("GET", "https://api.example.org/q", {"q": "x", "api-key": "two"}, None)
    assert a == b and "one" not in str(a)


def test_requests_to_one_api_are_paced(monkeypatch):
    from haveibeenartexed import net

    slept = []
    monkeypatch.setattr(net.time, "sleep", slept.append)
    monkeypatch.setattr(net, "INTERVAL", {"api.example.org": 15.0})
    monkeypatch.setattr(net, "_last", {})
    net._pace("https://api.example.org/a")
    net._pace("https://api.example.org/b")
    net._pace("https://other.example.org/c")
    assert len(slept) == 1 and 14 < slept[0] <= 15


# ---------------------------------------------------------------- fingerprints


def test_queries_become_fingerprints_per_engine():
    from haveibeenartexed import fingerprints as F

    [title] = F.parse_query("page title", 'http.title:"Example Console" -http.html:"honeypot"')
    assert title.terms == (("title", "Example Console"),)
    icons = F.parse_query("favicon", "http.favicon.hash:111,-222")
    assert [fp.terms for fp in icons] == [(("favicon", "111"),), (("favicon", "-222"),)]
    assert F.translate("netlas", title) == 'http.title:"Example Console"'
    assert F.translate("hunter_how", title) == 'web.title="Example Console"'
    assert F.translate("onyphe", title) == 'category:datascan app.http.title:"Example Console"'
    assert F.translate("shodan", icons[0]) == "http.favicon.hash:111,-222"  # the published query as written
    assert F.translate("criminalip", icons[0]) is None  # no favicon filter there: skipped


def test_fingerprints_come_from_the_feed():
    from haveibeenartexed import fingerprints

    fps = fingerprints.load()
    assert fps and all(fp.terms for fp in fps)


# ---------------------------------------------------------------- scan engines


def test_scan_hosts_become_console_rows(monkeypatch, rules):
    from haveibeenartexed import feed, scans
    from haveibeenartexed.fingerprints import Fingerprint

    monkeypatch.setenv("NETLAS_API_KEY", "k")
    monkeypatch.setenv("URLSCAN_API_KEY", "k")
    monkeypatch.setattr(scans.fingerprints, "load", lambda r=None: [Fingerprint("page title", (("title", "X"),))])
    monkeypatch.setitem(
        scans.ENGINES, "netlas", ("NETLAS_API_KEY", lambda key, q: [scans.Hit("198.51.100.77", "443", "X")])
    )
    monkeypatch.setitem(scans.ENGINES, "urlscan", ("URLSCAN_API_KEY", lambda key, q: [scans.Hit("198.51.100.78")]))
    reports = {r.engine: r for r in scans.refresh(rules)}
    assert reports["netlas"].new == 1 and reports["urlscan"].new == 1
    assert "1 of 1 queries, 1 hosts, +1 new" in reports["netlas"].message
    rows = {r["address"]: r for r in feed.load().consoles if r.get("feed") == "scans"}
    assert rows["198.51.100.77"]["list"] == "seen by your scans" and rows["198.51.100.77"]["source"] == "Netlas"
    assert rows["198.51.100.78"]["list"] == "seen by your urlscan" and rows["198.51.100.78"]["context"] == "yes"
    again = {r.engine: r for r in scans.refresh(rules)}
    assert again["netlas"].new == 0  # known hosts are not new twice


def test_a_rejected_key_stops_that_engine(monkeypatch, rules):
    from haveibeenartexed import net, scans
    from haveibeenartexed.fingerprints import Fingerprint

    monkeypatch.setenv("NETLAS_API_KEY", "bad")
    fps = [Fingerprint(f"t{n}", (("title", f"T{n}"),)) for n in range(3)]
    monkeypatch.setattr(scans.fingerprints, "load", lambda r=None: fps)
    calls = []

    def rejected(key, query):
        calls.append(query)
        raise net.SourceError("key rejected (401)")

    monkeypatch.setitem(scans.ENGINES, "netlas", ("NETLAS_API_KEY", rejected))
    [report] = scans.refresh(rules, only=["netlas"])
    assert len(calls) == 1 and report.ran == 0 and "no query ran" in report.message


def test_no_keys_no_engines(monkeypatch):
    from haveibeenartexed import config, scans

    monkeypatch.setattr(config, "key", lambda name: None)
    assert scans.configured() == []


# ---------------------------------------------------------------- per-value lookups


def test_virustotal_detections_are_context_and_a_label_is_a_signal(rules, monkeypatch):
    from haveibeenartexed import net
    from haveibeenartexed.sources.malware import VirusTotal

    monkeypatch.setenv("VT_API_KEY", "k")
    plain = {"data": {"attributes": {"last_analysis_stats": {"malicious": 12, "harmless": 60}}}}

    def answer(body):
        return lambda url, **k: _Reply({"data": []}) if url.endswith("/comments") else _Reply(body)

    monkeypatch.setattr(net, "get", answer(plain))
    found = VirusTotal().lookup("hash", "a" * 64, rules)
    assert [(s.weight, s.name) for s in found] == [("context", "VirusTotal detections")]
    labelled = {"data": {"attributes": {"last_analysis_stats": {"malicious": 30},
                                        "popular_threat_classification": {"suggested_threat_label": "trojan.artex/agent"}}}}  # fmt: skip
    monkeypatch.setattr(net, "get", answer(labelled))
    assert [s.weight for s in VirusTotal().lookup("hash", "b" * 64, rules)] == ["medium", "context"]


def test_virustotal_unknown_value_is_normal(rules, monkeypatch):
    from haveibeenartexed import net
    from haveibeenartexed.sources.malware import VirusTotal

    monkeypatch.setenv("VT_API_KEY", "k")

    def missing(*a, **k):
        raise net.SourceError("HTTP 404")

    monkeypatch.setattr(net, "get", missing)
    assert VirusTotal().lookup("domain", "unknown.example.com", rules) == []


def test_a_name_inside_another_word_is_not_artex(rules, monkeypatch):
    from haveibeenartexed import net
    from haveibeenartexed.sources.malware import Pulsedive

    monkeypatch.setenv("PULSEDIVE_API_KEY", "k")
    monkeypatch.setattr(net, "get", lambda *a, **k: _Reply({"threats": [{"name": "Kartexo stealer"}], "risk": "high"}))
    assert [s.weight for s in Pulsedive().lookup("domain", "x.example.com", rules)] == ["context"]
    monkeypatch.setattr(net, "get", lambda *a, **k: _Reply({"threats": [{"name": "ARTEX"}], "risk": "high"}))
    [signal] = Pulsedive().lookup("domain", "x.example.com", rules)
    assert signal.weight == "weak" and signal.alone is False


def test_yaraify_rule_name_is_a_signal(rules, monkeypatch):
    from haveibeenartexed import net
    from haveibeenartexed.sources.malware import YARAify

    monkeypatch.setenv("ABUSECH_AUTH_KEY", "k")
    body = {"data": {"tasks": [{"static_results": [{"rule_name": "ARTEX_Agent_Loader"}]}]}}
    monkeypatch.setattr(net, "post", lambda *a, **k: _Reply(body))
    [signal] = YARAify().lookup("hash", "c" * 64, rules)
    assert signal.weight == "medium" and "ARTEX_Agent_Loader" in signal.detail


def test_ipinfo_is_context_only(rules, monkeypatch):
    from haveibeenartexed import net
    from haveibeenartexed.sources.network import IPinfo

    monkeypatch.delenv("IPINFO_TOKEN", raising=False)
    body = {"org": "AS64500 Example Hosting", "privacy": {"hosting": True}}
    monkeypatch.setattr(net, "get", lambda *a, **k: _Reply(body))
    source = IPinfo()
    [signal] = source.lookup("ip", "203.0.113.5", rules)
    assert signal.weight == "context" and source._facts["asn"] == "AS64500"


# ---------------------------------------------------------------- privacy: logs stay local by default


@pytest.mark.parametrize("flag, online", [([], False), (["--online-lookups"], True)])
def test_logs_reach_online_services_only_with_the_flag(tmp_path, monkeypatch, rules_file, flag, online):
    from haveibeenartexed import cli, logs

    log = tmp_path / "access.log"
    log.write_text('198.51.100.9 - - [10/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "curl/8"\n')
    seen = []
    real = logs.analyse

    def spy(text, rules, *, engine, **kwargs):
        seen.append(engine.offline)
        return real(text, rules, engine=engine, **kwargs)

    monkeypatch.setattr(logs, "analyse", spy)
    cli.main(["--rules", rules_file, "--plain", "-f", str(log), *flag])
    assert seen == [not online]
