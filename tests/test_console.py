"""Console detection: markers built from the sources, matched against scanner records.

Scanner answers are the saved JSON in tests/data/scanners. Addresses are documentation ranges. The
scan date in each fixture is filled in at test time, so a "recent" scan stays recent.
"""

import json
from datetime import date, timedelta
from pathlib import Path

import pytest

from haveibeenartexed import fingerprints, net, parsers, registry
from haveibeenartexed.engine import Engine
from haveibeenartexed.models import Target

SCANNERS = Path(__file__).parent / "data" / "scanners"


class _Reply:
    def __init__(self, data, status=200):
        self._data, self.status_code, self.headers = data, status, {}

    def json(self):
        return self._data


def shodan_answer(monkeypatch, name, *, days_ago=2):
    scanned = (date.today() - timedelta(days=days_ago)).isoformat() + "T08:00:00.000000"
    data = json.loads((SCANNERS / name).read_text(encoding="utf-8").replace("{scanned}", scanned))
    monkeypatch.setenv("SHODAN_API_KEY", "test")
    monkeypatch.setattr(net, "get", lambda url, **k: _Reply(data))
    return data["ip_str"]


def shodan_check(rules, monkeypatch, name, **kwargs):
    address = shodan_answer(monkeypatch, name, **kwargs)
    return Engine(rules, only={"shodan"}).check(Target("ip", address))


# ---------------------------------------------------------------- markers from the sources


def test_markers_come_from_the_published_queries():
    markers = fingerprints.load()
    by_kind = {k: [fp for fp in markers if fp.kind == k] for k in fingerprints.KIND_NAMES}
    assert {fp.text for fp in by_kind["title"]} >= {"ARTEX", "自主渗透测试控制台", "ScopeWeaver"}
    assert "-576220750" in {fp.text for fp in by_kind["favicon"]}
    assert {fp.text for fp in by_kind["realm"]} == {"ARTEX", "pojun", "antifox"}
    assert [fp.text for fp in by_kind["header"]] == ["X-Artex-Auth"]
    assert "artex.local" in {fp.text for fp in by_kind["cert"]}
    assert all(fp.source == "threatdefence" for fp in markers)
    assert not any(fp.text == "Hermes" for fp in markers)  # other frameworks' rows are not ARTEX markers


def test_negated_terms_are_not_markers():
    [fp] = fingerprints.parse_query("page title ending", 'http.title:"自主渗透测试控制台" -http.title:"ARTEX"')
    assert fp.terms == (("title", "自主渗透测试控制台"),) and fp.strong


def test_probable_and_auth_markers_are_medium():
    [realm] = fingerprints.parse_query("basic auth realm (probable)", '"realm=\\"ARTEX"')
    [header] = fingerprints.parse_query("auth header X-Artex-Auth", '"X-Artex-Auth"')
    [cert] = fingerprints.parse_query("certificate", 'ssl.cert.subject.cn:"artex.local"')
    assert realm.terms == (("realm", "ARTEX"),) and realm.probable
    assert header.terms == (("header", "X-Artex-Auth"),)
    assert [m.confidence for m in (realm, header, cert)] == ["medium"] * 3


def test_title_contains_column_adds_a_title():
    [fp] = fingerprints.parse_query("Example title", 'http.html:"example console page"', title_contains="Exampl3")
    assert ("title", "Exampl3") in fp.terms


HOSTS = """# ARTEX hosts pinned on Shodan and Censys

Last updated: {today}.

| IP | Ports | ASN / Org | CC | ARTEX tie (pivot) | Confidence | Shodan | Censys | Reporting source |
|---|---|---|---|---|---|---|---|---|
| `198.51.100[.]200` | 8787 | AS64510 Example Cloud | NL | Shodan http.title:"ARTEX" — ARTEX — 自主渗透测试控制台 | pivot-high | [host](x) | [host](x) | — |
| `198.51.100[.]201` | 8787 | AS64510 Example Cloud | NL | Shodan http.title:"ARTEX" — ARTEX — Autonomous Penetration Testing Console | pivot-medium | [host](x) | [host](x) | — |
| `198.51.100[.]202` | 8787 | AS64510 Example Cloud | NL | title match — Ops Console | pivot-medium | [host](x) | [host](x) | — |
| `198.51.100[.]203` | 443 | AS64511 Example ISP | DE | Reported by Example Labs | reported-confirmed | [host](x) | [host](x) | [Example](x) |
| `198.51.100[.]204` | 22,8787 | AS64512 Other | US | Reported by Example Labs — Welcome to nginx! / ARTEX: Autonomous Penetration Testing Console | reported-medium+pivot | [host](x) | [host](x) | [Example](x) |
| `198.51.100[.]205` | 443 | AS64512 Other | US | Censys export — ARTEX — Autonomous security assessment console | pivot-high | [host](x) | [host](x) | — |
"""  # noqa: E501


@pytest.fixture
def cc_copy(tmp_path):
    folder = tmp_path / "ciphercortex"
    folder.mkdir()
    (folder / "HOSTS.md").write_text(HOSTS.format(today=date.today().isoformat()), encoding="utf-8")
    header = "type,indicator,first_reported,source_url,source_name,confidence,notes,added\n"
    rows = ("tls_cert_cn,artex-panel (self-signed),2026-12-12,https://example.com/r,Example Labs,confirmed,"
            "ARTEX panel certificate,2026-12-01\n"
            "tls_cert_cn,c2.example.local,2026-12-10,https://example.com/r,Example Labs,suspected,"
            "possible C2 cert,2026-12-01\n"
            "tls_cert_cn,files.example.local,2026-12-10,https://example.com/r,Example Labs,confirmed,"
            "loader download server,2026-12-01\n")  # fmt: skip
    (folder / "iocs.csv").write_text(header + rows, encoding="utf-8")
    return folder


def test_hosts_table_gives_consoles_with_confidence(cc_copy):
    parsed = parsers.ciphercortex(cc_copy, registry.get("ciphercortex"))
    consoles = {r["address"]: r for r in parsed.consoles}
    assert consoles["198.51.100.200"]["confidence"] == "high"
    assert consoles["198.51.100.201"]["confidence"] == "medium"
    assert consoles["198.51.100.204"]["confidence"] == "medium"  # reported-medium+pivot: the reported level
    assert consoles["198.51.100.200"]["asn"] == "AS64510"
    assert "198.51.100.203" not in consoles  # reported, never seen serving a console
    assert parsed.dropped["reported host, no console seen (an IP indicator)"] == 1
    assert consoles["198.51.100.200"]["last_seen"] == date.today().isoformat()


def test_hosts_table_teaches_new_titles_only_with_a_known_name(cc_copy):
    markers = fingerprints.build(None, cc_copy, ["artex"])
    learned = {fp.text: fp for fp in markers if fp.kind == "title"}
    assert "Autonomous security assessment console" in learned
    assert learned["Autonomous security assessment console"].probable
    assert not any("nginx" in t.lower() or t == "Ops Console" for t in learned)  # other software, no known name
    certs = [fp.text for fp in markers if fp.kind == "cert"]
    assert certs == ["artex-panel"]  # the suspected row and the loader server are not console markers


def test_listed_console_weight_follows_confidence_and_title(cc_copy, rules):
    from haveibeenartexed.sources.local import console_weight

    rules.index.markers = tuple(fingerprints.load())
    consoles = {r["address"]: r for r in parsers.ciphercortex(cc_copy, registry.get("ciphercortex")).consoles}
    assert console_weight(consoles["198.51.100.200"], rules.index) == "strong"
    assert console_weight(consoles["198.51.100.201"], rules.index) == "strong"  # medium, but a published title
    assert console_weight(consoles["198.51.100.202"], rules.index) == "medium"


# ---------------------------------------------------------------- scanner records


@pytest.mark.parametrize("name", ["shodan-title-artex.json", "shodan-title-ending.json",
                                  "shodan-title-scopeweaver.json", "shodan-favicon.json", "shodan-html.json"])  # fmt: skip
def test_console_markers_on_a_recent_scan_are_an_operator(rules, monkeypatch, documentation_is_public, name):
    f = shodan_check(rules, monkeypatch, name)
    assert f.verdict == "artex operator", f.summary
    [hit] = [s for s in f.signals if s.weight == "strong"]
    assert hit.evidence["scanned"] == (date.today() - timedelta(days=2)).isoformat()
    assert hit.evidence["port"] and hit.evidence["marker"] and hit.evidence["marker_source"]


@pytest.mark.parametrize("name, label", [("shodan-realm.json", "ARTEX console auth realm (probable)"),
                                         ("shodan-header.json", "ARTEX console auth header (probable)"),
                                         ("shodan-cert.json", "ARTEX console certificate (probable)")])  # fmt: skip
def test_auth_and_certificate_markers_are_probable(rules, monkeypatch, documentation_is_public, name, label):
    f = shodan_check(rules, monkeypatch, name)
    assert [(s.name, s.weight) for s in f.signals if s.family == "infrastructure"] == [(label, "medium")]
    assert f.verdict == "possible artex"


def test_plain_nginx_on_the_console_port_is_no_signal(rules, monkeypatch, documentation_is_public):
    f = shodan_check(rules, monkeypatch, "shodan-nginx-8787.json")
    assert f.verdict == "no artex signal"
    assert [s.weight for s in f.signals] == ["context"]


def test_an_old_scan_is_medium(rules, monkeypatch, documentation_is_public):
    f = shodan_check(rules, monkeypatch, "shodan-title-artex.json", days_ago=60)
    [hit] = [s for s in f.signals if s.family == "infrastructure"]
    assert hit.weight == "medium" and "60 days ago" in hit.short
    assert f.verdict != "artex operator"


def test_a_marker_needs_a_word_boundary():
    [fp] = fingerprints.parse_query("page title", 'http.title:"ARTEX"')
    assert fingerprints.matches(fp, {"title": "WSARTEX — console"}) is False
    assert fingerprints.matches(fp, {"title": "Kartex shop"}) is False
    assert fingerprints.matches(fp, {"title": "ARTEX-Pro — 自主渗透测试控制台"}) is True


def test_scan_engine_host_lookup_matches_titles(rules, monkeypatch, documentation_is_public):
    from haveibeenartexed import scans

    monkeypatch.setenv("NETLAS_API_KEY", "k")
    seen = (date.today() - timedelta(days=1)).isoformat()
    monkeypatch.setitem(scans.ENGINES, "netlas", ("NETLAS_API_KEY", lambda key, q: [
        scans.Hit("203.0.113.120", "8787", "月落 — 自主渗透测试控制台", seen)]))  # fmt: skip
    f = Engine(rules, only={"netlas"}).check(Target("ip", "203.0.113.120"))
    assert f.verdict == "artex operator"


# ---------------------------------------------------------------- neighbours and the no-key note


def test_neighbours_need_the_same_slash_24_and_asn(rules):
    index = rules.index
    index.consoles = {"203.0.113.50": [{"asn": "AS64500"}], "203.0.113.51": [{"asn": "AS64999"}],
                      "203.0.114.50": [{"asn": "AS64500"}]}  # fmt: skip
    index.__dict__.pop("_by24", None)
    assert index.neighbours("203.0.113.9", "AS64500") == ["203.0.113.50"]
    assert index.neighbours("203.0.113.9", "") == []  # unknown ASN: no claim
    assert index.neighbours("203.0.113.50", "AS64500") == []  # not its own neighbour


def test_neighbours_raise_a_lead_but_never_alone(rules, monkeypatch, documentation_is_public):
    from haveibeenartexed.models import Finding, Signal
    from haveibeenartexed.score import finish

    rules.index.consoles = {"203.0.113.50": [{"asn": "AS64500"}]}
    rules.index.__dict__.pop("_by24", None)
    engine = Engine(rules, offline=True)
    alone = finish(Finding(Target("ip", "203.0.113.9"), facts={"asn": "AS64500"}))
    engine._neighbours(alone)
    assert alone.verdict == "no artex signal" and "same /24 and ASN as 1 known ARTEX console" in alone.summary
    lead = Finding(Target("ip", "203.0.113.9"), facts={"asn": "AS64500"})
    lead.signals.append(Signal("weak lead", "weak", "behaviour", "x", "test"))
    finish(lead)
    engine._neighbours(lead)
    assert lead.verdict == "likely artex"


def test_no_key_note_only_when_nothing_can_look(rules, monkeypatch, documentation_is_public):
    f = Engine(rules, offline=True).check(Target("ip", "203.0.113.77"))
    assert f.notes == ["Not in any published ARTEX list. Live console checks need a scan-engine key "
                       "(Shodan, Censys, Netlas, ONYPHE…): see option 6."]  # fmt: skip
    monkeypatch.setenv("ONYPHE_API_KEY", "k")
    assert Engine(rules, offline=True).check(Target("ip", "203.0.113.77")).notes == []


# ---------------------------------------------------------------- the Shodan sweep pages


def test_shodan_sweep_pages_until_the_plan_stops(monkeypatch):
    from haveibeenartexed import shodan

    monkeypatch.setenv("SHODAN_API_KEY", "test")
    monkeypatch.setattr(shodan, "queries", lambda: [{"matched_on": "page title", "query": 'http.title:"X"'}])
    today = date.today().isoformat()
    pages = []

    def answer(url, **kwargs):
        page = kwargs["params"]["page"]
        pages.append(page)
        if page == 3:
            raise net.SourceError("key rejected (403)")  # past what the plan allows
        hosts = [{"ip_str": f"198.51.100.{page * 10 + n}", "port": 8787, "timestamp": today} for n in range(2)]
        return _Reply({"matches": hosts, "total": 250})

    monkeypatch.setattr(net, "get", answer)
    result = shodan.refresh(sleep=lambda _s: None)
    assert pages == [1, 2, 3] and result.ran == 1 and result.found == 4 and result.problems == []
