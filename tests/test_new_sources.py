"""Defensive Networks, the SecureDataSolutions hunting pack, agentic-ioc-audit grades and MISP warninglists."""

import io

import pytest
from rich.console import Console

from haveibeenartexed import parsers, registry, render
from haveibeenartexed.engine import Engine
from haveibeenartexed.rules import load
from haveibeenartexed.targets import classify

SOURCES = __import__("pathlib").Path(__file__).parent / "data" / "sources"


@pytest.fixture
def full(every_source, rules_file):
    return load(rules_file)


def check(rules, value):
    return Engine(rules, offline=True).check(classify(value))


def test_defensive_networks_confidence_tiers_and_exclusions():
    parsed = parsers.parse(SOURCES / "defensivenetworks", registry.get("defensivenetworks"))
    rows = {r["value"]: r for r in parsed.rows}
    assert rows["192.0.2.60"]["confidence"] == "high"  # "confidence High" in the notes
    assert rows["192.0.2.61"]["confidence"] == "medium"
    assert rows["192.0.2.63"]["confidence"] == "low"  # a compromised victim, not ARTEX infrastructure
    assert "compromised victim host" in rows["192.0.2.63"]["context"]
    assert rows["192.0.2.64"]["confidence"] == "low"  # monitor tier
    assert "excluded.example.org" not in rows
    assert parsed.dropped["listed in the source's exclusions.csv"] == 1
    assert [c["address"] for c in parsed.consoles] == ["192.0.2.62"]
    assert rows["dn-panel.example.net"]["reporter"] == "Defensive Networks|Wiz"
    assert rows["192.0.2.60"]["report_url"] == "https://github.com/Defensive-Networks/ARTEX_IOC_FEED"


def test_defensive_networks_is_cache_only_and_credited():
    source = registry.get("defensivenetworks")
    assert source.bundled is False and "CC BY-NC" in source.licence
    assert not (parsers.__file__ and __import__("pathlib").Path(parsers.__file__).parent / "data" / "feed"
                / "defensivenetworks").exists()  # fmt: skip


def test_hunting_pack_reporter_and_report_link():
    parsed = parsers.parse(SOURCES / "securedatasolutions", registry.get("securedatasolutions"))
    first = parsed.rows[0]
    assert first["value"] == "192.0.2.70" and first["confidence"] == "high"
    assert first["reporter"] == "Example Research"
    assert first["report_url"] == "https://research.example.com/artex-report"


def test_audit_grade_is_shown_on_hits(full):
    f = check(full, "192.0.2.60")
    out = io.StringIO()
    render.finding(Console(file=out, width=200, color_system=None), f)
    assert "graded B2 by agentic-ioc-audit" in out.getvalue()


def test_expired_audit_rows_drop_one_level(full):
    ind = full.index.ip("192.0.2.61")
    assert ind.grade_expired == "2026-10-01"
    assert ind.confidence == "low"  # medium, one level lower
    assert "expired 2026-10-01" in ind.evidence(full.index.today)["expired"]


def test_audit_warninglist_hits_make_a_shared_service(full):
    f = check(full, "dn-panel.example.net")
    assert f.verdict == "no artex signal"
    assert any("tranco warninglist via agentic-ioc-audit" in s.short for s in f.signals)


def test_datacenter_and_cloud_hits_are_only_a_note(full):
    ind = full.index.ip("192.0.2.61")
    assert ind.hosting == "datacenter-ipv4, amazon-aws"


def test_misp_cdn_address_is_shared(full):
    f = check(full, "203.0.113.130")
    assert f.verdict == "no artex signal"
    assert any(s.name == "shared network" for s in f.signals)


def test_misp_cloud_range_never_lowers_a_verdict(full):
    f = check(full, "192.0.2.60")
    assert f.verdict in ("likely artex", "artex operator")
    assert any(s.name == "hosting range" and s.weight == "context" for s in f.signals)


def test_misp_domains_are_shared_services(full):
    f = check(full, "mail.svc.example.org")
    assert any("MISP warninglist" in s.short for s in f.signals)
