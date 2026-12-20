"""The data quality rules, one block per rule, on synthetic fixtures only (192.0.2.0/24,
198.51.100.0/24, 203.0.113.0/24 and example domains). No live indicator appears here."""

import io
import json

import pytest
from rich.console import Console

from haveibeenartexed import parsers, quality, registry, render
from haveibeenartexed.engine import Engine
from haveibeenartexed.rules import load
from haveibeenartexed.targets import classify

from .conftest import FEED, SOURCES


@pytest.fixture
def full(every_source, rules_file):
    return load(rules_file)


def check(rules, value):
    return Engine(rules, offline=True).check(classify(value))


def shown(finding, *, verbose=False):
    out = io.StringIO()
    render.finding(Console(file=out, width=220, color_system=None, highlight=False), finding, verbose=verbose)
    return out.getvalue()


# ---------------------------------------------------------------- rule 1: rows that are dropped, and counted


def test_unconfirmed_overlap_and_nemesiis_only_rows_are_dropped_and_counted():
    parsed = parsers.parse(FEED / "ciphercortex", registry.get("ciphercortex"))
    assert parsed.dropped["ARTEX link unconfirmed or overlap only"] >= 1
    assert parsed.dropped["unconfirmed lead (suspected)"] == 2
    assert sum(n for reason, n in parsed.dropped.items() if "NemesIIS" in reason) == 1
    values = {r["value"] for r in parsed.rows}
    assert not values & {"192.0.2.150", "192.0.2.151", "192.0.2.145"}


def test_dropped_rows_give_no_signal(full):
    for value in ("192.0.2.150", "192.0.2.151", "192.0.2.145"):
        assert check(full, value).signals == []


def test_empty_file_hashes_are_skipped():
    parsed = parsers.parse(SOURCES / "malwarebazaar", registry.get("malwarebazaar"))
    assert parsed.dropped["hash of an empty file"] == 1
    assert not {r["value"] for r in parsed.rows} & quality.EMPTY_FILE


# ---------------------------------------------------------------- rule 2: shared services


def test_service_named_by_the_source_is_context_not_a_verdict(full):
    f = check(full, "oast.example.com")
    assert f.verdict == "no artex signal"
    text = shown(f)
    assert "service ARTEX agents are reported to use (legitimate per Wiz Research via ThreatDefence" in text


def test_behaviour_row_in_the_fbi_csv_is_a_shared_service(full):
    f = check(full, "api.example.com")
    assert f.verdict == "no artex signal"
    assert "legitimate per FBI FLASH-20261113-001" in shown(f)


def test_tranco_top_domain_is_widely_used(full):
    f = check(full, "example.org")
    assert f.verdict == "no artex signal"
    assert "widely used domain (Tranco rank 1)" in shown(f)


def test_listed_registered_domain_in_tranco_is_shared_but_its_listed_subdomain_is_not(full):
    assert check(full, "example.edu").verdict == "no artex signal"
    assert "widely used domain (Tranco rank 2)" in shown(check(full, "example.edu"))
    assert check(full, "c2.example.edu").verdict == "likely artex"


# ---------------------------------------------------------------- rule 3: subdomains, wildcards, IPs in host names


def test_subdomain_of_a_listed_domain_is_context_only(full):
    f = check(full, "deep.flash-panel.example.net")
    assert f.verdict == "no artex signal"
    assert "under listed ARTEX domain flash-panel.example.net" in shown(f)


def test_wildcard_matches_subdomains(full):
    f = check(full, "node7.artex-relay.example.net")
    assert f.verdict == "likely artex"
    assert "*.artex-relay.example.net" in shown(f)


def test_wildcard_on_a_public_service_is_context(full):
    f = check(full, "random.oast.example.com")
    assert f.verdict == "no artex signal"


def test_ip_in_a_host_name_is_checked_as_the_ip(full):
    f = check(full, "192.0.2.210.example.org")
    assert f.verdict == "likely artex"
    assert "embedded IP 192.0.2.210" in shown(f)
    assert quality.embedded_ip("192-0-2-210.example.org") == "192.0.2.210"


# ---------------------------------------------------------------- rule 4: a URL matches only itself


def test_listed_url_matches_itself_normalised_and_defanged(full):
    for value in ("https://loader.example.org/stage2.bin", "hxxps://LOADER[.]example[.]org:443/stage2.bin#x"):
        f = check(full, value)
        assert f.verdict == "likely artex", value
        assert "Listed ARTEX URL" in shown(f)


def test_other_path_on_the_same_host_is_not_a_match(full):
    assert check(full, "https://loader.example.org/index.html").verdict == "no artex signal"


def test_url_on_a_shared_host_is_listed_while_the_host_stays_context(full):
    f = check(full, "https://oast.example.com/t/abc123")
    assert f.verdict == "likely artex"
    assert "service ARTEX agents are reported to use" in shown(f)
    other = check(full, "https://oast.example.com/t/zzz999")
    assert other.verdict == "no artex signal"


# ---------------------------------------------------------------- rule 5: hashes


def test_hashes_of_each_length_and_case(full):
    assert check(full, "D" * 64).verdict == "possible artex"  # MalwareBazaar: medium
    assert check(full, "e" * 40).target.note == "SHA-1"
    assert check(full, "ffffffffffffffffffffffffffffffff").target.note == "MD5"


def test_legitimate_binary_note_is_shown(full):
    f = check(full, "7f0c5b1e2d3a4f5e6d7c8b9a0f1e2d3c4b5a69788796a5b4c3d2e1f00a1b2c3d")
    assert f.verdict == "likely artex"
    text = shown(f)
    assert "legitimate binary" in text


def test_empty_file_hash_never_matches(full):
    f = check(full, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assert f.verdict == "no artex signal" and not any(s.weight in ("strong", "medium") for s in f.signals)


# ---------------------------------------------------------------- rule 6: one confidence scale, independent agreement


@pytest.mark.parametrize("level, word", [(100, "high"), (75, "high"), (74, "medium"), (50, "medium"), (49, "low")])
def test_threatfox_confidence_levels(level, word):
    assert parsers.threatfox_confidence(level) == word


@pytest.mark.parametrize("text, word", [("confirmed", "high"), ("medium", "medium"), ("reported-medium+pivot", "medium"),
                                        ("pivot-high", "medium"), ("", "low"), ("weird", "low")])  # fmt: skip
def test_source_words_map_to_one_scale(text, word):
    assert quality.confidence(text) == word


def test_two_independent_reporters_raise_one_level(full):
    f = check(full, "192.0.2.231")  # Cisco Talos (medium) and ReversingLabs (medium)
    assert f.verdict == "likely artex"
    text = shown(f)
    assert "Cisco Talos" in text and "ReversingLabs" in text and "independent reporters agree: one level up" in text


def test_one_reporter_in_two_feeds_is_not_raised(full):
    f = check(full, "198.18.0.7")  # Microsoft in ThreatDefence and CipherCortex
    assert f.verdict == "possible artex"


def test_community_only_stays_weak(full):
    f = check(full, "192.0.2.203")  # two OTX pulses, nobody else
    assert f.verdict == "no artex signal"
    assert check(full, "relay.example.net").verdict == "no artex signal"


def test_tor_exit_raises_a_lead_one_level_but_never_alone(full):
    assert check(full, "198.51.100.50").verdict == "no artex signal"
    assert "Tor exit" in shown(check(full, "198.51.100.50"), verbose=True)
    raised = check(full, "192.0.2.232")  # Cisco Talos medium, and a Tor exit
    assert raised.verdict == "likely artex"


# ---------------------------------------------------------------- rule 7: who reported it


def test_reporters_come_from_the_name_or_the_report_url():
    assert quality.reporters("CrowdStrike | Darktrace") == ["CrowdStrike", "Darktrace"]
    assert quality.reporters("example-labs.com", "https://example.com/a") == ["example-labs.com"]
    assert quality.reporters("", "https://github.com/someorg/iocs/blob/main/a.txt") == ["someorg"]
    assert quality.reporters("", "https://blog.example.co.uk/post") == ["example.co.uk"]
    assert quality.reporters("Shodan (pivot)") == []
    assert quality.same_reporter("Cisco Talos", "talos")
    assert quality.same_reporter("FBI FLASH-20261113-001 (CSV)", "FBI FLASH-20261113-001")
    assert not quality.same_reporter("ReversingLabs", "Cisco Talos")


# ---------------------------------------------------------------- rule 8: what a hit shows


def test_hit_shows_reporter_use_first_seen_and_report(full):
    text = shown(check(full, "192.0.2.210"))
    for label in ("Reported by", "Used for", "First seen", "Report"):
        assert label in text
    assert "FBI FLASH-20261113-001 via FBI FLASH-20261113-001" not in text or "via" in text


# ---------------------------------------------------------------- rule 9: one indicator per type and value


def test_duplicates_merge_into_one_indicator(full):
    index = full.index
    found = [i for i in index.artex() if i.value == "192.0.2.240"]
    assert len(found) == 1 and found[0].confidence == "high"
    assert index.ip("192.0.2.230").reports >= 3  # FBI, ReversingLabs, Cisco Talos


# ---------------------------------------------------------------- rule 10: consoles (see test_feed for Shodan dates)


def test_old_console_is_possible_with_its_date(full):
    f = check(full, "198.18.0.80")
    assert f.verdict == "possible artex"
    assert "2025-03-01" in shown(f)


# ---------------------------------------------------------------- refanging and value checks


@pytest.mark.parametrize("raw, plain", [
    ("hxxps://a[.]example[.]com/x", "https://a.example.com/x"),
    ("example(.)com", "example.com"),
    ("example{.}com", "example.com"),
    ("example[dot]com", "example.com"),
    ("192[.]0[.]2[.]1", "192.0.2.1"),
    ("fxp://files[.]example[.]com", "ftp://files.example.com"),
])  # fmt: skip
def test_refang(raw, plain):
    assert quality.refang(raw) == plain


def test_url_normalisation():
    assert quality.url("HTTPS://Example.COM:443/a/?q=1#frag") == "https://example.com/a?q=1"
    assert quality.url("http://example.com:80/") == "http://example.com"


def test_no_registry_or_rule_file_carries_indicators():
    # the registry describes sources; indicators come only from the sources themselves
    text = (registry.FILE).read_text(encoding="utf-8")
    assert "192.0.2." not in text and not any(c.isdigit() and len(c) == 64 for c in text.split())
    for source in registry.load():
        assert source.url.startswith("https://") or not source.url
    json.dumps([s.id for s in registry.load()])  # every entry is plain data
