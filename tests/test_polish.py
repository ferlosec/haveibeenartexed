"""The suppression fix, the bundled demo, and the menu labels."""

from rich.console import Console

from haveibeenartexed import logs, menu
from haveibeenartexed.cli import main
from haveibeenartexed.engine import Engine
from haveibeenartexed.models import Target
from tests.conftest import ROOT

ATLAS = "Mozilla/5.0+(compatible;+ArtexeAtlasBot/1.0;++https://example.com/bot)"
FIXTURE = ROOT / "tests" / "fixtures" / "u_ex261210_artex_test.log"


def run_menu(answers, rules, monkeypatch):
    feed = iter(answers)
    monkeypatch.setattr(menu, "read_line", lambda prompt: next(feed))
    console = Console(record=True, width=140, color_system=None)
    assert menu.run(console, Engine(rules, offline=True)) == 0
    return console.export_text()


# ---------------------------------------------------------------- 1. suppression anywhere in the UA


def test_suppressed_value_matches_inside_the_user_agent(rules):
    finding = Engine(rules, offline=True).check(Target("user_agent", ATLAS))
    assert finding.verdict == "no artex signal" and finding.signals == []
    finding = Engine(rules, offline=True).check(Target("user_agent", ATLAS.replace("+", " ").upper()))
    assert finding.verdict == "no artex signal"


def test_suppressed_crawler_with_ua_flag(capsys):
    assert main(["--offline", "--plain", "--ua", ATLAS]) == 0
    assert "NO ARTEX SIGNAL" in capsys.readouterr().out


def test_suppressed_crawler_in_log_triage(rules, tmp_path):
    crawler = f"2026-12-10 09:30:00 10.0.0.5 GET /robots.txt - 443 - 192.0.2.99 {ATLAS} - 200 0 0 12\n"
    log = tmp_path / "u_ex261210.log"
    log.write_text(FIXTURE.read_text() + crawler)
    result = logs.analyse(log.read_text(), rules, source=str(log))
    assert result.server == "artexed"  # the fixture still gives ARTEXED
    crawler_hits = [f for f in result.addresses if f.target.value == "192.0.2.99"]
    assert all(f.verdict == "no artex signal" for f in crawler_hits)
    assert not [e for e in result.timeline if e.ip == "192.0.2.99"]


def test_fixture_still_artexed(rules):
    assert logs.analyse(FIXTURE.read_text(), rules, source="fixture").server == "artexed"


# ---------------------------------------------------------------- 2. the demo


def test_demo_log_ships_in_the_package():
    assert logs.DEMO.is_file()
    assert "src/haveibeenartexed/data/demo" in logs.DEMO.as_posix()


def test_demo_flag(capsys):
    assert main(["--offline", "--plain", "--demo"]) == 2
    out = capsys.readouterr().out
    assert out.startswith("Demo: a sample IIS log with an ARTEX intrusion (documentation IPs)")
    assert "ARTEXED" in out and "recon sweep" in out


def test_demo_key_matches_option_3(rules, monkeypatch):
    demo = run_menu(["d", "q"], rules, monkeypatch)
    assert "Demo: a sample IIS log with an ARTEX intrusion (documentation IPs)" in demo
    option3 = run_menu(["3", str(logs.DEMO), "", "q"], rules, monkeypatch)
    triage = demo.split("(documentation IPs)")[1].strip()
    assert triage.split("\n")[0] in option3  # the same summary line
    assert "ARTEXED" in triage and "recon sweep" in triage and "iocs.stix.json" in triage


# ---------------------------------------------------------------- 3. menu labels


def test_menu_labels_and_footer(rules, monkeypatch):
    out = run_menu(["q"], rules, monkeypatch)
    assert "[1] Check an IP, domain, URL or hash" in out
    assert "[4] Check this server (read-only)" in out and "inside mode" not in out
    assert "[d] Try a demo    [v] Verdict guide    [h] Help    [q] Quit" in out
    assert "[e] Export" not in out  # nothing to export yet


def test_export_shows_once_there_is_a_result(rules, monkeypatch):
    out = run_menu(["d", "m", "q"], rules, monkeypatch)
    assert "[d] Try a demo    [e] Export    [v] Verdict guide    [h] Help    [q] Quit" in out


def test_option_1_takes_only_an_indicator(rules, monkeypatch):
    out = run_menu(["1", "Mozilla/5.0 (X11)", "1", "not an indicator", "q"], rules, monkeypatch)
    assert out.count("is not an IP, domain, URL or hash") == 2
