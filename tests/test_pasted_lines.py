"""A log line pasted where an indicator or a user agent is expected, and the log formats around it."""

import pytest
from rich.console import Console

from haveibeenartexed import cli, feed, logs, menu
from haveibeenartexed.engine import Engine
from tests.conftest import ROOT

LINE = (
    '2026-12-18T14:22:09.412Z 185.220.101.44 - - "GET /zzz-nonexistent-xyz123 HTTP/1.1" 404 512 "-" '
    '"Mozilla/5.0 (spa-api-recon spider)"'
)
FIXTURE = ROOT / "tests" / "fixtures" / "u_ex261210_artex_test.log"
REAL_FEED = ROOT / "src" / "haveibeenartexed" / "data" / "feed"


@pytest.fixture(autouse=True)
def real_feed(monkeypatch):
    """The shipped feed snapshot: it lists the user agent and the path markers in LINE."""
    from haveibeenartexed.rules import load

    monkeypatch.setattr(feed, "BUNDLED", REAL_FEED)
    load.cache_clear()


def run(answers, rules, monkeypatch):
    feed = iter(answers)
    monkeypatch.setattr(menu, "read_line", lambda prompt: next(feed))
    console = Console(record=True, width=160, color_system=None)
    assert menu.run(console, Engine(rules, offline=True)) == 0
    return console.export_text()


def _addresses(report):
    return {f.target.value: f.verdict for f in report.addresses}


def test_iso_timestamp_line_is_parsed_and_its_time_used(rules):
    report = logs.analyse(LINE, rules)
    assert report.requests == 1 and report.first == "2026-12-18 14:22:09"
    assert report.server == "artex knocked"
    assert _addresses(report) == {"185.220.101.44": "likely artex"}


def test_leading_iso_time_wins_over_the_bracketed_one(rules):
    line = ('2026-12-18T14:22:09+02:00 198.51.100.9 - - [01/Jan/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" '
            '"curl/8.0"')  # fmt: skip
    requests, skipped, _ = logs.parse(line)
    assert skipped == 0 and str(requests[0].when) == "2026-12-18 12:22:09"


def test_line_at_the_main_prompt(rules, monkeypatch):
    out = run([LINE, "", "q"], rules, monkeypatch)
    assert "Looks like a log line, triaging it" in out
    assert "ARTEX KNOCKED" in out and "185.220.101.44" in out and "LIKELY ARTEX" in out
    assert "NO ARTEX SIGNAL" not in out


def test_several_lines_at_the_main_prompt(rules, monkeypatch):
    second = LINE.replace("185.220.101.44", "198.51.100.88").replace("14:22:09", "14:23:00")
    out = run([LINE, second, "", "q"], rules, monkeypatch)
    assert "2 requests | 2 IPs" in out and "198.51.100.88" in out


def test_line_at_the_ua_prompt(rules, monkeypatch):
    out = run(["2", LINE, "", "q"], rules, monkeypatch)
    assert "Looks like a log line" in out and "ARTEX KNOCKED" in out


def test_quoted_user_agent_at_the_ua_prompt(rules, monkeypatch):
    out = run(["2", '  "Mozilla/5.0 (spa-api-recon spider)"  ', "q"], rules, monkeypatch)
    assert "LIKELY ARTEX" in out


def test_same_line_from_a_file(rules, tmp_path, capsys):
    log = tmp_path / "one.log"
    log.write_text(LINE + "\n", encoding="utf-8")
    code = cli.main(["--offline", "--plain", "-f", str(log)])
    out = capsys.readouterr().out
    assert "ARTEX KNOCKED" in out and "LIKELY ARTEX" in out
    assert code == 1


def test_junk_gives_no_verdict_and_exit_2(tmp_path, capsys):
    junk = tmp_path / "junk.log"
    junk.write_text("hello\nthis is not a log\n12345\n", encoding="utf-8")
    code = cli.main(["--offline", "--plain", "-f", str(junk)])
    out = capsys.readouterr().out
    assert "no web server log lines found" in out
    assert "NOT ARTEXED" not in out and "ARTEXED" not in out
    assert code == 2


def test_skipped_lines_are_counted(rules):
    report = logs.analyse(LINE + "\nnot a log line\nnor this\n", rules)
    assert report.requests == 1 and report.skipped_lines == 2
    assert "2 lines skipped: not a web server log line" in report.notes


def test_each_marker_once_on_the_timeline(rules):
    report = logs.analyse(LINE, rules)
    markers = [e.what for e in report.timeline if "marker" in e.what]
    assert markers == ["request carries ARTEX marker /zzz-nonexistent-xyz123"]


def test_fixture_log_is_still_artexed(rules):
    text, source = logs.read(str(FIXTURE))
    assert logs.analyse(text, rules, source=source).server == "artexed"
