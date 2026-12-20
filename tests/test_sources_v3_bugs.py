"""Regression tests: merged totals per source, option 6 layout, command lines at the menu, whole-token names."""

import io

import pytest
from rich.console import Console

from haveibeenartexed import menu, quality, render
from haveibeenartexed.engine import Engine
from haveibeenartexed.rules import load
from haveibeenartexed.targets import classify


@pytest.fixture
def full(every_source, rules_file):
    return load(rules_file)


def test_per_source_counts_come_from_the_merged_index(full):
    index = full.index
    listed, only = index.per_source()
    merged = index.totals()
    ips = {i.value for i in index.artex() if i.type in ("ipv4", "ipv6")}
    assert merged["ip"] == len(ips)
    for feed_id, counts in listed.items():
        assert counts["ip"] <= merged["ip"]  # a source never shows more unique IPs than the merged index
        assert sum(only.get(feed_id, {}).values()) <= sum(counts.values())
    assert len(index.contributing()) <= len(index.feed.names)


def test_empty_repositories_are_not_counted_as_sources(full):
    index = full.index
    assert all(sum(index.per_source()[0].get(f, {}).values()) for f in index.contributing())
    assert f"from {len(index.contributing())} source" in index.describe()


def test_option_6_puts_rows_on_their_own_line(full):
    out = io.StringIO()
    render.sources(Console(file=out, width=100, color_system=None), full)
    text = out.getvalue()
    assert "IP " in text and " · " in text
    assert "only here" in text or "all also in other sources" in text
    assert "\n\n\n" not in text  # no stray blank lines
    assert all(len(line) <= 100 for line in text.splitlines())


def run(answers, rules, monkeypatch):
    feed = iter(answers)
    monkeypatch.setattr(menu, "read_line", lambda prompt: next(feed))
    console = Console(record=True, width=140, color_system=None)
    assert menu.run(console, Engine(rules, offline=True)) == 0
    return console.export_text()


def test_command_lines_at_the_menu_run_the_option(rules, monkeypatch):
    out = run(["--demo", "q"], rules, monkeypatch)
    assert "recon sweep" in out
    out = run(["haveibeenartexed --update", "q"], rules, monkeypatch)
    assert "offline (--offline)" in out  # option 7, which says it does nothing offline
    out = run(["--shodan", "q"], rules, monkeypatch)
    assert "that's a command-line option, run it outside the menu" in out
    assert "checked as a user agent" not in out


def test_minus_f_at_the_menu_triages_that_log(rules, monkeypatch):
    from haveibeenartexed.logs import DEMO

    out = run([f"haveibeenartexed -f {DEMO}", "q"], rules, monkeypatch)
    assert "recon sweep" in out


@pytest.mark.parametrize(("text", "hit"), [
    ("ARTeX/1.0", True), ("artex-verify/1.0", True), ("x ARTEX", True),
    ("haveibeenartexed/0.2", False), ("partexpo", False), ("artexed", False),
])  # fmt: skip
def test_names_are_whole_tokens(text, hit):
    assert bool(quality.token("ARTEX").search(text)) is hit


def test_disguised_names_are_whole_tokens_too():
    assert quality.disguised("ARTEX").search("A.R.T.3.X scanner")
    assert not quality.disguised("ARTEX").search("haveibeenartexed")


def test_wildcard_names_must_be_tokens(full):
    finding = Engine(full, offline=True).check(classify("Mozilla/5.0 haveibeenartexed/0.2", hint="user_agent"))
    assert not any("ARTEX" in s.short and "names" in s.short for s in finding.signals)
    assert not any(s.name == "ARTEX user agent in the feed" for s in finding.signals)
