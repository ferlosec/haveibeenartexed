from rich.console import Console

from haveibeenartexed import menu
from haveibeenartexed.engine import Engine
from haveibeenartexed.logs import DEMO


def run(answers, rules, monkeypatch):
    feed = iter(answers)
    monkeypatch.setattr(menu, "read_line", lambda prompt: next(feed))
    console = Console(record=True, width=140, color_system=None)
    assert menu.run(console, Engine(rules, offline=True)) == 0
    return console.export_text()


def test_menu_and_guide(rules, monkeypatch):
    out = run(["v", "q"], rules, monkeypatch)
    assert "[3] Triage a web server log" in out
    assert "PROBABLY ARTEXED" in out and "NO ARTEX SIGNAL" in out


def test_indicator_typed_at_the_prompt(rules, monkeypatch):
    out = run(["Mozilla/5.0 (compatible; ScopeWeaver/1.4)", "q"], rules, monkeypatch)
    assert "POSSIBLE ARTEX" in out and "user agent names ScopeWeaver" in out


def test_log_option(rules, monkeypatch, tmp_path):

    out = run(["3", str(DEMO), "", "q"], rules, monkeypatch)
    assert "ARTEXED" in out and "recon sweep" in out and "iocs.stix.json" in out
    assert "A log file or a folder of logs" in out  # the syntax hint
    assert "-f is for the command line, not this prompt" in out


def test_log_prompt_takes_a_pasted_command_line(rules, monkeypatch):

    out = run(["3", f'-f "{DEMO}"', "", "q"], rules, monkeypatch)
    assert "ARTEXED" in out and "recon sweep" in out


def test_log_prompt_asks_again_after_a_bad_path(rules, monkeypatch):

    out = run(["3", "/no/such/u_ex261210.log", str(DEMO), "", "q"], rules, monkeypatch)
    assert "cannot read /no/such/u_ex261210.log" in out
    assert "recon sweep" in out  # the second try worked
    out = run(["3", "/no/such.log", "", "q"], rules, monkeypatch)
    assert "cannot read /no/such.log" in out  # an empty line goes back, no traceback


def test_log_prompt_converts_windows_paths_under_wsl(rules, monkeypatch):
    from haveibeenartexed import paths

    monkeypatch.setattr(paths, "is_wsl", lambda: True)
    monkeypatch.setattr(paths, "platform", lambda: "wsl")  # a Windows runner is "windows" before WSL is asked
    out = run(["3", r"C:\inetpub\logs\LogFiles\W3SVC1", "", "q"], rules, monkeypatch)
    assert "cannot read /mnt/c/inetpub/logs/LogFiles/W3SVC1" in out
    assert "/mnt/c/inetpub/logs/LogFiles/W3SVC1   ~/u_ex261210.log" in out  # the WSL example


def test_log_path_typed_at_the_main_prompt(rules, monkeypatch):

    out = run([str(DEMO), "q"], rules, monkeypatch)
    assert "ARTEXED" in out and "recon sweep" in out
    out = run([f"-f {DEMO.parent}", "q"], rules, monkeypatch)  # a folder, -f and all
    assert "recon sweep" in out


def test_missing_path_at_the_main_prompt_is_not_checked_as_an_indicator(rules, monkeypatch):
    out = run(["/no/such/u_ex261210.log", "q"], rules, monkeypatch)
    assert "no such file or folder: /no/such/u_ex261210.log" in out
    assert "checked as a user agent" not in out.split("no such file")[1]


def test_options_are_shown_again_after_each_action(rules, monkeypatch):
    out = run(["v", "2", "Mozilla/5.0", "q"], rules, monkeypatch)
    after_guide = out.split("ARTEX OPERATOR", 1)[1]
    assert after_guide.count("[1] Check an IP, domain, URL or hash") == 2  # after option v and after option 2


def test_launch_heading_has_no_rules_line(rules, monkeypatch):
    out = run(["q"], rules, monkeypatch)
    assert "ARTEX indicators from" not in out


def test_log_option_follows_one_address(rules, monkeypatch):

    log = f'"{DEMO}"'  # quotes are fine too
    out = run(["3", log, "203.0.113.77", "q"], rules, monkeypatch)
    assert "203.0.113.77" in out and "198.51.100.23" not in out
    out = run(["3", log, "not-an-ip", "q"], rules, monkeypatch)
    assert "not-an-ip is not an IP address" in out


def test_help_shows_command_line_syntax(rules, monkeypatch):
    out = run(["h", "q"], rules, monkeypatch)
    assert "haveibeenartexed -f u_ex261210.log --ip 198.51.100.23" in out
    assert 'haveibeenartexed -f "C:\\Web Logs\\u_ex261210.log"' in out


def test_export(rules, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    run(["2", "HexStrike/1.0", "e", "q"], rules, monkeypatch)
    saved = list(tmp_path.glob("haveibeenartexed-*/*"))
    assert {p.name for p in saved} == {"report.html", "timeline.csv", "iocs.stix.json"}
