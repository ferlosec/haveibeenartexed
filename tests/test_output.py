import json
from pathlib import Path

from rich.console import Console

from haveibeenartexed import render, report
from haveibeenartexed.cli import main
from haveibeenartexed.logs import analyse
from haveibeenartexed.web import page


def test_terminal_strips_control_characters(rules):
    from haveibeenartexed.engine import Engine
    from haveibeenartexed.models import Target

    console = Console(record=True, width=120)
    render.finding(console, Engine(rules, offline=True).check(Target("user_agent", "ARTEX\x1b[2J/1.0")))
    assert "\x1b[2J" not in console.export_text()


def test_html_escapes(attack_log, rules):
    hostile = attack_log.replace("ARTEX/2.1", "<script>alert(1)</script>ARTEX/2.1")
    html = report.to_html([analyse(hostile, rules)])
    assert "<script>" not in html and "&lt;script&gt;" in html


def test_json_report(attack_log, rules):
    data = json.loads(report.to_json([analyse(attack_log, rules)], rules.updated))
    assert data["results"][0]["result"] == "log" and data["results"][0]["server"] == "artexed"


def test_cli_exit_codes(capsys):
    assert main(["--offline", "--plain", "8.8.8.8"]) == 0
    capsys.readouterr()
    assert main(["--offline", "--plain", "--json", "--ua", "HexStrike/1.0"]) == 0
    out = capsys.readouterr().out
    assert json.loads(out)["results"][0]["verdict"] == "possible artex"


def test_page_has_no_script():
    html = page.head() + page.header() + page.form() + page.footer()
    assert "<script" not in html


def test_log_triage_prints_no_actions(attack_log, rules):
    """The numbered actions are left out of every human view of a log, but stay in JSON."""
    result = analyse(attack_log, rules)
    assert result.actions and result.actions[0] == "isolate the server"
    for verbose in (False, True):
        out = Console(width=160, record=True, color_system=None)
        render.log_report(out, result, verbose=verbose)
        text = out.export_text()
        assert "Actions" not in text and "isolate the server" not in text
    for html in (page.log_card(result), report.to_html([result])):
        assert "isolate the server" not in html and ">Actions<" not in html
    data = json.loads(report.to_json([result], rules.updated))
    assert data["results"][0]["actions"][0] == "isolate the server"


LOG = str(Path(__file__).resolve().parent.parent / "src" / "haveibeenartexed" / "data" / "demo" / "u_ex261210.log")


def test_cli_log_triage_prints_no_actions(capsys):
    main(["--offline", "--plain", "-f", LOG])
    assert "isolate the server" not in capsys.readouterr().out
    main(["--offline", "--plain", "-v", "-f", LOG])
    assert "isolate the server" not in capsys.readouterr().out
    main(["--offline", "--json", "-f", LOG])
    assert "isolate the server" in capsys.readouterr().out


def _text(draw, *args, **kwargs):
    out = Console(width=200, record=True, color_system=None)
    draw(out, *args, **kwargs)
    return out.export_text()


def test_no_next_section_and_no_key_only_with_verbose(rules, documentation_is_public):
    from haveibeenartexed.engine import Engine
    from haveibeenartexed.models import Target

    for value, kind in (("198.18.0.5", "ip"), ("203.0.113.34", "ip"), ("artex-enrich/1.0", "user_agent")):
        f = Engine(rules).check(Target(kind, value))
        plain = _text(render.finding, f)
        assert "Next" not in plain and "block at the edge" not in plain and "haveibeenartexed -f" not in plain
        assert "no key" not in plain and "not checked" not in plain
        assert "no key" not in page.card(f) and "Next" not in page.card(f)
        # the one exception: an IP no list has, with no key able to look at it live
        assert ("Live console checks need a scan-engine key" in plain) == (value == "203.0.113.34")
    f = Engine(rules).check(Target("ip", "203.0.113.34"))  # public: keyed sources are skipped
    verbose = _text(render.finding, f, verbose=True)
    assert "not checked (no key): " in verbose and "shodan" in verbose.split("not checked (no key): ")[1]


def test_server_check_prints_no_remediation(tmp_path, rules):
    from haveibeenartexed.inside import check

    (tmp_path / "inetpub" / "wwwroot" / "aspnet_client").mkdir(parents=True)
    (tmp_path / "inetpub" / "wwwroot" / "aspnet_client" / "inject_memshell.aspx").write_text("<%@ Page %>")
    r = check(str(tmp_path), rules)
    assert r.verdict != "not artexed" and r.checklist
    for verbose in (False, True):
        text = _text(render.server_report, r, verbose=verbose)
        assert "Actions" not in text and "isolate" not in text.lower()
    html = report.to_html([r])
    assert ">Actions<" not in html and r.checklist[0] not in html
    assert json.loads(report.to_json([r], rules.updated))["results"][0]["checklist"] == list(r.checklist)


def test_help_explains_log_syntax(capsys):
    import pytest

    with pytest.raises(SystemExit) as done:
        main(["--help"])
    assert done.value.code == 0
    text = capsys.readouterr().out
    assert "log triage (IIS W3C, nginx and Apache common or combined)" in text
    assert "haveibeenartexed -f u_ex261210.log --ip 198.51.100.23" in text
    assert "cat access.log | haveibeenartexed -" in text


def test_usage_errors_explain_the_syntax(capsys):
    import pytest

    for argv, hint in (
        (["--ip", "198.51.100.23"], "add -f PATH"),
        (["-f", LOG, "--ip", "nope"], "--ip needs an IP address"),
        (["--shodan"], "--update --shodan"),
        (["--root", "E:\\"], "--server --root"),
    ):
        with pytest.raises(SystemExit) as done:
            main(argv)
        assert done.value.code == 3
        assert hint in capsys.readouterr().err


def test_missing_log_says_how(capsys):
    assert main(["--offline", "--plain", "-f", "no-such-file.log"]) == 3
    assert "-f takes a log file or a folder of logs" in capsys.readouterr().out
