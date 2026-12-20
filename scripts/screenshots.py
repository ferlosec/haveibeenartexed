"""Render the README screenshots in docs/images/ as SVG, from synthetic data only.

    python scripts/screenshots.py

Uses the fixture sources in tests/data/ (documentation addresses and example domains), never the
live index, so no real indicator appears in a screenshot. The animated demo is docs/demo.tape,
rendered with vhs: `vhs docs/demo.tape`.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

scratch = Path(tempfile.mkdtemp())
os.environ["XDG_CACHE_HOME"] = str(scratch / "cache")
os.environ["XDG_CONFIG_HOME"] = str(scratch / "config")
os.environ["HAVEIBEENARTEXED_NO_UPDATE"] = "1"

from rich.console import Console  # noqa: E402
from rich.terminal_theme import TerminalTheme  # noqa: E402

from haveibeenartexed import __version__, art, feed, logs, menu, render  # noqa: E402
from haveibeenartexed.engine import Engine  # noqa: E402
from haveibeenartexed.rules import load  # noqa: E402
from haveibeenartexed.targets import classify  # noqa: E402

OUT = ROOT / "docs" / "images"
DEMO = ROOT / "src" / "haveibeenartexed" / "data" / "demo" / "u_ex261210.log"
THEME = TerminalTheme(
    (12, 12, 14), (236, 236, 236),
    [(12, 12, 14), (229, 72, 77), (70, 167, 88), (255, 197, 61), (0, 144, 255), (142, 78, 198), (5, 162, 194),
     (187, 187, 187)],
    [(85, 85, 85), (255, 99, 105), (99, 193, 114), (255, 214, 102), (82, 169, 255), (171, 119, 221), (61, 189, 214),
     (255, 255, 255)],
)  # fmt: skip


def console(width: int = 104) -> Console:
    return Console(record=True, width=width, force_terminal=True, color_system="truecolor", file=open(os.devnull, "w"))  # noqa: SIM115


def save(c: Console, name: str, title: str) -> None:
    path = OUT / f"{name}.svg"
    c.save_svg(str(path), title=title, theme=THEME)
    print(path)


def main() -> None:
    bundle = scratch / "bundle"
    shutil.copytree(ROOT / "tests" / "data" / "feed", bundle)
    shutil.copytree(ROOT / "tests" / "data" / "sources", bundle, dirs_exist_ok=True)
    feed.BUNDLED = bundle
    rules = load(str(ROOT / "rules" / "iocs.toml"))
    engine = Engine(rules, offline=True)

    c = console()
    c.print()
    c.print(art.banner(__version__, c.width))
    c.print()
    menu.show_menu(c)
    save(c, "main-menu", "haveibeenartexed")

    c = console()
    c.print(Text_prompt("flash-panel[.]example[.]net"))
    render.finding(c, engine.check(classify("flash-panel[.]example[.]net")))
    c.print(Text_prompt("oast.example.com"))
    render.finding(c, engine.check(classify("oast.example.com")))
    save(c, "indicator-verdict", "haveibeenartexed: option 1")

    c = console()
    text, source = logs.read(str(DEMO))
    render.log_report(c, logs.analyse(text, rules, source=source), exports=False)
    save(c, "log-triage", "haveibeenartexed --demo")

    c = console(120)
    render.sources(c, rules)
    save(c, "sources", "haveibeenartexed --sources")

    c = console()
    render.guide(c)
    save(c, "verdict-guide", "haveibeenartexed --guide")


def Text_prompt(value: str):  # noqa: ANN201, N802
    from rich.text import Text

    return Text.assemble(("ioc> ", "grey62"), value, "\n")


if __name__ == "__main__":
    main()
