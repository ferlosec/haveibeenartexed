"""The mark: HAVE I BEEN over ARTEXED in block letters, ARTEX in red and ED in white."""

from __future__ import annotations

import sys
from html import escape

from rich.text import Text

from . import __author__
from .palette import RED, SHADOW_GREY, SHADOW_RED, SOFT, WHITE

NAME = "HaveIBeenArtexed"
COMMAND = "haveibeenartexed"
WHAT = "ARTEX infrastructure and activity checker"
KICKER = "H A V E   I   B E E N"

ARTEX = (
    " █████╗ ██████╗ ████████╗███████╗██╗  ██╗",
    "██╔══██╗██╔══██╗╚══██╔══╝██╔════╝╚██╗██╔╝",
    "███████║██████╔╝   ██║   █████╗   ╚███╔╝ ",
    "██╔══██║██╔══██╗   ██║   ██╔══╝   ██╔██╗ ",
    "██║  ██║██║  ██║   ██║   ███████╗██╔╝ ██╗",
    "╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝   ╚══════╝╚═╝  ╚═╝",
)
ED = (
    "███████╗██████╗ ",
    "██╔════╝██╔══██╗",
    "█████╗  ██║  ██║",
    "██╔══╝  ██║  ██║",
    "███████╗██████╔╝",
    "╚══════╝╚═════╝ ",
)
ART_WIDTH = 2 + len(ARTEX[0]) + len(ED[0])
CAPTION_WIDTH = 46


def _blocks() -> bool:
    """Whether the terminal can draw the block letters."""
    try:
        "█╗".encode(sys.stdout.encoding or "ascii")
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def _ink(row: str, solid: str, outline: str, plain: bool) -> Text:
    text = Text()
    for char in row:
        text.append(char, style="" if plain else (solid if char == "█" else outline))
    return text


def banner(version: str, width: int, *, plain: bool = False) -> Text | None:
    """The banner with its caption. Narrow windows and plain encodings get the caption alone."""
    if width < CAPTION_WIDTH:
        return None
    lines = [Text("  " + KICKER, style="" if plain else f"bold {SOFT}")]
    if width >= ART_WIDTH and _blocks():
        for left, right in zip(ARTEX, ED, strict=True):
            lines.append(
                Text("  ")
                + _ink(left, f"bold {RED}", SHADOW_RED, plain)
                + _ink(right, f"bold {WHITE}", SHADOW_GREY, plain)
            )
    else:
        lines.append(Text.assemble("  ", ("ARTEX", "" if plain else f"bold {RED}"), ("ED", "" if plain else "bold")))
    lines.append(Text())
    lines.append(Text("  " + WHAT, style="" if plain else "bold"))
    lines.append(Text(f"  v{version} | {__author__}", style="" if plain else SOFT))
    return Text("\n").join(lines)


def art_html() -> str:
    """The block letters for the web page, coloured with classes (the page's CSP allows no inline style)."""
    rows = []
    for left, right in zip(ARTEX, ED, strict=True):
        rows.append(f'<span class="red">{escape(left)}</span><span class="white">{escape(right)}</span>')
    return "\n".join(rows)
