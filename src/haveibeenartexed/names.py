"""ARTEX and the names of its forks, learned from the sources, never listed in the code.

The names come from rows the sources attribute to ARTEX: ThreatDefence indicators whose framework
column is artex, and AOF tracker entries for the artex tool. Inside those rows a fork is named in the
sources' own words: "Pojun (ARTEX fork)", "the AntiFox fork", "Renamed ARTEX build (ScopeWeaver)".
The list is rebuilt whenever those files change, so a fork a source starts tracking is picked up at
the next update: vendor repositories are searched for it, and user agents are labelled with it.
"""

from __future__ import annotations

import csv
import io
import json
import re
from functools import lru_cache
from pathlib import Path

BASE = "ARTEX"  # the framework this tool is about: a name, not an indicator
NAME = r"([A-Z][A-Za-z0-9]{2,}(?:-[A-Za-z0-9]+)?)"
FORK_WORDING = (
    re.compile(NAME + r"\s*\(ARTEX fork\)"),
    re.compile(r"\bthe " + NAME + r" fork\b"),
    re.compile(r"Renamed ARTEX build \(" + NAME + r"\)"),
    re.compile(NAME + r" fork (?:console|build|repository)"),
    re.compile(NAME + r",? an ARTEX fork"),
)
NOT_NAMES = {"artex", "the", "this", "that", "upstream", "public", "english", "korean", "chinese", "spanish",
             "japanese", "global", "docker", "codex", "opencode", "claude"}  # fmt: skip


def learn(texts: list[str]) -> dict[str, str]:
    """{'antifox': 'AntiFox', ...} from text that names forks in the sources' wording."""
    found: dict[str, str] = {}
    for text in texts:
        for rx in FORK_WORDING:
            for m in rx.finditer(text or ""):
                name = m.group(1)
                if name.lower() not in NOT_NAMES and len(name) >= 3:
                    found.setdefault(name.lower(), name)
    return found


def _texts(threatdefence: Path | None, aof: Path | None) -> list[str]:
    texts: list[str] = []
    if threatdefence and (threatdefence / "indicators.csv").is_file():
        reader = csv.DictReader(io.StringIO((threatdefence / "indicators.csv").read_text(encoding="utf-8")))
        for r in reader:
            if "artex" in (r.get("framework") or "").lower().split():
                texts += [r.get("context") or "", r.get("actor") or "", r.get("value") or ""]
    if aof and (aof / "user-agents.json").is_file():
        try:
            data = json.loads((aof / "user-agents.json").read_text(encoding="utf-8"))
        except ValueError:
            data = {}
        for e in data.get("user_agents") or []:
            if isinstance(e, dict) and str(e.get("tool", "")).lower() == "artex":
                texts += [str(e.get("notes") or ""), str(e.get("ua") or "")]
        for t in data.get("tools") or []:
            if isinstance(t, dict) and re.search(r"\bARTEX fork\b|\bfork of ARTEX\b", str(t.get("notes") or "")):
                texts.append(f"{t.get('name', '')} (ARTEX fork)")
    return texts


@lru_cache(maxsize=4)
def _cached(td: str, td_mtime: float, aof: str, aof_mtime: float) -> dict[str, str]:
    return learn(_texts(Path(td) if td else None, Path(aof) if aof else None))


_KNOWN: dict[str, str] | None = None


def reset() -> None:
    """Forget the learned names: called when sources load or update, so the next use rereads them."""
    global _KNOWN  # noqa: PLW0603
    _KNOWN = None


def forks() -> dict[str, str]:
    """The fork names the cached (or bundled) ThreatDefence and AOF copies give, rebuilt when they change."""
    global _KNOWN  # noqa: PLW0603
    if _KNOWN is None:
        _KNOWN = _read()
    return _KNOWN


def _read() -> dict[str, str]:
    from . import feed, registry

    folders = []
    for source_id, name in (("threatdefence", "indicators.csv"), ("aof", "user-agents.json")):
        try:
            found = feed.folder_for(registry.get(source_id))
        except KeyError:
            found = None
        path = found[0] if found else None
        stamp = (path / name).stat().st_mtime if path and (path / name).is_file() else 0.0
        folders += [str(path or ""), stamp]
    return _cached(*folders)


def all_names() -> list[str]:
    """ARTEX first, then its forks, lower case."""
    return [BASE.lower(), *sorted(forks())]


def path_pattern() -> re.Pattern[str]:
    """A file path about ARTEX or a fork: the name as a whole token ('artex-iocs.csv', 'AntiFox/'),
    never inside another word ('haveibeenartexed')."""
    alternatives = "|".join(re.escape(n) for n in all_names())
    return re.compile(rf"(?<![a-z])(?:{alternatives})(?![a-z])", re.I)
