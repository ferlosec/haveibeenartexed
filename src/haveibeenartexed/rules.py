"""The indicator rules: a TOML file with a dated source on every entry.

The copy in the repo (rules/iocs.toml) wins over the one bundled in the package, so a checkout
can be updated with git pull. --rules PATH loads another file.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import pickle  # noqa: S403  (only our own index cache, in the user's cache folder)
import re
import sys
from dataclasses import dataclass, field
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import __version__, feed
from .indicators import Index

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

HERE = Path(__file__).resolve().parent
CANDIDATES = (
    HERE.parent.parent / "rules" / "iocs.toml",  # a checkout
    HERE / "data" / "iocs.toml",  # an installed package
)
STALE_DAYS = 30


@dataclass
class Rules:
    path: Path
    raw: dict[str, Any]
    networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, dict]] = field(default_factory=list)
    index: Index = field(default_factory=Index)  # the upstream feed with these rules on top

    def __post_init__(self) -> None:
        for entry in self.raw.get("range", []):
            self.networks.append((ipaddress.ip_network(entry["cidr"], strict=False), entry))

    def get(self, key: str) -> list[dict]:
        return self.raw.get(key, [])

    @property
    def updated(self) -> str:
        return self.raw.get("meta", {}).get("updated", "unknown")

    @property
    def console(self) -> dict:
        return self.raw.get("console", {})

    @property
    def strong_words(self) -> list[str]:
        return self.raw.get("keywords", {}).get("strong", [])

    @property
    def related_words(self) -> list[str]:
        return self.raw.get("keywords", {}).get("related", [])

    @property
    def tooling(self) -> list[str]:
        return self.raw.get("tooling", {}).get("user_agents", [])

    def ip(self, value: str) -> list[dict]:
        """Rule entries that name this address, exactly or by range."""
        hits = [e for e in self.get("ip") if e["value"] == value]
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return hits
        return hits + [e for net, e in self.networks if address.version == net.version and address in net]

    def keyword(self, text: str) -> tuple[str | None, str | None]:
        """The first strong, then related, keyword in a piece of intel text."""
        from . import names, quality

        words = list(dict.fromkeys([*self.strong_words, *names.forks().values()]))  # forks the sources name
        strong = next((w for w in words if quality.token(w).search(text)), None)
        related = next((w for w in self.related_words if quality.token(w).search(text)), None)
        return strong, related

    def file_rules(self) -> list[tuple[dict, re.Pattern | None]]:
        return [(e, re.compile(e["regex"]) if "regex" in e else None) for e in self.get("file")]

    def age(self, today: date | None = None) -> int | None:
        try:
            return ((today or date.today()) - date.fromisoformat(self.updated)).days
        except ValueError:
            return None

    def stale(self) -> bool:
        age = self.age()
        return age is None or age > STALE_DAYS

    def unverified(self) -> int:
        count = 0
        for value in self.raw.values():
            items = value if isinstance(value, list) else [value]
            count += sum(1 for i in items if isinstance(i, dict) and i.get("verified") is False)
        return count


def _read(path: Path) -> Rules:
    with path.open("rb") as handle:
        return Rules(path, tomllib.load(handle))


def reindex(rules: Rules) -> Rules:
    """Pick up a freshly downloaded feed without reloading the local rules."""
    return _indexed(rules)


INDEX_CACHE = "index.pickle"


def _stamp(path: Path) -> str:
    try:
        st = path.stat()
    except OSError:
        return f"{path}:-"
    return f"{path}:{st.st_mtime_ns}:{st.st_size}"


def _index_key(rules: Rules) -> str:
    """Everything the built index depends on: the feeds, the rules file, the date and the code."""
    parts = [__version__, date.today().isoformat(), _stamp(rules.path)]
    code = (
        "indicators.py",
        "feed.py",
        "parsers.py",
        "quality.py",
        "registry.py",
        "rules.py",
        "sources.toml",
        "fingerprints.py",
        "names.py",
    )
    parts += [_stamp(HERE / name) for name in code]
    for base in (feed.cache(), feed.BUNDLED):
        if base.is_dir():
            parts += sorted(_stamp(p) for p in base.rglob("*") if p.is_file() and p.name != INDEX_CACHE)
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()


def _indexed(rules: Rules) -> Rules:
    """Build the index, or reuse the one built last time when nothing it depends on has changed.

    Building it parses every feed (about a quarter of a second); the saved copy loads ten times faster.
    """
    path = feed.cache() / INDEX_CACHE
    key = _index_key(rules)
    try:
        with path.open("rb") as handle:
            saved_key, index = pickle.load(handle)  # noqa: S301  (written by us, below)
        if saved_key == key and isinstance(index, Index):
            rules.index = index
            return rules
    except Exception:  # noqa: BLE001, S110  (missing, old or damaged: build it again)
        pass
    rules.index = Index.build(feed.load(), rules.raw)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_name(f"{INDEX_CACHE}.{os.getpid()}.tmp")
        with temp.open("wb") as handle:
            pickle.dump((key, rules.index), handle, protocol=pickle.HIGHEST_PROTOCOL)
        os.replace(temp, path)
    except OSError:
        pass  # a read-only cache folder only costs speed
    return rules


@lru_cache(maxsize=4)
def load(path: str | None = None) -> Rules:
    """The rules: a given file, or else the newest of the downloaded copy and the shipped one."""
    if path:
        return _indexed(_read(Path(path)))
    from .config import HOME

    found = [_read(p) for p in (HOME / "iocs.toml", *CANDIDATES) if p.is_file()]
    if not found:
        raise FileNotFoundError("No rules file found. Pass --rules PATH.")
    return _indexed(max(found, key=lambda r: r.updated))  # the first, on a tie
