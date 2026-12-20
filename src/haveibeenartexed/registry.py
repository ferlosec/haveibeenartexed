"""The source registry: sources.toml read into Source entries.

Everything the tool knows about a source (where it lives, what it provides, the key it needs, its
licence, how often it is refreshed and whether a snapshot may ship) comes from that file. The code
only adds the parsers that read each format.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from datetime import timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import config

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

FILE = Path(__file__).resolve().parent / "sources.toml"
KINDS = ("bulk", "repo", "lookup", "reference")
PROVIDES = {"ip", "domain", "url", "hash", "user_agent", "console", "shared_service", "context", "grade"}
DEFAULT_EXTENSIONS = (".txt", ".csv", ".json", ".md")
INTERVAL = re.compile(r"^(\d+)([hd])$")


@dataclass(frozen=True)
class Source:
    id: str
    name: str
    kind: str
    provides: tuple[str, ...]
    licence: str
    url: str = ""
    files: tuple[tuple[str, str], ...] = ()  # (cache name, URL)
    api: str = ""
    json: tuple[tuple[str, Any], ...] = ()
    form: tuple[tuple[str, Any], ...] = ()
    repo: str = ""
    branch: str = "main"
    extensions: tuple[str, ...] = DEFAULT_EXTENSIONS
    exclude: str = ""
    key_env: tuple[str, ...] = ()
    key_alt: tuple[str, ...] = ()
    key_optional: bool = False
    key_header: str = ""
    interval: str = "1d"
    bundled: bool = False
    parser: str = ""
    confidence: str = ""
    min_rows: int = 0
    homepage: str = ""
    signup: str = ""
    note: str = ""
    community: bool = False
    reporter: str = ""  # who publishes the rows, for sources whose rows do not name one
    extra: dict = field(default_factory=dict, hash=False, compare=False)

    # ------------------------------------------------------------ derived

    @property
    def site(self) -> str:
        if self.homepage:
            return self.homepage
        if self.repo:
            return f"https://github.com/{self.repo}"
        return self.url or self.api

    @property
    def downloads(self) -> bool:
        """Kept in the cache: bulk feeds, repositories and the downloaded reference lists."""
        return self.kind in ("bulk", "repo") or (self.kind == "reference" and bool(self.parser))

    @property
    def indicators(self) -> bool:
        """ARTEX indicators, as opposed to context."""
        return self.kind in ("bulk", "repo")

    @property
    def max_age(self) -> timedelta:
        match = INTERVAL.match(self.interval)
        if not match:
            return timedelta(days=1)
        n = int(match.group(1))
        return timedelta(hours=n) if match.group(2) == "h" else timedelta(days=n)

    @property
    def updates(self) -> str:
        """'daily', 'weekly', 'every 12 hours' or 'per lookup' for the README and option 6."""
        if self.kind == "lookup":
            return "per lookup"
        if self.id == "psl":
            return "with the package"
        days = self.max_age.days
        return {1: "daily", 7: "weekly"}.get(days, f"every {self.interval}")

    def key_values(self) -> dict[str, str | None]:
        return {var: config.key(var) for var in self.key_env}

    @property
    def needs_key(self) -> bool:
        return bool(self.key_env) and not self.key_optional

    @property
    def has_key(self) -> bool:
        if not self.key_env:
            return False
        if all(self.key_values().values()):
            return True
        return bool(self.key_alt) and all(config.key(var) for var in self.key_alt)

    @property
    def ready(self) -> bool:
        """False when the source needs a key that is not set: it is skipped quietly."""
        return not self.needs_key or self.has_key

    @property
    def key_label(self) -> str:
        """'ABUSECH_AUTH_KEY', 'CENSYS_API_ID + CENSYS_API_SECRET (or CENSYS_API_TOKEN)', or ''."""
        if not self.key_env:
            return ""
        label = " + ".join(self.key_env)
        if self.key_alt:
            label += f" (or {' + '.join(self.key_alt)})"
        return label + (" (optional)" if self.key_optional else "")

    @property
    def key(self) -> str:
        """The first key's value, for a single-key header."""
        return next((v for v in self.key_values().values() if v), "") or ""

    @property
    def tree_url(self) -> str:
        return f"https://api.github.com/repos/{self.repo}/git/trees/{self.branch}?recursive=1"

    @property
    def commits_url(self) -> str:
        return f"https://api.github.com/repos/{self.repo}/commits/{self.branch}" if self.repo else ""


def _tuple(value: Any) -> tuple:
    if value is None:
        return ()
    if isinstance(value, (list, tuple)):
        return tuple(value)
    return (value,)


def parse(data: dict[str, Any]) -> tuple[Source, ...]:
    out = []
    seen: set[str] = set()
    for entry in data.get("source", []):
        sid = str(entry["id"])
        if sid in seen:
            raise ValueError(f"sources.toml: duplicate id {sid}")
        seen.add(sid)
        kind = entry.get("kind", "bulk")
        if kind not in KINDS:
            raise ValueError(f"sources.toml: {sid}: unknown kind {kind}")
        provides = _tuple(entry.get("provides"))
        unknown = set(provides) - PROVIDES
        if unknown:
            raise ValueError(f"sources.toml: {sid}: unknown provides {', '.join(sorted(unknown))}")
        files = dict(entry.get("files") or {})
        if entry.get("url") and not files and kind != "repo":
            name = entry["url"].rsplit("/", 1)[-1].split("?", 1)[0] or "data"
            files = {name: entry["url"]}
        known = {f for f in Source.__dataclass_fields__ if f != "extra"}
        extra = {k: v for k, v in entry.items() if k not in known}
        out.append(Source(
            id=sid, name=str(entry.get("name", sid)), kind=kind, provides=provides,
            licence=str(entry.get("licence", "")), url=str(entry.get("url", "")),
            files=tuple(files.items()), api=str(entry.get("api", "")),
            json=tuple((entry.get("json") or {}).items()), form=tuple((entry.get("form") or {}).items()),
            repo=str(entry.get("repo", "")), branch=str(entry.get("branch", "main")),
            extensions=tuple(e.lower() for e in _tuple(entry.get("extensions"))) or DEFAULT_EXTENSIONS,
            exclude=str(entry.get("exclude", "")), key_env=_tuple(entry.get("key_env")),
            key_alt=_tuple(entry.get("key_alt")), key_optional=bool(entry.get("key_optional")),
            key_header=str(entry.get("key_header", "")), interval=str(entry.get("interval", "1d")),
            bundled=bool(entry.get("bundled")), parser=str(entry.get("parser", "")),
            confidence=str(entry.get("confidence", "")), min_rows=int(entry.get("min_rows", 0)),
            homepage=str(entry.get("homepage", "")), signup=str(entry.get("signup", "")),
            note=str(entry.get("note", "")), community=bool(entry.get("community")),
            reporter=str(entry.get("reporter", "")), extra=extra,
        ))  # fmt: skip
    return tuple(out)


@lru_cache(maxsize=4)
def load(path: str | None = None) -> tuple[Source, ...]:
    with Path(path or FILE).open("rb") as handle:
        return parse(tomllib.load(handle))


def get(sid: str) -> Source:
    for source in load():
        if source.id == sid:
            return source
    raise KeyError(sid)


def of_kind(*kinds: str) -> list[Source]:
    return [s for s in load() if s.kind in kinds]
