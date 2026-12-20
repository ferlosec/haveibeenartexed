"""ARTEX console fingerprints, read from the sources and translated for each scan engine.

The fingerprints are the published Shodan queries in ThreatDefence's exposure/shodan-queries.csv
(framework artex), plus page_title and certificate from rules/iocs.toml when they are filled in. Only
the positive terms of a query are kept (page title, page HTML, favicon hash, certificate name); each
engine writes them in its own syntax, and a fingerprint an engine cannot express is skipped for it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from . import feed, parsers, registry

TERM = re.compile(r'(?<![-\w.])(http\.title|http\.html|http\.favicon\.hash|ssl\.cert\.subject\.cn):("[^"]*"|\S+)')
KINDS = {"http.title": "title", "http.html": "html", "http.favicon.hash": "favicon", "ssl.cert.subject.cn": "cert"}


@dataclass(frozen=True)
class Fingerprint:
    matched_on: str  # 'page title', 'ScopeWeaver title', as the source labels it
    terms: tuple[tuple[str, str], ...]  # (title|html|favicon|cert, value), all must match


def parse_query(matched_on: str, query: str) -> list[Fingerprint]:
    """The positive terms of one query. A favicon term listing several hashes gives one fingerprint per hash."""
    terms, hashes = [], []
    for m in TERM.finditer(query):
        kind, value = KINDS[m.group(1)], m.group(2).strip('"')
        if kind == "favicon":
            hashes += [h for h in value.split(",") if h]
        elif value:
            terms.append((kind, value))
    if hashes:
        return [Fingerprint(matched_on, (*terms, ("favicon", h))) for h in hashes]
    return [Fingerprint(matched_on, tuple(terms))] if terms else []


def load(rules=None) -> list[Fingerprint]:  # noqa: ANN001
    """Every fingerprint the current ThreatDefence copy and the local rules give."""
    out: list[Fingerprint] = []
    found = feed.folder_for(registry.get("threatdefence"))
    if found:
        for q in parsers.shodan_queries(found[0]):
            out += parse_query(q.get("matched_on", ""), q.get("query", ""))
    console = (rules.raw.get("console", {}) if rules is not None else {}) or {}
    if console.get("page_title"):
        out.append(Fingerprint("page title (local rules)", (("title", str(console["page_title"])),)))
    if console.get("certificate"):
        out.append(Fingerprint("certificate (local rules)", (("cert", str(console["certificate"])),)))
    return list(dict.fromkeys(out))


def titles(fingerprints: list[Fingerprint]) -> list[str]:
    return [v for fp in fingerprints for k, v in fp.terms if k == "title"]


# Each engine's syntax: kind -> template, and how terms are joined. A kind missing from a table is a
# fingerprint that engine cannot search, so it is skipped there.
SYNTAX: dict[str, tuple[dict[str, str], str]] = {
    "fofa": ({"title": 'title="{v}"', "html": 'body="{v}"', "favicon": 'icon_hash="{v}"',
              "cert": 'cert.subject.cn="{v}"'}, " && "),
    "zoomeye": ({"title": 'title="{v}"', "html": 'http.body="{v}"', "favicon": 'iconhash="{v}"',
                 "cert": 'ssl.cert.subject.cn="{v}"'}, " && "),
    "hunter_how": ({"title": 'web.title="{v}"', "html": 'web.body="{v}"'}, " AND "),
    "netlas": ({"title": 'http.title:"{v}"', "html": 'http.body:"{v}"',
                "cert": 'certificate.subject.common_name:"{v}"'}, " AND "),
    "onyphe": ({"title": 'app.http.title:"{v}"'}, " "),
    "criminalip": ({"title": 'title: "{v}"'}, " "),
    "urlscan": ({"title": 'page.title:"{v}"'}, " AND "),
}  # fmt: skip


def translate(engine: str, fp: Fingerprint) -> str | None:
    """The fingerprint in the engine's query syntax, or None when it uses a term the engine has no filter for."""
    table, join = SYNTAX[engine]
    if any(kind not in table for kind, _ in fp.terms):
        return None
    parts = [table[kind].format(v=value.replace('"', '\\"')) for kind, value in fp.terms]
    if engine == "onyphe":
        parts.insert(0, "category:datascan")
    return join.join(parts)
