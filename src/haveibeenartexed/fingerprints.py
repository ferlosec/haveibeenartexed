"""ARTEX console markers, built from the sources on every update and matched against scanner records.

Nothing here is a fixed list. The markers come from:

- ThreatDefence exposure/shodan-queries.csv (framework artex): each published query is split into its
  positive terms. ``http.title`` is a page title, ``http.html`` page HTML, ``http.favicon.hash`` a
  favicon (one marker per hash), ``ssl.cert.subject.cn`` a certificate name, a quoted ``realm="..."``
  a basic-auth realm, and a bare quoted header name a response header. Negated terms are ignored.
  ``title_contains``, when set and not already a term, is a page title marker too.
- CipherCortex HOSTS.md: console titles of the form "<known name> — <ending>" from pivot rows whose
  ending is not already a marker. Those are learned from one source's table, so they are probable.
- CipherCortex iocs.csv: ``tls_cert_cn`` rows about the ARTEX panel or console.

A query labelled "(probable)", and every realm, header and certificate marker, is a medium signal;
page title, HTML and favicon markers are strong. Each marker keeps its source.
"""

from __future__ import annotations

import csv
import io
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

KIND_NAMES = {"title": "page title", "html": "page HTML", "favicon": "favicon hash", "realm": "auth realm",
              "header": "response header", "cert": "certificate CN"}  # fmt: skip
STRONG_KINDS = ("title", "html", "favicon")
FIELDS = {"http.title": "title", "http.html": "html", "http.favicon.hash": "favicon", "ssl.cert.subject.cn": "cert"}
TOKEN = re.compile(r'(-?)(?:([a-z][a-z.]*):)?("(?:\\.|[^"\\])*"|\S+)', re.I)
HEADER_NAME = re.compile(r"^[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+$")
TITLE_SPLIT = re.compile(r"^\s*(.{1,40}?)\s+(?:—|–|-)\s+(.{4,80}?)\s*$|^\s*(.{1,40}?):\s+(.{4,80}?)\s*$")


@dataclass(frozen=True)
class Fingerprint:
    matched_on: str  # the source's label: 'page title', 'ScopeWeaver title', 'basic auth realm (probable)'
    terms: tuple[tuple[str, str], ...]  # (kind, value): every term must match
    source: str = "threatdefence"  # source id
    probable: bool = False
    query: str = ""  # the published Shodan query it came from, negations included

    @property
    def kind(self) -> str:
        return self.terms[-1][0]

    @property
    def strong(self) -> bool:
        return not self.probable and all(k in STRONG_KINDS for k, _ in self.terms)

    @property
    def confidence(self) -> str:
        return "high" if self.strong else "medium"

    @property
    def text(self) -> str:
        return " + ".join(v for _, v in self.terms)


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    return value.replace('\\"', '"')


def parse_query(matched_on: str, query: str, *, title_contains: str = "", source: str = "threatdefence"
                ) -> list[Fingerprint]:  # fmt: skip
    """The positive terms of one published query. A favicon term listing several hashes gives one marker each."""
    terms, hashes = [], []
    for neg, field, raw in TOKEN.findall(query):
        if neg:
            continue
        value = _unquote(raw)
        if field:
            kind = FIELDS.get(field.lower())
            if kind == "favicon":
                hashes += [h.strip() for h in value.split(",") if h.strip()]
            elif kind and value:
                terms.append((kind, value))
            continue
        if value.lower().startswith("realm="):
            realm = _unquote(value[6:].strip()).strip('"')
            if realm:
                terms.append(("realm", realm))
        elif raw.startswith('"') and HEADER_NAME.match(value):
            terms.append(("header", value))
    if title_contains and not any(k == "title" and title_contains.lower() in v.lower() for k, v in terms):
        terms.append(("title", title_contains))
    probable = "probable" in matched_on.lower()
    if hashes:
        return [Fingerprint(matched_on, (*terms, ("favicon", h)), source, probable, query) for h in hashes]
    return [Fingerprint(matched_on, tuple(terms), source, probable, query)] if terms else []


def from_queries(folder: Path) -> list[Fingerprint]:
    from . import parsers

    out: list[Fingerprint] = []
    for q in parsers.shodan_queries(folder):
        out += parse_query(q.get("matched_on", ""), q.get("query", ""), title_contains=q.get("title_contains", ""))
    return out


def host_rows(text: str) -> list[dict[str, str]]:
    """The table in CipherCortex HOSTS.md: IP, ports, ASN/org, country, ARTEX tie, confidence."""
    from . import quality

    out = []
    for line in text.splitlines():
        if not line.startswith("| `"):
            continue
        cells = [c.strip().replace("\\|", "|") for c in re.split(r"(?<!\\)\|", line.strip())[1:-1]]
        if len(cells) < 6:
            continue
        address = quality.refang(cells[0].strip("`"))
        asn, _, org = cells[2].partition(" ")
        tie = cells[4]
        title = tie.split(" — ", 1)[1].strip() if " — " in tie else ""
        out.append({"address": address, "ports": cells[1], "asn": asn if asn.startswith("AS") else "",
                    "org": org.strip() if asn.startswith("AS") else cells[2], "country": cells[3], "tie": tie,
                    "page_title": title, "tier": cells[5].strip().lower()})  # fmt: skip
    return out


def from_hosts(rows: list[dict[str, str]], known: list[Fingerprint], names: list[str]) -> list[Fingerprint]:
    """New console title endings seen with a known ARTEX or fork name, on pivot rows. Probable."""
    titles = [v.lower() for fp in known for k, v in fp.terms if k == "title"]
    brands = {n.lower() for n in names} | {t for t in titles if len(t) <= 20}
    found: Counter[str] = Counter()
    for r in rows:
        if "pivot" not in r["tier"]:
            continue
        for part in r["page_title"].split(" / "):
            m = TITLE_SPLIT.match(part)
            if not m:
                continue
            brand, ending = (m.group(1) or m.group(3) or "").strip(), (m.group(2) or m.group(4) or "").strip()
            if brand.lower() in brands and not any(t in ending.lower() for t in titles):
                found[ending] += 1
    return [Fingerprint("console title in CipherCortex HOSTS.md (probable)", (("title", t),), "ciphercortex", True)
            for t in sorted(found)]  # fmt: skip


def from_iocs(text: str) -> list[Fingerprint]:
    """CipherCortex tls_cert_cn rows about the ARTEX panel or console, reported with confidence."""
    out = []
    for r in csv.DictReader(io.StringIO(text)):
        if r.get("type") != "tls_cert_cn" or (r.get("confidence") or "").lower() == "suspected":
            continue
        about = f"{r.get('indicator', '')} {r.get('notes', '')}".lower()
        if "panel" not in about and "console" not in about:
            continue
        cn = re.sub(r"\s*\(.*\)\s*$", "", r.get("indicator") or "").strip()
        if cn:
            out.append(Fingerprint(f"certificate {cn} ({r.get('source_name') or 'CipherCortex'})", (("cert", cn),),
                                   "ciphercortex", True))  # fmt: skip
    return out


def build(threatdefence: Path | None, ciphercortex: Path | None, names: list[str]) -> tuple[Fingerprint, ...]:
    """Every marker the current copies of the two sources give."""
    out: list[Fingerprint] = from_queries(threatdefence) if threatdefence else []
    if ciphercortex:
        hosts = ciphercortex / "HOSTS.md"
        if hosts.is_file():
            out += from_hosts(host_rows(hosts.read_text(encoding="utf-8")), out, names)
        iocs = ciphercortex / "iocs.csv"
        if iocs.is_file():
            out += from_iocs(iocs.read_text(encoding="utf-8"))
    return tuple(dict.fromkeys(out))


def load(rules=None) -> list[Fingerprint]:  # noqa: ANN001
    """The markers in the index, or built from the current copies when no rules are given."""
    if rules is not None:
        return list(getattr(rules.index, "markers", ()) or ())
    from . import feed, names, registry

    td = feed.folder_for(registry.get("threatdefence"))
    cc = feed.folder_for(registry.get("ciphercortex"))
    return list(build(td[0] if td else None, cc[0] if cc else None, names.all_names()))


def counts(markers: list[Fingerprint]) -> str:
    """'12 page title, 5 favicon hash, 2 auth realm ...' for -v output."""
    tally = Counter(fp.kind for fp in markers)
    return ", ".join(f"{tally[k]} {KIND_NAMES[k]}" for k in KIND_NAMES if tally[k]) or "none"


def titles(fingerprints: list[Fingerprint]) -> list[str]:
    return [v for fp in fingerprints for k, v in fp.terms if k == "title"]


# ---------------------------------------------------------------- matching a scanner's record of one service

REALM = re.compile(r'realm\s*=\s*"?([^",\r\n]*)', re.I)


def contains(text: str, marker: str) -> bool:
    """Case-insensitive, and a marker that starts or ends with a Latin letter needs a boundary there,
    so 'ARTEX' does not match inside 'Kartexo'. CJK, Korean and Japanese markers match anywhere."""
    lead = r"(?<![A-Za-z])" if marker[:1].isascii() and marker[:1].isalpha() else ""
    tail = r"(?![A-Za-z])" if marker[-1:].isascii() and marker[-1:].isalpha() else ""
    return re.search(lead + re.escape(marker) + tail, text, re.I) is not None


def matches(fp: Fingerprint, service: dict) -> bool:
    """Whether every term of the marker is in the service record {title, html, favicon, headers, cert_cn}."""
    headers = str(service.get("headers") or "")
    for kind, value in fp.terms:
        low = value.lower()
        if kind == "title" and not contains(str(service.get("title") or ""), value):
            return False
        if kind == "html" and not contains(str(service.get("html") or ""), value):
            return False
        if kind == "favicon" and str(service.get("favicon") if service.get("favicon") is not None else "") != value:
            return False
        if kind == "realm" and not any(r.strip().lower() == low for r in REALM.findall(headers)):
            return False
        if kind == "header" and not re.search(rf"(?<![\w-]){re.escape(value)}(?![\w-])", headers, re.I):
            return False
        if kind == "cert" and str(service.get("cert_cn") or "").lower() != low:
            return False
    return True


# ---------------------------------------------------------------- each engine's query syntax

# kind -> template, and how terms are joined. A kind missing from a table is a marker that engine cannot
# search, so it is skipped there.
SYNTAX: dict[str, tuple[dict[str, str], str]] = {
    "shodan": ({"title": 'http.title:"{v}"', "html": 'http.html:"{v}"', "favicon": "http.favicon.hash:{v}",
                "cert": 'ssl.cert.subject.cn:"{v}"', "realm": '"realm=\\"{v}"', "header": '"{v}"'}, " "),
    "censys": ({"title": 'services.http.response.html_title:"{v}"', "html": 'services.http.response.body:"{v}"',
                "cert": 'services.tls.certificates.leaf_data.subject.common_name:"{v}"'}, " and "),
    "censys_platform": ({"title": 'host.services.endpoints.http.html_title:"{v}"',
                         "html": 'host.services.endpoints.http.body:"{v}"',
                         "cert": 'host.services.cert.parsed.subject.common_name:"{v}"'}, " and "),
    "fofa": ({"title": 'title="{v}"', "html": 'body="{v}"', "favicon": 'icon_hash="{v}"',
              "cert": 'cert.subject.cn="{v}"', "realm": 'header="realm=\\"{v}"', "header": 'header="{v}"'}, " && "),
    "zoomeye": ({"title": 'title="{v}"', "html": 'http.body="{v}"', "favicon": 'iconhash="{v}"',
                 "cert": 'ssl.cert.subject.cn="{v}"', "header": 'http.header="{v}"'}, " && "),
    "hunter_how": ({"title": 'web.title="{v}"', "html": 'web.body="{v}"'}, " AND "),
    "netlas": ({"title": 'http.title:"{v}"', "html": 'http.body:"{v}"',
                "cert": 'certificate.subject.common_name:"{v}"'}, " AND "),
    "onyphe": ({"title": 'app.http.title:"{v}"'}, " "),
    "criminalip": ({"title": 'title: "{v}"'}, " "),
    "urlscan": ({"title": 'page.title:"{v}"'}, " AND "),
}  # fmt: skip


def translate(engine: str, fp: Fingerprint) -> str | None:
    """The marker in the engine's query syntax, or None when it uses a term the engine has no filter for."""
    if engine == "shodan" and fp.query:
        return fp.query  # the published query itself, negations and all
    table, join = SYNTAX[engine]
    if any(kind not in table for kind, _ in fp.terms):
        return None
    parts = [table[kind].format(v=value.replace('"', '\\"')) for kind, value in fp.terms]
    if engine == "onyphe":
        parts.insert(0, "category:datascan")
    return join.join(parts)
