"""One parser per source format. Each reads the files a source left in its folder and returns rows.

A row is a dict with these keys (all strings, empty when the source does not say):

  type        ipv4, ipv6, domain, url, md5, sha1, sha256, user_agent, and the other kinds the
              aggregated feeds carry (uri_string, string, file_name, file_path, http_header ...)
  value       as the source wrote it; quality.clean() normalises it
  confidence  high, medium or low, from the source's own field (rule 6)
  context     the source's notes: what the indicator was used for
  reporter    who reported it, '|' between several (rule 7)
  report_url  the report it comes from
  reported    the first date it was reported
  review_by   a date after which the source treats it as historical
  feed        the source id
  pattern, heuristic, port, actor   user agents and ip:port rows

A parser raises FeedError when the files are not what the source publishes: the download is then
rejected and the old copy kept. An empty but well-formed answer is valid (no ARTEX entries is a fact).
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import zipfile
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

from . import names, quality
from .registry import Source

TRANCO_TOP = 10_000
SCANNERS = {"censys", "shodan", "fofa", "zoomeye", "hunter", "netlas"}  # a scanner sighting is a pivot, not a report


class FeedError(Exception):
    pass


@dataclass
class Parsed:
    rows: list[dict[str, str]] = field(default_factory=list)
    consoles: list[dict[str, str]] = field(default_factory=list)
    proxies: list[dict[str, str]] = field(default_factory=list)
    dropped: Counter = field(default_factory=Counter)
    reference: dict = field(default_factory=dict)  # tor: {"tor": set}, tranco: {"tranco": {domain: rank}}

    def by_type(self) -> dict[str, int]:
        tally = Counter(_family(r["type"]) for r in self.rows)
        if self.consoles:
            tally["console"] += len({c["address"] for c in self.consoles})
        if self.proxies:
            tally["proxy"] += len({p["address"] for p in self.proxies})
        for name, value in self.reference.items():
            if name == "warninglist":
                tally["warninglist"] += len(value["networks"]) + len(value["domains"])
            else:
                tally[name] += len(value)
        return dict(tally)

    @property
    def usable(self) -> int:
        reference = sum(len(v["networks"]) + len(v["domains"]) if k == "warninglist" else len(v)
                        for k, v in self.reference.items())  # fmt: skip
        return len(self.rows) + len(self.consoles) + len(self.proxies) + reference


def _family(kind: str) -> str:
    return "ip" if kind in ("ipv4", "ipv6") else kind


def row(kind: str, value: str, confidence: str, feed: str, **rest: object) -> dict[str, str]:
    out = {"type": kind, "value": str(value or "").strip(), "confidence": confidence, "feed": feed}
    out.update({k: str(v or "").strip() for k, v in rest.items()})
    return out


# ---------------------------------------------------------------- helpers


def _text(path: Path) -> str:
    data = path.read_bytes()
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _csv(text: str) -> tuple[list[str], list[dict[str, str]]]:
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    try:
        rows = list(reader)
    except csv.Error as error:
        raise FeedError(f"unreadable CSV ({error})") from None
    return [h.strip() for h in reader.fieldnames or []], rows


def _html(text: str) -> bool:
    return text.lstrip()[:200].lower().startswith(("<!doctype", "<html"))


def _need(folder: Path, name: str) -> str:
    path = folder / name
    if not path.is_file():
        raise FeedError(f"{name} is missing")
    text = _text(path)
    if _html(text):
        raise FeedError(f"{name} came back as a web page")
    return text


def _first(text: str) -> str:
    return re.split(r"\s*[|;]\s*|\s+", (text or "").strip())[0] if text else ""


def _flag(value: object) -> bool:
    return value is True or str(value).strip().lower() in ("true", "1", "yes")


def _is_artex(framework: str) -> bool:
    """ARTEX or a fork the sources name (names.py), in a framework column such as 'artex' or 'cairn artex'."""
    return bool(set(names.all_names()) & set((framework or "").lower().split()))


NESTED = re.compile(r"\((?:[^()\\]|\\.)*[+*}]\)[+*{]")  # (a+)+ and the like: catastrophic backtracking


def wildcard(ua: str) -> str:
    """'artex/*' as an anchored pattern: ^artex/.*$ (matched case-insensitively)."""
    return "^" + ".*".join(re.escape(p) for p in ua.split("*")) + "$"


def safe_pattern(regex: str, ua: str) -> str:
    """The feed's own regex when it is short and free of nested quantifiers, otherwise the wildcard."""
    if regex and len(regex) <= 300 and not NESTED.search(regex):
        try:
            re.compile(regex)
            return regex
        except re.error:
            pass
    return wildcard(ua)


# ---------------------------------------------------------------- A1. CipherCortex artex-iocs

CC_HEADER = ["type", "indicator", "first_reported", "source_url", "source_name", "confidence", "notes", "added"]
CC_TYPES = {
    "ipv4": "ipv4", "ipv6": "ipv6", "cidr": "cidr", "ip_port": "ip_port", "domain": "domain", "url": "url",
    "url_path": "uri_string", "user_agent": "user_agent", "sha256": "sha256", "sha1": "sha1", "md5": "md5",
    "file_path": "file_path", "string_marker": "string", "http_header": "http_header",
    "scheduled_task": "scheduled_task", "container_image": "docker_image", "exploited_cve": "cve",
    "account": "account_name",
}  # fmt: skip


def _note(notes: str, key: str) -> str:
    match = re.search(rf"(?:^|;)\s*{key}=([^;]*)", notes)
    return match.group(1).strip() if match else ""


def host_tier(tier: str) -> str:
    """HOSTS.md confidence: pivot-high high, pivot-medium medium, reported-<x> the reported confidence."""
    tier = tier.strip().lower()
    if tier.startswith("pivot-"):
        return quality.confidence(tier.removeprefix("pivot-"))
    return quality.confidence(tier.removeprefix("reported-").split("+")[0])


def _hosts_md(folder: Path, source: Source, out: Parsed) -> set[str]:
    """Consoles from CipherCortex HOSTS.md, with each host's confidence. Rows without '+pivot' or 'pivot-'
    are reported IPs nobody saw serving a console: they are already IP indicators, so not consoles."""
    from . import fingerprints

    path = folder / "HOSTS.md"
    if not path.is_file():
        return set()
    seen = set()
    text = _text(path)
    stamp = re.search(r"Last updated:\s*(\d{4}-\d{2}-\d{2})", text)
    for h in fingerprints.host_rows(text):
        seen.add(h["address"])
        if not quality.ip(h["address"]):
            out.dropped["malformed IP"] += 1
            continue
        if "pivot" not in h["tier"]:
            out.dropped["reported host, no console seen (an IP indicator)"] += 1
            continue
        pivot = h["tie"].split(" — ", 1)[0]
        out.consoles.append({
            "address": h["address"], "port": h["ports"].split(",")[0].strip(), "ports": h["ports"],
            "framework": "artex", "matched_on": pivot or h["tier"], "page_title": h["page_title"],
            "asn": h["asn"], "org": h["org"], "country": h["country"], "last_seen": "",
            "table_date": stamp.group(1) if stamp else "",
            "honeypot": "yes" if "honeypot" in h["tie"].lower() else "", "confidence": host_tier(h["tier"]),
            "tier": h["tier"], "source": "CipherCortex", "feed": source.id, "list": f"{source.name} HOSTS.md",
        })  # fmt: skip
    return seen


def ciphercortex(folder: Path, source: Source) -> Parsed:
    header, rows = _csv(_need(folder, "iocs.csv"))
    if header != CC_HEADER:
        raise FeedError("unexpected columns in iocs.csv")
    out = Parsed()
    in_table = _hosts_md(folder, source, out)
    dates = {}
    for r in rows:
        if None in r or any(v is None for v in r.values()):
            raise FeedError("a row with the wrong number of columns in iocs.csv")
        kind, value = r.get("type", ""), (r.get("indicator") or "").strip()
        notes = r.get("notes", "")
        if kind == "host" and value in in_table:
            names = "|".join(quality.reporters(r.get("source_name", ""), r.get("source_url", "")))
            dates[value] = (r.get("first_reported", ""), names)
            continue
        if kind == "host":
            if quality.unconfirmed(notes):
                out.dropped["ARTEX link unconfirmed or overlap only"] += 1
                continue
            if not quality.ip(value):
                out.dropped["malformed IP"] += 1
                continue
            out.consoles.append({
                "address": value, "port": _note(notes, "ports").split(",")[0].strip(), "framework": "artex",
                "matched_on": _note(notes, "pivot") or r.get("confidence", ""), "page_title": _note(notes, "title"),
                "asn": _note(notes, "asn"), "country": _note(notes, "cc"), "last_seen": r.get("first_reported", ""),
                "honeypot": "yes" if "honeypot" in notes.lower() else "",
                "confidence": host_tier(r.get("confidence", "")), "tier": r.get("confidence", ""),
                "source": "|".join(quality.reporters(r.get("source_name", ""), r.get("source_url", ""))) or "Shodan",
                "feed": source.id, "list": source.name,
            })  # fmt: skip
            continue
        mapped = CC_TYPES.get(kind)
        if not mapped:
            out.dropped[f"type {kind} not used"] += 1
            continue
        if r.get("confidence", "").strip().lower() == "suspected":  # the feed's own "unconfirmed leads"
            out.dropped["unconfirmed lead (suspected)"] += 1
            continue
        port = ""
        if mapped == "ip_port":
            value, _, port = value.rpartition(":")
            value = value.strip("[]")
        if mapped in ("cidr", "ip_port"):
            mapped = "ipv6" if ":" in value else "ipv4"
        out.rows.append(row(
            mapped, value, quality.confidence(r.get("confidence", "")), source.id, context=notes,
            reporter="|".join(quality.reporters(r.get("source_name", ""), r.get("source_url", ""))),
            report_url=_first(r.get("source_url", "")), reported=r.get("first_reported") or r.get("added"), port=port,
        ))  # fmt: skip
    for console in out.consoles:  # the table has no dates or reporter names: the host row's
        seen, names = dates.get(console["address"], ("", ""))
        console["last_seen"] = seen or console.pop("table_date", "")
        console.pop("table_date", None)
        console["source"] = names or console["source"]
    return out


# ---------------------------------------------------------------- A2. ThreatDefence

TD_HEADER = ["type", "value", "confidence", "context", "actor", "source", "source_url", "reported", "review_by",
             "framework"]  # fmt: skip
CONSOLE = ["address", "port", "framework", "matched_on", "page_title", "asn", "country", "last_seen", "honeypot"]
PROXY = ["address", "port", "asn", "org", "country", "last_seen", "header"]
QUERY_HEADER = ["framework", "matched_on", "title_contains", "query"]


def td_indicators(text: str, feed: str) -> list[dict[str, str]]:
    """The ARTEX rows of an indicators CSV in the ThreatDefence format, in the row shape."""
    header, rows = _csv(text)
    if header != TD_HEADER:
        raise FeedError("unexpected columns in indicators.csv")
    out = []
    for r in rows:
        if None in r or any(v is None for v in r.values()):
            raise FeedError("a row with the wrong number of columns in indicators.csv")
        if not _is_artex(r.get("framework", "")):
            continue
        out.append(row(
            r["type"], r["value"], quality.confidence(r.get("confidence", "")), feed, context=r.get("context"),
            reporter="|".join(quality.reporters(r.get("source", ""), r.get("source_url", ""))),
            report_url=_first(r.get("source_url", "")), reported=r.get("reported"), review_by=r.get("review_by"),
            actor=r.get("actor"),
        ))  # fmt: skip
    return out


def threatdefence(folder: Path, source: Source) -> Parsed:
    out = Parsed(rows=td_indicators(_need(folder, "indicators.csv"), source.id))
    for name, expected, target in (("consoles.csv", CONSOLE, out.consoles), ("artex-proxy-pool.csv", PROXY,
                                                                              out.proxies)):  # fmt: skip
        if not (folder / name).is_file():
            continue
        header, rows = _csv(_need(folder, name))
        if header != expected:
            raise FeedError(f"unexpected columns in {name}")
        for r in rows:
            if name == "consoles.csv" and not _is_artex(r.get("framework", "")):
                continue
            if not quality.ip(str(r.get("address"))):
                out.dropped[f"malformed IP in {name}"] += 1
                continue
            target.append({**r, "source": "Shodan", "feed": source.id, "list": f"{source.name} exposure list"})
    if (folder / "shodan-queries.csv").is_file():
        header, _ = _csv(_need(folder, "shodan-queries.csv"))
        if header != QUERY_HEADER:
            raise FeedError("unexpected columns in shodan-queries.csv")
    return out


def shodan_queries(folder: Path) -> list[dict[str, str]]:
    """The published ARTEX console queries, for the optional Shodan refresh."""
    path = folder / "shodan-queries.csv"
    if not path.is_file():
        return []
    header, rows = _csv(_text(path))
    if header != QUERY_HEADER:
        raise FeedError("unexpected columns in shodan-queries.csv")
    return [r for r in rows if (r.get("framework") or "").lower() == "artex" and r.get("query")]


# ---------------------------------------------------------------- A3. AOF User-Agent Tracker

AOF_KEYS = {"tool", "ua", "wildcard", "heuristic", "regex", "generation", "confidence", "first_seen", "source",
            "source_url", "notes"}  # fmt: skip


def aof(folder: Path, source: Source) -> Parsed:
    try:
        data = json.loads(_need(folder, "user-agents.json"))
    except ValueError:
        raise FeedError("user-agents.json is not JSON") from None
    entries = data.get("user_agents") if isinstance(data, dict) else None
    if not isinstance(entries, list):
        raise FeedError("user-agents.json has no user_agents list")
    out = Parsed()
    for e in entries:
        if not isinstance(e, dict) or str(e.get("tool", "")).lower() not in names.all_names():
            continue
        if not set(e) >= AOF_KEYS or not str(e.get("ua") or "").strip():
            raise FeedError("a user-agent entry with missing fields")
        tool, ua = str(e["tool"]).lower(), str(e["ua"]).strip()
        pattern = safe_pattern(str(e.get("regex") or ""), ua) if _flag(e.get("wildcard")) or "*" in ua else ""
        named = names.forks().get(tool) or next(iter(names.learn([str(e.get("notes") or "")]).values()), "")
        fork = f"{named}, an ARTEX fork. " if named and ", an ARTEX fork" not in str(e.get("notes") or "") else ""
        generation = str(e.get("generation") or "")
        context = fork + str(e.get("notes") or "").strip() + (f" (generation: {generation})" if generation else "")
        out.rows.append(row(
            "user_agent", ua, quality.confidence(str(e.get("confidence") or "")), source.id, context=context.strip(),
            actor=named or "ARTEX", reporter="|".join(quality.reporters(str(e.get("source") or ""),
                                                                                str(e.get("source_url") or ""))),
            report_url=e.get("source_url"), reported=e.get("first_seen"), pattern=pattern,
            heuristic="1" if _flag(e.get("heuristic")) else "",
        ))  # fmt: skip
    return out


# ---------------------------------------------------------------- B4. vendor CSV files (ReversingLabs)

COLUMNS = {"ip": "ip", "ip_address": "ip", "ipv4": "ip", "address": "ip", "domain": "domain", "hostname": "domain",
           "url": "url", "sha256": "sha256", "sha1": "sha1", "md5": "md5", "indicator": "", "ioc": "",
           "value": ""}  # fmt: skip


def vendor_csv(folder: Path, source: Source) -> Parsed:
    """A vendor's IOC CSV: an indicator column (ip, domain, url, sha256 ... or a typed indicator column),
    and optionally a source column saying which reporters saw it ('talos|reversinglabs')."""
    name = next((n for n, _ in source.files), "")
    header, rows = _csv(_need(folder, name))
    lower = [h.lower() for h in header]
    columns = [h for h, low in zip(header, lower, strict=True) if low in COLUMNS]
    if not columns:
        raise FeedError(f"no indicator column in {name}")
    who = next((h for h, low in zip(header, lower, strict=True) if low in ("source", "sources", "reporter")), "")
    note = next((h for h, low in zip(header, lower, strict=True) if low in ("description", "notes", "comment")), "")
    out = Parsed()
    for r in rows:
        for column in columns:
            value = (r.get(column) or "").strip()
            if not value:
                continue
            kind = COLUMNS[column.lower()] or (quality.kind_of(value) or "")
            if kind == "ip":
                kind = quality.ip(value) or ""
            if not kind:
                out.dropped[f"unrecognised value in {column}"] += 1
                continue
            seen = [s.strip() for s in re.split(r"[|;,]", r.get(who) or "")
                    if s.strip() and s.strip().lower() not in SCANNERS]  # fmt: skip
            own = source.reporter or source.name
            reporters = [own] + [s for s in seen if not quality.same_reporter(s, own)]
            context = (r.get(note) or "").strip() or f"{source.name} (seen by {', '.join(seen) or source.name})"
            out.rows.append(row(kind, value, source.confidence or "medium", source.id, context=context,
                                reporter="|".join(dict.fromkeys(reporters)), report_url=source.site))  # fmt: skip
    return out


# ---------------------------------------------------------------- B5. FBI FLASH CSV

DESCRIBES_TYPE = re.compile(r"^\s*(ip(v[46])? address|domain|url|hash|sha-?256|sha-?1|md5|file hash)\s*$", re.I)


def fbi(folder: Path, source: Source) -> Parsed:
    """IOC,Description. A row described by its type ('IP Address', 'Domain') is the FLASH's indicator;
    a row described by behaviour ('Outbound API calls') is context, as the FLASH's own closing note says
    individual artifacts may be seen in legitimate environments."""
    name = next((n for n, _ in source.files), "")
    header, rows = _csv(_need(folder, name))
    if header[:2] != ["IOC", "Description"]:
        raise FeedError("unexpected columns in the FBI CSV")
    out = Parsed()
    for r in rows:
        value, what = (r.get("IOC") or "").strip(), (r.get("Description") or "").strip()
        kind = quality.kind_of(value) if value and len(value) < 300 else None
        if not kind:
            if value:
                out.dropped["not an indicator (note text)"] += 1
            continue
        listed = bool(DESCRIBES_TYPE.match(what))
        level = (source.confidence or "high") if listed else "low"
        context = f"listed in the FLASH IOC CSV ({what.lower()})" if listed else f"{what} (FLASH IOC CSV)"
        out.rows.append(row(kind, value, level, source.id, context=context,
                            reporter=source.reporter or source.name,
                            report_url=source.site, reported="2026-11-13"))  # fmt: skip
    return out


# ---------------------------------------------------------------- C. vendor repositories: free text

IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w.])")
URLS = re.compile(r"\b(?:https?|wss?|ftp|tcp)://[^\s\"'<>`)\]]+", re.I)
DOMAINS = re.compile(r"(?<![\w@.-])(?:\*\.)?(?:[a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{1,62}(?![\w.-]*[\w/])", re.I)
HASHES = re.compile(r"(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])")
HEADING = re.compile(r"^\s*(?:#{1,6}\s+(.+?)\s*#*\s*$|([A-Z][A-Z0-9 &/()'-]{2,}):\s*$|=+\s+(.+)$)")
LABEL = re.compile(r"^\s*([^\s:][^:]{0,80}):\s*$")
SKIP = re.compile(r"reference|resources|further reading|links|authors?|acknowledg|credits|sources", re.I)
IOC_SECTION = re.compile(r"indicator|\bioc|domain|\burl|network|infrastructure|\bc2\b|hash|sample|host|address|"
                         r"\bips?\b",
                         re.I)  # fmt: skip
UA_LABEL = re.compile(r"user.?agent", re.I)
STIX_PATTERN = re.compile(r"(ipv4-addr|ipv6-addr|domain-name|url|file:hashes\.'?(?:SHA-256|SHA-1|MD5)'?)"
                          r"[^=]*=\s*'([^']+)'",
                          re.I)  # fmt: skip


def _sections(lines: list[str]) -> list[tuple[str, list[str]]]:
    out: list[tuple[str, list[str]]] = [("", [])]
    for line in lines:
        match = HEADING.match(line)
        if match:
            out.append((next(g for g in match.groups() if g).strip().rstrip(":"), []))
        else:
            out[-1][1].append(line)
    return out


def _own(link: str, repo: str) -> bool:
    low = link.lower()
    return f"github.com/{repo.lower()}" in low or f"githubusercontent.com/{repo.lower()}" in low


def extract(text: str, *, plain: bool, repo: str = "") -> Iterator[tuple[str, str]]:
    """(type, value) for every IP, URL, domain and hash in one line. plain=False takes only defanged
    domains and URLs, because prose links in plain text are references, not indicators."""
    fanged = quality.defanged(text)
    line = quality.refang(text)
    urls = [u.rstrip(".,;:") for u in URLS.findall(line)]
    for u in urls:
        if (plain or fanged) and not _own(u, repo):
            yield "url", u
    rest = URLS.sub(" ", line)
    for value in IPV4.findall(rest):
        if quality.ip(value):
            yield "ipv4", value
    for token in re.findall(r"[0-9A-Fa-f:]{6,45}", rest):
        if token.count(":") >= 2:
            try:
                yield "ipv6", str(ipaddress.IPv6Address(token))
            except ValueError:
                continue
    for value in HASHES.findall(rest):
        kind = quality.hash_type(value)
        if kind:
            yield kind, value.lower()
    if plain or fanged:
        for value in DOMAINS.findall(rest):
            if quality.domain(value) and not quality.ip(value):
                yield "domain", value


def _stix(data: dict, source: Source, path: str, link: str, out: Parsed) -> None:
    names = {o.get("id"): o.get("name") for o in data.get("objects", []) if isinstance(o, dict)}
    report = next((o for o in data.get("objects", []) if isinstance(o, dict) and o.get("type") == "report"), {})
    title = str(report.get("name") or path)
    for obj in data.get("objects", []):
        if not isinstance(obj, dict) or obj.get("type") != "indicator":
            continue
        for kind, value in STIX_PATTERN.findall(str(obj.get("pattern") or "")):
            kind = kind.lower()
            mapped = ("ipv4" if "ipv4" in kind else "ipv6" if "ipv6" in kind else "domain" if "domain" in kind
                      else "url" if kind == "url" else quality.hash_type(value) or "")  # fmt: skip
            if mapped:
                out.rows.append(row(mapped, value, source.confidence or "medium", source.id,
                                    context=str(obj.get("description") or obj.get("name") or title)[:300]
                                    + f" ({path})", reporter=names.get(obj.get("created_by_ref")) or
                                    source.reporter or source.repo.split("/")[0], report_url=link,
                                    reported=str(obj.get("created") or "")[:10]))  # fmt: skip


def free_text(text: str, path: str, source: Source, link: str, out: Parsed) -> None:
    """A write-up or IOC list. IOC sections are read when the file has them; references never are."""
    stripped = text.lstrip()
    if path.lower().endswith(".json") and stripped.startswith("{"):
        try:
            data = json.loads(text)
        except ValueError:
            data = None
        if isinstance(data, dict) and isinstance(data.get("objects"), list):
            return _stix(data, source, path, link, out)
    lines = text.splitlines()
    title = next((ln.strip().lstrip("#").strip() for ln in lines if ln.strip()), path)[:120]
    dated = re.search(r"(20\d\d-\d\d-\d\d)", path)
    sections = [(h, body) for h, body in _sections(lines) if not SKIP.search(h)]
    ioc = [(h, b) for h, b in sections if h and IOC_SECTION.search(h)]
    chosen = ioc or sections
    whole_file = path.lower().endswith((".csv", ".md5", ".sha1", ".sha256", ".txt")) and not ioc
    reporter = source.reporter or source.repo.split("/")[0]
    before = len(out.rows)
    for head, body in chosen:
        label = head
        for line in body:
            text_line = line.strip()
            if not text_line:
                continue
            found = LABEL.match(text_line)
            if found and not quality.kind_of(found.group(1)):
                label = found.group(1)
                if SKIP.search(label):
                    label = "__skip__"
                continue
            if label == "__skip__":
                continue
            note = re.sub(r"\s+", " ", quality.refang(text_line.lstrip("-•* ").strip()))
            heading = (label or head or "").rstrip(":").strip()
            if quality.kind_of(note) or not note:  # the line is only the value: say where it was listed
                context = f"{heading} ({title})" if heading and heading.lower() != title.lower() else title
            else:
                context = f"{note[:240]} ({title})"
            common = {"context": context, "reporter": reporter, "report_url": link,
                      "reported": dated.group(1) if dated else ""}  # fmt: skip
            if UA_LABEL.search(label or "") and not quality.kind_of(note):
                out.rows.append(row("user_agent", note.strip("\"'"), source.confidence or "medium", source.id,
                                    **common))  # fmt: skip
                continue
            plain = bool(ioc) or whole_file or bool(IOC_SECTION.search(label or ""))
            for kind, value in dict.fromkeys(extract(text_line, plain=plain, repo=source.repo)):
                out.rows.append(row(kind, value, source.confidence or "medium", source.id, **common))
    if len(out.rows) == before:
        out.dropped[f"no indicators in {path}"] += 1


def repo(folder: Path, source: Source) -> Parsed:
    """Every file the discovery step saved, listed in manifest.json with its path and commit."""
    try:
        manifest = json.loads(_need(folder, "manifest.json"))
    except ValueError:
        raise FeedError("manifest.json is not JSON") from None
    out = Parsed()
    for entry in manifest.get("files", []):
        local = folder / "files" / entry["local"]
        if not local.is_file():
            continue
        text = _text(local)
        if _html(text):
            raise FeedError(f"{entry['path']} came back as a web page")
        link = f"https://github.com/{source.repo}/blob/{manifest.get('commit') or source.branch}/{entry['path']}"
        free_text(text, entry["path"], source, link, out)
    return out


# ---------------------------------------------------------------- D. abuse.ch

EMPTY = {"no_result", "no_results", "tag_not_found", "illegal_tag"}  # a valid answer with nothing in it


def _abusech(text: str, what: str, key: str) -> list[dict]:
    try:
        data = json.loads(text)
    except ValueError:
        raise FeedError(f"{what} did not answer with JSON") from None
    if not isinstance(data, dict):
        raise FeedError(f"{what} answered with something other than an object")
    status = str(data.get("query_status", ""))
    if status in EMPTY:
        return []
    if status != "ok":
        raise FeedError(f"{what} said {status or 'nothing'}")
    entries = data.get(key)
    if entries is None:
        return []
    if not isinstance(entries, list):
        raise FeedError(f"{what} sent no {key} list")
    return [e for e in entries if isinstance(e, dict)]


def _tagged(entry: dict, *fields: str) -> bool:
    words = [str(t) for t in entry.get("tags") or []] + [str(entry.get(f) or "") for f in fields]
    return any("artex" in w.lower() for w in words)


def threatfox_confidence(level: object) -> str:
    try:
        n = int(level)  # type: ignore[call-overload]
    except (TypeError, ValueError):
        return "low"
    return "high" if n >= 75 else "medium" if n >= 50 else "low"


TF_TYPES = {"md5_hash": "md5", "sha256_hash": "sha256", "sha1_hash": "sha1", "domain": "domain", "url": "url",
            "ip:port": "ip:port"}  # fmt: skip


def threatfox(folder: Path, source: Source) -> Parsed:
    out = Parsed()
    for e in _abusech(_need(folder, "response.json"), "ThreatFox", "data"):
        if not _tagged(e, "malware_printable", "malware"):
            out.dropped["not tagged ARTEX"] += 1
            continue
        kind = TF_TYPES.get(str(e.get("ioc_type") or ""))
        value, port = str(e.get("ioc") or "").strip(), ""
        if not kind:
            out.dropped[f"type {e.get('ioc_type')} not used"] += 1
            continue
        if kind == "ip:port":
            value, _, port = value.rpartition(":")
            value = value.strip("[]")
            kind = quality.ip(value) or "ipv4"
        first, last = str(e.get("first_seen") or "")[:19], str(e.get("last_seen") or "")[:19]
        context = f"{e.get('malware_printable') or 'ARTEX'}, {e.get('threat_type') or 'ioc'}"
        context += f"; first seen {first}" + (f", last seen {last}" if last else "")
        link = f"https://threatfox.abuse.ch/ioc/{e['id']}/" if e.get("id") else source.site
        out.rows.append(row(kind, value, threatfox_confidence(e.get("confidence_level")), source.id, context=context,
                            reporter=f"{e.get('reporter') or 'anonymous'} (ThreatFox user)", port=port,
                            reported=first[:10], report_url=link))  # fmt: skip
    return out


def malwarebazaar(folder: Path, source: Source) -> Parsed:
    out = Parsed()
    for e in _abusech(_need(folder, "response.json"), "MalwareBazaar", "data"):
        if not _tagged(e, "signature"):
            out.dropped["not tagged ARTEX"] += 1
            continue
        first = str(e.get("first_seen") or "")[:10]
        name = e.get("file_name") or "sample"
        context = f"{e.get('signature') or 'ARTEX'} sample {name} ({e.get('file_type') or 'file'})"
        for kind in ("sha256", "sha1", "md5"):
            value = e.get(f"{kind}_hash")
            if value:
                out.rows.append(row(kind, value, source.confidence or "medium", source.id, context=context,
                                    reporter=f"{e.get('reporter') or 'anonymous'} (MalwareBazaar user)", reported=first,
                                    report_url=f"https://bazaar.abuse.ch/sample/{e.get('sha256_hash')}/"))  # fmt: skip
    return out


def urlhaus(folder: Path, source: Source) -> Parsed:
    out = Parsed()
    for e in _abusech(_need(folder, "response.json"), "URLhaus", "urls"):
        if e.get("tags") is not None and not _tagged(e, "threat"):
            out.dropped["not tagged ARTEX"] += 1
            continue
        added = str(e.get("date_added") or "")[:19]
        status = e.get("url_status") or "status unknown"
        out.rows.append(row("url", e.get("url"), source.confidence or "medium", source.id,
                            context=f"served {e.get('threat') or 'ARTEX'} ({status}); added {added}",
                            reporter=f"{e.get('reporter') or 'anonymous'} (URLhaus user)", reported=added[:10],
                            report_url=e.get("urlhaus_reference") or source.site))  # fmt: skip
    return out


# ---------------------------------------------------------------- E. AlienVault OTX

OTX_TYPES = {"IPv4": "ipv4", "IPv6": "ipv6", "CIDR": "", "domain": "domain", "hostname": "domain", "URL": "url",
             "FileHash-MD5": "md5", "FileHash-SHA1": "sha1", "FileHash-SHA256": "sha256"}  # fmt: skip


def about_artex(pulse: dict) -> bool:
    words = [str(pulse.get("name") or "")] + [str(t) for t in pulse.get("tags") or []]
    return any("artex" in w.lower() for w in words)


def otx(folder: Path, source: Source) -> Parsed:
    """pulses.json: [{pulse, indicators: [...]}] as the fetch step saved it. Low on their own (community)."""
    try:
        pulses = json.loads(_need(folder, "pulses.json"))
    except ValueError:
        raise FeedError("pulses.json is not JSON") from None
    if not isinstance(pulses, list):
        raise FeedError("pulses.json is not a list")
    out = Parsed()
    for item in pulses:
        pulse = item.get("pulse") or {}
        if not about_artex(pulse):
            out.dropped["pulse not about ARTEX"] += 1
            continue
        name, author = str(pulse.get("name") or "OTX pulse"), str(pulse.get("author_name") or "unknown")
        for i in item.get("indicators") or []:
            kind = OTX_TYPES.get(str(i.get("type", "")))
            value = str(i.get("indicator") or "").strip()
            if kind is None:
                continue
            kind = kind or quality.ip(value) or ""
            if not kind:
                continue
            out.rows.append(row(kind, value, source.confidence or "low", source.id,
                                context=str(i.get("title") or i.get("description") or f"in OTX pulse {name}")[:300],
                                reporter=f"{author} (OTX user)", report_url=f"https://otx.alienvault.com/pulse/{pulse['id']}",
                                reported=str(i.get("created") or pulse.get("created") or "")[:10]))  # fmt: skip
    return out


# ---------------------------------------------------------------- G. reference lists


def tor(folder: Path, source: Source) -> Parsed:
    name = next((n for n, _ in source.files), "torbulkexitlist")
    addresses = {ln.strip() for ln in _need(folder, name).splitlines() if quality.ip(ln.strip())}
    return Parsed(reference={"tor": addresses})


def tranco(folder: Path, source: Source) -> Parsed:
    """The top 10,000 registered domains, by their best rank. Stored as top.csv after the download."""
    path = folder / "top.csv"
    if not path.is_file():
        raise FeedError("top.csv is missing")
    ranks: dict[str, int] = {}
    for line in _text(path).splitlines():
        rank, _, name = line.partition(",")
        if rank.isdigit() and name:
            ranks.setdefault(name.strip().lower(), int(rank))
    return Parsed(reference={"tranco": ranks})


def tranco_top(data: bytes, limit: int = TRANCO_TOP) -> str:
    """The zip Tranco publishes -> 'rank,registered domain' for the first `limit` distinct registered domains."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            name = next(n for n in archive.namelist() if n.endswith(".csv"))
            text = archive.read(name).decode("utf-8", "replace")
    except (zipfile.BadZipFile, StopIteration):
        raise FeedError("the Tranco download is not the published zip") from None
    seen: dict[str, int] = {}
    for line in text.splitlines():
        rank, _, name = line.partition(",")
        if not rank.isdigit() or not name.strip():
            continue
        host = quality.domain(name.strip())
        if not host:
            continue
        top = quality.registered(host)
        if top not in seen:
            seen[top] = int(rank)
            if len(seen) >= limit:
                break
    return "".join(f"{rank},{name}\n" for name, rank in seen.items())


# ---------------------------------------------------------------- B2. Defensive Networks, SecureDataSolutions

DN_HEADER = ["indicator", "type", "tier", "category", "ports", "last_seen", "slash24", "announced_prefix", "asn",
             "as_name", "source", "notes"]  # fmt: skip
DN_TYPES = {"ipv4": "ipv4", "ipv6": "ipv6", "cidr": "", "domain": "domain", "url": "url", "sha256": "sha256",
            "md5": "md5", "sha1": "sha1"}  # fmt: skip
DN_OWN = re.compile(r"partner threat intel|internet scan", re.I)  # Defensive Networks' own data
DN_TIER = {"block": "medium", "block_ranges": "medium", "monitor": "low", "compromised": "low"}


def _dn_reporters(text: str) -> list[str]:
    """'Partner threat intel; Wiz' -> ['Defensive Networks', 'Wiz']. A named public reporter keeps its name, so a
    value Defensive Networks re-publishes from one report is still one reporter."""
    out = []
    for part in re.split(r"\s*;\s*", text or ""):
        part = re.sub(r"\s+via\s+.*$", "", part).strip()
        if part:
            out.append("Defensive Networks" if DN_OWN.search(part) else part)
    return list(dict.fromkeys(out)) or ["Defensive Networks"]


def defensive_networks(folder: Path, source: Source) -> Parsed:
    """data/iocs.csv, every indicator in the feed. Confidence comes from 'confidence High/Medium/Low' in the notes,
    otherwise from the tier. Values in sources/exclusions.csv are never indexed. Compromised victim hosts (open
    registries holding ARTEX-pushed images) are context: they are not ARTEX infrastructure."""
    header, rows = _csv(_need(folder, "iocs.csv"))
    if header != DN_HEADER:
        raise FeedError("unexpected columns in iocs.csv")
    _, excluded_rows = _csv(_need(folder, "exclusions.csv"))
    excluded = {(r.get("indicator") or "").strip().lower() for r in excluded_rows}
    out = Parsed()
    site = source.homepage or source.site
    for r in rows:
        value, kind = (r.get("indicator") or "").strip(), (r.get("type") or "").strip().lower()
        if value.lower() in excluded:
            out.dropped["listed in the source's exclusions.csv"] += 1
            continue
        if kind not in DN_TYPES:
            out.dropped[f"type {kind} not used"] += 1
            continue
        mapped = DN_TYPES[kind] or ("ipv6" if ":" in value else "ipv4")
        notes, tier, category = r.get("notes") or "", (r.get("tier") or "").lower(), (r.get("category") or "")
        stated = re.search(r"confidence\s+(high|medium|low)\b", notes, re.I)
        level = stated.group(1).lower() if stated else DN_TIER.get(tier, "medium")
        if "low-confidence" in category or tier in ("compromised", "monitor"):
            level = "low"
        reporters = _dn_reporters(r.get("source") or "")
        seen = (r.get("last_seen") or "")[:10]
        if category == "artex-console" and tier == "block" and quality.ip(value):
            out.consoles.append({
                "address": value, "port": (r.get("ports") or "").split(";")[0].split(",")[0].strip(),
                "framework": "artex", "matched_on": notes[:120], "page_title": "", "asn": r.get("asn") or "",
                "country": "", "last_seen": seen, "honeypot": "yes" if "honeypot" in notes.lower() else "",
                "source": "|".join(reporters), "feed": source.id, "list": source.name,
            })  # fmt: skip
            continue
        what = "compromised victim host, not ARTEX infrastructure: " if tier == "compromised" else ""
        out.rows.append(row(mapped, value, level, source.id, context=f"{what}{category}: {notes}".strip(": "),
                            reporter="|".join(reporters), report_url=site, reported=seen))  # fmt: skip
    return out


SDS_HEADER = ["indicator", "type", "category", "action", "confidence", "context", "campaign", "source", "source_url",
              "first_seen", "last_seen"]  # fmt: skip
SDS_TYPES = {"ipv4": "ipv4", "ipv6": "ipv6", "ipv4_range": "ipv4", "domain": "domain", "url": "url",
             "sha256": "sha256", "sha1": "sha1", "md5": "md5", "user_agent": "user_agent",
             "docker_image": "docker_image"}  # fmt: skip


def securedatasolutions(folder: Path, source: Source) -> Parsed:
    """iocs.csv of the hunting pack: the source column is the reporter, source_url the report."""
    header, rows = _csv(_need(folder, "iocs.csv"))
    if header[: len(SDS_HEADER)] != SDS_HEADER:
        raise FeedError("unexpected columns in iocs.csv")
    out = Parsed()
    for r in rows:
        kind = SDS_TYPES.get((r.get("type") or "").strip().lower())
        value = (r.get("indicator") or "").strip()
        if not kind:
            out.dropped[f"type {r.get('type')} not used"] += 1
            continue
        context = "; ".join(x for x in (r.get("context"), r.get("campaign") and f"campaign: {r['campaign']}") if x)
        out.rows.append(row(
            kind, value, quality.confidence(r.get("confidence") or "", "low"), source.id, context=context,
            reporter="|".join(quality.reporters(r.get("source") or "", r.get("source_url") or "")) or source.name,
            report_url=_first(r.get("source_url") or "") or source.homepage, reported=r.get("first_seen") or "",
        ))  # fmt: skip
    return out


# ---------------------------------------------------------------- G2. quality layers and warninglists

AUDIT_KEYS = {"type", "value", "admiralty", "misp_warninglists", "expires", "use_tier", "trace_status"}


def ioc_audit(folder: Path, source: Source) -> Parsed:
    """indicators-graded.csv: no new indicators, only grades for rows other sources list, joined on (type, value).
    Which warninglists mean hosting (a note) rather than a shared service is set in sources.toml."""
    header, rows = _csv(_need(folder, "indicators-graded.csv"))
    if not set(header) >= AUDIT_KEYS:
        raise FeedError("unexpected columns in indicators-graded.csv")
    hosting = tuple(source.extra.get("hosting_lists", []))
    grades: dict[tuple[str, str], dict[str, object]] = {}
    for r in rows:
        kind, value = (r.get("type") or "").strip(), (r.get("value") or "").strip()
        if not kind or not value:
            continue
        lists = [x.strip() for x in (r.get("misp_warninglists") or "").split(";") if x.strip()]
        grades[(kind, quality.normal_value(kind, value))] = {
            "admiralty": (r.get("admiralty") or "").strip(), "expires": (r.get("expires") or "").strip()[:10],
            "use_tier": (r.get("use_tier") or "").strip(), "trace": (r.get("trace_status") or "").strip(),
            "shared": [x for x in lists if not x.startswith(hosting)],
            "hosting": [x for x in lists if x.startswith(hosting)],
        }  # fmt: skip
    out = Parsed()
    out.reference["grades"] = grades
    return out


def misp_warninglists(folder: Path, source: Source) -> Parsed:
    """MISP warninglists (one JSON file each): CIDR lists give networks, hostname lists give domains. Lists named
    in hosting_lists are cloud ranges (a note on IP lookups); every other list marks a shared service."""
    hosting = tuple(source.extra.get("hosting_lists", []))
    networks: list[tuple[str, str, str]] = []
    domains: dict[str, str] = {}
    out = Parsed()
    for path in sorted(folder.glob("*.json")):
        try:
            data = json.loads(_text(path))
        except ValueError:
            raise FeedError(f"{path.name} is not JSON") from None
        name = path.stem
        role = "hosting" if name.startswith(hosting) else "shared"
        label = re.sub(r"^List of known\s+", "", str(data.get("name") or name))
        label = re.sub(r"\s+(?:IP\s+)?(?:address\s+)?ranges?$|\s+IPs$", "", label, flags=re.I).strip() or name
        kind = str(data.get("type") or "")
        for item in data.get("list") or []:
            item = str(item).strip().lower().rstrip(".")
            if not item:
                continue
            if kind == "cidr":
                try:
                    networks.append((str(ipaddress.ip_network(item, strict=False)), label, role))
                except ValueError:
                    out.dropped["malformed CIDR in a warninglist"] += 1
            elif kind in ("hostname", "string") and quality.kind_of(item.lstrip(".")) == "domain":
                domains.setdefault(item.lstrip("."), label)
    if not networks and not domains:
        raise FeedError("no warninglist entries")
    out.reference["warninglist"] = {"networks": networks, "domains": domains}
    return out


PARSERS: dict[str, Callable[[Path, Source], Parsed]] = {
    "ciphercortex": ciphercortex, "threatdefence": threatdefence, "aof": aof, "vendor_csv": vendor_csv,
    "fbi": fbi, "repo": repo, "threatfox": threatfox, "malwarebazaar": malwarebazaar, "urlhaus": urlhaus,
    "otx": otx, "tor": tor, "tranco": tranco, "defensive_networks": defensive_networks,
    "securedatasolutions": securedatasolutions, "ioc_audit": ioc_audit, "misp_warninglists": misp_warninglists,
}  # fmt: skip


def parse(folder: Path, source: Source) -> Parsed:
    """Read one source's folder and apply the quality rules. Raises FeedError for files that are not right."""
    parser = PARSERS.get(source.parser)
    if parser is None:
        raise FeedError(f"no parser named {source.parser!r}")
    result = parser(folder, source)
    result.rows = quality.clean(result.rows, result.dropped)
    return result
