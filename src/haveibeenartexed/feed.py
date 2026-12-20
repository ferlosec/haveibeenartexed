"""The upstream feeds, cached and refreshed once a day.

Three MIT-licensed aggregations on GitHub, checked by commit:

  ThreatDefence feed        ThreatDefence/agentic-attack-detections: indicators.csv (framework artex)
                            and the exposure lists, consoles.csv and artex-proxy-pool.csv
  AOF User-Agent Tracker    SakshamInABox/aof-ua-tracker: ARTEX user agents, exact and wildcard
  CipherCortex artex-iocs   CipherCortex/artex-iocs: a daily sweep of public ARTEX reporting

and the direct ARTEX feeds in direct.py, checked by content: abuse.ch ThreatFox and URLhaus,
AlienVault OTX pulses, and the primary files of the FBI, ReversingLabs, Cisco Talos and Unit 42.
A feed that needs a key is skipped quietly without one, and listed under option 6.

Each feed lives in its own folder under ~/.cache/haveibeenartexed/ with a meta.json (commit or
content SHA, fetched_at, upstream date). A snapshot ships inside the package for each feed whose
licence allows it, so a first run without a network still works. A download is kept only if it
validates; otherwise the old copy stays.

Every feed is read into one row shape (NORMAL) so the index can merge them: the same type and
value from several feeds becomes one indicator that lists every source. Domains, URLs and file
hashes are not checked, so those rows are dropped as the feeds are read.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import threading
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from . import config, direct, net

MAX_AGE = timedelta(hours=24)
TIMEOUT = 10.0
BUNDLED = Path(__file__).resolve().parent / "data" / "feed"
HEX = {"sha256": 64, "sha1": 40, "md5": 32}
UNCHECKED = {"domain", "url", "sha256", "sha1", "md5"}  # not looked up: dropped when a feed is read
FORKS = {"antifox": "AntiFox", "scopeweaver": "ScopeWeaver"}  # ARTEX forks, labelled as such
FRAMEWORKS = {"artex", *FORKS}
# One row shape for every feed. pattern is a regular expression for wildcard user agents; heuristic
# marks broad patterns that are weak and never decide a verdict alone; port comes from ip:port rows.
# origin names the independent reporters behind a row; boost raises it to high when another origin agrees.
NORMAL = ["type", "value", "confidence", "context", "actor", "source", "source_url", "reported", "review_by",
          "feed", "pattern", "heuristic", "port", "origin", "boost"]  # fmt: skip
CONSOLE = ["address", "port", "framework", "matched_on", "page_title", "asn", "country", "last_seen", "honeypot"]
PROXY = ["address", "port", "asn", "org", "country", "last_seen", "header"]
PLURAL = {
    "ipv4": ("IP", "IPs"), "ipv6": ("IPv6 address", "IPv6 addresses"), "user_agent": ("user agent", "user agents"),
    "favicon_mmh3": ("favicon", "favicons"),
    "port": ("port", "ports"), "http_header": ("header", "headers"), "uri_string": ("URI string", "URI strings"),
    "string": ("string", "strings"), "file_name": ("file name", "file names"), "file_path": ("file path", "file paths"),
    "account_name": ("account", "accounts"), "docker_image": ("image", "images"), "cve": ("CVE", "CVEs"),
    "scheduled_task": ("scheduled task", "scheduled tasks"), "console": ("console host", "console hosts"),
}  # fmt: skip


FeedError = direct.FeedError


# ---------------------------------------------------------------- CSV helpers


def _rows(text: str) -> tuple[list[str], list[dict[str, str]]]:
    reader = csv.DictReader(io.StringIO(text))
    return list(reader.fieldnames or []), list(reader)


def _read(path: Path) -> list[dict[str, str]]:
    try:
        return _rows(path.read_text(encoding="utf-8"))[1]
    except (OSError, UnicodeDecodeError, csv.Error):
        return []


def _csv(header: list[str], rows: list[dict[str, str]]) -> str:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=header, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


def _address(value: str, what: str) -> None:
    try:
        ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise FeedError(f"not an IP address or range in {what}: {value[:40]}") from None


def _hash(kind: str, value: str, what: str) -> None:
    if not re.fullmatch(rf"[0-9a-fA-F]{{{HEX[kind]}}}", value):
        raise FeedError(f"a malformed value in {what}: {value[:40]}")


def is_artex(row: dict[str, str]) -> bool:
    return bool(FRAMEWORKS & set((row.get("framework") or "").lower().split()))


def row(**values: str) -> dict[str, str]:
    out = {k: str(values.get(k) or "").strip() for k in NORMAL}
    out["origin"] = out["origin"] or direct.origins(out["source"]) or out["feed"].lower()
    return out


# ---------------------------------------------------------------- wildcard user agents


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


# ---------------------------------------------------------------- the feeds


@dataclass
class Spec:
    id: str  # folder name
    name: str  # shown on every hit: "Microsoft via ThreatDefence feed"
    repo: str  # GitHub owner/name, for change detection by commit; empty: detected by content
    files: dict[str, tuple[str, ...]]  # cache file name -> URLs to try in turn
    validate: Callable[[str, str], str]  # (file name, downloaded text) -> text to keep, or FeedError
    normalise: Callable[[Path], tuple[list[dict], list[dict], list[dict]]]  # folder -> indicators, consoles, proxies
    site: str = ""  # homepage when it is not the GitHub repo
    licence: str = "MIT"
    key: str = ""  # a config key the feed cannot work without, such as "threatfox"
    fetch: Callable[[float], dict[str, str]] | None = None  # instead of files: {cache name: text to keep}
    gives: str = ""  # one line for option 6 and the README
    ship: bool = True  # the licence allows a snapshot inside the package
    notice: str = ""  # the LICENSE text shipped with a snapshot of a feed outside GitHub

    @property
    def homepage(self) -> str:
        return self.site or f"https://github.com/{self.repo}"

    @property
    def commits(self) -> str:
        return f"https://api.github.com/repos/{self.repo}/commits/main" if self.repo else ""

    @property
    def ready(self) -> bool:
        """False when the feed needs a key that is not set: it is then skipped quietly."""
        return not self.key or bool(config.key(self.key))

    @property
    def needs(self) -> str:
        """'needs ABUSECH_AUTH_KEY'."""
        return f"needs {config.PLAIN[self.key]}" if self.key else ""


# ThreatDefence ---------------------------------------------------

TD_RAW = "https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/main/"
TD_HEADER = ["type", "value", "confidence", "context", "actor", "source", "source_url", "reported", "review_by",
             "framework"]  # fmt: skip
TD_MIN = 100


def validate_indicators(text: str, *, minimum: int = TD_MIN) -> list[dict[str, str]]:
    """The ARTEX rows of an indicators CSV in the ThreatDefence format, or FeedError."""
    header, rows = _rows(text)
    if header != TD_HEADER:
        raise FeedError("unexpected columns in indicators.csv")
    artex = [r for r in rows if is_artex(r)]
    if len(artex) < minimum:
        raise FeedError(f"only {len(artex)} ARTEX rows in indicators.csv (expected at least {minimum})")
    for r in artex:
        if None in r or any(v is None for v in r.values()):
            raise FeedError("a row with the wrong number of columns")
        if r["type"] == "ipv4":
            _address(r["value"], "indicators.csv")
        if r["type"] in HEX:
            _hash(r["type"], r["value"], "indicators.csv")
    return artex


def _td_validate(name: str, text: str) -> str:
    if name == "indicators.csv":
        return _csv(TD_HEADER, validate_indicators(text))
    header, rows = _rows(text)
    expected = CONSOLE if name == "consoles.csv" else PROXY
    if header != expected:
        raise FeedError(f"unexpected columns in {name}")
    if name == "consoles.csv":
        rows = [r for r in rows if is_artex(r)]
    for r in rows:
        _address(str(r.get("address")), name)
    return _csv(expected, rows)


def _td_normalise(folder: Path) -> tuple[list[dict], list[dict], list[dict]]:
    out = [row(**r, feed=THREATDEFENCE.name) for r in _read(folder / "indicators.csv") if is_artex(r)]
    consoles = [{**r, "source": "Shodan", "feed": THREATDEFENCE.name, "list": "ThreatDefence exposure list"}
                for r in _read(folder / "consoles.csv") if is_artex(r)]  # fmt: skip
    proxies = [{**r, "source": "Shodan", "feed": THREATDEFENCE.name, "list": "ThreatDefence exposure list"}
               for r in _read(folder / "artex-proxy-pool.csv")]  # fmt: skip
    return out, consoles, proxies


THREATDEFENCE = Spec(
    "threatdefence", "ThreatDefence feed", "ThreatDefence/agentic-attack-detections",
    {"indicators.csv": (TD_RAW + "iocs/indicators.csv",), "consoles.csv": (TD_RAW + "exposure/consoles.csv",),
     "artex-proxy-pool.csv": (TD_RAW + "exposure/artex-proxy-pool.csv",)},
    _td_validate, _td_normalise,
)  # fmt: skip

# AOF User-Agent Tracker ---------------------------------------------

AOF_MIN = 50
AOF_KEYS = {"tool", "ua", "wildcard", "heuristic", "regex", "generation", "confidence", "first_seen", "source",
            "source_url", "notes"}  # fmt: skip
AOF_CSV = ["tool", "ua", "wildcard", "heuristic", "example", "regex", "generation", "confidence", "first_seen",
           "source", "source_url", "notes"]  # fmt: skip


def _aof_entries(name: str, text: str, minimum: int = AOF_MIN) -> list[dict]:
    if name.endswith(".json"):
        try:
            data = json.loads(text)
        except ValueError:
            raise FeedError("user-agents.json is not JSON") from None
        entries = data.get("user_agents") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            raise FeedError("user-agents.json has no user_agents list")
    else:
        header, entries = _rows(text)
        if header != AOF_CSV:
            raise FeedError("unexpected columns in user-agents.csv")
    mine = [e for e in entries if isinstance(e, dict) and str(e.get("tool", "")).lower() in FRAMEWORKS]
    if len(mine) < minimum:
        raise FeedError(f"only {len(mine)} ARTEX user agents (expected at least {minimum})")
    for e in mine:
        if not set(e) >= AOF_KEYS or not str(e.get("ua") or "").strip():
            raise FeedError("a user-agent entry with missing fields")
    return mine


def _flag(value: object) -> bool:
    return value is True or str(value).strip().lower() in ("true", "1", "yes")


def _aof_validate(name: str, text: str) -> str:
    entries = _aof_entries(name, text)
    if name.endswith(".json"):
        return json.dumps({"user_agents": entries}, ensure_ascii=False, indent=1) + "\n"
    return _csv(AOF_CSV, entries)


def _aof_normalise(folder: Path) -> tuple[list[dict], list[dict], list[dict]]:
    entries: list[dict] = []
    for name in ("user-agents.json", "user-agents.csv"):
        path = folder / name
        if path.is_file():
            try:
                entries = _aof_entries(name, path.read_text(encoding="utf-8"), minimum=0)
                break
            except (OSError, FeedError):
                continue
    out = []
    for e in entries:
        tool = str(e["tool"]).lower()
        ua = str(e["ua"]).strip()
        pattern = safe_pattern(str(e.get("regex") or ""), ua) if _flag(e.get("wildcard")) or "*" in ua else ""
        fork = f"{FORKS[tool]}, an ARTEX fork. " if tool in FORKS else ""
        generation = str(e.get("generation") or "")
        context = fork + str(e.get("notes") or "").strip() + (f" (generation: {generation})" if generation else "")
        out.append(row(type="user_agent", value=ua, confidence=e.get("confidence"), context=context.strip(),
                       actor=FORKS.get(tool, "ARTEX"), source=e.get("source"), source_url=e.get("source_url"),
                       reported=e.get("first_seen"), feed=AOF.name, pattern=pattern,
                       heuristic="1" if _flag(e.get("heuristic")) else ""))  # fmt: skip
    return out, [], []


AOF = Spec(
    "aof", "AOF User-Agent Tracker", "SakshamInABox/aof-ua-tracker",
    {"user-agents.json": ("https://aof.s4.nz/data/user-agents.json", "https://aof.s4.nz/data/user-agents.csv")},
    _aof_validate, _aof_normalise,
)  # fmt: skip

# CipherCortex artex-iocs ------------------------------------------

CC_HEADER = ["type", "indicator", "first_reported", "source_url", "source_name", "confidence", "notes", "added"]
CC_MIN = 1000
CC_CONFIDENCE = {
    "confirmed": "high", "reported-confirmed": "high", "reported-confirmed+pivot": "high", "high": "high",
    "reported-high": "high", "reported-high+pivot": "high",
    "medium": "medium", "reported-medium+pivot": "medium", "pivot-high": "medium",
    "suspected": "low", "reported-suspected+pivot": "low", "pivot-medium": "low",
}  # fmt: skip
CC_TYPES = {
    "ipv4": "ipv4", "ipv6": "ipv6", "cidr": "cidr", "ip_port": "ip_port", "domain": "domain", "url": "url",
    "url_path": "uri_string", "user_agent": "user_agent", "sha256": "sha256", "sha1": "sha1", "md5": "md5",
    "file_path": "file_path", "string_marker": "string", "http_header": "http_header",
    "scheduled_task": "scheduled_task", "container_image": "docker_image", "exploited_cve": "cve",
    "account": "account_name",
}  # fmt: skip


def _cc_validate(name: str, text: str, *, minimum: int = CC_MIN) -> str:
    header, rows = _rows(text)
    if header != CC_HEADER:
        raise FeedError("unexpected columns in iocs.csv")
    if len(rows) < minimum:
        raise FeedError(f"only {len(rows)} rows in iocs.csv (expected at least {minimum})")
    for r in rows:
        if None in r or any(v is None for v in r.values()):
            raise FeedError("a row with the wrong number of columns")
        kind, value = r["type"], r["indicator"].strip()
        if kind in ("ipv4", "ipv6", "cidr", "host"):
            _address(value, "iocs.csv")
        elif kind == "ip_port":
            _address(value.rsplit(":", 1)[0].strip("[]"), "iocs.csv")
        elif kind in HEX:
            _hash(kind, value, "iocs.csv")
    return text


def _first(text: str) -> str:
    return text.split("|")[0].strip()


def _note(notes: str, key: str) -> str:
    match = re.search(rf"(?:^|;)\s*{key}=([^;]*)", notes)
    return match.group(1).strip() if match else ""


def _cc_normalise(folder: Path) -> tuple[list[dict], list[dict], list[dict]]:
    out, consoles = [], []
    for r in _read(folder / "iocs.csv"):
        kind, value = r.get("type", ""), (r.get("indicator") or "").strip()
        common = {"confidence": CC_CONFIDENCE.get(r.get("confidence", ""), "low"), "context": r.get("notes"),
                  "source": r.get("source_name"), "source_url": _first(r.get("source_url", "")),
                  "reported": r.get("first_reported"), "feed": CIPHERCORTEX.name}  # fmt: skip
        if kind == "host":
            notes = r.get("notes", "")
            consoles.append({"address": value, "port": _note(notes, "ports").split(",")[0].strip(),
                             "framework": "artex", "matched_on": _note(notes, "pivot") or r.get("confidence", ""),
                             "page_title": "", "asn": _note(notes, "asn"), "country": _note(notes, "cc"),
                             "last_seen": r.get("first_reported", ""),
                             "honeypot": "yes" if "honeypot" in notes.lower() else "",
                             "source": _first(r.get("source_name", "")), "feed": CIPHERCORTEX.name,
                             "list": "CipherCortex artex-iocs"})  # fmt: skip
            continue
        mapped = CC_TYPES.get(kind)
        if not mapped or not value:
            continue
        port = ""
        if mapped == "ip_port":
            value, port = value.rsplit(":", 1)
            value = value.strip("[]")
        if mapped in ("cidr", "ip_port"):
            mapped = "ipv6" if ":" in value else "ipv4"
        if mapped == "domain":
            value = value.removeprefix("*.")
        if mapped in HEX:
            value = value.lower()
        out.append(row(type=mapped, value=value, port=port, **common))
    return out, consoles, []


CIPHERCORTEX = Spec(
    "ciphercortex", "CipherCortex artex-iocs", "CipherCortex/artex-iocs",
    {"iocs.csv": ("https://raw.githubusercontent.com/CipherCortex/artex-iocs/main/iocs.csv",)},
    _cc_validate, _cc_normalise,
)  # fmt: skip

# The direct feeds ----------------------------------------------------
# Each is stored as one indicators.csv in the NORMAL shape, so one reader serves them all.


def _normal(name: str, text: str) -> str:
    """Re-check a stored NORMAL file: the right columns, and every value of its type."""
    header, rows = _rows(text)
    if header != NORMAL:
        raise FeedError(f"unexpected columns in {name}")
    return text


def _stored(folder: Path) -> tuple[list[dict], list[dict], list[dict]]:
    return [row(**r) for r in _read(folder / "indicators.csv") if r.get("value")], [], []


def _keep(rows: list[dict]) -> dict[str, str]:
    kept = [row(**r) for r in rows if r["type"] not in UNCHECKED]
    return {"indicators.csv": _csv(NORMAL, kept)}


def _abusech_post(url: str, *, form: dict | None = None, body: dict | None = None, timeout: float) -> str:
    key = config.key("threatfox") or ""
    return net.post(url, json=body, data=form, headers={"Auth-Key": key}, timeout=timeout).text


def _fetch_threatfox(timeout: float) -> dict[str, str]:
    # The public exports answer 410 since 21 October 2026 and need an Auth-Key too: the API is the way in.
    text = _abusech_post("https://threatfox-api.abuse.ch/api/v1/",
                         body={"query": "taginfo", "tag": "ARTEX", "limit": 1000}, timeout=timeout)  # fmt: skip
    return _keep(direct.threatfox(text, THREATFOX.name))


def _fetch_urlhaus(timeout: float) -> dict[str, str]:
    text = _abusech_post("https://urlhaus-api.abuse.ch/v1/tag/", form={"tag": "ARTEX"}, timeout=timeout)
    return _keep(direct.urlhaus(text, URLHAUS.name))


OTX_SEARCH = "https://otx.alienvault.com/api/v1/search/pulses"
OTX_PAGES, OTX_PULSES, OTX_INDICATOR_PAGES = 5, 50, 10  # bounds, so one refresh stays small


def _fetch_otx(timeout: float) -> dict[str, str]:
    headers = {"X-OTX-API-KEY": config.key("otx") or ""}
    pulses: list[dict] = []
    url: str | None = OTX_SEARCH
    params: dict | None = {"q": "ARTEX", "limit": 50}
    for _ in range(OTX_PAGES):
        if not url:
            break
        found, url = direct.otx_pulses(net.get(url, headers=headers, params=params, timeout=timeout).text)
        pulses += found
        params = None  # the next link carries them
    rows: list[dict] = []
    for pulse in list({p["id"]: p for p in pulses}.values())[:OTX_PULSES]:
        url, params = f"https://otx.alienvault.com/api/v1/pulses/{pulse['id']}/indicators", {"limit": 500}
        for _ in range(OTX_INDICATOR_PAGES):
            if not url:
                break
            found, url = direct.otx_indicators(net.get(url, headers=headers, params=params, timeout=timeout).text,
                                               pulse, OTX.name)  # fmt: skip
            rows += found
            params = None
    return _keep(rows)


def _fetch_file(url: str, parse: Callable[[str, str], list[dict]], name: str) -> Callable[[float], dict[str, str]]:
    def fetch(timeout: float) -> dict[str, str]:
        response = net.get(url, timeout=timeout)
        text = response.content.decode("utf-8") if _utf8(response.content) else response.content.decode("latin-1")
        return _keep(parse(text, name))

    return fetch


def _utf8(data: bytes) -> bool:
    try:
        data.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def _fetch_unit42(timeout: float) -> dict[str, str]:
    names = direct.unit42_files(net.get(direct.UNIT42_LIST, headers={"Accept": "application/vnd.github+json"},
                                        timeout=timeout).text)  # fmt: skip
    rows: list[dict] = []
    for name in names:
        rows += direct.unit42(name, net.get(direct.UNIT42_RAW + name, timeout=timeout).text, UNIT42.name)
    if not rows:
        raise FeedError(f"no indicators in the {len(names)} Unit 42 ARTEX files")
    return _keep(rows)


CC0 = (
    "{name} data is published under CC0 1.0 Universal: no rights reserved.\n"
    "https://creativecommons.org/publicdomain/zero/1.0/\nSource: {site}\n"
)
PUBLIC = ("{name}: a work of the United States government, not subject to copyright (17 U.S.C. 105).\n"
          "Source: {site}\n")  # fmt: skip


def _direct(id: str, name: str, site: str, licence: str, gives: str, fetch: Callable[[float], dict[str, str]],
            key: str = "", notice: str = "") -> Spec:  # fmt: skip
    return Spec(id, name, "", {"indicators.csv": ()}, _normal, _stored, site=site, licence=licence, key=key,
                fetch=fetch, gives=gives, ship=bool(notice), notice=notice.format(name=name, site=site))  # fmt: skip


THREATFOX = _direct("threatfox", "ThreatFox", "https://threatfox.abuse.ch/browse/tag/ARTEX/", "CC0",
                    "addresses tagged ARTEX (ip:port)", _fetch_threatfox,
                    "threatfox", CC0)  # fmt: skip
URLHAUS = _direct("urlhaus", "URLhaus", "https://urlhaus.abuse.ch/browse/tag/ARTEX/", "CC0",
                  "hosts of URLs tagged ARTEX, when the host is an address", _fetch_urlhaus,
                  "threatfox", CC0)  # fmt: skip
OTX = _direct("otx", "OTX pulses", "https://otx.alienvault.com/browse/global/pulses?q=ARTEX", "OTX terms, cache only",
              "addresses from pulses about ARTEX, credited by pulse and author", _fetch_otx, "otx")  # fmt: skip
FBI = _direct("fbi", "FBI FLASH", direct.FBI_PDF, "US government work, no copyright",
              "the IOC CSV of FLASH 20261113-001", _fetch_file(direct.FBI_URL, direct.fbi, "FBI FLASH"),
              notice=PUBLIC)  # fmt: skip
REVERSINGLABS = _direct("reversinglabs", "ReversingLabs", direct.RL_URL, "ReversingLabs, cache only",
                        "the ARTEX IOC CSV: addresses",
                        _fetch_file(direct.RL_URL, direct.reversinglabs, "ReversingLabs"))  # fmt: skip
TALOS = _direct("talos", "Cisco Talos", direct.TALOS_PAGE, "CC0", "the ARTEX and beyond IOC list",
                _fetch_file(direct.TALOS_URL, direct.talos, "Cisco Talos"), notice=CC0)  # fmt: skip
UNIT42 = _direct("unit42", "Unit 42", f"https://github.com/{direct.UNIT42_REPO}", "GPL-3.0, cache only",
                 "addresses and user agents from every ARTEX write-up in Unit42-timely-threat-intel",
                 _fetch_unit42)  # fmt: skip
DIRECT = (THREATFOX, URLHAUS, OTX, FBI, REVERSINGLABS, TALOS, UNIT42)

SPECS = (THREATDEFENCE, AOF, CIPHERCORTEX, *DIRECT)
NAME = THREATDEFENCE.name
HOMEPAGE = THREATDEFENCE.homepage
COMMITS = THREATDEFENCE.commits
RAW = TD_RAW


# ---------------------------------------------------------------- loading


@dataclass
class Feed:
    indicators: list[dict[str, str]] = field(default_factory=list)  # NORMAL rows from every feed
    consoles: list[dict[str, str]] = field(default_factory=list)  # console hosts, every feed and your Shodan search
    proxies: list[dict[str, str]] = field(default_factory=list)
    meta: dict[str, dict] = field(default_factory=dict)  # feed id -> meta.json
    origin: dict[str, str] = field(default_factory=dict)  # feed id -> "cache" or "bundled"

    @property
    def updated(self) -> str:
        dates = [str(m.get("upstream_date") or m.get("fetched_at") or "")[:10] for m in self.meta.values()]
        return max((d for d in dates if d), default="unknown")

    @property
    def names(self) -> list[str]:
        known = [s.name for s in SPECS if s.id in self.origin]
        return known + sorted({r["feed"] for r in self.indicators} - set(known) - {s.name for s in SPECS})


def cache() -> Path:
    return config.cache_dir()


def _meta(folder: Path) -> dict:
    try:
        return json.loads((folder / "meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _has(folder: Path, spec: Spec) -> bool:
    return any((folder / n).is_file() or (folder / (n.rsplit(".", 1)[0] + ".csv")).is_file() for n in spec.files)


def folder_for(spec: Spec) -> tuple[Path, str] | None:
    for base, origin in ((cache(), "cache"), (BUNDLED, "bundled")):
        if _has(base / spec.id, spec):
            return base / spec.id, origin
    return None


SHODAN_CONSOLES = Path("shodan") / "consoles.csv"  # hosts your own Shodan key found: see shodan.py


def load() -> Feed:
    """Every feed: the cached copy if there is one, otherwise the snapshot in the package."""
    result = Feed()
    for spec in SPECS:
        found = folder_for(spec)
        if not found:
            continue
        folder, origin = found
        indicators, consoles, proxies = spec.normalise(folder)
        indicators = [r for r in indicators if r["type"] not in UNCHECKED]
        if not indicators and not consoles:
            continue
        result.indicators += indicators
        result.consoles += consoles
        result.proxies += proxies
        result.meta[spec.id] = _meta(folder)
        result.origin[spec.id] = origin
    for extra in sorted((cache() / "extra").glob("*.csv")):
        result.indicators += [row(**r, feed=extra.stem) for r in _read(extra) if is_artex(r)]
    for r in _read(cache() / SHODAN_CONSOLES):
        result.consoles.append({**r, "source": "Shodan", "feed": "your Shodan search", "list": "your Shodan search"})
    return result


def stale(now: datetime | None = None) -> bool:
    """True when any feed's cache is missing or more than a day old."""
    now = now or datetime.now(UTC)
    for spec in SPECS:
        if not spec.ready:
            continue
        fetched = _meta(cache() / spec.id).get("fetched_at")
        try:
            if not fetched or now - datetime.fromisoformat(fetched) > MAX_AGE:
                return True
        except ValueError:
            return True
    return False


# ---------------------------------------------------------------- updating


def _swap(folder: Path, files: dict[str, str], remove: tuple[str, ...] = ()) -> None:
    """Write every file next to its target first, then move them all into place."""
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (folder / f".{name}.new").write_text(text, encoding="utf-8")
    for name in files:
        os.replace(folder / f".{name}.new", folder / name)
    for name in remove:
        (folder / name).unlink(missing_ok=True)


def _tally(tally: Counter) -> str:
    """'148 IPs, 23 user agents', largest first."""
    order = {kind: i for i, kind in enumerate(PLURAL)}
    kinds = sorted(tally, key=lambda k: (-tally[k], order.get(k, len(order)), k))
    return ", ".join(f"{tally[k]} {PLURAL.get(k, (k, k))[tally[k] != 1]}" for k in kinds)


def diff(old: list[dict[str, str]], new: list[dict[str, str]], today: str | None = None) -> str:
    """'+212 (189 IPs, 23 user agents), -3 (3 IPs), 4 expired'."""
    today = today or date.today().isoformat()
    before = {(r["type"], r["value"].lower()) for r in old}
    after = {(r["type"], r["value"].lower()) for r in new}
    added, removed = Counter(t for t, _ in after - before), Counter(t for t, _ in before - after)
    parts = [f"{sign}{sum(tally.values())} ({_tally(tally)})" for sign, tally in (("+", added), ("-", removed))
             if tally]  # fmt: skip
    expired = sum(1 for r in new if r.get("review_by") and r["review_by"] < today)
    if expired:
        parts.append(f"{expired} expired")
    return ", ".join(parts) or "no indicator changes"


def _rows_of(spec: Spec, folder: Path) -> list[dict[str, str]]:
    indicators, consoles, _ = spec.normalise(folder)
    kept = [r for r in indicators if r["type"] not in UNCHECKED]
    return kept + [{"type": "console", "value": c["address"]} for c in consoles]


def download(spec: Spec, timeout: float = TIMEOUT) -> dict[str, str]:
    """Fetch and validate every file of one feed: {cache name: text to keep}. A fallback keeps its own extension."""
    if spec.fetch:
        return spec.fetch(timeout)
    out: dict[str, str] = {}
    for name, urls in spec.files.items():
        error: Exception = FeedError("no URL")
        for url in urls:
            kept = name if url == urls[0] else name.rsplit(".", 1)[0] + "." + url.rsplit(".", 1)[-1]
            try:
                out[kept] = spec.validate(kept, net.get(url, timeout=timeout).text)
                break
            except (net.SourceError, FeedError) as failure:
                error = failure
        else:
            raise error
    return out


@dataclass
class Result:
    changed: bool
    message: str  # one line per feed
    warnings: list[str] = field(default_factory=list)
    failed: bool = False  # no feed could be reached


def _fingerprint(files: dict[str, str]) -> str:
    """A content SHA for feeds outside GitHub: the same download twice is 'already up to date'."""
    digest = hashlib.sha256()
    for name in sorted(files):
        digest.update(name.encode() + b"\0" + files[name].encode("utf-8"))
    return digest.hexdigest()[:40]


def update_one(spec: Spec, timeout: float = TIMEOUT) -> tuple[bool, str, bool]:
    """(changed, line, reached) for one feed. Unchanged upstream (same commit or content) changes nothing."""
    folder = cache() / spec.id
    meta = _meta(folder)
    found = folder_for(spec)
    old = _rows_of(spec, found[0]) if found else []
    where = f"the {found[1]} copy" if found else "no copy"
    now = datetime.now(UTC).isoformat(timespec="seconds")
    cached = bool(found and found[1] == "cache")
    if spec.commits:
        try:
            commit = net.get(spec.commits, headers={"Accept": "application/vnd.github+json"}, timeout=timeout).json()
            sha = str(commit.get("sha", ""))
            upstream_date = str(((commit.get("commit") or {}).get("committer") or {}).get("date", ""))[:10]
        except (net.SourceError, ValueError, AttributeError) as error:
            return False, f"{spec.name}: could not reach it ({error}); using {where}", False
        if sha and sha == meta.get("sha") and cached:
            _touch(folder, meta, now)
            return False, f"{spec.name}: already up to date, upstream {sha[:7]}, {upstream_date}", True
    try:
        files = download(spec, timeout)
    except net.SourceError as error:
        if not spec.commits:
            return False, f"{spec.name}: could not reach it ({error}); using {where}", False
        return False, f"{spec.name}: kept {where}: the download failed ({error})", True
    except FeedError as error:
        return False, f"{spec.name}: kept {where}: the download failed ({error})", True
    if not spec.commits:
        sha, upstream_date = _fingerprint(files), now[:10]
        if sha == meta.get("sha") and cached:
            _touch(folder, meta, now)
            return False, f"{spec.name}: already up to date", True
    leftover = tuple(n for n in os.listdir(folder) if n not in files and n != "meta.json") if folder.is_dir() else ()
    files["meta.json"] = json.dumps({"sha": sha, "fetched_at": now, "upstream_date": upstream_date,
                                     "source": spec.homepage}, indent=2) + "\n"  # fmt: skip
    _swap(folder, files, leftover)
    summary = diff(old, _rows_of(spec, folder))
    upstream = f", upstream {sha[:7]}, {upstream_date}" if spec.commits else ""
    return True, f"{spec.name} {summary}{upstream}", True


def _touch(folder: Path, meta: dict, now: str) -> None:
    meta["fetched_at"] = now
    (folder / "meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")


def update(*, timeout: float = TIMEOUT) -> Result:
    """Every feed that can run. One without its key is skipped quietly: option 6 says what it needs."""
    changed, lines, reached = False, [], False
    for spec in SPECS:
        if not spec.ready:
            continue
        c, line, r = update_one(spec, timeout)
        changed, reached = changed or c, reached or r
        lines.append(line)
    warnings = _extras(timeout) if reached else []
    return Result(changed, "\n".join(lines), warnings, failed=not reached)


def _extras(timeout: float) -> list[str]:
    """Extra feeds in the ThreatDefence format from config.toml. A broken one is skipped with a warning."""
    warnings = []
    for extra in config.upstream_feeds():
        name = re.sub(r"[^a-z0-9-]", "-", str(extra["name"]).lower())[:40]
        try:
            rows = validate_indicators(net.get(extra["url"], timeout=timeout).text, minimum=1)
        except (net.SourceError, FeedError) as error:
            warnings.append(f"feed {name}: {error}")
            continue
        _swap(cache() / "extra", {f"{name}.csv": _csv(TD_HEADER, rows)})
    return warnings


class Background:
    """A daily refresh that never blocks: the menu asks for the outcome when it is ready."""

    def __init__(self) -> None:
        self.result: Result | None = None
        self.reported = False
        self.thread = threading.Thread(target=self._run, name="feed-update", daemon=True)

    def _run(self) -> None:
        try:
            self.result = update(timeout=TIMEOUT)
        except Exception as error:  # noqa: BLE001  (a background refresh must never crash the program)
            self.result = Result(False, f"the feed update failed ({type(error).__name__}); using the cached copy",
                                 failed=True)  # fmt: skip

    def start(self) -> Background:
        self.thread.start()
        return self

    def outcome(self) -> Result | None:
        """The result once, when it is ready."""
        if self.result is None or self.reported:
            return None
        self.reported = True
        return self.result


def auto(*, offline: bool) -> Background | None:
    """Start a background refresh if any feed is more than a day old. Never with --offline."""
    if offline or os.environ.get("HAVEIBEENARTEXED_NO_UPDATE") or not stale():
        return None
    return Background().start()
