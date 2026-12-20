"""Direct ARTEX intel feeds, parsed into the feed's one row shape. Addresses and user agents only:
HaveIBeenArtexed does not check domains or file hashes.

  abuse.ch ThreatFox       addresses tagged ARTEX, from ip:port IOCs (Auth-Key, CC0)
  abuse.ch URLhaus         hosts of URLs tagged ARTEX, when the host is an address (Auth-Key, CC0)
  AlienVault OTX           addresses from pulses about ARTEX (OTX key)
  FBI FLASH                the addresses in the CSV of FLASH 20261113-001 (US government work)
  ReversingLabs            the ARTEX IOC CSV (cache only)
  Cisco Talos              the ARTEX IOC list in Cisco-Talos/IOCs (CC0)
  Unit 42                  every ARTEX file in Unit42-timely-threat-intel (GPL-3.0, cache only)

Each parser takes the upstream response and returns rows, or raises FeedError when the response
is junk. An empty but well-formed answer from abuse.ch is valid: no ARTEX entries is a fact.

Every row carries origin, the independent reporter behind it (talos, fbi, otx:<pulse id>...).
When a row marked boost meets the same value from another origin, the index raises it to high.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from collections.abc import Iterator
from urllib.parse import urlsplit

OTX_TYPES = {"IPv4", "IPv6", "CIDR"}
EMPTY = {"no_result", "no_results", "tag_not_found"}  # abuse.ch: a valid answer with nothing in it
# Words in a feed's source column that name an independent reporter, so agreement is not counted twice
# when CipherCortex re-publishes what Talos or the FBI already listed.
ORIGINS = {"talos": "talos", "reversinglabs": "reversinglabs", "fbi": "fbi", "unit 42": "unit42",
           "unit42": "unit42", "palo alto": "unit42", "threatfox": "threatfox", "urlhaus": "urlhaus",
           "alienvault": "otx", "otx": "otx"}  # fmt: skip

IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\w.])")
HEADING = re.compile(r"^[A-Z][A-Z0-9 &/()'-]+:\s*$")  # Unit 42 sections: NOTES:, INDICATORS:


class FeedError(Exception):
    pass


def row(kind: str, value: str, confidence: str, feed: str, *, origin: str, boost: bool = False,
        **rest: str) -> dict[str, str]:  # fmt: skip
    return {"type": kind, "value": value, "confidence": confidence, "feed": feed, "origin": origin,
            "boost": "1" if boost else "", **{k: str(v or "").strip() for k, v in rest.items()}}  # fmt: skip


def origins(source: str) -> str:
    """'Cisco Talos IOCs | ReversingLabs IOC CSV | Shodan (pivot)' -> 'reversinglabs|talos'. Pivots are not reports."""
    found = set()
    for part in re.split(r"[|;]", source or ""):
        part = part.strip().lower()
        if not part or "(pivot)" in part:
            continue
        found.add(next((key for word, key in ORIGINS.items() if word in part), part))
    return "|".join(sorted(found))


# ---------------------------------------------------------------- address detection


def refang(text: str) -> str:
    text = re.sub(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]", ".", text, flags=re.I)
    return re.sub(r"\[\s*:\s*\]", ":", text)


def address(value: str) -> str | None:
    """'ipv4' or 'ipv6' for an address or range, else None."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None
    return "ipv4" if network.version == 4 else "ipv6"


def _ipv6(text: str) -> Iterator[str]:
    for token in re.findall(r"[0-9A-Fa-f:]{6,45}", text):
        if token.count(":") >= 2:
            try:
                yield str(ipaddress.IPv6Address(token))
            except ValueError:
                continue


def addresses(line: str) -> list[tuple[str, str]]:
    """(type, value) for every IP address or range in one line, defanged or not."""
    plain = refang(line)
    found = [("ipv4", v) for v in IPV4.findall(plain) if address(v)]
    found += [("ipv6", v) for v in _ipv6(plain)]
    return list(dict.fromkeys(found))


# ---------------------------------------------------------------- abuse.ch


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


def threatfox_confidence(level: object) -> str:
    try:
        n = int(level)  # type: ignore[call-overload]
    except (TypeError, ValueError):
        return "low"
    return "high" if n >= 75 else "medium" if n >= 50 else "low"


def threatfox(text: str, feed: str) -> list[dict]:
    """ThreatFox taginfo for ARTEX: the ip:port IOCs, as the address with its port."""
    out = []
    for e in _abusech(text, "ThreatFox", "data"):
        if e.get("tags") is not None and "artex" not in [str(t).lower() for t in e["tags"]]:
            continue
        if e.get("ioc_type") != "ip:port":
            continue
        value, _, port = str(e.get("ioc") or "").strip().rpartition(":")
        value = value.strip("[]")
        kind = address(value)
        if not kind or "/" in value:
            continue
        first, last = str(e.get("first_seen") or "")[:19], str(e.get("last_seen") or "")[:19]
        context = f"{e.get('malware_printable') or 'ARTEX'}, {e.get('threat_type') or 'ioc'}; first seen {first}"
        context += f", last seen {last}" if last else ""
        link = f"https://threatfox.abuse.ch/ioc/{e['id']}/" if e.get("id") else ""
        out.append(row(kind, value, threatfox_confidence(e.get("confidence_level")), feed, origin="threatfox",
                       context=context, source=e.get("reporter"), port=port, reported=first[:10],
                       source_url=link or "https://threatfox.abuse.ch/browse/tag/ARTEX/"))  # fmt: skip
    return out


URLHAUS_TAG = "https://urlhaus.abuse.ch/browse/tag/ARTEX/"


def urlhaus(text: str, feed: str) -> list[dict]:
    """URLhaus tag ARTEX: the host of each URL, when it is an address. Medium unless another origin agrees."""
    out = []
    for e in _abusech(text, "URLhaus", "urls"):
        url = str(e.get("url") or "").strip()
        host = urlsplit(url).hostname or ""
        kind = address(host)
        if not kind:
            continue
        added = str(e.get("date_added") or "")[:19]
        status = e.get("url_status") or "status unknown"
        out.append(row(kind, host, "medium", feed, origin="urlhaus", boost=True,
                       context=f"served {e.get('threat') or 'ARTEX'} at {url} ({status}); added {added}",
                       source=e.get("reporter"), reported=added[:10],
                       source_url=e.get("urlhaus_reference") or URLHAUS_TAG))  # fmt: skip
    return out


# ---------------------------------------------------------------- AlienVault OTX


def otx_pulses(text: str) -> tuple[list[dict], str | None]:
    """One page of the pulse search: the pulses about ARTEX (name or tag), and the next page."""
    try:
        data = json.loads(text)
    except ValueError:
        raise FeedError("OTX did not answer with JSON") from None
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        raise FeedError("OTX sent no results list")
    mine = [p for p in results if isinstance(p, dict) and p.get("id") and _about_artex(p)]
    return mine, data.get("next") or None


def _about_artex(pulse: dict) -> bool:
    words = [str(pulse.get("name") or "")] + [str(t) for t in pulse.get("tags") or []]
    return any("artex" in w.lower() for w in words)


def otx_indicators(text: str, pulse: dict, feed: str) -> tuple[list[dict], str | None]:
    """One page of a pulse's indicators: the addresses, credited to the pulse by name and author."""
    try:
        data = json.loads(text)
    except ValueError:
        raise FeedError("OTX did not answer with JSON") from None
    results = data.get("results") if isinstance(data, dict) else None
    if not isinstance(results, list):
        raise FeedError("OTX sent no indicator list")
    name, author = str(pulse.get("name") or "OTX pulse"), str(pulse.get("author_name") or "unknown")
    out = []
    for i in results:
        if not isinstance(i, dict) or str(i.get("type", "")) not in OTX_TYPES:
            continue
        value = str(i.get("indicator") or "").strip()
        kind = address(value)
        if not kind:
            continue
        out.append(row(kind, value, "medium", feed, origin=f"otx:{pulse['id']}", boost=True,
                       context=str(i.get("title") or i.get("description") or f"in OTX pulse {name}")[:300],
                       source=f"{name} by {author}", source_url=f"https://otx.alienvault.com/pulse/{pulse['id']}",
                       reported=str(i.get("created") or pulse.get("created") or "")[:10]))  # fmt: skip
    return out, data.get("next") or None


# ---------------------------------------------------------------- primary files


def _csv_rows(text: str) -> tuple[list[str], list[dict[str, str]]]:
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    return [h.strip() for h in reader.fieldnames or []], list(reader)


def _looks_like_html(text: str) -> bool:
    return text.lstrip()[:200].lower().startswith(("<!doctype", "<html"))


FBI_URL = "https://www.ic3.gov/CSA/2026/261113.csv"
FBI_PDF = "https://www.ic3.gov/csa/2026/261113.pdf"
FBI_MIN = 10


def fbi(text: str, feed: str) -> list[dict]:
    """The FLASH CSV: IOC,Description. The addresses; domain rows and the closing note are skipped."""
    header, rows = _csv_rows(text)
    if header[:2] != ["IOC", "Description"]:
        raise FeedError("unexpected columns in the FBI CSV")
    out = []
    for r in rows:
        value, what = (r.get("IOC") or "").strip(), (r.get("Description") or "").strip()
        kind = address(value) if value and len(value) < 60 else None
        if kind:
            out.append(row(kind, value, "high", feed, origin="fbi", context=f"FBI FLASH 20261113-001: {what}",
                           source_url=FBI_PDF, reported="2026-11-13"))  # fmt: skip
    if len(out) < FBI_MIN:
        raise FeedError(f"only {len(out)} addresses in the FBI CSV (expected at least {FBI_MIN})")
    return out


RL_URL = "https://3375217.fs1.hubspotusercontent-na1.net/hubfs/3375217/ReveringLabs_IOCs_artex.csv"
RL_MIN = 500


def reversinglabs(text: str, feed: str) -> list[dict]:
    """ip,source: every address must parse. The source column says who else saw it."""
    header, rows = _csv_rows(text)
    if header[:2] != ["ip", "source"]:
        raise FeedError("unexpected columns in the ReversingLabs CSV")
    out = []
    for r in rows:
        value = (r.get("ip") or "").strip()
        kind = address(value)
        if not kind:
            raise FeedError(f"not an IP address in the ReversingLabs CSV: {value[:40]}")
        seen = ", ".join(s.strip() for s in (r.get("source") or "").split("|") if s.strip())
        out.append(row(kind, value, "medium", feed, origin="reversinglabs", boost=True,
                       context=f"ReversingLabs ARTEX IOC list (seen by {seen or 'ReversingLabs'})",
                       source_url=RL_URL))  # fmt: skip
    if len(out) < RL_MIN:
        raise FeedError(f"only {len(out)} addresses in the ReversingLabs CSV (expected at least {RL_MIN})")
    return out


TALOS_URL = "https://raw.githubusercontent.com/Cisco-Talos/IOCs/main/2026/11/artex-and-beyond.txt"
TALOS_PAGE = "https://github.com/Cisco-Talos/IOCs/blob/main/2026/11/artex-and-beyond.txt"
TALOS_MIN = 100


def talos(text: str, feed: str) -> list[dict]:
    """A plain list under headings such as 'ARTEX IPs:'. Every address counts."""
    if _looks_like_html(text):
        raise FeedError("the Talos list came back as a web page")
    out, label = [], ""
    for line in text.splitlines():
        if line.rstrip().endswith(":"):
            label = line.strip().rstrip(":")
            continue
        for kind, value in addresses(line):
            out.append(row(kind, value, "medium", feed, origin="talos", boost=True,
                           context=f"Cisco Talos, ARTEX and beyond: {label or 'IOC list'}",
                           source_url=TALOS_PAGE, reported="2026-11"))  # fmt: skip
    if len(out) < TALOS_MIN:
        raise FeedError(f"only {len(out)} addresses in the Talos list (expected at least {TALOS_MIN})")
    return out


UNIT42_REPO = "PaloAltoNetworks/Unit42-timely-threat-intel"
UNIT42_LIST = f"https://api.github.com/repos/{UNIT42_REPO}/contents"
UNIT42_RAW = f"https://raw.githubusercontent.com/{UNIT42_REPO}/main/"
SKIP_SECTIONS = ("AUTHORS", "REFERENCES", "ADDITIONAL RESOURCES")


def unit42_files(text: str) -> list[str]:
    """The ARTEX .txt files in the repository listing. New ones are picked up as they appear."""
    try:
        listing = json.loads(text)
    except ValueError:
        raise FeedError("the Unit 42 listing is not JSON") from None
    if not isinstance(listing, list):
        raise FeedError("the Unit 42 listing is not a list")
    names = [str(f.get("name", "")) for f in listing if isinstance(f, dict) and f.get("type") == "file"]
    return sorted(n for n in names if n.lower().endswith(".txt") and "artex" in n.lower())


def unit42(name: str, text: str, feed: str) -> list[dict]:
    """One Unit 42 write-up. Addresses come from INDICATORS sections (or, without one, from anything but
    the references). Lines under a User-Agent heading are user agents."""
    if _looks_like_html(text):
        raise FeedError(f"{name} came back as a web page")
    lines = text.splitlines()
    title = lines[0].strip() if lines else name
    reported = name[:10] if re.match(r"\d{4}-\d\d-\d\d", name) else ""
    sections: list[tuple[str, list[str]]] = [("", [])]
    for line in lines[1:]:
        if HEADING.match(line.strip()):
            sections.append((line.strip().rstrip(":").strip(), []))
        else:
            sections[-1][1].append(line)
    chosen = [body for head, body in sections if head == "INDICATORS"]
    if not chosen:
        chosen = [body for head, body in sections if head not in SKIP_SECTIONS]
    page = f"https://github.com/{UNIT42_REPO}/blob/main/{name}"
    out, label = [], ""
    for body in chosen:
        for line in body:
            text_line = line.strip()
            if not text_line:
                continue
            if text_line.endswith(":") and not text_line.startswith("-"):
                label = text_line.rstrip(":")
                continue
            note = re.sub(r"\s+", " ", text_line.lstrip("-• ").strip())
            common = {"context": f"{refang(note)[:300]} (Unit 42, {reported or title[:60]})", "source_url": page,
                      "reported": reported}  # fmt: skip
            if re.search(r"user.?agent", label, re.I) and not address(note):
                out.append(row("user_agent", note.strip("\"'"), "high", feed, origin="unit42", **common))
                continue
            for kind, value in addresses(text_line):
                out.append(row(kind, value, "high", feed, origin="unit42", **common))
    return out
