"""Exports: report.html and report.json for people, timeline.csv for a spreadsheet, iocs.stix.json for a SIEM.

Nothing is written unless asked: the menu's 'e' or the command line's -o. On a server, write the
exports somewhere other than the web root.
"""

from __future__ import annotations

import csv
import io
import json
import uuid
from collections import Counter
from dataclasses import asdict, is_dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__, quality, registry
from .indicators import Index
from .inside import ServerReport
from .logs import Event, LogReport
from .models import Finding
from .sources import ALL
from .web import page, style

Result = Finding | LogReport | ServerReport
DEFAULT_NAMES = ("report.html", "timeline.csv", "iocs.stix.json")
NAMESPACE = uuid.UUID("6b0e6a0e-6f0a-4f4e-9c1e-617274657865")  # stable ids for the same indicator


def _kind(item: Result) -> str:
    return {Finding: "indicator", LogReport: "log", ServerReport: "server"}[type(item)]


def summary(f: Finding) -> dict[str, Any]:
    """The fields a script wants first: verdict, type, reporters, confidence and sources."""
    hits = [s for s in f.signals if s.evidence.get("indicator") and s.family == "intel"]
    order = {"strong": 0, "medium": 1, "weak": 2, "context": 3, "benign": 4}
    hits.sort(key=lambda s: order[s.weight])
    top = hits[0].evidence if hits else {}
    reporters = list(dict.fromkeys(r for s in hits for r in s.evidence.get("reporters") or []))
    sources = list(dict.fromkeys(x for s in hits for x in s.evidence.get("feeds") or []))
    titles = {src.name: src.title for src in ALL}
    sources += [titles.get(a.source, a.source) for a in f.asked if a.outcome == "hit" and a.source != "indicators"]
    shared = next((s.evidence for s in f.signals if s.name == "shared service"), {})
    return {
        "value": f.target.value, "type": f.target.kind, "verdict": f.verdict,
        "confidence": top.get("confidence"), "reporters": reporters, "sources": list(dict.fromkeys(sources)),
        "first_seen": top.get("first_seen") or None, "report": top.get("source_url") or None,
        "used_for": top.get("context") or None, "shared_service": shared.get("shared"), "score": f.confidence,
        "grade": top.get("grade") or None, "expired": top.get("expired") or None,
    }  # fmt: skip


def to_json(items: list[Result], rules_updated: str) -> str:
    def plain(item: Result) -> dict[str, Any]:
        data = asdict(item) if is_dataclass(item) else dict(item)
        data["result"] = _kind(item)
        if isinstance(item, Finding):
            data["score"] = data.pop("confidence")
            data = {**summary(item), "detail": data}
        return data

    return json.dumps({
        "tool": "haveibeenartexed", "version": __version__,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "rules_updated": rules_updated,
        "sources": [{"id": s.id, "name": s.name, "url": s.site, "licence": s.licence} for s in registry.load()
                    if s.indicators],
        "results": [plain(i) for i in items],
    }, indent=2, ensure_ascii=False)  # fmt: skip


def to_html(items: list[Result]) -> str:
    cards = []
    for i in items:
        if isinstance(i, Finding):
            cards.append(page.card(i))
        elif isinstance(i, LogReport):
            cards.append(page.log_card(i))
        else:
            cards.append(page.server_card(i))
    return page.report("".join(cards), style.CSS)


def _events(items: list[Result]) -> list[Event]:
    out: list[Event] = []
    for i in items:
        if isinstance(i, LogReport):
            out += i.timeline
        elif isinstance(i, ServerReport) and i.log:
            out += i.log.timeline
    return sorted(out, key=lambda e: e.when)


def to_csv(items: list[Result]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["time_utc", "ip", "event", "tag", "status", "weight"])
    for e in _events(items):
        # Neutralise spreadsheet formulas: a log line is attacker-controlled text.
        what = "'" + e.what if e.what[:1] in "=+-@" else e.what
        writer.writerow([e.when, e.ip, what, e.tag, e.status or "", e.weight])
    return buffer.getvalue()


def _indicator(pattern: str, name: str, description: str, labels: list[str], now: str) -> dict[str, Any]:
    return {
        "type": "indicator", "spec_version": "2.1",
        "id": f"indicator--{uuid.uuid5(NAMESPACE, pattern)}",
        "created": now, "modified": now, "valid_from": now,
        "name": name, "description": description,
        "indicator_types": labels, "pattern": pattern, "pattern_type": "stix",
    }  # fmt: skip


def _quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def to_stix(items: list[Result]) -> str:
    """A STIX 2.1 bundle of what is worth blocking or hunting: ARTEX addresses, web shells, user agents."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    objects: dict[str, dict[str, Any]] = {}
    findings: list[Finding] = []
    shells: list[str] = []
    for i in items:
        if isinstance(i, Finding):
            findings.append(i)
        log = i if isinstance(i, LogReport) else i.log if isinstance(i, ServerReport) else None
        if log:
            findings += log.addresses
            shells += log.webshells
    for f in findings:
        if f.verdict not in ("artex operator", "likely artex"):
            continue
        if f.target.kind in ("ip", "domain", "url", "hash"):
            pattern = stix_pattern(f.target.kind, f.target.value)
        elif f.target.kind == "user_agent":
            header = "network-traffic:extensions.'http-request-ext'.request_header.'User-Agent'"
            pattern = f"[{header} = '{_quote(f.target.value)}']"
        else:
            continue
        objects[pattern] = _indicator(pattern, f"{f.verdict}: {f.target.value}", f.summary, ["malicious-activity"], now)
    for stem in shells:
        name = stem.rsplit("/", 1)[-1]
        pattern = f"[file:name = '{_quote(name)}']"
        objects[pattern] = _indicator(pattern, f"webshell {name}", f"webshell answered at {stem}", ["compromised"], now)
    bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": list(objects.values())}
    return json.dumps(bundle, indent=2, ensure_ascii=False)


def stix_pattern(kind: str, value: str) -> str:
    if kind in ("ip", "ipv4", "ipv6"):
        family = "ipv6-addr" if ":" in value else "ipv4-addr"
        return f"[{family}:value = '{_quote(value)}']"
    if kind == "domain":
        return f"[domain-name:value = '{_quote(value)}']"
    if kind == "url":
        return f"[url:value = '{_quote(value)}']"
    if kind == "user_agent":
        return f"[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' = '{_quote(value)}']"
    algorithm = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}[quality.hash_type(value) or "sha256"]
    return f"[file:hashes.'{algorithm}' = '{_quote(value)}']"


DUMP_COLUMNS = ["type", "value", "confidence", "reporters", "reports", "sources", "first_seen", "used_for", "report",
                "shared_service"]  # fmt: skip


def _family(kind: str) -> str:
    return {"ipv4": "ip", "ipv6": "ip"}.get(kind, kind)


def dump_iocs(index: Index, path: str, *, include_context: bool = False) -> tuple[Path, Counter]:
    """The merged ARTEX indicator set for a SIEM: CSV, or a STIX 2.1 bundle for a .stix.json name.
    Shared services are left out unless include_context."""
    items = index.artex(include_context=include_context)
    tally: Counter = Counter(_family(i.type) for i in items)
    out = Path(path).expanduser()
    if out.name.lower().endswith((".stix.json", ".stix")):
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        objects = []
        for i in items:
            value = f"*.{i.value}" if i.wildcard else i.value
            if i.type == "user_agent" and i.pattern:
                continue
            pattern = stix_pattern(_family(i.type), value) if not i.wildcard else \
                f"[domain-name:value LIKE '%.{_quote(i.value)}']"  # fmt: skip
            obj = _indicator(pattern, f"ARTEX {_family(i.type)}: {value}", i.context or "ARTEX indicator",
                             ["malicious-activity"] if not i.service else ["benign"], now)  # fmt: skip
            obj["confidence"] = {"high": 85, "medium": 50, "low": 15}.get(i.confidence, 15)
            obj["x_haveibeenartexed_reporters"] = list(i.reporters)
            obj["x_haveibeenartexed_sources"] = i.feed_names
            if i.report_url:
                obj["external_references"] = [{"source_name": ", ".join(i.reporters) or "report", "url": i.report_url}]
            objects.append(obj)
        text = json.dumps({"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}, indent=2,
                          ensure_ascii=False)  # fmt: skip
    else:
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=DUMP_COLUMNS, lineterminator="\n")
        writer.writeheader()
        for i in items:
            shared = index.shared(i.value) if i.type == "domain" and include_context else None
            used = i.context
            writer.writerow({
                "type": _family(i.type), "value": f"*.{i.value}" if i.wildcard else i.value,
                "confidence": i.confidence, "reporters": "; ".join(i.reporters), "reports": i.reports,
                "sources": "; ".join(i.feed_names), "first_seen": i.first_seen,
                "used_for": "'" + used if used[:1] in "=+-@" else used, "report": i.report_url,
                "shared_service": shared.text if shared and (i.service or i.value == quality.registered(i.value))
                else "",
            })  # fmt: skip
        text = buffer.getvalue()
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8", newline="")
    return out.resolve(), tally


def write(path: str, items: list[Result], rules_updated: str) -> Path:
    out = Path(path)
    name = out.name.lower()
    if name.endswith((".html", ".htm")):
        text = to_html(items)
    elif name.endswith(".csv"):
        text = to_csv(items)
    elif name.endswith(".stix.json") or name.endswith(".stix"):
        text = to_stix(items)
    else:
        text = to_json(items, rules_updated)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(text, encoding="utf-8", newline="")
    return out.resolve()
