"""Exports: report.html and report.json for people, timeline.csv for a spreadsheet, iocs.stix.json for a SIEM.

Nothing is written unless asked: the menu's 'e' or the command line's -o. On a server, write the
exports somewhere other than the web root.
"""

from __future__ import annotations

import csv
import io
import json
import uuid
from dataclasses import asdict, is_dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import __version__, feed
from .inside import ServerReport
from .logs import Event, LogReport
from .models import Finding
from .web import page, style

Result = Finding | LogReport | ServerReport
DEFAULT_NAMES = ("report.html", "timeline.csv", "iocs.stix.json")
NAMESPACE = uuid.UUID("6b0e6a0e-6f0a-4f4e-9c1e-617274657865")  # stable ids for the same indicator


def _kind(item: Result) -> str:
    return {Finding: "indicator", LogReport: "log", ServerReport: "server"}[type(item)]


def to_json(items: list[Result], rules_updated: str) -> str:
    def plain(item: Result) -> dict[str, Any]:
        data = asdict(item) if is_dataclass(item) else dict(item)
        data["type"] = _kind(item)
        return data

    return json.dumps({
        "tool": "haveibeenartexed", "version": __version__,
        "generated": datetime.now(UTC).isoformat(timespec="seconds"),
        "rules_updated": rules_updated,
        "indicator_feeds": [f"{spec.name}: {spec.homepage} (MIT licence)" for spec in feed.SPECS],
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
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")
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
        if f.target.kind == "ip":
            family = "ipv6-addr" if ":" in f.target.value else "ipv4-addr"
            pattern = f"[{family}:value = '{_quote(f.target.value)}']"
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
    return out
