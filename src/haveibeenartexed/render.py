"""Terminal output, laid out like the HaveIBeenArtexed design: a verdict band, a grey line that
says how sure, then labelled rows (IP, Seen, Signals, Timeline, Sources).

It reports what was found. It never suggests remediation or follow-up commands: the JSON export
still carries the log's "actions" and the server check's "checklist" for scripts.

Everything from a source or a log goes through clean() into rich Text objects, never markup
strings, so a hostile user agent cannot move the cursor or restyle the report.
"""

from __future__ import annotations

import os
import unicodedata
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.padding import Padding
from rich.table import Table
from rich.text import Text

from . import feed as feeds
from . import quality, registry, scans
from .inside import ServerReport
from .logs import LogReport
from .models import Finding
from .palette import BAND, OK, SOFT, TAG, WEIGHT
from .ranges import RangeReport
from .report import DEFAULT_NAMES
from .rules import Rules
from .score import RANK, WORD, counts
from .sources.scanners import port_label

KIND = {"ip": "IP", "user_agent": "UA", "log": "Log", "domain": "Domain", "url": "URL", "hash": "Hash"}
LISTED = {"ipv4": "address", "ipv6": "address", "domain": "domain", "url": "URL", "md5": "file hash",
          "sha1": "file hash", "sha256": "file hash", "user_agent": "user agent"}  # fmt: skip
ORDER = ("strong", "medium", "weak", "context", "benign")
TIMELINE_ROWS = 25
LABEL = 11  # width of the row labels


def clean(value: Any, limit: int = 400) -> str:
    text = "".join(" " if c in "\r\n\t" else c for c in str(value)[: limit * 2]
                   if c in "\r\n\t" or unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co", "Cn"))  # fmt: skip
    return text if len(text) <= limit else text[: limit - 1] + "…"


def band(verdict: str) -> Text:
    return Text(f" {verdict.upper()} ", style=BAND.get(verdict, "bold"))


def _rows() -> Table:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(width=LABEL, style="bold", no_wrap=True)
    grid.add_column()
    return grid


def _head(console: Console, verdict: str, note: str) -> None:
    console.print(Text.assemble(band(verdict), "   ", (clean(note), SOFT)))


def _hit(evidence: dict) -> str:
    """Under every indicator hit: the value and its confidence, who reported it, what it was used for,
    when it was first seen and the report."""
    lines = [f"{evidence['indicator']} · {evidence['confidence']} confidence"]
    lines.append(f"Reported by  {reporters_line(evidence)}")
    if evidence.get("context"):
        lines.append(f"Used for     {evidence['context']}")
    if evidence.get("first_seen"):
        lines.append(f"First seen   {evidence['first_seen']}")
    if evidence.get("source_url"):
        lines.append(f"Report       {evidence['source_url']}")
    for key in ("legit", "raised", "historical"):
        if evidence.get(key):
            lines.append(evidence[key])
    return "\n".join(clean(x, 600) for x in lines if x)


def reporters_line(evidence: dict) -> str:
    """'CrowdStrike, Darktrace   (3 reports, 2 feeds)'."""
    who = ", ".join(evidence.get("reporters") or []) or evidence.get("source", "") or "unknown"
    names = list(evidence.get("feeds") or [])
    reporters = evidence.get("reporters") or []
    via = [n for n in names if not any(quality.same_reporter(n, r) for r in reporters)]  # not "FBI via FBI"
    if via:
        who += " via " + ", ".join(via[:3]) + (f" and {len(via) - 3} more" if len(via) > 3 else "")
    reports = evidence.get("reports")
    if not reports or reports < 2:
        return who
    return f"{who}   ({reports} reports, {len(names)} feed{'s' if len(names) != 1 else ''})"


SHOWN = {
    "indicator",
    "type",
    "confidence",
    "context",
    "contexts",
    "source",
    "source_url",
    "historical",
    "caveat",
    "reporters",
    "reports",
    "feeds",
    "first_seen",
    "reported",
    "legit",
    "raised",
    "shared",
    "classified_by",
}


def _head_source(source: str) -> str:
    """The first source, and how many more: the full list is printed below the line."""
    parts = [p for p in clean(source).split("; ") if p]
    first = parts[0] if parts else ""
    first = first.split(" via ")[0].split(" | ")[0]
    return first + (f" +{len(parts) - 1}" if len(parts) > 1 else "")


def _signals(signals: list, *, verbose: bool) -> Table:
    """One aligned line per signal (what, source, weight), with the indicator details full width below it."""
    ordered = sorted(signals, key=lambda s: ORDER.index(s.weight))
    heads = {id(s): _head_source(s.source) for s in ordered}
    wide = min(max((len(clean(s.short)) for s in ordered), default=0), 36)
    source = min(max((len(h) for h in heads.values()), default=0), 28)
    table = Table.grid()
    table.add_column()
    for s in ordered:
        line = Text(clean(s.short)[:wide].ljust(wide) + "   ")
        line.append(heads[id(s)][:source].ljust(source) + "   ")
        line.append(s.weight, style=WEIGHT[s.weight])
        below = []
        if s.evidence.get("indicator"):
            below.append(_hit(s.evidence))
        if verbose:
            if not s.evidence.get("indicator"):
                below.append(clean(s.detail))
            extra = {k: v for k, v in s.evidence.items() if k not in SHOWN and v not in (None, "")}
            if extra:
                below.append(clean(", ".join(f"{k} {v}" for k, v in extra.items())))
        if len(clean(s.short)) > wide:
            below.insert(0, clean(s.short))
        if below:
            line.append("\n" + "\n".join(below), style=SOFT)
        table.add_row(line)
    return table


def caveats(signals: list) -> list[str]:
    return list(dict.fromkeys(s.evidence["caveat"] for s in signals if s.evidence.get("caveat")))


# ---------------------------------------------------------------- an IP or a user agent


def _primary(f: Finding):  # noqa: ANN202
    """The indicator hit the verdict rests on: the strongest listed hit for the value itself."""
    hits = [s for s in f.signals if s.evidence.get("indicator") and s.evidence.get("confidence")
            and not s.short.startswith(("host ", "embedded IP", "under listed"))]  # fmt: skip
    order = {"strong": 0, "medium": 1, "weak": 2, "context": 3, "benign": 4}
    return min(hits, key=lambda s: order[s.weight], default=None)


def _shared(f: Finding):  # noqa: ANN202
    return next((s for s in f.signals if s.name == "shared service"), None)


def _headline(f: Finding) -> tuple[str, str, str]:
    """(note after the band, bold title, what follows it)."""
    strongish = [s for s in f.signals if s.weight in RANK]
    count = counts(strongish)
    hit = _primary(f)
    listed = f"Listed ARTEX {LISTED.get(hit.evidence.get('type', ''), 'indicator')}" if hit else ""
    scanner = any(s.name == "mass scanner" for s in f.signals)
    if f.verdict == "artex operator":
        return (f"{WORD[f.verdict]} | {count}", "ARTEX console",
                "agentic offensive framework" + ("" if scanner else ", not a mass scanner"))  # fmt: skip
    if f.verdict == "likely artex":
        if hit and hit.weight == "strong":
            return f"listed ARTEX indicator | {count}", listed, f"{hit.evidence['confidence']} confidence"
        if f.target.kind == "user_agent":
            return f"{WORD[f.verdict]} | {count}", "ARTEX client", "framework user agent plus a second signal"
        return f"{WORD[f.verdict]} | {count}", "ARTEX traffic", "independent signals agree"
    if f.verdict == "possible artex":
        if hit and hit.weight == "medium":
            return (f"listed ARTEX indicator, medium confidence | {count}", listed,
                    "medium confidence: a lead, not enough to act on alone")  # fmt: skip
        if any(s.weight == "medium" for s in f.signals):
            return f"{WORD[f.verdict]} | {count}", "ARTEX lead", "one medium signal: needs a second signal to count"
        return f"{WORD[f.verdict]} | {count}", "Weak lead", "weak signals only, not enough to act on alone"
    shared = _shared(f)
    if shared:
        return clean(shared.short), "Shared service", "no ARTEX signal on its own"
    if hit:
        return (f"listed at low confidence: context only | {count}", listed,
                f"{hit.evidence['confidence']} confidence, context only")  # fmt: skip
    context = [s for s in f.signals if s.weight == "context"]
    if context:
        return clean(context[0].short), "Nothing found", "context only, nothing links it to ARTEX"
    return f"{WORD[f.verdict]} | {count}", "Nothing found", "no source links it to ARTEX"


def finding(console: Console, f: Finding, *, verbose: bool = False) -> None:
    note, title, what = _headline(f)
    _head(console, f.verdict, note)
    console.print(Text.assemble(" ", (title, "bold"), "  ", what))
    for line in f.notes:
        console.print(Text(f" {clean(line, 300)}", style=SOFT))
    console.print()
    rows = _rows()
    facts = f.facts
    about = [clean(f.target.value)]
    about += [clean(facts[k]) for k in ("asn", "org") if facts.get(k)]
    if facts.get("network"):
        about.append(clean(facts["network"]))
    rows.add_row(KIND.get(f.target.kind, f.target.kind), Text(" | ".join(about)))
    if f.target.note:
        rows.add_row("", Text(clean(f.target.note), style=SOFT))
    hit = _primary(f)
    if hit:
        e = hit.evidence
        if e.get("indicator") and e["indicator"].lower() != f.target.value.lower():
            rows.add_row("Listed as", Text(clean(e["indicator"])))
        rows.add_row("Reported by", Text(clean(reporters_line(e), 300)))
        for n, context in enumerate((e.get("contexts") or [e.get("context")])[:2]):
            if context:
                rows.add_row("Used for" if n == 0 else "", Text(clean(context, 300)))
        if e.get("first_seen"):
            rows.add_row("First seen", Text(clean(e["first_seen"])))
        if e.get("source_url"):
            rows.add_row("Report", Text(clean(e["source_url"], 300), style=SOFT))
        grade = "; ".join(e[k] for k in ("grade", "expired") if e.get(k))
        if grade:
            rows.add_row("Grade", Text(clean(grade, 300)))
        for key in ("legit", "raised", "historical", "hosting"):
            if e.get(key):
                rows.add_row("", Text(clean(e[key], 300), style=WEIGHT["medium"] if key == "legit" else SOFT))
    shared = _shared(f)
    if shared and f.verdict != "no artex signal":  # otherwise the headline already says it
        rows.add_row("Context", Text(clean(shared.short, 300)))
    if facts.get("first_seen") or facts.get("last_seen"):
        first, last = facts.get("first_seen", facts.get("last_seen")), facts.get("last_seen", facts.get("first_seen"))
        rows.add_row("Seen", Text(f"{first} to {last}" if first != last else str(first)))
    for caveat in caveats(f.signals):
        rows.add_row("Caveat", Text(clean(caveat), style=WEIGHT["medium"]))
    console.print(rows)
    others = [s for s in f.signals if s is not hit and s is not shared] if not verbose else f.signals
    if others:
        console.print()
        rows = _rows()
        rows.add_row("Signals", _signals(others, verbose=verbose))
        console.print(rows)
    missing = [a.source for a in f.asked if a.outcome == "skipped"]
    failed = [f"{a.source} ({a.note})" for a in f.asked if a.outcome == "error"]
    missing = missing if verbose else []  # coverage detail: -v only
    if missing or failed:
        console.print()
        rows = _rows()
        if missing:
            rows.add_row("", Text(f"not checked (no key): {', '.join(missing)}", style=SOFT))
        if failed:
            rows.add_row("", Text("failed: " + ", ".join(failed), style=SOFT))
        console.print(rows)
    console.print()


# ---------------------------------------------------------------- a log


def _span(first: str, last: str) -> str:
    if first[:10] == last[:10]:
        return f"{first[:16]} to {last[11:16]} UTC"
    return f"{first[:16]} to {last[:16]} UTC"


def _reasons(f: Finding, limit: int = 4) -> str:
    ranked = sorted((s for s in f.signals if s.weight in RANK), key=lambda s: -RANK[s.weight])
    return ", ".join(list(dict.fromkeys(clean(s.short) for s in ranked))[:limit])


def _sources(report: LogReport) -> Table | None:
    attackers = [f for f in report.addresses if f.facts.get("role") != "scanner"]
    scanners = [f for f in report.addresses if f.facts.get("role") == "scanner"]
    if not attackers and not scanners:
        return None
    table = Table.grid(padding=(0, 2))
    table.add_column(no_wrap=True)
    table.add_column(no_wrap=True)
    table.add_column()
    for f in attackers[:8]:
        table.add_row(clean(f.target.value), band(f.verdict), Text(_reasons(f)))
    if len(attackers) > 8:
        table.add_row(Text(f"+{len(attackers) - 8} more addresses with ARTEX signals", style=SOFT), "", "")
    if scanners:
        f = scanners[0]
        why = Text(", ".join(x for x in ("greynoise mass scanner" if any(s.name == "mass scanner" for s in f.signals)
                                         else _reasons(f, 2),) if x))  # fmt: skip
        if f.facts.get("answered") == "0":
            why.append(", probes only ")
            why.append("4xx", style=SOFT)
        table.add_row(clean(f.target.value), Text(" scanner", style=SOFT), why)
        if len(scanners) > 1:
            quiet = all(s.facts.get("answered") == "0" for s in scanners[1:])
            table.add_row(Text(f"+{len(scanners) - 1} more scanners" + (", no successful requests" if quiet else ""),
                               style=SOFT), "", "")  # fmt: skip
    return table


def _timeline(report: LogReport) -> Table:
    same_day = report.first[:10] == report.last[:10]
    table = Table.grid(padding=(0, 2))
    table.add_column(no_wrap=True)
    table.add_column(no_wrap=True)
    table.add_column(ratio=1)
    table.add_column(no_wrap=True)
    for e in report.timeline[:TIMELINE_ROWS]:
        when = e.when[11:] if same_day else e.when
        right = Text(e.tag, style=TAG) if e.tag else Text(str(e.status), style=SOFT) if e.status else Text()
        table.add_row(when, clean(e.ip), Text(clean(e.what)), right)
    if len(report.timeline) > TIMELINE_ROWS:
        table.add_row(Text(f"+{len(report.timeline) - TIMELINE_ROWS} more events in timeline.csv", style=SOFT),
                      "", "", "")  # fmt: skip
    return table


def log_report(console: Console, r: LogReport, *, verbose: bool = False, exports: bool = True) -> None:
    if r.requests:
        console.print(
            Text.assemble(("[+] ", OK), f"{r.requests:,} requests | {r.clients:,} IPs | {_span(r.first, r.last)}")
        )
    for note in r.notes:
        console.print(Text.assemble(("[!] ", WEIGHT["medium"]), clean(note)))
    console.print()
    if not r.requests:  # nothing could be read: no verdict, never NOT ARTEXED
        return
    _head(console, r.server, r.story or r.reason)
    console.print()
    rows = _rows()
    if r.timeline:
        rows.add_row("Timeline", _timeline(r))
        rows.add_row("", "")
    sources = _sources(r)
    if sources is not None:
        rows.add_row("Sources", sources)
        rows.add_row("", "")
    # r.actions stays in the JSON export for scripts; the log view does not print it.
    if exports and (r.timeline or r.addresses):
        rows.add_row("Export", Text.assemble("  ".join(DEFAULT_NAMES), ("   e to save them", SOFT)))
    console.print(rows)
    if verbose:
        for f in r.addresses:
            console.print()
            finding(console, f, verbose=True)
    console.print()


# ---------------------------------------------------------------- the server and your ranges


def server_report(console: Console, r: ServerReport, *, verbose: bool = False) -> None:
    _head(console, r.verdict, r.reason)
    console.print()
    rows = _rows()
    rows.add_row("Checked", Text(clean(r.root)))
    if r.files:
        found = Table.grid(padding=(0, 2))
        found.add_column()
        found.add_column(no_wrap=True)
        for hit in r.files:
            what = Text(clean(hit.path), style="bold")
            what.append(f"  {clean(hit.meaning)}")
            found.add_row(what, Text(hit.weight, style=WEIGHT[hit.weight]))
        rows.add_row("Found", found)
    if r.lineage:
        rows.add_row("Lineage", Text("\n".join(clean(x) for x in r.lineage)))
    if r.contacts:
        rows.add_row("Contacts", _signals(r.contacts, verbose=verbose))
    if r.listening:
        label = "\n".join(dict.fromkeys(port_label(int(a.rsplit(":", 1)[-1])) for a in r.listening))
        rows.add_row("Listening", Text(label + (f"\n{', '.join(r.listening)}" if verbose else ""),
                                       style=WEIGHT["strong"]))  # fmt: skip
    for note in r.notes:
        rows.add_row("", Text(clean(note), style=SOFT))
    console.print(rows)
    console.print()
    if r.log:
        log_report(console, r.log, verbose=verbose, exports=False)


def range_report(console: Console, r: RangeReport) -> None:
    _head(console, r.verdict, r.reason)
    console.print()
    rows = _rows()
    rows.add_row("Ranges", Text(f"{', '.join(r.ranges) or 'none'} | {r.checked:,} addresses looked up"))
    if r.hosts:
        hosts = Table.grid(padding=(0, 2))
        hosts.add_column(no_wrap=True)
        hosts.add_column(no_wrap=True)
        hosts.add_column()
        for f in r.hosts[:30]:
            hosts.add_row(clean(f.target.value), band(f.verdict), Text(_reasons(f)))
        rows.add_row("Hosts", hosts)
    for note in r.notes:
        rows.add_row("", Text(clean(note), style=SOFT))
    console.print(rows)
    console.print()


# ---------------------------------------------------------------- guide, help and sources


GUIDE_SERVER = (
    ("artexed", "ARTEX got in: an exploit worked, commands ran or a webshell answered"),
    ("probably artexed", "ARTEX traffic plus a success signal that can't be fully confirmed"),
    ("artex knocked", "ARTEX probed you, but nothing got through"),
    ("not artexed", "no ARTEX signals in what was checked"),
)
GUIDE_INDICATOR = (
    ("artex operator", "an ARTEX console seen on the IP in the last 30 days, or a console fingerprint"),
    ("likely artex", "a high-confidence ARTEX indicator, or independent signals that agree"),
    (
        "possible artex",
        "a medium-confidence indicator, or one weak signal only, such as an ARTEX management console port open",
    ),
    ("no artex signal", "nothing ties it to ARTEX; shared services and low-confidence rows are context"),
)
BAND_WIDTH = 18


def update_result(console: Console, result, *, shodan=None) -> bool:  # noqa: ANN001
    """One line per source, then warnings. True when at least one source was reached."""
    for line in result.lines:
        console.print(Text.assemble(("[+] " if line.ok else "[!] ", OK if line.ok else WEIGHT["medium"]),
                                    clean(line.text)))  # fmt: skip
    for warning in result.warnings:
        console.print(Text(f"    {clean(warning)}", style=WEIGHT["medium"]))
    skipped = [s for s in feeds.sources() if not s.ready]
    if skipped:
        console.print(Text("    skipped, no key: " + ", ".join(f"{s.name} ({s.key_label})" for s in skipped),
                           style=SOFT))  # fmt: skip
    if shodan is not None:
        good = shodan.ran > 0
        console.print(Text.assemble(("[+] " if good else "[!] ", OK if good else WEIGHT["medium"]),
                                    clean(shodan.message)))  # fmt: skip
        for problem in shodan.problems[:5]:
            console.print(Text(f"    {clean(problem)}", style=SOFT))
    return not result.failed


def rules_line(rules: Rules) -> Text:
    """The dim line under the banner: totals by type and the number of sources, from the index."""
    return Text(f"  rules: {rules.index.describe()}", style=SOFT)


def guide(console: Console) -> None:
    for title, rows in (
        ("Your server, logs or IP ranges", GUIDE_SERVER),
        ("An IP, domain, URL, hash or user agent", GUIDE_INDICATOR),
    ):
        console.print(Text(f" {title}", style="bold"))
        console.print()
        for verdict, meaning in rows:
            label = Text(f" {verdict.upper():<{BAND_WIDTH}}", style=BAND[verdict])
            console.print(Text.assemble("  ", label, "  ", meaning))
        console.print()


HELP = (
    ("1", "an IP, domain, URL or file hash (MD5, SHA-1, SHA-256), defanged or not: every ARTEX source, one verdict"),
    ("2", "a user agent string: feed matches, framework names (also disguised), scanners and agent libraries"),
    ("3", "a web server log: paste a file or folder path (no -f), then an address to follow or Enter for all"),
    ("4", "this server, read-only: webshells, payload hashes, w3wp.exe shells, connections, console port, logs"),
    ("5", "your public ranges: is any of your addresses running an ARTEX console?"),
    ("6", "every source: status, last update, rows by type, and the key it needs"),
    ("7", "update the sources now (they also refresh themselves on their own schedule)"),
    ("d", "triage the bundled sample IIS log, which holds an ARTEX intrusion"),
    ("e", "after a check: save report.html, timeline.csv and iocs.stix.json"),
    ("v", "what each verdict means"),
    ("", "Or type an indicator, a user agent, a log path or paste log lines straight at the prompt."),
)
COMMANDS = (
    ("haveibeenartexed --demo", "triage the bundled sample log"),
    ("haveibeenartexed 203.0.113.42", "check an IP"),
    ("haveibeenartexed staging.example[.]com", "check a domain (defanged is fine)"),
    ("haveibeenartexed hxxps://example[.]com/a.php", "check a URL"),
    ("haveibeenartexed <md5|sha1|sha256>", "check a file hash"),
    ('haveibeenartexed --ua "norma/0.4"', "check a user agent (quote it)"),
    ("haveibeenartexed -f u_ex261210.log", "triage one log file"),
    (r"haveibeenartexed -f C:\inetpub\logs\LogFiles\W3SVC1", "triage the newest 30 logs in a folder (Windows)"),
    ("haveibeenartexed -f /mnt/c/inetpub/logs/LogFiles/W3SVC1", "the same folder (WSL)"),
    ('haveibeenartexed -f "C:\\Web Logs\\u_ex261210.log"', "quote paths with spaces (Windows)"),
    ('haveibeenartexed -f "/mnt/c/Web Logs/u_ex261210.log"', "the same file (WSL)"),
    ("haveibeenartexed -f access.log -f access.log.1", "several logs: repeat -f"),
    ("haveibeenartexed -f u_ex261210.log --ip 198.51.100.23", "follow one address (needs -f)"),
    ("cat access.log | haveibeenartexed -", "a log on standard input"),
    ("haveibeenartexed -f u_ex261210.log -o report.html", "save a report: .html, .json, .csv or .stix.json"),
    ("haveibeenartexed --server", "check this server, read-only (--root E:\\ or /mnt/e for an image)"),
    ("haveibeenartexed --ranges 203.0.113.0/24", "check your own public ranges"),
    ("haveibeenartexed --update", "update every source now"),
    ("haveibeenartexed --dump-iocs artex.csv", "export the merged ARTEX indicator set (.csv or .stix.json)"),
    ("haveibeenartexed --help", "every option, with examples"),
)


def help_(console: Console) -> None:
    rows = Table.grid(padding=(0, 2))
    rows.add_column(no_wrap=True)
    rows.add_column()
    for key, text in HELP:
        rows.add_row(Text(f"[{key}]" if key else ""), Text(text, style="" if key else SOFT))
    console.print(rows)
    console.print()
    console.print(Text(" Command line", style="bold"))
    lines = Table.grid(padding=(0, 3))
    lines.add_column(no_wrap=True)
    lines.add_column(style=SOFT)
    for command, what in COMMANDS:
        lines.add_row(Text("  " + command), Text(what))
    console.print(lines)
    console.print()
    console.print(Text(" Ctrl-C goes back, q quits.", style=SOFT))
    console.print()


FAMILY = {"ip": "ip", "ipv4": "ip", "ipv6": "ip", "domain": "domain", "url": "url", "sha256": "hash", "sha1": "hash",
          "md5": "hash", "user_agent": "user_agent", "console": "console", "proxy": "proxy", "tor": "tor",
          "tranco": "tranco"}  # fmt: skip
FAMILY_NAMES = {"ip": ("IP", "IPs"), "domain": ("domain", "domains"), "url": ("URL", "URLs"),
                "hash": ("hash", "hashes"),
                "user_agent": ("user agent", "user agents"), "console": ("console", "consoles"),
                "proxy": ("proxy", "proxies"), "tor": ("Tor exit", "Tor exits"),
                "tranco": ("ranked domain", "ranked domains")}  # fmt: skip


def rows_by_type(counts: dict[str, int]) -> str:
    """'3,210 IPs, 27 domains, 387 hashes': indicator types only, hashes together."""
    total: dict[str, int] = {}
    for kind, n in counts.items():
        family = FAMILY.get(kind)
        if family and n:
            total[family] = total.get(family, 0) + n
    order = list(FAMILY_NAMES)
    return ", ".join(f"{total[k]:,} {FAMILY_NAMES[k][total[k] != 1]}" for k in sorted(total, key=order.index))


SHORT = {"ip": "IP", "domain": "dom", "url": "url", "hash": "hash", "user_agent": "ua", "console": "console",
         "tor": "Tor exits", "tranco": "ranked domains", "warninglist": "listed values"}  # fmt: skip


def short_counts(counts: dict[str, int]) -> str:
    """'IP 5,092 · dom 34 · hash 387 · url 10 · ua 111'."""
    return " · ".join(f"{SHORT.get(k, k)} {n:,}" for k, n in counts.items() if n)


def source_status(source, feed, index=None) -> tuple[str, str, str, str]:  # noqa: ANN001
    """(status, style, last update, rows) for one registry entry. Rows are unique values in the merged index."""
    if source.kind == "lookup":
        when = "per lookup, --update" if source.id in set(scans.ENGINES) - {"urlscan"} else "per lookup"
        if source.needs_key and not source.has_key:
            return "needs a key", SOFT, when, ""
        return ("ready, key set" if source.has_key else "ready, no key needed"), OK, when, ""
    if source.id == "psl":
        return "ready", OK, "with the package", ""
    if not source.ready:
        return "needs a key", SOFT, "", ""
    if source.id in feed.errors:
        return f"unreadable copy ({feed.errors[source.id]})", WEIGHT["medium"], "", ""
    if source.id not in feed.origin:
        return "not downloaded yet: option 7 or --update", SOFT, "", ""
    meta = feed.meta.get(source.id, {})
    when = str(meta.get("fetched_at") or "")[:10] or "unknown"
    origin = "cached" if feed.origin[source.id] == "cache" else "bundled snapshot"
    if source.kind == "reference":
        counts = {FAMILY.get(k, k): n for k, n in feed.counts.get(source.id, {}).items()}
        return origin, OK, when, short_counts(counts)
    listed, only = index.per_source() if index is not None else ({}, {})
    mine = listed.get(source.id, {})
    if not sum(mine.values()):
        if source.kind == "repo":
            return "no ARTEX files yet", SOFT, when, ""
        return origin, OK, when, "no rows"
    order = ("ip", "domain", "url", "hash", "user_agent", "console")
    rows = short_counts({k: mine.get(k, 0) for k in order})
    unique = sum(only.get(source.id, {}).values())
    rows += f"   ({unique:,} only here)" if unique else "   (all also in other sources)"
    return origin, OK, when, rows


def key_line(source) -> str:  # noqa: ANN001
    if not source.key_env:
        return ""
    if source.has_key:
        return f"key {source.key_label}: set"
    label = source.key_label.removesuffix(" (optional)")
    text = f"needs {label}" if source.needs_key else f"optional key {label}"
    return text + (f" · free key: {source.signup}" if source.signup else "")


def sources(console: Console, rules: Rules) -> None:
    index = rules.index
    feed = index.feed
    groups = (("bulk", "ARTEX feeds"), ("repo", "Vendor repositories"), ("lookup", "Online lookups"),
              ("scan", "Scan engines: live console checks per IP, and a console search on --update"),
              ("reference", "Reference lists (context only)"))  # fmt: skip
    engines = set(scans.ENGINES) - {"urlscan"}  # urlscan also answers per value, so it stays a lookup
    width = max(len(s.name) for s in registry.load()) + 2
    for kind, heading in groups:
        console.print(Text(f"  {heading}", style="bold"))
        listed = registry.of_kind("lookup" if kind == "scan" else kind)
        if kind in ("lookup", "scan"):
            listed = [s for s in listed if (s.id in engines) == (kind == "scan")]
        for source in listed:
            status, style, when, rows = source_status(source, feed, index)
            line = Text("    ")
            line.append(f"{source.name:<{width}}", style="bold")
            line.append(f"{status:<22}", style=style)
            line.append(when, style=SOFT)
            console.print(line, no_wrap=True, overflow="ellipsis")
            for detail in (rows, key_line(source)):
                if detail:
                    console.print(Padding(Text(detail, style=SOFT), (0, 0, 0, 6)))
        console.print()
    rows = _rows()
    rows.add_row("Indicators", Text(index.describe()))
    rows.add_row("Keys", Text("environment variables such as SHODAN_API_KEY, or ~/.config/haveibeenartexed/"
                              "config.toml under [keys]. See docs/sources.md"))  # fmt: skip
    line = Text(f"{_home(rules.path)}, updated {rules.updated}", style=SOFT)
    if rules.unverified():
        line.append(f"\n{rules.unverified()} local entries not yet verified against primary reporting",
                    style=WEIGHT["medium"])  # fmt: skip
    rows.add_row("Local rules", line)
    console.print(rows)
    console.print()


def _home(path) -> str:  # noqa: ANN001
    """/home/you/x → ~/x."""
    text, home = str(path), str(Path.home())
    return "~" + text[len(home) :] if text.startswith(home + os.sep) or text == home else text
