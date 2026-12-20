"""Terminal output, laid out like the HaveIBeenArtexed design: a verdict band, a grey line that
says how sure, then labelled rows (IP, Seen, Signals, Timeline, Sources).

It reports what was found. It never suggests remediation or follow-up commands: the JSON export
still carries the log's "actions" and the server check's "checklist" for scripts.

Everything from a source or a log goes through clean() into rich Text objects, never markup
strings, so a hostile user agent cannot move the cursor or restyle the report.
"""

from __future__ import annotations

import unicodedata
from typing import Any

from rich.console import Console
from rich.table import Table
from rich.text import Text

from .art import NAME
from .feed import SPECS
from .inside import ServerReport
from .logs import LogReport
from .models import Finding
from .palette import BAND, OK, SOFT, TAG, WEIGHT
from .ranges import RangeReport
from .report import DEFAULT_NAMES
from .rules import Rules
from .score import RANK, WORD, counts
from .sources import ALL
from .sources.base import NoKey
from .sources.scanners import port_label

KIND = {"ip": "IP", "user_agent": "UA", "log": "Log"}
ORDER = ("strong", "medium", "weak", "context", "benign")
TIMELINE_ROWS = 25
LABEL = 9  # width of the row labels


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
    """value · confidence · context, then source · URL: printed under every indicator hit."""
    head = f"{evidence['indicator']} · {evidence['confidence']} confidence"
    lines = [head + (f" · {evidence['context']}" if evidence.get("context") else "")]
    lines.append(" · ".join(x for x in (evidence.get("source"), evidence.get("source_url")) if x))
    if evidence.get("historical"):
        lines.append(evidence["historical"])
    return "\n".join(clean(x, 600) for x in lines if x)


SHOWN = {"indicator", "type", "confidence", "context", "source", "source_url", "historical", "caveat"}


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


def _headline(f: Finding) -> tuple[str, str]:
    scanner = any(s.name == "mass scanner" for s in f.signals)
    if f.verdict == "artex operator":
        return "ARTEX console", "agentic offensive framework" + ("" if scanner else ", not a mass scanner")
    if f.verdict == "likely artex":
        if f.target.kind == "user_agent":
            return "ARTEX client", "framework user agent plus a second signal"
        listed = _listed(f)
        if listed:
            return "Listed ARTEX indicator", listed
        return "ARTEX traffic", "framework or agent behaviour, plus a second signal"
    if f.verdict == "possible artex":
        if any(s.weight == "medium" for s in f.signals):
            return "ARTEX lead", "one medium signal: needs a second signal to count"
        return "Weak lead", "weak signals only, not enough to act on alone"
    return "Nothing found", "no source links it to ARTEX"


def _listed(f: Finding) -> str:
    """'high confidence, reporter via ThreatFox' when the verdict rests on one indicator-list hit."""
    strongest = [s for s in f.signals if s.weight == "strong"] or [s for s in f.signals if s.weight == "medium"]
    hits = [s for s in strongest if s.family == "intel" and s.evidence.get("confidence")]
    if not hits or len({s.family for s in strongest}) > 1:
        return ""
    hit = hits[0]
    return f"{hit.evidence['confidence']} confidence, {clean(hit.evidence.get('source') or hit.source, 120)}"


def finding(console: Console, f: Finding, *, verbose: bool = False) -> None:
    strongish = [s for s in f.signals if s.weight in RANK]
    _head(console, f.verdict, f"{WORD[f.verdict]} | {counts(strongish)}")
    title, what = _headline(f)
    console.print(Text.assemble(" ", (title, "bold"), "  ", what))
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
    if facts.get("first_seen") or facts.get("last_seen"):
        first, last = facts.get("first_seen", facts.get("last_seen")), facts.get("last_seen", facts.get("first_seen"))
        rows.add_row("Seen", Text(f"{first} to {last}" if first != last else str(first)))
    for caveat in caveats(f.signals):
        rows.add_row("Caveat", Text(clean(caveat), style=WEIGHT["medium"]))
    console.print(rows)
    if f.signals:
        console.print()
        rows = _rows()
        rows.add_row("Signals", _signals(f.signals, verbose=verbose))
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
    if f.target.kind == "ip":
        console.print(Text(f" Passive lookups only. {NAME} never connects to the {KIND[f.target.kind]}.", style=SOFT))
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
    rows.add_row("Checked", Text(clean(r.root) + "  (read-only)"))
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
    console.print(Text(f" Passive lookups only. {NAME} reads what scanners recorded and probes nothing.", style=SOFT))
    console.print()


# ---------------------------------------------------------------- guide, help and sources


GUIDE_SERVER = (
    ("artexed", "ARTEX got in: an exploit worked, commands ran or a webshell answered"),
    ("probably artexed", "ARTEX traffic plus a success signal that can't be fully confirmed"),
    ("artex knocked", "ARTEX probed you, but nothing got through"),
    ("not artexed", "no ARTEX signals in what was checked"),
)
GUIDE_INDICATOR = (
    ("artex operator", "ARTEX console fingerprint confirmed: title, cert or Sub2API"),
    ("likely artex", "framework user agent or agent timing, plus a second signal"),
    ("possible artex", "one weak signal only, such as an ARTEX management console port open"),
    ("no artex signal", "nothing links it to ARTEX"),
)
BAND_WIDTH = 18


def update_result(console: Console, result, *, shodan=None) -> bool:  # noqa: ANN001
    """One line per feed, then warnings, then the rules line. True when every feed was reached."""
    for line in result.message.splitlines():
        good = "could not reach" not in line and ": kept " not in line and "failed" not in line
        console.print(Text.assemble(("[+] " if good else "[!] ", OK if good else WEIGHT["medium"]), clean(line)))
    for warning in result.warnings:
        console.print(Text(f"    {clean(warning)}", style=WEIGHT["medium"]))
    if shodan is not None:
        good = shodan.ran > 0
        console.print(Text.assemble(("[+] " if good else "[!] ", OK if good else WEIGHT["medium"]),
                                    clean(shodan.message)))  # fmt: skip
        for problem in shodan.problems[:5]:
            console.print(Text(f"    {clean(problem)}", style=SOFT))
    return not result.failed


def rules_line(rules: Rules) -> Text:
    """The dim line under the banner."""
    return Text(f"  rules: {rules.index.describe()}", style=SOFT)


def guide(console: Console) -> None:
    for title, rows in (
        ("Your server, logs or IP ranges", GUIDE_SERVER),
        ("An IP address or user agent", GUIDE_INDICATOR),
    ):
        console.print(Text(f" {title}", style="bold"))
        console.print()
        for verdict, meaning in rows:
            label = Text(f" {verdict.upper():<{BAND_WIDTH}}", style=BAND[verdict])
            console.print(Text.assemble("  ", label, "  ", meaning))
        console.print()
    console.print(Text(" Every verdict lists its evidence and the source behind it.", style=SOFT))
    console.print()


HELP = (
    ("1", "an IP address: passive lookups in up to nine sources, scored into one verdict"),
    ("2", "a user agent string: framework names, also disguised ones, scanners and agent libraries"),
    ("3", "a web server log: paste a file or folder path (no -f), then an address to follow or Enter for all"),
    ("4", "this server, read-only: webshells, payloads, ransomware, w3wp.exe shells, console port, logs"),
    ("5", "your public ranges: is any of your addresses running an ARTEX console?"),
    ("6", "which sources are ready, and where API keys go"),
    ("7", "update the indicator feeds now (they also update themselves daily)"),
    ("d", "triage the bundled sample IIS log, which holds an ARTEX intrusion"),
    ("e", "after a check: save report.html, timeline.csv and iocs.stix.json"),
    ("v", "what each verdict means"),
    ("", "Or type an IP, a user agent, a log path or paste log lines straight at the prompt."),
)
COMMANDS = (
    ("haveibeenartexed --demo", "triage the bundled sample log"),
    ("haveibeenartexed 203.0.113.42", "check an IP address"),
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
    ("haveibeenartexed --update", "update the indicator feeds"),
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
    console.print(Text(" Read-only on the server. Passive lookups only. Ctrl-C goes back, q quits.", style=SOFT))
    console.print()


def sources(console: Console, rules: Rules) -> None:
    table = Table.grid(padding=(0, 3))
    for _ in range(4):
        table.add_column(no_wrap=True)
    for cls in ALL:
        s = cls()
        try:
            state = "ready" if s.key_name and s.key() else "no key needed"
            style = OK
        except NoKey:
            state, style = "needs a key", SOFT
        table.add_row(Text(s.title, style="bold"), Text(state, style=style),
                      Text(", ".join(KIND[k] for k in s.kinds), style=SOFT),
                      Text(s.signup if state == "needs a key" else "", style=SOFT))  # fmt: skip
    rows = _rows()
    rows.add_row("Sources", table)
    rows.add_row("", "")
    rows.add_row("Keys", Text("environment variables such as SHODAN_API_KEY, or ~/.config/haveibeenartexed/"
                              "config.toml under [keys]. See docs/sources.md"))  # fmt: skip
    index = rules.index
    feed = index.feed
    line = Text(index.describe())
    for spec in SPECS:
        if not spec.ready:
            line.append(f"\nfeed: {spec.name}: {spec.needs}", style=SOFT)
            continue
        if spec.id not in feed.origin:
            state = "not loaded" if spec.ship else "not downloaded yet: option 7 or --update"
            line.append(f"\nfeed: {spec.name}: {state}", style=WEIGHT["medium"] if spec.ship else SOFT)
            continue
        origin = "cached" if feed.origin[spec.id] == "cache" else "the snapshot shipped with this version"
        meta = feed.meta.get(spec.id, {})
        sha = f", upstream {str(meta['sha'])[:7]}" if meta.get("sha") and spec.repo else ""
        line.append(f"\nfeed: {spec.name} ({spec.homepage}, {spec.licence}), {origin}{sha}", style=SOFT)
    line.append(f"\nlocal: {rules.path}, updated {rules.updated}", style=SOFT)
    if rules.unverified():
        line.append(f"\n{rules.unverified()} local entries not yet verified against primary reporting",
                    style=WEIGHT["medium"])  # fmt: skip
    rows.add_row("Rules", line)
    console.print(rows)
    console.print()
