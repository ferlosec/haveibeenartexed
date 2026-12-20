"""Web server log triage: the strongest evidence there is, because it records what actually happened.

Reads IIS (W3C) logs, and nginx or Apache logs in the common and combined formats. Per client
address it looks for three things:

- exploit evidence: NemesIIS markers, the X-P loader header (when logged), web shell requests,
  and an exploit followed by a page that did not exist before answering 200
- behaviour: an agent does not browse like a person. It fires a burst of tool calls, pauses while
  the model thinks, then fires again; it follows up an exploit within a second or two; it sweeps
  paths, configs and .env files; it rotates user agents
- identity: framework and tooling user agents, scored by the user-agent rules

The log gets a server verdict (artexed, probably artexed, artex knocked, not artexed) with a
timeline and actions, and every address that did something gets its own ARTEX verdict, enriched
by the passive sources when online.
"""

from __future__ import annotations

import re
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import paths, ua
from .models import Finding, Signal, Target
from .rules import Rules
from .score import ORDER, RANK, finish, raise_one
from .targets import LOG_LINE, REQUEST

DEFAULT_FIELDS = (
    "date", "time", "s-ip", "cs-method", "cs-uri-stem", "cs-uri-query", "s-port", "cs-username", "c-ip",
    "cs(User-Agent)", "cs(Referer)", "sc-status", "sc-substatus", "sc-win32-status", "time-taken",
)  # fmt: skip
ISO_STAMP = r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?"
# Common or combined, with an optional leading ISO-8601 time (docker logs --timestamps, Kubernetes,
# most collectors). A line needs at least one of the two times; the leading one wins.
COMBINED = re.compile(
    rf"^(?:(?P<iso>{ISO_STAMP})\s+)?"
    r'(?P<ip>\S+) \S+ \S+ (?:\[(?P<ts>[^\]]+)\] )?"(?P<method>[A-Z]+) (?P<target>\S+)[^"]*" (?P<status>\d{3}) \S+'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
)
# The demo: a synthetic IIS log on documentation addresses, shipped with the package.
DEMO = Path(__file__).resolve().parent / "data" / "demo" / "u_ex261210.log"
DEMO_LINE = "Demo: a sample IIS log with an ARTEX intrusion (documentation IPs)"
NO_LINES = "no web server log lines found (IIS W3C, or nginx and Apache common or combined)"
SHELL_URL = re.compile(r"/w[0-9a-f]{8}\.aspx$", re.I)
MACHINE_GAP = 1.0  # seconds: the median gap of a script, not a person
BURST_GAP, THINK_MIN, THINK_MAX = 2.0, 3.0, 60.0
FOLLOW_UP = 2.0  # seconds from exploit to the next request
CHAIN_WINDOW = timedelta(minutes=15)
RECON_MIN = 20
ENRICH_LIMIT = 10
LOG_LIMIT = 30  # newest files read from a folder


@dataclass
class Request:
    when: datetime
    ip: str
    method: str
    stem: str
    query: str
    status: int
    agent: str
    fields: dict[str, str]

    @property
    def text(self) -> str:
        return " ".join(self.fields.values())

    @property
    def ok(self) -> bool:
        return 200 <= self.status < 300


def looks_like_log(text: str) -> bool:
    """A pasted log line: a quoted request ("GET /path HTTP/1.1"), or a line any parser here reads."""
    if REQUEST.search(text) or any(LOG_LINE.match(line) for line in text.splitlines()):
        return True
    return bool(parse(text)[0])


@dataclass
class Event:
    when: str  # YYYY-MM-DD HH:MM:SS, UTC
    ip: str
    what: str
    weight: str
    tag: str = ""  # 'recon sweep', 'agent speed'
    status: int | None = None


@dataclass
class LogReport:
    source: str
    format: str = ""
    requests: int = 0
    clients: int = 0
    first: str = ""
    last: str = ""
    server: str = "not artexed"
    story: str = ""
    reason: str = "no exploit markers, loader headers or web shell requests"
    actions: list[str] = field(default_factory=list)
    addresses: list[Finding] = field(default_factory=list)
    timeline: list[Event] = field(default_factory=list)
    skipped_lines: int = 0
    notes: list[str] = field(default_factory=list)
    webshells: list[str] = field(default_factory=list)


# ---------------------------------------------------------------- reading


def read(path: str) -> tuple[str, str]:
    """A log file, or the newest logs in a folder. Returns the text and a description."""
    target = Path(paths.local(path))  # quotes, ~, and C:\ under WSL
    if target.is_dir():
        files = sorted((p for p in target.rglob("*") if p.is_file() and p.suffix.lower() in (".log", ".txt", "")),
                       key=lambda p: p.stat().st_mtime, reverse=True)[:LOG_LIMIT]  # fmt: skip
        if not files:
            raise FileNotFoundError(f"no log files in {target}")
        return "\n".join(p.read_text(errors="replace") for p in reversed(files)), f"{len(files)} logs in {target}"
    return target.read_text(errors="replace"), str(target)


def parse(text: str) -> tuple[list[Request], int, str]:
    names: tuple[str, ...] | list[str] = DEFAULT_FIELDS
    out, skipped, kind = [], 0, ""
    for line in text.splitlines():
        if line.startswith("#Fields:"):
            names, kind = line.split()[1:], "IIS"
            continue
        if not line.strip() or line.startswith("#"):
            continue
        request = _combined(line)
        if request:
            out.append(request)
            kind = kind or "nginx/Apache"
            continue
        request = _w3c(line, names)
        if request:
            out.append(request)
            kind = kind or "IIS"
        else:
            skipped += 1
    return out, skipped, kind


def _w3c(line: str, names: tuple[str, ...] | list[str]) -> Request | None:
    parts = line.split()
    if len(parts) != len(names):
        return None
    row = dict(zip(names, parts, strict=True))
    try:
        when = datetime.fromisoformat(f"{row['date']} {row['time']}")
        status = int(row.get("sc-status", "0"))
    except (KeyError, ValueError):
        return None
    return Request(when, row.get("c-ip", "-"), row.get("cs-method", "-"), row.get("cs-uri-stem", "-"),
                   row.get("cs-uri-query", "-"), status, row.get("cs(User-Agent)", "-").replace("+", " "),
                   row)  # fmt: skip


def _combined(line: str) -> Request | None:
    match = COMBINED.match(line)
    if not match or not (match["iso"] or match["ts"]):
        return None
    try:
        if match["iso"]:
            when = _iso(match["iso"])
        else:
            when = datetime.strptime(match["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc).replace(tzinfo=None)
    except ValueError:
        return None
    stem, _, query = match["target"].partition("?")
    agent = match["agent"] or "-"
    fields = {"line": line, "referer": match["referer"] or ""}
    return Request(when, match["ip"], match["method"], stem, query or "-", int(match["status"]), agent, fields)


def _iso(stamp: str) -> datetime:
    """An ISO-8601 time, in UTC without a zone. No zone means UTC, as collectors write it."""
    when = datetime.fromisoformat(stamp.replace(",", ".").replace("Z", "+00:00"))
    return when.astimezone(timezone.utc).replace(tzinfo=None) if when.tzinfo else when


# ---------------------------------------------------------------- per address


def _stamp(when: datetime) -> str:
    return f"{when:%Y-%m-%d %H:%M:%S}"


def _markers(rules: Rules) -> list[str]:
    return [m["pattern"] for m in rules.get("log_marker")]


def _exploit(reqs: list[Request], rules: Rules, events: list[Event], shells: list[str]) -> list[Signal]:
    out: list[Signal] = []
    markers = _markers(rules)
    headers = {f"cs({h['name']})".lower(): h for h in rules.get("log_header")}
    names = {Path(e["glob"]).name.lower() for e in rules.get("file") if e.get("glob", "").endswith(".aspx")}
    for r in reqs:
        hit = next((m for m in markers if m in r.text), None)
        if hit:
            out.append(Signal("NemesIIS exploit marker", "strong", "exploit",
                              f"{_stamp(r.when)} {r.method} {r.stem} carried '{hit}' (status {r.status})",
                              "log rules", short="NemesIIS exploit marker"))  # fmt: skip
            events.append(Event(_stamp(r.when), r.ip, f"exploit attempt on {r.stem}", "strong", status=r.status))
        for name, value in r.fields.items():
            if name.lower() in headers and value not in ("-", ""):
                h = headers[name.lower()]
                out.append(Signal("loader header", "strong", "exploit",
                                  f"{_stamp(r.when)} {h['name']} header present: {h['meaning']}", "log rules",
                                  short=f"{h['name']} loader header"))  # fmt: skip
                events.append(Event(_stamp(r.when), r.ip, f"{h['name']} header delivered a .NET assembly", "strong",
                                    status=r.status))  # fmt: skip
        base = r.stem.rsplit("/", 1)[-1].lower()
        if SHELL_URL.search(r.stem) or base in names:
            if r.ok:
                if r.stem not in shells:
                    shells.append(r.stem)
                    events.append(Event(_stamp(r.when), r.ip, f"{r.method} {r.stem}, new webshell", "strong",
                                        status=r.status))  # fmt: skip
                out.append(Signal("web shell used", "strong", "exploit",
                                  f"{_stamp(r.when)} {r.method} {r.stem} answered {r.status}", "log rules",
                                  short="webshell answered"))  # fmt: skip
            else:
                out.append(Signal("web shell probed", "medium", "exploit",
                                  f"{_stamp(r.when)} {r.method} {r.stem} answered {r.status}", "log rules",
                                  short="webshell probe"))  # fmt: skip
                events.append(Event(_stamp(r.when), r.ip, f"{r.method} {r.stem}, webshell probe", "medium",
                                    status=r.status))  # fmt: skip
    return _dedupe(out)


def _chain(reqs: list[Request], first_seen: dict[str, datetime], rules: Rules, events: list[Event],
           shells: list[str]) -> list[Signal]:  # fmt: skip
    """An exploit, then soon after a page nobody had requested before answers 200: a dropped shell."""
    markers = _markers(rules)
    for when in (r.when for r in reqs if any(m in r.text for m in markers)):
        for r in reqs:
            fresh = first_seen.get(r.stem.lower(), r.when) > when
            dynamic = r.stem.lower().endswith((".aspx", ".ashx", ".asmx", ".php", ".jsp"))
            if when < r.when <= when + CHAIN_WINDOW and dynamic and r.ok and fresh:
                if r.stem not in shells:
                    shells.append(r.stem)
                    events.append(Event(_stamp(r.when), r.ip, f"{r.method} {r.stem}, new webshell", "strong",
                                        status=r.status))  # fmt: skip
                gap = int((r.when - when).total_seconds())
                return [Signal("exploit, then a new page answered", "strong", "exploit",
                               f"{r.stem} first appeared {gap}s after the exploit and answered {r.status}: "
                               "likely a dropped web shell", "heuristic", short="new page after exploit")]  # fmt: skip
    return []


def _recon(reqs: list[Request], rules: Rules, events: list[Event]) -> list[Signal]:
    """Many paths, mostly not found, before any exploit: a sweep."""
    markers = _markers(rules)
    end = next((i for i, r in enumerate(reqs) if any(m in r.text for m in markers)), len(reqs))
    sweep = reqs[:end]
    misses = [r for r in sweep if 400 <= r.status < 500]
    if len(sweep) < RECON_MIN or len(misses) / len(sweep) < 0.5:
        return []
    minutes = max(1, round((sweep[-1].when - sweep[0].when).total_seconds() / 60))
    kinds = []
    stems = " ".join(r.stem.lower() for r in sweep)
    if any("/" in r.stem.strip("/") or r.stem.endswith("/") for r in sweep) or len({r.stem for r in sweep}) > 10:
        kinds.append("paths")
    if re.search(r"web\.config|\.config|\.xml|\.ini|\.json|\.yml|appsettings", stems):
        kinds.append("configs")
    if ".env" in stems:
        kinds.append(".env")
    what = f"{len(sweep):,} recon requests in {minutes} min" + (f": {', '.join(kinds)}" if kinds else "")
    events.append(Event(_stamp(sweep[0].when), sweep[0].ip, what, "medium", tag="recon sweep"))
    return [Signal("recon sweep", "weak", "behaviour", f"{what}, {len(misses) * 100 // len(sweep)}% not found",
                   "heuristic", short="recon sweep")]  # fmt: skip


def _behaviour(reqs: list[Request], rules: Rules, events: list[Event]) -> list[Signal]:
    out: list[Signal] = []
    times = [r.when for r in reqs]
    gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:], strict=False)]
    if len(reqs) >= 20 and statistics.median(gaps) <= MACHINE_GAP:
        out.append(Signal("machine-speed requests", "weak", "behaviour",
                          f"{len(reqs)} requests, median gap {statistics.median(gaps):.1f}s: a script, not a person",
                          "heuristic", short="machine speed"))  # fmt: skip
    bursts, pauses, run = 0, 0, 0
    for g in gaps:
        if g < BURST_GAP:
            run += 1
        else:
            bursts += run >= 2
            run = 0
            pauses += THINK_MIN <= g <= THINK_MAX
    bursts += run >= 2
    if bursts >= 4 and pauses >= 3:
        out.append(Signal("agent rhythm", "medium", "behaviour",
                          f"{bursts} bursts of fast requests split by {pauses} pauses of 3 to 60s: "
                          "tool calls, then the model thinking, then more tool calls", "heuristic",
                          short="agent timing"))  # fmt: skip
    markers = _markers(rules)
    for i, r in enumerate(reqs[:-1]):
        if any(m in r.text for m in markers):
            nxt = reqs[i + 1]
            gap = (nxt.when - r.when).total_seconds()
            if gap <= FOLLOW_UP:
                out.append(Signal("instant follow-up", "medium", "behaviour",
                                  f"next request {gap:.0f}s after the exploit: an operator reads and types slower",
                                  "heuristic", short="agent timing"))  # fmt: skip
                events.append(Event(_stamp(nxt.when), r.ip, f"follow-up command {gap:.0f} s later", "medium",
                                    tag="agent speed"))  # fmt: skip
                break
    agents = {r.agent for r in reqs}
    if len(agents) >= 4:
        out.append(Signal("user-agent rotation", "weak", "identity",
                          f"{len(agents)} different user agents from one address", "heuristic",
                          short="rotating user agents"))  # fmt: skip
    return out


def _identity(reqs: list[Request], rules: Rules, events: list[Event]) -> list[Signal]:
    best: list[Signal] = []
    chosen: Request | None = None
    for r in {r.agent: r for r in reversed(reqs)}.values():  # the first request for each user agent
        found = ua.analyse(r.agent, rules)
        if found and (not best or max(RANK.get(s.weight, 0) for s in found) > max(RANK.get(s.weight, 0) for s in best)):
            best, chosen = found, r
    if best and chosen:
        best[0].detail += f". User agent: {chosen.agent}"
        best[0].evidence.setdefault("user_agent", chosen.agent)
        if best[0].weight in ("strong", "medium"):
            events.append(Event(_stamp(chosen.when), chosen.ip, "user agent names an agentic pentest framework",
                                best[0].weight))  # fmt: skip
    return best


STATIC = re.compile(r"\.(js|mjs|css|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|otf|eot|map)$", re.I)
NORMA = "norma/0.4"


def _norma(reqs: list[Request]) -> list[Signal]:
    """The norma SDK's WebFetch tool sends GET only and never fetches static assets. A browser always does."""
    mine = [r for r in reqs if r.agent.strip().lower() == NORMA]
    if len(mine) < 3 or len(mine) != len(reqs):
        return []
    if any(r.method != "GET" for r in mine) or any(STATIC.search(r.stem) for r in mine):
        return []
    return [Signal("norma fetch pattern", "medium", "behaviour",
                   f"{len(mine)} requests with norma/0.4, GET only and no scripts, styles, images or fonts: the "
                   "norma WebFetch tool ARTEX builds on, not a browser", "heuristic",
                   short="norma/0.4 fetching, GET only, no static assets",
                   evidence={"requests": len(mine)})]  # fmt: skip


HEADER_FIELD = re.compile(r"^cs\((.+)\)$", re.I)


def _feed(reqs: list[Request], rules: Rules, events: list[Event]) -> list[Signal]:
    """The feed's URI strings, strings and file names in paths and query strings, and its headers in logged fields."""
    index = rules.index
    headers = {i.value.lower(): i for i in index.values("http_header")}
    out: list[Signal] = []
    seen: set[str] = set()
    for r in reqs:
        target = r.stem + ("?" + r.query if r.query not in ("-", "") else "")
        for ind in _most_specific(index.in_request(target)):
            if ind.value in seen:
                continue
            seen.add(ind.value)
            family = "behaviour" if ind.type == "uri_string" else "exploit"
            out.append(ind.signal("ARTEX request marker", family, f"request carries ARTEX marker {ind.value}",
                                  index.today, request=f"{r.method} {r.stem}", status=r.status))  # fmt: skip
            events.append(Event(_stamp(r.when), r.ip, f"request carries ARTEX marker {ind.value}",
                                ind.weight(index.today), status=r.status))  # fmt: skip
        user = r.fields.get("cs-username", "-")
        login = index.login(user) if user not in ("-", "") else None
        if login and login.value not in seen:
            seen.add(login.value)
            out.append(login.signal("ARTEX login probe", "exploit", f"login name starts with {login.value}",
                                    index.today, request=f"{r.method} {r.stem}"))  # fmt: skip
            events.append(Event(_stamp(r.when), r.ip, f"login name starts with {login.value}",
                                login.weight(index.today), status=r.status))  # fmt: skip
        for name, value in r.fields.items():
            match = HEADER_FIELD.match(name)
            ind = headers.get(match.group(1).lower()) if match else None
            if ind and value not in ("-", "") and ind.value not in seen:
                seen.add(ind.value)
                out.append(ind.signal("ARTEX request header", "exploit", f"request sent the {ind.value} header",
                                      index.today, request=f"{r.method} {r.stem}"))  # fmt: skip
                events.append(Event(_stamp(r.when), r.ip, f"request sent the {ind.value} header",
                                    ind.weight(index.today), status=r.status))  # fmt: skip
    return out


def request_urls(r: Request) -> list[str]:
    """Full URLs a request names: an absolute request target (proxy logs), the host and path when the
    log records cs-host, and an absolute referer."""
    out = []
    target = r.stem + ("?" + r.query if r.query not in ("-", "") else "")
    if "://" in r.stem:
        out.append(target)
    host = r.fields.get("cs-host", "")
    if host and host != "-":
        scheme = "https" if r.fields.get("s-port") == "443" else "http"
        out.append(f"{scheme}://{host}{target}")
    referer = r.fields.get("cs(Referer)") or r.fields.get("referer") or ""
    if "://" in referer:
        out.append(referer)
    return out


def _urls(reqs: list[Request], rules: Rules, events: list[Event]) -> list[Signal]:
    """Full request URLs against the URL indicators: a listed URL matches only itself."""
    index = rules.index
    out: list[Signal] = []
    seen: set[str] = set()
    for r in reqs:
        for link in request_urls(r):
            ind = index.url(link)
            if not ind or ind.value in seen:
                continue
            seen.add(ind.value)
            out.append(ind.signal("listed ARTEX URL", "intel", f"request for listed ARTEX URL {ind.value}",
                                  index.today, request=f"{r.method} {r.stem}", status=r.status))  # fmt: skip
            events.append(Event(_stamp(r.when), r.ip, f"request for listed ARTEX URL {ind.value}",
                                ind.weight(index.today), status=r.status))  # fmt: skip
    return out


def _listed_ip(address: str, rules: Rules) -> list[Signal]:
    """The client address against the IP index, offline: exact entries and listed ranges."""
    index = rules.index
    if address.lower() in index.suppressed:
        return []
    ind = index.ip(address)
    if not ind:
        return []
    short = "listed ARTEX address" if "/" not in ind.value else f"inside listed ARTEX range {ind.value}"
    return [ind.signal("listed ARTEX address", "intel", short, index.today)]


def _most_specific(found: list) -> list:  # noqa: ANN001  (Indicator)
    """One request matching /zzz-nonexistent-xyz123 and zzz-nonexistent is one marker: keep the longer.
    Same for two JWT prefixes of different lengths."""
    values = [i.value.lower() for i in found]
    return [i for i, v in zip(found, values, strict=True)
            if not any(v != other and v in other for other in values)]  # fmt: skip


def _dedupe(signals: list[Signal]) -> list[Signal]:
    """Keep the first three of each kind and count the rest, so a flood stays readable."""
    counts: dict[str, int] = defaultdict(int)
    for s in signals:
        counts[s.name] += 1
    out, shown = [], defaultdict(int)
    for s in signals:
        shown[s.name] += 1
        if shown[s.name] <= 3:
            if shown[s.name] == 3 and counts[s.name] > 3:
                s.detail += f" (and {counts[s.name] - 3} more)"
            out.append(s)
    return out


# ---------------------------------------------------------------- the log as a whole


def analyse(text: str, rules: Rules, *, source: str = "log", engine=None, ip: str | None = None) -> LogReport:  # noqa: ANN001
    reqs, skipped, kind = parse(text)
    report = LogReport(source, kind, skipped_lines=skipped)
    if not reqs:  # nothing read is not a clean bill: no verdict at all
        report.server, report.reason = "", NO_LINES
        report.notes.append(NO_LINES)
        return report
    if skipped:
        report.notes.append(f"{skipped:,} line{'s' if skipped != 1 else ''} skipped: not a web server log line")
    reqs.sort(key=lambda r: r.when)
    report.requests, report.clients = len(reqs), len({r.ip for r in reqs})
    report.first, report.last = _stamp(reqs[0].when), _stamp(reqs[-1].when)
    if kind == "IIS" and not any(n.lower() == "cs(x-p)" for n in reqs[0].fields):
        report.notes.append("the X-P header is not logged, so loader deliveries cannot be seen")
    first_seen: dict[str, datetime] = {}
    for r in reqs:
        first_seen.setdefault(r.stem.lower(), r.when)
    by_ip: dict[str, list[Request]] = defaultdict(list)
    for r in reqs:
        by_ip[r.ip].append(r)
    if ip:
        by_ip = {ip: by_ip.get(ip, [])} if ip in by_ip else {}
        if not by_ip:
            report.notes.append(f"{ip} does not appear in this log")
    timelines: dict[str, list[Event]] = {}
    for address, mine in by_ip.items():
        events: list[Event] = []
        signals = _exploit(mine, rules, events, report.webshells)
        signals += _chain(mine, first_seen, rules, events, report.webshells)
        signals += _recon(mine, rules, events) + _behaviour(mine, rules, events) + _identity(mine, rules, events)
        signals += _feed(mine, rules, events) + _norma(mine) + _urls(mine, rules, events)
        listed = _listed_ip(address, rules)
        if listed and signals:
            signals += listed
        elif listed and listed[0].weight in ("strong", "medium"):
            signals += listed
            events.append(Event(_stamp(mine[0].when), address, f"first request from a {listed[0].short}",
                                listed[0].weight))  # fmt: skip
        if signals:
            finding = Finding(Target("ip", address, f"{len(mine):,} requests in this log"), signals=signals)
            finding.facts["requests"] = str(len(mine))
            finding.facts["answered"] = str(sum(r.ok for r in mine))
            report.addresses.append(finish(finding))
            timelines[address] = events
    _enrich(report, engine)
    _consoles(report, rules)
    for f in report.addresses:
        _role(f)
        if f.facts.get("role") != "scanner":  # the timeline tells the attack, not the background noise
            report.timeline += timelines[f.target.value]
    report.addresses.sort(key=lambda f: (-ORDER.index(f.verdict), -f.confidence))
    report.timeline.sort(key=lambda e: (e.when, _priority(e)))
    _server(report)
    return report


def _priority(e: Event) -> int:
    """Within one second: who it said it was, the sweep, the exploit, the follow-up, then the shell."""
    if e.what.startswith("user agent"):
        return 0
    if e.tag == "recon sweep":
        return 1
    if e.tag == "agent speed":
        return 3
    return 4 if "webshell" in e.what else 2


def _enrich(report: LogReport, engine) -> None:  # noqa: ANN001
    """Ask the passive sources about the addresses that did the most, and merge what they say.

    Console-list hits are left out here: being on the list raises an attacker one level (_consoles),
    but never makes an address that did nothing to you an attacker.
    """
    if engine is None:
        return
    for finding in sorted(report.addresses, key=lambda f: -f.confidence)[:ENRICH_LIMIT]:
        outside = engine.check(Target("ip", finding.target.value))
        have = {s.evidence.get("indicator") for s in finding.signals if s.evidence.get("indicator")}
        finding.signals += [s for s in outside.signals if s.evidence.get("list") != "console"
                            and not (s.evidence.get("indicator") and s.evidence["indicator"] in have)]  # fmt: skip
        finding.asked = outside.asked
        finding.facts.update(outside.facts)
        finish(finding)


def _consoles(report: LogReport, rules: Rules) -> None:
    """An address that attacked you and also hosts an ARTEX console goes up one level."""
    from .sources.local import console_signal

    index = rules.index
    for f in report.addresses:
        row = index.console(f.target.value)
        if not row or f.verdict == "no artex signal":
            continue
        listed = console_signal(row, index)
        if listed.weight == "context":  # a honeypot
            f.signals.append(listed)
            continue
        listed.weight, listed.family, listed.alone = "context", "exposure", True
        listed.short = f"also on the ARTEX console list: {listed.short}"
        raise_one(f, listed)


def _role(f: Finding) -> None:
    """Mark background scanners: weak signals only, nothing answered but errors, or a known mass scanner."""
    strongest = max((RANK.get(s.weight, 0) for s in f.signals), default=0)
    noise = any(s.name == "mass scanner" for s in f.signals)
    if strongest <= 1 and (noise or f.facts.get("answered") == "0" or f.verdict == "possible artex"):
        f.facts["role"] = "scanner"


def _stages(report: LogReport) -> list[str]:
    tags = {e.tag for e in report.timeline} | {e.what.split(" ", 1)[0] for e in report.timeline}
    stages = []
    if "recon sweep" in tags:
        stages.append("recon")
    if any(e.what.startswith(("exploit attempt", "X-P")) for e in report.timeline):
        stages.append("exploit")
    if report.webshells:
        stages.append("a webshell")
    return stages


def _join(stages: list[str]) -> str:
    return stages[0] if len(stages) == 1 else ", ".join(stages[:-1]) + ", then " + stages[-1]


def _server(report: LogReport) -> None:
    signals = {s.name for f in report.addresses for s in f.signals}
    attackers = [f for f in report.addresses if any(s.family == "exploit" for s in f.signals)]
    artex = [f for f in report.addresses if f.verdict in ("likely artex", "artex operator")]
    who = "ARTEX" if artex else "An attacker"
    exploit_ok = any(
        e.what.startswith(("exploit attempt", "X-P")) and e.status and 200 <= e.status < 300 for e in report.timeline
    )
    stages = _stages(report)
    blocked = ", ".join(f.target.value for f in (artex or attackers)[:3])
    if report.webshells:
        report.server = "artexed"
        report.story = f"{who} got in: {_join(stages)}"
        report.reason = f"a webshell answered: {', '.join(report.webshells[:3])}"
        shell = report.webshells[0].rsplit("/", 1)[-1]
        report.actions = [
            "isolate the server",
            f"remove webshell {shell}, then run option 4 for more",
            "rotate secrets, keys and credentials on this host",
            "hunt for reuse of credentials from this host",
        ]
    elif exploit_ok or "instant follow-up" in signals:
        report.server = "probably artexed"
        report.story = f"{who} traffic plus a success signal that can't be fully confirmed"
        report.reason = "an exploit request answered 200, or a command followed within seconds"
        report.actions = [
            "run option 4 on this server now",
            "rotate machineKey and application secrets",
            f"block {blocked} at the edge" if blocked else "block the attacking addresses at the edge",
            "install the NemesIIS fix",
        ]
    elif attackers or artex:
        report.server = "artex knocked"
        report.story = f"{who} probed you" + (f" ({_join(stages)})" if stages else "") + ", but nothing got through"
        report.reason = f"{len(attackers) or len(artex)} address(es) tried; nothing in this log shows success"
        report.actions = [
            "install the NemesIIS fix if it is not in yet",
            f"block {blocked} at the edge" if blocked else "block the probing addresses at the edge",
            "run option 4: a log cannot rule out a memory-only implant",
        ]
    else:
        report.story = f"no ARTEX signals in {report.requests:,} requests"
