"""The web page and the HTML report, drawn on the server in the terminal design. No script runs.

Every value from a source or a log goes through t(), so nothing anyone sent can become markup.
Links are only made for http(s) addresses, and indicators are defanged so they stay unclickable.
"""

from __future__ import annotations

from dataclasses import asdict
from html import escape
from typing import Any

from .. import __author__, __version__, registry
from ..art import KICKER, NAME, WHAT, art_html
from ..inside import ServerReport
from ..logs import LogReport
from ..models import Finding
from ..score import RANK, WORD

KIND = {"ip": "IP", "user_agent": "UA", "domain": "Domain", "url": "URL", "hash": "Hash"}
ORDER = ("strong", "medium", "weak", "context", "benign")
GUIDE = (
    ("Your server, logs or IP ranges", (
        ("artexed", "ARTEX got in: an exploit worked, commands ran or a webshell answered"),
        ("probably artexed", "ARTEX traffic plus a success signal that can't be fully confirmed"),
        ("artex knocked", "ARTEX probed you, but nothing got through"),
        ("not artexed", "no ARTEX signals in what was checked"),
    )),
    ("An IP, domain, URL, hash or user agent", (
        ("artex operator", "an ARTEX console seen on the IP in the last 30 days, or a console fingerprint"),
        ("likely artex", "a high-confidence ARTEX indicator, or independent signals that agree"),
        ("possible artex", "a medium-confidence indicator, or one weak signal only, such as an ARTEX management "
                           "console port open"),
        ("no artex signal", "nothing ties it to ARTEX; shared services and low-confidence rows are context"),
    )),
)  # fmt: skip


def t(value: Any) -> str:
    return escape(str(value), quote=True)


def defang(value: str) -> str:
    return value.replace(".", "[.]").replace("http", "hxxp")


def link(href: str | None, text: str) -> str:
    if href and href.lower().startswith(("https://", "http://")):
        return f'<a href="{t(href)}" target="_blank" rel="noreferrer noopener">{t(text)}</a>'
    return t(text)


def slug(verdict: str) -> str:
    return verdict.replace(" ", "-")


def band(verdict: str) -> str:
    return f'<span class="band v-{slug(verdict)}">{t(verdict.upper())}</span>'


def head(title: str = NAME, css: str | None = None) -> str:
    style = f"<style>{css}</style>" if css else '<link rel="stylesheet" href="/app.css">'
    return (
        '<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'<meta name="referrer" content="no-referrer">\n<title>{t(title)}</title>\n{style}\n</head>\n<body>\n'
        f'<div class="window"><div class="bar"><i></i><i></i><i></i><span>{t(NAME)}</span></div>\n'
        '<div class="screen">\n'
    )


def header() -> str:
    return (
        f'<header><p class="kicker">{t(KICKER)}</p>'
        f'<pre class="art" aria-label="ARTEXED">{art_html()}</pre>'
        f'<h1 class="name">ARTEX<span>ED</span></h1>'
        f'<p class="what">{t(WHAT)}</p><p class="soft">v{t(__version__)} | {t(__author__)}</p></header>\n'
    )


def form(status: str = "") -> str:
    note = t(status) if status else "One per line. A pasted web server log is triaged as a whole."
    return (
        '<form method="post" action="/check" autocomplete="off">\n'
        '<label for="text"><span class="prompt">haveibeenartexed&gt;</span> Check an IP, domain, URL or hash, '
        "a user agent, or paste log lines</label>\n"
        '<textarea id="text" name="text" rows="4" spellcheck="false" required autofocus></textarea>\n'
        f'<div class="actions"><button type="submit">Check</button><p class="soft">{note}</p></div>\n</form>\n'
        '<div id="results">\n'
    )


def rows(items: list[tuple[str, str]]) -> str:
    return '<dl class="rows">' + "".join(f"<dt>{t(k)}</dt><dd>{v}</dd>" for k, v in items) + "</dl>"


def _hit(e: dict[str, Any]) -> str:
    """value · confidence, then who reported it, what for, first seen and the report, linked."""
    value = defang(e["indicator"]) if e.get("type") in ("domain", "url", "ipv4", "ipv6") else e["indicator"]
    lines = [f"{t(value)} · {t(e['confidence'])} confidence"]
    who = ", ".join(e.get("reporters") or []) or e.get("source", "")
    if who:
        count = f" ({e['reports']} reports, {len(e.get('feeds') or [])} feeds)" if e.get("reports") else ""
        lines.append(f"Reported by {t(who)}{t(count)}")
    if e.get("context"):
        lines.append(f"Used for {t(e['context'])}")
    if e.get("first_seen"):
        lines.append(f"First seen {t(e['first_seen'])}")
    if e.get("source_url"):
        lines.append("Report " + link(e.get("source_url"), e.get("source_url", "")))
    for key in ("legit", "raised", "historical"):
        if e.get(key):
            lines.append(t(e[key]))
    return f'<span class="detail">{"<br>".join(lines)}</span>'


def signal_table(signals: list[dict[str, Any]]) -> str:
    out = []
    for s in sorted(signals, key=lambda s: ORDER.index(s["weight"])):
        evidence = s.get("evidence") or {}
        below = _hit(evidence) if evidence.get("indicator") else f'<span class="detail">{t(s["detail"])}</span>'
        out.append(
            f'<tr><td><span class="short">{t(s["short"])}</span>{below}</td>'
            f'<td>{link(s.get("url"), s["source"])}</td><td class="w-{t(s["weight"])}">{t(s["weight"])}</td></tr>'
        )
    return f'<table class="signals">{"".join(out)}</table>'


def card(f: Finding | dict[str, Any]) -> str:
    d = f.as_dict() if isinstance(f, Finding) else f
    target, facts = d["target"], d["facts"]
    strongish = [s for s in d["signals"] if s["weight"] in RANK]
    shown = defang(target["value"]) if target["kind"] in ("ip", "domain", "url") else target["value"]
    about = " | ".join(t(x) for x in [shown, facts.get("asn"), facts.get("org"), facts.get("network")] if x)
    items = [(KIND.get(target["kind"], target["kind"]), about)]
    if facts.get("first_seen") or facts.get("last_seen"):
        items.append(("Seen", t(f"{facts.get('first_seen', facts.get('last_seen'))} to "
                                f"{facts.get('last_seen', facts.get('first_seen'))}")))  # fmt: skip
    for caveat in dict.fromkeys((s.get("evidence") or {}).get("caveat") for s in d["signals"]):
        if caveat:
            items.append(("Caveat", f'<span class="tag">{t(caveat)}</span>'))
    if d["signals"]:
        items.append(("Signals", signal_table(d["signals"])))
    return (
        f'<section class="result">'
        f'<p class="head">{band(d["verdict"])}<span class="soft">{t(WORD[d["verdict"]])} | '
        f"{t(counts_of(strongish))}</span></p>"
        f'<p class="summary">{t(d["summary"])}</p>{rows(items)}</section>\n'
    )


def counts_of(signals: list[dict[str, Any]]) -> str:
    tally = {w: sum(s["weight"] == w for s in signals) for w in ("strong", "medium", "weak")}
    parts = [f"{n} {w}" for w, n in tally.items() if n]
    total = sum(tally.values())
    return ", ".join(parts) + (" signal" if total == 1 else " signals") if parts else "no signals"


def log_card(r: LogReport) -> str:
    same_day = r.first[:10] == r.last[:10]
    timeline = "".join(
        f"<tr><td>{t(e.when[11:] if same_day else e.when)}</td><td>{t(defang(e.ip))}</td><td>{t(e.what)}</td>"
        f'<td class="{"tag" if e.tag else "soft"}">{t(e.tag or (e.status or ""))}</td></tr>'
        for e in r.timeline[:60]
    )
    sources = []
    for f in r.addresses[:20]:
        reasons = ", ".join(dict.fromkeys(s.short for s in sorted(f.signals, key=lambda s: -RANK.get(s.weight, 0))
                                          if s.weight in RANK))  # fmt: skip
        label = '<span class="soft">scanner</span>' if f.facts.get("role") == "scanner" else band(f.verdict)
        sources.append(f"<tr><td>{t(defang(f.target.value))}</td><td>{label}</td><td>{t(reasons)}</td></tr>")
    items = []
    if timeline:
        items.append(("Timeline", f'<table class="timeline">{timeline}</table>'))
    if sources:
        items.append(("Sources", f'<table class="sources">{"".join(sources)}</table>'))
    for note in r.notes:
        items.append(("", f'<span class="soft">{t(note)}</span>'))
    span = f"{r.requests:,} requests | {r.clients:,} IPs | {r.first} to {r.last} UTC" if r.requests else ""
    top = f'<p class="ok">[+] {t(span)}</p>' if span else ""
    if not r.requests:  # nothing could be read: no verdict
        return (
            f'<section class="result"><p class="soft">[!] {t(r.reason)}</p>'
            f'<p class="soft">{t(r.source)}</p></section>\n'
        )
    return (
        f'<section class="result">{top}<p class="head">{band(r.server)}'
        f'<span class="soft">{t(r.story or r.reason)}</span></p>'
        f'<p class="soft">{t(r.source)}</p>{rows(items)}</section>\n'
        + "".join(card(f) for f in r.addresses if f.facts.get("role") != "scanner")
    )


def server_card(r: ServerReport) -> str:
    found = "".join(
        f"<tr><td><b>{t(h.path)}</b> {t(h.meaning)}" + f'</td><td class="w-{t(h.weight)}">{t(h.weight)}</td></tr>'
        for h in r.files
    )
    items = [("Checked", t(r.root))]
    if found:
        items.append(("Found", f'<table class="signals">{found}</table>'))
    if r.lineage:
        items.append(("Lineage", "<br>".join(t(x) for x in r.lineage)))
    if r.listening:
        items.append(("Listening", "an ARTEX port is listening on this server"))
    if r.contacts:
        items.append(("Contacts", signal_table([asdict(c) for c in r.contacts])))
    for note in r.notes:
        items.append(("", f'<span class="soft">{t(note)}</span>'))
    return (
        f'<section class="result"><p class="head">{band(r.verdict)}<span class="soft">{t(r.reason)}</span></p>'
        f"{rows(items)}</section>\n" + (log_card(r.log) if r.log else "")
    )


def guide() -> str:
    parts = ['<details class="guide"><summary>[v] Verdict guide</summary>']
    for title, entries in GUIDE:
        parts.append(f"<h3>{t(title)}</h3><table>")
        parts += [f"<tr><td>{band(v)}</td><td>{t(m)}</td></tr>" for v, m in entries]
        parts.append("</table>")
    parts.append("</details>")
    return "".join(parts)


def sources_table() -> str:
    out = []
    for source in registry.load():
        if source.kind == "lookup" or source.key_env:
            ready = source.ready
            state = ("key set" if source.has_key else "no key needed") if ready else f"needs {source.key_label}"
        else:
            ready, state = True, source.updates
        out.append(f"<tr><td>{link(source.site, source.name)}</td>"
                   f'<td class="{"ok" if ready else "soft"}">{t(state)}</td>'
                   f'<td class="soft">{t(", ".join(source.provides))}</td></tr>')  # fmt: skip
    return f'<details class="guide"><summary>[6] Sources and API keys</summary><table>{"".join(out)}</table></details>'


def footer(*, live: bool = True) -> str:
    extras = guide() + sources_table() if live else guide()
    return (
        f"</div>\n{extras}\n"
        '<p class="note">Indicators from '
        + ", ".join(link(s.site, s.name) for s in registry.load() if s.indicators)
        + ", each under its own licence (option 6), and local rules.</p>\n"
        + "</div></div>\n</body>\n</html>\n"
    )


def report(cards: str, css: str) -> str:
    """A standalone HTML report: the same cards with the stylesheet inline."""
    return head(f"{NAME} report", css) + header() + '<div id="results">\n' + cards + footer(live=False)
