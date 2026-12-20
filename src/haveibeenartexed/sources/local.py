"""The indicator index, looked up without touching the network.

IPs: exact matches and listed ranges from every source, the operator ranges in the local rules, the
console lists (ThreatDefence exposure list, CipherCortex host rows, your own Shodan search) and,
as context, the Tor exit list.

Domains: the domain itself as a source row; a source's *.parent wildcard; shared services (a source
says so, or Tranco ranks the registered domain) as context only; an IP inside the name
(a.b.c.d.<service>) is checked by the engine as an IP too.

URLs: the normalised URL itself, and the host it points at. A listed URL never flags its parent domain.

Hashes: MD5, SHA-1 and SHA-256, exact.

A console host seen within 30 days and not flagged as a honeypot makes an IP an ARTEX operator.
An older sighting is weak, because hosting addresses get reassigned. A honeypot is context only.
"""

from __future__ import annotations

from .. import quality
from ..indicators import CONSOLE_DAYS, Index, Indicator
from ..models import Signal
from ..rules import Rules
from .base import Source

RANGE_WEIGHT = {"strong": "strong", "medium": "medium", "context": "context"}
KINDS = {"ipv4": "address", "ipv6": "address", "domain": "domain", "url": "URL", "md5": "file hash",
         "sha1": "file hash", "sha256": "file hash"}  # fmt: skip


def console_weight(row: dict[str, str], index) -> str:  # noqa: ANN001
    """A listed console's weight: its source's confidence, raised to strong when the title the source
    recorded carries a strong console marker (a published title, as Shodan saw it)."""
    from .. import fingerprints

    level = (row.get("confidence") or "high").lower()
    title = row.get("page_title") or ""
    if title and any(fp.strong and fingerprints.matches(fp, {"title": title}) for fp in index.markers):
        level = "high"
    return {"high": "strong", "medium": "medium"}.get(level, "weak")


def console_signal(row: dict[str, str], index) -> Signal:  # noqa: ANN001
    """What a console-list row says about an address, by how recent it is and whether it is a honeypot."""
    proxy = row.get("kind") == "proxy"
    what = "ARTEX traffic proxy" if proxy else "ARTEX management console"
    seen = (row.get("last_seen") or "")[:10] or "an unknown date"
    matched = row.get("matched_on") or ("X-Artex-Proxy header" if proxy else "")
    credit = f"{(row.get('source') or 'Shodan').replace('|', ', ')} via {row.get('list') or row.get('feed')}"
    evidence = {"port": row.get("port"), "last_seen": row.get("last_seen"), "matched_on": matched,
                "asn": row.get("asn"), "country": row.get("country"), "list": "console",
                "source": credit}  # fmt: skip
    if row.get("context") == "yes":  # a urlscan page capture, or an address a listed domain resolved to
        what_seen = f"{row.get('list')}: {row.get('matched_on') or 'console fingerprint'} on {seen}"
        return Signal("seen by your scans: context", "context", "exposure", what_seen, credit, short=what_seen,
                      evidence=evidence)  # fmt: skip
    if (row.get("honeypot") or "").lower() in ("yes", "true", "1"):
        return Signal("console list: honeypot", "context", "exposure",
                      f"{what} seen on {seen}, but the listed console is flagged as a honeypot", credit,
                      short="listed console is flagged as a honeypot", evidence=evidence)  # fmt: skip
    if index.recent(seen):
        weight = console_weight(row, index)
        if row.get("tier"):
            evidence["confidence"] = row["tier"]
        short = f"{what} seen on this IP on {seen} (matched on {matched}, {credit})"
        if weight != "strong":
            return Signal("console list: recent", weight, "infrastructure",
                          f"{short}. Listed at {row.get('tier') or row.get('confidence')} confidence: a title-only "
                          "or second-hand match, so it needs another signal", credit, short=short,
                          evidence=evidence)  # fmt: skip
        return Signal("console list: recent", "strong", "infrastructure",
                      f"{short}. Seen within {CONSOLE_DAYS} days: this address runs ARTEX. On its own it is not "
                      "proof that it attacked you", credit, short=short, evidence=evidence)  # fmt: skip
    return Signal("console list: old", "weak", "exposure",
                  f"{what} seen on {seen} ({credit}); hosting IPs get reassigned", credit,
                  short=f"console seen {seen}; hosting IPs get reassigned", evidence=evidence)  # fmt: skip


def listed(ind: Indicator, index: Index, short: str | None = None, **extra: object) -> Signal:
    what = KINDS.get(ind.type, ind.type)
    if ind.type in ("ipv4", "ipv6") and "/" in ind.value:
        short = short or f"inside listed ARTEX range {ind.value}"
    return ind.signal(f"listed ARTEX {what}", "intel", short or f"listed ARTEX {what}", index.today, **extra)


def shared_signal(shared, index: Index, value: str) -> Signal:  # noqa: ANN001
    evidence = {"shared": shared.text, "rule": shared.rule, "service_domain": shared.domain}
    if shared.rank:
        evidence["tranco_rank"] = shared.rank
    if shared.by:
        evidence["classified_by"] = list(shared.by)
    detail = (f"{shared.text}. A shared service is never an ARTEX signal alone: it supports another signal in "
              "log triage or the server check")  # fmt: skip
    return Signal("shared service", "context", "intel", detail, "shared services", short=shared.text,
                  evidence=evidence)  # fmt: skip


def ip_signals(value: str, rules: Rules) -> list[Signal]:
    index = rules.index
    out = []
    ind = index.ip(value)
    if ind:
        out.append(listed(ind, index))
    for e in rules.ip(value):
        if "cidr" in e:
            dated = f"{e['source']}, added {e['added']}" + ("" if e.get("verified", True) else ", unverified")
            out.append(Signal("in a reported operator range", RANGE_WEIGHT.get(e.get("weight"), "context"),
                              "network", f"{e['meaning']} ({dated})", "local rules", short=e["meaning"],
                              evidence={"range": e["cidr"]}))  # fmt: skip
    row = index.console(value)
    if row:
        out.append(console_signal(row, index))
    listed_on = index.warninglist(value)
    if listed_on:
        name, role = listed_on
        if role == "shared":  # a CDN edge or public resolver: many sites and users share it
            for s in out:
                if s.weight != "context" and s.family != "infrastructure":
                    s.weight = "context"
                    s.short += f" (shared address, {name}: context only)"
            out.append(Signal("shared network", "context", "network", f"{name}: shared by many sites or users",
                              "MISP warninglists", short=f"shared address: {name} (MISP warninglist)",
                              evidence={"warninglist": name}))  # fmt: skip
        else:
            out.append(Signal("hosting range", "context", "network", f"in {name} ranges: hosting, reassigned often",
                              "MISP warninglists", short=f"in {name} ranges (MISP warninglist)",
                              evidence={"warninglist": name}))  # fmt: skip
    return out


def domain_signals(host: str, rules: Rules) -> list[Signal]:
    """Rules 2, 3 and 4 for one name. The embedded-IP check is the engine's (it may go online)."""
    index = rules.index
    host = host.lower().removeprefix("*.")
    exact = index.get("domain", host)
    if exact and not exact.service:
        shared = index.shared(host) if host == quality.registered(host) else None
        if shared and shared.rule in ("tranco", "warninglist"):
            return [shared_signal(shared, index, host), _as_context(exact, index)]
        return [listed(exact, index)]
    if exact and exact.service:
        return [shared_signal(index.shared(host) or _source_shared(exact), index, host), _as_context(exact, index)]
    out: list[Signal] = []
    wild = index.wildcard(host)
    if wild and not wild.service:
        out.append(listed(wild, index, f"matches listed wildcard *.{wild.value}"))
        return out
    shared = index.shared(host)
    if shared:
        out.append(shared_signal(shared, index, host))
    parent = index.listed_parent(host)
    if parent and not shared:
        out.append(Signal("under a listed ARTEX domain", "context", "intel",
                          f"{parent.value} is a listed ARTEX domain ({parent.credit}); this name is not listed itself",
                          parent.credit, parent.report_url or None, f"under listed ARTEX domain {parent.value}",
                          evidence={"parent": parent.value, "confidence": parent.confidence}))  # fmt: skip
    return out


def _source_shared(ind: Indicator):  # noqa: ANN202
    from ..indicators import Shared

    return Shared("source", f"service ARTEX agents are reported to use (legitimate per {ind.service[0]})", ind.value,
                  by=ind.service)  # fmt: skip


def _as_context(ind: Indicator, index: Index) -> Signal:
    """The listing itself, shown for the record, as context: the domain is a shared service."""
    signal = ind.signal("listed shared service", "intel", "listed as a service ARTEX agents use", index.today)
    signal.weight = "context"
    return signal


def url_signals(value: str, rules: Rules) -> list[Signal]:
    index = rules.index
    normal = quality.url(value) or value
    out = []
    ind = index.get("url", normal)
    if ind:
        out.append(listed(ind, index))
    host = quality.url_host(normal)
    if quality.ip(host):
        for s in ip_signals(host, rules):
            s.short = f"host {host}: {s.short}"
            out.append(s)
    elif host:
        for s in domain_signals(host, rules):
            if s.name == "listed shared service":  # the shared-service line already says it
                continue
            s.short = f"host {host}: {s.short}"
            out.append(s)
    return out


def hash_signals(value: str, rules: Rules) -> list[Signal]:
    index = rules.index
    ind = index.hash(value)
    if not ind:
        return []
    signal = listed(ind, index)
    if ind.legit:
        signal.short += " (a legitimate binary: clean copies match too)"
    return [signal]


class RulesSource(Source):
    name, title = "indicators", "ARTEX indicators (sources + local rules)"
    kinds = ("ip", "domain", "url", "hash")
    online = False

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        if value.lower() in rules.index.suppressed:
            return []
        if kind == "ip":
            return ip_signals(value, rules)
        if kind == "domain":
            return domain_signals(value, rules)
        if kind == "url":
            return url_signals(value, rules)
        if kind == "hash":
            return hash_signals(value, rules)
        return []
