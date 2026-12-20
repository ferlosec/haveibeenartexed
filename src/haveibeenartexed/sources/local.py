"""The indicator index: the upstream feeds and local rules, looked up without touching the network.

IPs: exact matches and listed ranges from every feed, the operator ranges in the local rules, and
the console lists (ThreatDefence exposure list, CipherCortex host rows, your own Shodan search).

A console host seen within 30 days and not flagged as a honeypot makes an IP an ARTEX operator.
An older sighting is weak, because hosting addresses get reassigned. A honeypot is context only.
"""

from __future__ import annotations

from ..indicators import CONSOLE_DAYS
from ..models import Signal
from ..rules import Rules
from .base import Source

RANGE_WEIGHT = {"strong": "strong", "medium": "medium", "context": "context"}


def console_signal(row: dict[str, str], index) -> Signal:  # noqa: ANN001
    """What a console-list row says about an address, by how recent it is and whether it is a honeypot."""
    proxy = row.get("kind") == "proxy"
    what = "ARTEX traffic proxy" if proxy else "ARTEX management console"
    seen = (row.get("last_seen") or "")[:10] or "an unknown date"
    matched = row.get("matched_on") or ("X-Artex-Proxy header" if proxy else "")
    credit = f"{row.get('source') or 'Shodan'} via {row.get('list') or row.get('feed')}"
    evidence = {"port": row.get("port"), "last_seen": row.get("last_seen"), "matched_on": matched,
                "asn": row.get("asn"), "country": row.get("country"), "list": "console",
                "source": credit}  # fmt: skip
    if (row.get("honeypot") or "").lower() in ("yes", "true", "1"):
        return Signal("console list: honeypot", "context", "exposure",
                      f"{what} seen on {seen}, but the listed console is flagged as a honeypot", credit,
                      short="listed console is flagged as a honeypot", evidence=evidence)  # fmt: skip
    if index.recent(seen):
        short = f"{what} seen on this IP on {seen} (matched on {matched}, {credit})"
        return Signal("console list: recent", "strong", "infrastructure",
                      f"{short}. Seen within {CONSOLE_DAYS} days: this address runs ARTEX. On its own it is not "
                      "proof that it attacked you", credit, short=short, evidence=evidence)  # fmt: skip
    return Signal("console list: old", "weak", "exposure",
                  f"{what} seen on {seen} ({credit}); hosting IPs get reassigned", credit,
                  short=f"console seen {seen}; hosting IPs get reassigned", evidence=evidence)  # fmt: skip


class RulesSource(Source):
    name, title = "indicators", "ARTEX indicators (feeds + local)"
    kinds = ("ip",)
    online = False

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        if value.lower() in rules.index.suppressed:
            return []
        return self._ip(value, rules)

    def _ip(self, value: str, rules: Rules) -> list[Signal]:
        index = rules.index
        out = []
        ind = index.ip(value)
        if ind:
            short = "listed ARTEX address" if "/" not in ind.value else f"inside listed ARTEX range {ind.value}"
            out.append(ind.signal("IP in the indicator list", "intel", short, index.today))
        for e in rules.ip(value):
            if "cidr" in e:
                dated = f"{e['source']}, added {e['added']}" + ("" if e.get("verified", True) else ", unverified")
                out.append(Signal("in a reported operator range", RANGE_WEIGHT.get(e.get("weight"), "context"),
                                  "network", f"{e['meaning']} ({dated})", "local rules", short=e["meaning"],
                                  evidence={"range": e["cidr"]}))  # fmt: skip
        row = index.console(value)
        if row:
            out.append(console_signal(row, index))
        return out
