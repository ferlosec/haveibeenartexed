"""Run every passive source on a target at once and score the result."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from . import net, quality, ua
from .models import Asked, Finding, Signal, Target
from .rules import Rules
from .score import finish, raise_one
from .sources import for_kind
from .sources.base import NoKey, Source
from .targets import public_ip

WORKERS = 8


def merge(into: dict[str, str], new: dict[str, str]) -> None:
    """Combine facts from several sources: the earliest first sighting, the latest last one."""
    for key, value in new.items():
        if not value:
            continue
        if key == "first_seen":
            into[key] = min(into.get(key, value), value)
        elif key == "last_seen":
            into[key] = max(into.get(key, value), value)
        else:
            into.setdefault(key, value)


class Engine:
    def __init__(self, rules: Rules, *, offline: bool = False, only: set[str] | None = None) -> None:
        self.rules, self.offline, self.only = rules, offline, only

    def _sources(self, kind: str) -> list[Source]:
        sources = for_kind(kind, offline=self.offline)
        return [s for s in sources if not self.only or s.name in self.only or not s.online]

    def _ask(self, source: Source, kind: str, value: str) -> tuple[list[Signal], Asked, dict[str, str]]:
        try:
            with net.lookups():
                signals = source.lookup(kind, value, self.rules)
        except NoKey:
            return [], Asked(source.name, "skipped", "no key"), {}
        except net.SourceError as error:
            return [], Asked(source.name, "error", str(error)), {}
        except (ValueError, KeyError, TypeError, AttributeError) as error:  # an answer in a shape we did not expect
            return [], Asked(source.name, "error", f"unreadable answer ({type(error).__name__})"), {}
        return signals, Asked(source.name, "hit" if signals else "miss"), source.facts()

    def check(self, target: Target) -> Finding:
        finding = Finding(target)
        if target.kind == "user_agent":
            finding.signals = ua.analyse(target.value, self.rules)
            finding.asked = [Asked("user agent rules", "hit" if finding.signals else "miss")]
            return finish(finding)
        if target.kind not in ("ip", "domain", "url", "hash"):
            return finish(finding)
        sources = self._sources(target.kind)
        if target.kind == "ip" and not public_ip(target.value):
            sources = [s for s in sources if not s.online]
        with ThreadPoolExecutor(WORKERS) as pool:
            results = list(pool.map(lambda s: self._ask(s, target.kind, target.value), sources))
        for signals, asked, facts in results:
            finding.signals += signals
            finding.asked.append(asked)
            merge(finding.facts, facts)
        if target.kind == "domain":
            self._embedded(finding)
        finish(finding)
        if target.kind == "ip":
            self._tor(finding)
            self._neighbours(finding)
            self._no_key(finding)
        return finding

    def _neighbours(self, finding: Finding) -> None:
        """Consoles in the same /24 and ASN: context, and one level up only next to another ARTEX signal."""
        index = self.rules.index
        address = finding.target.value
        asn = finding.facts.get("asn", "")
        near = index.neighbours(address, asn)
        if not near:
            return
        shown = ", ".join(near[:5]) + (f" and {len(near) - 5} more" if len(near) > 5 else "")
        short = f"same /24 and ASN as {len(near)} known ARTEX console{'s' if len(near) > 1 else ''}: {shown}"
        signal = Signal("neighbouring ARTEX consoles", "context", "network",
                        f"{short}. Operators rent neighbouring addresses, but so does everyone else on that "
                        "provider: context only", "console lists", short=short,
                        evidence={"neighbours": near, "asn": asn})  # fmt: skip
        if finding.verdict != "possible artex":  # an operator verdict needs a console on this address
            finding.signals.append(signal)
            finish(finding)
            return
        signal.short = f"{short}, next to an ARTEX signal: one level up"
        raise_one(finding, signal)

    def _no_key(self, finding: Finding) -> None:
        """Say why a live console can be missed: no list has the IP and no key can look at it."""
        from . import scans

        index = self.rules.index
        address = finding.target.value
        if index.ip(address) or index.console(address) or scans.live_checks() or not public_ip(address):
            return
        finding.notes.append(
            "Not in any published ARTEX list. Live console checks need a scan-engine key "
            "(Shodan, Censys, Netlas, ONYPHE…): see option 6."
        )

    def _embedded(self, finding: Finding) -> None:
        """a.b.c.d.<service> resolves to a.b.c.d by construction: the IP check runs on it too."""
        address = quality.embedded_ip(finding.target.value)
        if not address:
            return
        inner = self.check(Target("ip", address, f"inside {finding.target.value}"))
        finding.facts["embedded_ip"] = address
        for s in inner.signals:
            s.short = f"embedded IP {address}: {s.short}"
            s.evidence = {**s.evidence, "embedded_ip": address}
            finding.signals.append(s)
        finding.asked += inner.asked
        if not inner.signals:
            finding.signals.append(Signal("embedded IP", "context", "network",
                                          f"the name carries the IP {address}; nothing links that IP to ARTEX",
                                          "indicators", short=f"embedded IP {address}: nothing found",
                                          evidence={"embedded_ip": address}))  # fmt: skip

    def _tor(self, finding: Finding) -> None:
        """A Tor exit raises an IP one level, only next to another ARTEX signal."""
        if finding.target.value not in self.rules.index.tor:
            return
        signal = Signal("Tor exit", "context", "network", "listed in the Tor bulk exit list today", "Tor Project",
                        "https://check.torproject.org", "Tor exit node", evidence={"list": "tor"})  # fmt: skip
        if finding.verdict != "possible artex":  # nothing to support, or already likely; operator needs a console
            finding.signals.append(signal)
            finish(finding)
            return
        signal.short = "Tor exit node, next to an ARTEX signal: one level up"
        raise_one(finding, signal)
