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
        return finding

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
