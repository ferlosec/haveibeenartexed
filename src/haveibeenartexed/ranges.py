"""Check your own public IP ranges for ARTEX: a forgotten red-team console, or a box turned into
operator infrastructure.

Passive like everything else: every address is looked up in Shodan InternetDB and the rules, and
only the hosts with something to say get the full set of sources. Nothing is scanned.
"""

from __future__ import annotations

import ipaddress
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .engine import Engine
from .models import Finding, Target
from .score import ORDER

MAX_ADDRESSES = 1024  # a /22: bigger ranges belong in a scanner's own search, not one lookup per address
WORKERS = 8


@dataclass
class RangeReport:
    ranges: list[str]
    checked: int = 0
    verdict: str = "not artexed"
    reason: str = ""
    hosts: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    exposed: list[str] = field(default_factory=list)  # your addresses on an ARTEX console list


def public_network(network: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    return network.is_global


def expand(text: str) -> tuple[list[str], list[str], list[str]]:
    """Addresses, the ranges they came from, and complaints."""
    addresses: list[str] = []
    ranges, problems = [], []
    for part in text.replace(",", " ").split():
        try:
            network = ipaddress.ip_network(part, strict=False)
        except ValueError:
            problems.append(f"{part} is not an IP address or range")
            continue
        if not public_network(network):
            problems.append(f"{part} is private or reserved: scanners cannot see it")
            continue
        ranges.append(str(network))
        hosts = [str(a) for a in (network.hosts() if network.num_addresses > 2 else network)]
        addresses += hosts[: MAX_ADDRESSES - len(addresses)]
        if len(addresses) >= MAX_ADDRESSES:
            problems.append(f"stopped at {MAX_ADDRESSES} addresses")
            break
    return list(dict.fromkeys(addresses)), ranges, problems


def check(text: str, engine: Engine) -> RangeReport:
    addresses, ranges, problems = expand(text)
    report = RangeReport(ranges, notes=problems)
    quick = Engine(engine.rules, offline=engine.offline, only={"internetdb"})
    with ThreadPoolExecutor(WORKERS) as pool:
        first = list(pool.map(lambda a: quick.check(Target("ip", a)), addresses))
    report.checked = len(addresses)
    index = engine.rules.index
    report.exposed = [a for a in addresses if index.console(a)]
    worth = [f for f in first if f.verdict != "no artex signal"]
    report.hosts = [engine.check(f.target) for f in worth] if not engine.only else worth
    report.hosts.sort(key=lambda f: -ORDER.index(f.verdict))
    worst = report.hosts[0].verdict if report.hosts else "no artex signal"
    report.verdict = {"artex operator": "artexed", "likely artex": "probably artexed"}.get(worst, "not artexed")
    if report.exposed:
        shown = ", ".join(report.exposed[:5]) + (" and more" if len(report.exposed) > 5 else "")
        report.notes.insert(0, f"an ARTEX console is exposed on your address: {shown}")
    if report.verdict == "artexed":
        report.reason = f"{report.hosts[0].target.value} in your range runs an ARTEX console"
    elif report.verdict == "probably artexed":
        report.reason = f"{report.hosts[0].target.value} in your range looks like ARTEX infrastructure"
    elif report.hosts:
        report.reason = (
            f"no ARTEX console found; {len(report.hosts)} host(s) have weak leads such as an ARTEX "
            "management console port open"
        )
    else:
        report.reason = f"no ARTEX signals on {report.checked} addresses"
    return report
