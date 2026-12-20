"""What every check produces: signals, and a finding that scores them."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# How much one signal can say on its own.
#   strong:  ties the indicator to ARTEX by itself (console fingerprint, exploit marker)
#   medium:  points that way, but has innocent explanations (framework user agent, agent timing)
#   weak:    common in unrelated traffic (an ARTEX console port open, a scanner user agent)
#   context: changes urgency, never the verdict (hosting range, VPN exit, abuse reports)
#   benign:  points away (known business service, residential user)
WEIGHTS = ("strong", "medium", "weak", "context", "benign")

# What a signal is evidence of. Two signals of the same family count as one when scoring.
FAMILIES = (
    "infrastructure",  # an ARTEX console or its gateway on this host
    "exploit",  # NemesIIS markers, the loader header, a web shell
    "behaviour",  # machine-speed timing, agent rhythm, tool sequences
    "identity",  # what the traffic calls itself: user agent, framework name
    "intel",  # listed by a feed or a pulse about this activity
    "exposure",  # open ports, banners
    "network",  # hosting, VPN, proxy, known ranges
    "reputation",  # abuse reports, scanner classification
)


@dataclass
class Signal:
    name: str
    weight: str
    family: str
    detail: str
    source: str
    url: str | None = None
    short: str = ""  # one line for the signals table, such as 'Sub2API AI gateway on a second port'
    # Machine-readable facts behind the signal: the indicator and its upstream context, or a port
    # number. Ports appear only here and in -v output, never as the finding itself.
    evidence: dict[str, Any] = field(default_factory=dict)
    # False for generic tooling, legitimate services and heuristic patterns: shown, but they never
    # decide a verdict without a second signal.
    alone: bool = True

    def __post_init__(self) -> None:
        assert self.weight in WEIGHTS, self.weight
        assert self.family in FAMILIES, self.family
        self.short = self.short or self.name


@dataclass
class Asked:
    """One source's answer: hit, miss, skipped (no key) or error."""

    source: str
    outcome: str
    note: str = ""


@dataclass
class Target:
    kind: str  # ip, domain, url, user_agent, log, hash
    value: str
    note: str = ""


@dataclass
class Finding:
    target: Target
    verdict: str = "no artex signal"
    confidence: int = 0
    summary: str = ""
    signals: list[Signal] = field(default_factory=list)
    asked: list[Asked] = field(default_factory=list)
    facts: dict[str, str] = field(default_factory=dict)  # asn, org, network, first_seen, last_seen
    notes: list[str] = field(default_factory=list)  # shown under the verdict

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)
