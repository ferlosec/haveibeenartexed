"""Turn stacked signals into one verdict and say how sure it is.

Nothing detects ARTEX for sure from one indicator: IPs rotate, user agents are typed by the
operator. What holds up is agreement between independent kinds of evidence. So signals are
grouped by family, each family counts once at its strongest, and the verdict rises only when
families agree. For an IP, a domain or a user agent:

  artex operator   an ARTEX console fingerprint on the host: page title, certificate, Sub2API
                   gateway, or a scanner's ARTEX label
  likely artex     one strong signal, or a medium one (framework user agent, agent timing) plus
                   a second signal of another kind
  possible artex   weak signals only, such as an ARTEX management console port open
  no artex signal  nothing links it to ARTEX

Context (hosting, abuse reports, scanner noise) never moves the verdict; it changes urgency.
Generic tooling (python-requests, curl), legitimate services and heuristic patterns are marked
alone=False: they count only when another signal is there too.
A benign signal (a known business service) lowers a verdict built only from weak or medium evidence.
"""

from __future__ import annotations

from .models import Finding, Signal

RANK = {"strong": 3, "medium": 2, "weak": 1}
POINTS = {"strong": 45, "medium": 22, "weak": 8}
ORDER = ("no artex signal", "possible artex", "likely artex", "artex operator")
BANDS = {"artex operator": (90, 99), "likely artex": (60, 85), "possible artex": (20, 50), "no artex signal": (0, 0)}
WORD = {"artex operator": "confirmed", "likely artex": "likely", "possible artex": "possible",
        "no artex signal": "nothing found"}  # fmt: skip


def best_by_family(signals: list[Signal]) -> dict[str, Signal]:
    best: dict[str, Signal] = {}
    for s in signals:
        current = best.get(s.family)
        if s.weight in RANK and (current is None or RANK[s.weight] > RANK[current.weight]):
            best[s.family] = s
    return best


def counted(signals: list[Signal]) -> list[Signal]:
    """Signals that may not decide alone count only next to one that may."""
    if any(s.alone and s.weight in RANK for s in signals):
        return signals
    return [s for s in signals if s.alone]


def verdict(signals: list[Signal]) -> tuple[str, int]:
    best = best_by_family(counted(signals))
    strong = [f for f, s in best.items() if s.weight == "strong"]
    medium_up = [f for f, s in best.items() if RANK[s.weight] >= 2]
    if "infrastructure" in strong:
        result = "artex operator"
    elif strong or (medium_up and len(best) >= 2):
        result = "likely artex"
    elif best:
        result = "possible artex"
    else:
        result = "no artex signal"
    if result in ("likely artex", "possible artex") and not strong and any(s.weight == "benign" for s in signals):
        result = ORDER[ORDER.index(result) - 1]
    low, high = BANDS[result]
    points = sum(POINTS[s.weight] for s in best.values())
    return result, min(high, low + points // 4) if high else 0


def counts(signals: list[Signal]) -> str:
    """'3 strong signals' or '1 strong, 2 medium signals'."""
    tally = {w: sum(s.weight == w for s in signals) for w in ("strong", "medium", "weak")}
    parts = [f"{n} {w}" for w, n in tally.items() if n]
    if not parts:
        return "no signals"
    total = sum(tally.values())
    return ", ".join(parts) + (" signal" if total == 1 else " signals")


def raise_one(finding: Finding, signal: Signal) -> Finding:
    """Move a verdict up one level (possible to likely, likely to operator), with the reason as context."""
    finding.signals.append(signal)
    finding.verdict, finding.confidence = verdict(finding.signals)
    if finding.verdict != "no artex signal" and finding.verdict != ORDER[-1]:
        finding.verdict = ORDER[ORDER.index(finding.verdict) + 1]
        finding.confidence = BANDS[finding.verdict][0]
    finding.summary = summarise(finding)
    return finding


def summarise(finding: Finding) -> str:
    best = sorted(best_by_family(counted(finding.signals)).values(), key=lambda s: -RANK[s.weight])
    context = [s.short for s in finding.signals if s.weight in ("context", "benign")]
    lead = {
        "artex operator": "ARTEX console fingerprint on this host",
        "likely artex": "Likely ARTEX: independent signals agree",
        "possible artex": "Possible ARTEX: weak signals only, not enough to act on alone",
        "no artex signal": "Nothing links it to ARTEX",
    }[finding.verdict]
    parts = [lead]
    if best:
        parts.append("; ".join(f"{s.short} ({s.source})" for s in best[:4]))
    waiting = [s.short for s in finding.signals if not s.alone and s not in best]
    if waiting and finding.verdict == "no artex signal":
        parts.append("needs a second signal: " + ", ".join(dict.fromkeys(waiting)))
    if context:
        parts.append("context: " + ", ".join(dict.fromkeys(context)))
    return ". ".join(parts) + "."


def finish(finding: Finding) -> Finding:
    finding.verdict, finding.confidence = verdict(finding.signals)
    finding.summary = summarise(finding)
    return finding
