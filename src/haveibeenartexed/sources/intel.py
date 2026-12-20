"""Threat-intel pulses and IOC listings: has anyone already tied this address to ARTEX?"""

from __future__ import annotations

import ipaddress
from urllib.parse import quote

from .. import net
from ..models import Signal
from ..parsers import threatfox_confidence
from ..rules import Rules
from .base import Source


def _keyword_signals(texts: list[tuple[str, str | None]], rules: Rules, what: str, source: str,
                     weights: tuple[str, str] = ("strong", "medium")) -> list[Signal]:  # fmt: skip
    """Texts that name ARTEX (first weight) or a related framework (second weight)."""
    strong, related, other = [], [], 0
    for text, url in texts:
        hit, near = rules.keyword(text)
        if hit:
            strong.append((text, url, hit))
        elif near:
            related.append((text, url, near))
        else:
            other += 1
    out = []
    for text, url, word in strong[:3]:
        out.append(Signal(f"in a {what} about {word}", weights[0], "intel", text, source, url, f"{what} about {word}"))
    for text, url, word in related[:2]:
        out.append(Signal(f"in a {what} about {word}", weights[1], "intel", text, source, url, f"{what} about {word}"))
    if other and not strong:
        out.append(
            Signal(
                f"other {what}s",
                "context",
                "intel",
                f"{other} unrelated {what}s mention it",
                source,
                short=f"{other} unrelated {what}{'s' if other > 1 else ''}",
            )
        )
    return out


def otx_section(kind: str, value: str) -> str:
    if kind == "ip":
        return f"IPv{ipaddress.ip_address(value).version}"
    return {"domain": "hostname", "url": "url", "hash": "file"}[kind]


class OTX(Source):
    """Community pulses. OTX-only evidence is weak at most: a pulse anyone can publish is a lead, and it
    counts only next to a second signal."""

    name, title, site = "otx", "AlienVault OTX", "https://otx.alienvault.com"
    kinds = ("ip", "domain", "url", "hash")
    key_name = "otx"

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        key = self.key()
        headers = {"X-OTX-API-KEY": key} if key else None
        base = f"https://otx.alienvault.com/api/v1/indicators/{otx_section(kind, value)}/{quote(value, safe='')}"
        pulses = net.get(f"{base}/general", headers=headers).json().get("pulse_info", {}).get("pulses", [])
        texts = [(f"{p.get('name', '')} [{', '.join(p.get('tags', []))}]",
                  f"https://otx.alienvault.com/pulse/{p.get('id')}") for p in pulses]  # fmt: skip
        dates = sorted(p.get("created", "")[:10] for p in pulses if p.get("created"))
        if dates:
            self._facts = {"first_seen": dates[0], "last_seen": dates[-1]}
        found = _keyword_signals(texts, rules, "pulse", self.name, weights=("weak", "context"))
        hits = [s for s in found if s.weight == "weak"]
        if not hits:
            return found
        # Community pulses are one reporter however many there are: one signal, and it never decides
        # a verdict alone. It counts once another source names the value.
        n = len([t for t, _ in texts if rules.keyword(t)[0]])
        lead = hits[0]
        lead.name = "in OTX pulses about ARTEX"
        lead.short = f"in {n} OTX pulse{'s' if n > 1 else ''} about ARTEX (community; needs a second source)"
        lead.detail = "; ".join(s.detail for s in hits)
        lead.alone = False
        return [lead] + [s for s in found if s.weight != "weak"]


class ThreatFox(Source):
    """A per-value search. Rows tagged ARTEX are graded by abuse.ch's confidence_level, as in the bulk
    feed; other malware families are context: this tool answers one question, ARTEX or not."""

    name, title, site = "threatfox", "ThreatFox", "https://threatfox.abuse.ch"
    kinds = ("ip", "domain", "url", "hash")
    key_name, needs_key = "threatfox", True
    signup = "https://auth.abuse.ch"

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        body = net.post("https://threatfox-api.abuse.ch/api/v1/", json={"query": "search_ioc", "search_term": value},
                        headers={"Auth-Key": self.key()}).json()  # fmt: skip
        rows = [r for r in body.get("data") or [] if isinstance(r, dict)] if isinstance(body.get("data"), list) else []
        out: list[Signal] = []
        weight = {"high": "strong", "medium": "medium", "low": "weak"}
        for r in rows:
            text = f"{r.get('malware_printable', '')} {r.get('threat_type', '')} [{', '.join(r.get('tags') or [])}]"
            link = f"https://threatfox.abuse.ch/ioc/{r.get('id')}/"
            hit, _near = rules.keyword(text)
            if hit:
                level = threatfox_confidence(r.get("confidence_level"))
                out.append(Signal(f"ThreatFox IOC about {hit}", weight[level], "intel", text, self.name, link,
                                  f"ThreatFox IOC about {hit} ({level} confidence)"))  # fmt: skip
        if not out and rows:
            r = rows[0]
            out.append(Signal("other malware", "context", "intel",
                              f"listed for {r.get('malware_printable') or 'other malware'} "
                              f"({r.get('threat_type') or 'IOC'}), not ARTEX", self.name,
                              f"https://threatfox.abuse.ch/ioc/{r.get('id')}/",
                              f"ThreatFox: {r.get('malware_printable') or 'other malware'}, not ARTEX"))  # fmt: skip
        return out[:3]
