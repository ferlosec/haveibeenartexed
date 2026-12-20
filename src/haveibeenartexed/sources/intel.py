"""Threat-intel pulses and IOC listings: has anyone already tied this address to ARTEX?"""

from __future__ import annotations

import ipaddress

from .. import net
from ..models import Signal
from ..rules import Rules
from .base import Source


def _keyword_signals(texts: list[tuple[str, str | None]], rules: Rules, what: str, source: str) -> list[Signal]:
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
        out.append(Signal(f"in a {what} about {word}", "strong", "intel", text, source, url, f"{what} about {word}"))
    for text, url, word in related[:2]:
        out.append(Signal(f"in a {what} about {word}", "medium", "intel", text, source, url, f"{what} about {word}"))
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


class OTX(Source):
    name, title, site = "otx", "AlienVault OTX", "https://otx.alienvault.com"
    kinds = ("ip",)
    key_name = "otx"

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        key = self.key()
        headers = {"X-OTX-API-KEY": key} if key else None
        section = f"IPv{ipaddress.ip_address(value).version}"
        base = f"https://otx.alienvault.com/api/v1/indicators/{section}/{value}"
        pulses = net.get(f"{base}/general", headers=headers).json().get("pulse_info", {}).get("pulses", [])
        texts = [(f"{p.get('name', '')} [{', '.join(p.get('tags', []))}]",
                  f"https://otx.alienvault.com/pulse/{p.get('id')}") for p in pulses]  # fmt: skip
        dates = sorted(p.get("created", "")[:10] for p in pulses if p.get("created"))
        if dates:
            self._facts = {"first_seen": dates[0], "last_seen": dates[-1]}
        return _keyword_signals(texts, rules, "pulse", self.name)


class ThreatFox(Source):
    name, title, site = "threatfox", "ThreatFox", "https://threatfox.abuse.ch"
    kinds = ("ip",)
    key_name, needs_key = "threatfox", True
    signup = "https://auth.abuse.ch"

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        body = net.post("https://threatfox-api.abuse.ch/api/v1/", json={"query": "search_ioc", "search_term": value},
                        headers={"Auth-Key": self.key()}).json()  # fmt: skip
        rows = body.get("data") if isinstance(body.get("data"), list) else []
        if not rows:
            return []
        texts = [(f"{r.get('malware_printable', '')} {r.get('threat_type', '')} [{', '.join(r.get('tags') or [])}]",
                  f"https://threatfox.abuse.ch/ioc/{r.get('id')}/") for r in rows]  # fmt: skip
        out = _keyword_signals(texts, rules, "IOC", self.name)
        if not any(s.weight == "strong" for s in out) and any(r.get("threat_type") == "botnet_cc" for r in rows):
            out.append(Signal("known C2", "medium", "intel",
                              f"listed as command and control for {rows[0].get('malware_printable')}", self.name,
                              texts[0][1]))  # fmt: skip
        return out
