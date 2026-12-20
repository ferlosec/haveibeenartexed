"""Passive sources. Each reads what a service has already recorded; none touches the indicator."""

from __future__ import annotations

from .base import Source
from .intel import OTX, ThreatFox
from .local import RulesSource
from .network import AbuseIPDB, GreyNoise, Spur
from .scanners import Censys, InternetDB, Shodan

ALL: tuple[type[Source], ...] = (
    RulesSource, InternetDB, Shodan, Censys, GreyNoise, AbuseIPDB, Spur, OTX, ThreatFox,
)  # fmt: skip


def for_kind(kind: str, *, offline: bool = False) -> list[Source]:
    sources = [cls() for cls in ALL if kind in cls.kinds]
    return [s for s in sources if not s.online] if offline else sources
