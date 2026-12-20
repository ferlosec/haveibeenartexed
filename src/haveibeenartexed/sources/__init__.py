"""Passive sources. Each reads what a service has already recorded; none touches the indicator."""

from __future__ import annotations

from .base import Source
from .intel import OTX, ThreatFox
from .local import RulesSource
from .malware import HybridAnalysis, Pulsedive, Triage, URLScan, Validin, VirusTotal, YARAify
from .network import AbuseIPDB, GreyNoise, IPinfo, Spur
from .scanners import FOFA, Censys, CriminalIP, HunterHow, InternetDB, Netlas, Onyphe, Shodan, ZoomEye

ALL: tuple[type[Source], ...] = (
    RulesSource, InternetDB, Shodan, Censys, GreyNoise, AbuseIPDB, Spur, IPinfo, OTX, ThreatFox, VirusTotal,
    HybridAnalysis, Triage, YARAify, Pulsedive, URLScan, Validin, FOFA, ZoomEye, HunterHow, Netlas, Onyphe, CriminalIP,
)  # fmt: skip


def for_kind(kind: str, *, offline: bool = False) -> list[Source]:
    sources = [cls() for cls in ALL if kind in cls.kinds]
    return [s for s in sources if not s.online] if offline else sources
