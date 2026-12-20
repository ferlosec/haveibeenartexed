"""Who the address belongs to and how it behaves: scanner noise, abuse reports, anonymisers.

These never decide a verdict. They answer the follow-up questions: is this background noise or
someone aiming at you, and is the address the operator's own box or an exit they rent?
"""

from __future__ import annotations

from .. import net
from ..models import Signal
from ..rules import Rules
from .base import Source


class GreyNoise(Source):
    name, title, site = "greynoise", "GreyNoise", "https://viz.greynoise.io"
    kinds = ("ip",)
    key_name = "greynoise"

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        key = self.key()
        response = net.get(f"https://api.greynoise.io/v3/community/{value}",
                           headers={"key": key} if key else None, ok=(200, 404))  # fmt: skip
        url = f"https://viz.greynoise.io/ip/{value}"
        if response.status_code == 404:
            return [Signal("not a mass scanner", "context", "reputation",
                           "GreyNoise has not seen it scanning the internet: if it hit you, it chose you",
                           self.name, url)]  # fmt: skip
        data = response.json()
        if data.get("last_seen"):
            self._facts = {"last_seen": str(data["last_seen"])[:10]}
        if data.get("riot"):
            return [Signal("known business service", "benign", "reputation",
                           f"{data.get('name') or 'a common service'}: usually not an attacker", self.name, url,
                           f"known service: {data.get('name') or 'common service'}")]  # fmt: skip
        if data.get("noise"):
            return [Signal("mass scanner", "context", "reputation",
                           f"classified {data.get('classification', 'unknown')}: sprays the whole internet, "
                           "so a hit from it is opportunistic", self.name, url, "greynoise mass scanner")]  # fmt: skip
        return []


class AbuseIPDB(Source):
    name, title, site = "abuseipdb", "AbuseIPDB", "https://www.abuseipdb.com"
    kinds = ("ip",)
    key_name, needs_key = "abuseipdb", True
    signup = "https://www.abuseipdb.com/register"
    WEB_ATTACK = {15, 19, 21}  # hacking, bad web bot, web app attack

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        response = net.get("https://api.abuseipdb.com/api/v2/check",
                           headers={"Key": self.key(), "Accept": "application/json"},
                           params={"ipAddress": value, "maxAgeInDays": 90, "verbose": ""})  # fmt: skip
        data = response.json().get("data", {})
        self._facts = {k: v for k, v in (("org", data.get("isp")), ("usage", data.get("usageType"))) if v}
        if data.get("lastReportedAt"):
            self._facts["last_seen"] = data["lastReportedAt"][:10]
        score, reports = data.get("abuseConfidenceScore", 0), data.get("totalReports", 0)
        if not reports:
            return []
        categories = {c for r in data.get("reports", []) for c in r.get("categories", [])}
        what = "web app attack" if categories & self.WEB_ATTACK else "abuse"
        detail = f"{reports} reports in 90 days, confidence {score}%"
        return [Signal("abuse reports", "context", "reputation", detail, self.name,
                       f"https://www.abuseipdb.com/check/{value}", f"{reports} reports: {what}")]  # fmt: skip


class Spur(Source):
    name, title, site = "spur", "Spur", "https://spur.us"
    kinds = ("ip",)
    key_name, needs_key = "spur", True
    signup = "https://spur.us"

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        data = net.get(f"https://api.spur.us/v2/context/{value}", headers={"Token": self.key()}).json()
        url = f"https://spur.us/context/{value}"
        system = data.get("as") or {}
        self._facts = {k: str(v) for k, v in (("asn", system.get("number") and f"AS{system['number']}"),
                                               ("org", system.get("organization"))) if v}  # fmt: skip
        tunnels = data.get("tunnels") or []
        if tunnels:
            names = ", ".join(sorted({f"{t.get('type', 'tunnel')} {t.get('operator') or ''}".strip() for t in tunnels}))
            self._facts["network"] = f"{names} exit"
            return [Signal("anonymiser exit", "context", "network",
                           f"{names}: the operator sits behind it, so block the behaviour, not just the IP",
                           self.name, url, f"{names} exit")]  # fmt: skip
        if (data.get("client") or {}).get("proxies"):
            self._facts["network"] = "residential proxy"
            return [Signal("residential proxy", "context", "network",
                           "a proxy network exit: the real source is elsewhere", self.name, url)]  # fmt: skip
        if data.get("infrastructure") == "DATACENTER":
            self._facts["network"] = "hosting, not a VPN or proxy"
            return [Signal("hosting, no anonymiser", "context", "network",
                           "a rented server with no VPN or proxy: could be the operator's own box",
                           self.name, url, "hosting provider, no proxy")]  # fmt: skip
        return []


class IPinfo(Source):
    """ASN, organisation and hosting or VPN context. Context only; works without a token at a low limit."""

    name, title, site = "ipinfo", "IPinfo", "https://ipinfo.io"
    kinds = ("ip",)
    key_name = "ipinfo"
    signup = "https://ipinfo.io/signup"

    def lookup(self, kind: str, value: str, rules: Rules) -> list[Signal]:
        token = self.key()
        data = net.get(f"https://ipinfo.io/{value}/json", params={"token": token} if token else None).json()
        org = str(data.get("org") or "")
        asn, _, name = org.partition(" ")
        self._facts = {k: v for k, v in (("asn", asn if asn.startswith("AS") else ""), ("org", name or org)) if v}
        privacy = data.get("privacy") or {}
        flags = [k for k in ("vpn", "proxy", "tor", "relay", "hosting") if privacy.get(k)]
        if flags:
            self._facts["network"] = ", ".join(flags)
            return [Signal("network type", "context", "network", f"IPinfo: {', '.join(flags)}", self.name,
                           f"https://ipinfo.io/{value}", f"IPinfo: {', '.join(flags)}")]  # fmt: skip
        return []
