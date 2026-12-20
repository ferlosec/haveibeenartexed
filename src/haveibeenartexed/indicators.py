"""One index over every indicator: the upstream feeds merged, then local rules on top.

- confidence becomes weight: high is strong, medium is medium, low is weak
- the same type and value from several feeds is one indicator: the highest confidence wins and
  every source is listed on the hit. A row from a direct feed marked boost (Talos, ReversingLabs,
  MalwareBazaar, URLhaus, OTX) becomes high when an independent origin agrees; a feed re-publishing
  the same reporter (CipherCortex listing Talos) is not a second origin
- a review_by date that has passed makes an indicator context: historical, not current
- stock browser strings in a feed (ARTEX picks from a pool of real ones) are not matched at all
- false-positive guards: generic tooling (python-requests, curl) is weak at most and never decides a
  verdict alone, whatever a feed says
- heuristic user-agent patterns are weak and never decide a verdict alone
- local entries in rules/iocs.toml win over the feeds for the same value, and [[suppress]]
  silences a value everywhere (for a user agent, anywhere in the string)
- console hosts: seen within CONSOLE_DAYS and not a honeypot means an ARTEX operator for an IP
  lookup; older is weak, because hosting addresses get reassigned
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field, replace
from datetime import date, timedelta
from typing import Any

from .feed import Feed
from .models import Signal

WEIGHT = {"high": "strong", "medium": "medium", "low": "weak"}
RANK = {"high": 3, "medium": 2, "low": 1}
CONFIDENCE = {"strong": "high", "medium": "medium", "weak": "low", "context": "low"}
PLACEHOLDER = re.compile(r"<[^>]+>")
CONSOLE_DAYS = 30
STOCK_BROWSER = re.compile(r"AppleWebKit/[\d.]+ \(KHTML, like Gecko\) .*Chrome/[\d.]+|Gecko/\d+ Firefox/[\d.]+")
ARTEXISH = re.compile(r"a\W?r\W?t\W?e?\W?x", re.I)
UA_MAX = 1024  # patterns only ever see the first KiB of a user agent


@dataclass(frozen=True)
class Indicator:
    type: str
    value: str
    confidence: str
    context: str
    actor: str
    source: str
    source_url: str
    reported: str
    review_by: str
    feed: str  # the feed's name, or "local"
    credits: tuple[str, ...] = ()  # every "source via feed", when feeds agree
    pattern: str = ""
    heuristic: bool = False
    port: str = ""
    generic: bool = False  # generic tooling: weak, never decides alone
    origins: tuple[str, ...] = ()  # the independent reporters behind it: talos, fbi, otx:<pulse>...
    boost: bool = False  # high once two origins agree

    def expired(self, today: str) -> bool:
        return bool(self.review_by) and self.review_by < today

    def weight(self, today: str) -> str:
        if self.expired(today):
            return "context"
        if self.generic or self.heuristic:
            return "weak"
        return WEIGHT.get(self.confidence, "weak")

    @property
    def alone(self) -> bool:
        """False when this must not decide a verdict without a second signal."""
        return not (self.generic or self.heuristic)

    @property
    def credit(self) -> str:
        if self.credits:
            return "; ".join(self.credits)
        return _credit(self.source, self.feed)

    def evidence(self, today: str, **extra: Any) -> dict[str, Any]:
        out = {"indicator": self.value, "type": self.type, "confidence": self.confidence, "context": self.context,
               "source": self.credit, "source_url": self.source_url, "reported": self.reported}  # fmt: skip
        if self.review_by:
            out["review_by"] = self.review_by
        if self.expired(today):
            out["historical"] = f"historical: review date {self.review_by} passed"
        if self.port:
            out["port"] = self.port
        if self.generic:
            out["guard"] = "generic tooling: needs a second signal"
        if self.heuristic:
            out["guard"] = "heuristic pattern: needs a second signal"
        return {**out, **extra}

    def signal(self, name: str, family: str, short: str, today: str, **extra: Any) -> Signal:
        if self.expired(today):
            short = f"historical: {short}"
        return Signal(name, self.weight(today), family, self.context or name, self.credit, self.source_url or None,
                      short, evidence=self.evidence(today, **extra), alone=self.alone)  # fmt: skip


def _credit(source: str, feed: str) -> str:
    if feed == "local":
        return f"{source} (local rules)" if source else "local rules"
    return f"{source} via {feed}" if source and source != feed else feed


def _indicator(row: dict[str, str]) -> Indicator:
    get = {k: str(row.get(k) or "").strip() for k in row}
    confidence = get.get("confidence", "").lower()
    return Indicator(get.get("type", ""), get.get("value", ""), confidence if confidence in RANK else "low",
                     get.get("context", ""), get.get("actor", ""), get.get("source", ""), get.get("source_url", ""),
                     get.get("reported", ""), get.get("review_by", ""), get.get("feed", "feed"),
                     (_credit(get.get("source", ""), get.get("feed", "feed")),), get.get("pattern", ""),
                     bool(get.get("heuristic")), get.get("port", ""),
                     origins=tuple(o for o in get.get("origin", "").split("|") if o),
                     boost=bool(get.get("boost")))  # fmt: skip


def _local(entry: dict[str, Any], kind: str) -> Indicator:
    weight = entry.get("weight", "medium")
    return Indicator(kind, str(entry["value"]), CONFIDENCE.get(weight, "medium"),
                     entry.get("meaning", "") or entry.get("note", ""), "", entry.get("source", ""),
                     entry.get("source_url", ""), entry.get("added", ""), "", "local")  # fmt: skip


def _pattern(value: str) -> re.Pattern[str]:
    """Literal text, where * is any run of characters and <ip> style placeholders are one token."""
    parts = [".*?".join(re.escape(p) for p in chunk.split("*")) for chunk in PLACEHOLDER.split(value)]
    return re.compile(r"[^/?&=\s]+?".join(parts), re.I)


def _request_pattern(value: str, match: str) -> re.Pattern[str]:
    literal = re.escape(value)
    if match == "prefix":
        return re.compile("^" + literal, re.I)
    if match == "exact":
        return re.compile("^" + literal + "$", re.I)
    return re.compile(literal, re.I)


@dataclass
class Index:
    today: str = field(default_factory=lambda: date.today().isoformat())
    exact: dict[str, dict[str, Indicator]] = field(default_factory=dict)  # type -> lower value -> indicator
    ua_prefixes: list[Indicator] = field(default_factory=list)
    ua_patterns: list[tuple[re.Pattern[str], Indicator]] = field(default_factory=list)
    networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, Indicator]] = field(default_factory=list)
    request: list[tuple[re.Pattern[str], Indicator]] = field(default_factory=list)  # uri, string, file name
    logins: list[Indicator] = field(default_factory=list)  # login-name prefixes
    consoles: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    proxies: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    suppressed: set[str] = field(default_factory=set)
    caveats: dict[str, str] = field(default_factory=dict)
    generic_agents: tuple[str, ...] = ()
    feed: Feed = field(default_factory=Feed)
    local_count: int = 0

    @classmethod
    def build(cls, feed: Feed, raw: dict[str, Any], today: str | None = None) -> Index:
        index = cls(feed=feed, today=today or date.today().isoformat())
        guards = raw.get("guards", {})
        index.generic_agents = tuple(str(g).lower() for g in guards.get("generic_user_agents", []))
        index.suppressed = {str(s.get("value", "")).lower() for s in raw.get("suppress", []) if s.get("value")}
        index.caveats = {str(c["value"]).lower(): c["text"] for c in raw.get("caveat", []) if c.get("value")}
        for row in feed.indicators:
            index._merge(_indicator(row))
        index._locals(raw)
        for row in feed.consoles:
            if row.get("address", "").lower() not in index.suppressed:
                index.consoles.setdefault(row["address"], []).append(row)
        for row in feed.proxies:
            if row.get("address", "").lower() not in index.suppressed:
                index.proxies.setdefault(row["address"], []).append(row)
        index._compile()
        return index

    def _locals(self, raw: dict[str, Any]) -> None:
        """Local rules replace any feed entry with the same value."""
        for kind, table in (("ipv4", "ip"), ("user_agent", "ua"), ("string", "string_marker")):
            for entry in raw.get(table, []):
                if "value" in entry:
                    self._put(_local(entry, kind))
                    self.local_count += 1
        for entry in raw.get("request", []):
            ind = _local(entry, "uri_string")
            self.request.append((_request_pattern(ind.value, entry.get("match", "contains")), ind))
            self.local_count += 1
        for entry in raw.get("login", []):
            self.logins.append(_local(entry, "account_name"))
            self.local_count += 1

    def _guard(self, ind: Indicator) -> Indicator:
        low = ind.value.lower()
        generic = False
        if ind.type == "user_agent":
            generic = low.startswith(self.generic_agents) if self.generic_agents else False
            generic = generic or (bool(STOCK_BROWSER.search(ind.value)) and not ARTEXISH.search(ind.value))
        return replace(ind, generic=True) if generic else ind

    def _merge(self, ind: Indicator) -> None:
        """Feeds agree: keep the higher confidence, list every source."""
        if not ind.value:
            return
        key = ind.value.lower()
        if ind.type == "ipv4" and "/" in ind.value or ind.type == "ipv6" and "/" in ind.value:
            kind = "network"
        elif ind.type == "user_agent" and ind.pattern:
            kind = "pattern"
        else:
            kind = ind.type
        table = self.exact.setdefault(kind, {})
        old = table.get(key)
        if old is None:
            table[key] = ind
            return
        best, other = (ind, old) if RANK.get(ind.confidence, 0) > RANK.get(old.confidence, 0) else (old, ind)
        credits = tuple(dict.fromkeys(best.credits + other.credits))
        origins = tuple(sorted(set(best.origins) | set(other.origins)))
        boost = best.boost or other.boost
        confidence = "high" if boost and len(origins) >= 2 else best.confidence
        table[key] = replace(best, credits=credits, heuristic=best.heuristic and other.heuristic, origins=origins,
                             boost=boost, confidence=confidence)  # fmt: skip

    def _put(self, ind: Indicator) -> None:
        if ind.value:
            self.exact.setdefault(ind.type, {})[ind.value.lower()] = ind

    def _compile(self) -> None:
        """Turn the merged table into the structures lookups use, applying guards and suppressions."""
        for table in self.exact.values():
            for key in list(table):
                if key in self.suppressed:
                    del table[key]
                else:
                    table[key] = self._guard(table[key])
        for ind in self.exact.pop("network", {}).values():
            try:
                self.networks.append((ipaddress.ip_network(ind.value, strict=False), ind))
            except ValueError:
                continue
        for ind in self.exact.pop("pattern", {}).values():
            try:
                self.ua_patterns.append((re.compile(ind.pattern, re.I), ind))
            except re.error:
                continue
        user_agents = self.exact.get("user_agent", {})
        for key, ind in list(user_agents.items()):
            if STOCK_BROWSER.search(ind.value) and not ARTEXISH.search(ind.value):
                del user_agents[key]  # a stock browser string from a random pool: it tells nothing
                continue
            if key in self.caveats and RANK.get(ind.confidence, 0) > RANK["medium"]:
                # A shared default such as norma/0.4: whatever a feed says, it is medium at most.
                user_agents[key] = ind = replace(ind, confidence="medium")
            if ind.value.endswith("-"):
                self.ua_prefixes.append(ind)
        for kind in ("uri_string", "string", "file_name"):
            for ind in self.exact.get(kind, {}).values():
                if len(ind.value) >= 4 and not any(i.value.lower() == ind.value.lower() for _, i in self.request):
                    self.request.append((_pattern(ind.value), ind))

    # ------------------------------------------------------------ lookups

    def get(self, kind: str, value: str) -> Indicator | None:
        return self.exact.get(kind, {}).get(value.strip().lower())

    def values(self, kind: str) -> list[Indicator]:
        return list(self.exact.get(kind, {}).values())

    def ip(self, value: str) -> Indicator | None:
        """An exact match, or else a listed range that contains the address."""
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return None
        exact = self.get("ipv4" if address.version == 4 else "ipv6", str(address))
        if exact:
            return exact
        return next((i for n, i in self.networks if n.version == address.version and address in n), None)

    def suppressed_ua(self, value: str) -> bool:
        """A suppressed value anywhere in the user agent, case ignored: crawlers sit inside Mozilla/5.0 (...)."""
        low = value.lower()
        return any(s in low for s in self.suppressed)

    def user_agent(self, value: str) -> list[Indicator]:
        """Exact (case-insensitive), then listed prefixes ending in '-', then wildcard patterns."""
        if self.suppressed_ua(value):
            return []
        low = value.strip().lower()
        exact = self.get("user_agent", low)
        found = [exact] if exact else []
        found += [p for p in self.ua_prefixes if low.startswith(p.value.lower()) and p is not exact]
        if not found:
            sample = value.strip()[:UA_MAX]
            hits = [i for rx, i in self.ua_patterns if rx.search(sample)]
            found += sorted(hits, key=lambda i: (i.heuristic, -RANK.get(i.confidence, 0)))[:2]
        return found

    def in_request(self, text: str) -> list[Indicator]:
        """URI strings, strings and file names found in a request's path or query string."""
        return [ind for pattern, ind in self.request if pattern.search(text)]

    def login(self, name: str) -> Indicator | None:
        low = name.strip().lower()
        return next((i for i in self.logins if low.startswith(i.value.lower())), None)

    def caveat(self, value: str) -> str:
        return self.caveats.get(value.strip().lower(), "")

    def console(self, address: str) -> dict[str, str] | None:
        """The most telling console row for an address: a recent real one first, then the newest."""
        rows = self.consoles.get(address, []) + [dict(r, kind="proxy") for r in self.proxies.get(address, [])]
        if not rows:
            return None
        real = [r for r in rows if (r.get("honeypot") or "").lower() not in ("yes", "true", "1")]
        pool = real or rows
        return max(pool, key=lambda r: r.get("last_seen") or "")

    def recent(self, seen: str) -> bool:
        try:
            return date.fromisoformat(self.today) - date.fromisoformat(seen[:10]) <= timedelta(days=CONSOLE_DAYS)
        except ValueError:
            return False

    # ------------------------------------------------------------ totals

    @property
    def user_agents(self) -> int:
        return len(self.exact.get("user_agent", {})) + len(self.ua_patterns)

    @property
    def count(self) -> int:
        return (sum(len(v) for v in self.exact.values()) + len(self.ua_patterns) + len(self.networks)
                + len(self.consoles.keys() | self.proxies.keys()))  # fmt: skip

    def describe(self) -> str:
        """'8,412 ARTEX indicators from 5 feeds + local (3,277 console IPs, 160 user agents), updated 2026-12-18'."""
        feeds = len(self.feed.names)
        consoles = len(self.consoles.keys() | self.proxies.keys())
        return (
            f"{self.count:,} ARTEX indicators from {feeds} feed{'s' if feeds != 1 else ''} + local "
            f"({consoles:,} console IPs, {self.user_agents:,} user agents), updated {self.feed.updated}"
        )
