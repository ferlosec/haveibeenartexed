"""One index over every indicator: the sources merged by (type, normalised value), local rules on top.

- every row has passed the quality rules (quality.py) before it gets here
- the same type and value from several sources is one indicator: reporters merged, the highest
  confidence and the earliest first sighting kept, the report of the most confident row shown (rule 8)
- two or more independent reporters raise it one level (rule 6). Community reporters (OTX pulse
  authors) count as one, so an OTX-only indicator rises only when another source agrees
- confidence becomes weight: high is strong, medium is medium. Low is context for IPs, domains,
  URLs and hashes (no verdict alone), and weak for user agents and request markers, as before
- a domain a source calls a shared service, or whose registered domain is in the Tranco top 10,000,
  is context only (rule 2). Explicitly listed subdomains stay indicators (rule 3)
- a review_by date that has passed makes an indicator context: historical, not current
- stock browser strings in a feed (ARTEX picks from a pool of real ones) are not matched at all
- generic tooling (python-requests, curl) and heuristic user-agent patterns are weak at most and
  never decide a verdict alone, whatever a feed says
- local entries in rules/iocs.toml win over the feeds for the same value, and [[suppress]]
  silences a value everywhere (for a user agent, anywhere in the string)
- console hosts: seen within CONSOLE_DAYS and not a honeypot means an ARTEX operator for an IP
  lookup; older is weak, because hosting addresses get reassigned
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from dataclasses import dataclass, field, replace
from datetime import date, timedelta
from typing import Any

from . import quality, registry
from .feed import Feed
from .models import Signal

WEIGHT = {"high": "strong", "medium": "medium", "low": "weak"}
RANK = {"high": 3, "medium": 2, "low": 1}
CONFIDENCE = {"strong": "high", "medium": "medium", "weak": "low", "context": "low"}
CHECKED = {"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"}  # low is context for these
HASHES = ("sha256", "sha1", "md5")
PLACEHOLDER = re.compile(r"<[^>]+>")
CONSOLE_DAYS = 30
TRANCO_SHARED = 10_000
STOCK_BROWSER = re.compile(r"AppleWebKit/[\d.]+ \(KHTML, like Gecko\) .*Chrome/[\d.]+|Gecko/\d+ Firefox/[\d.]+")
ARTEXISH = re.compile(r"a\W?r\W?t\W?e?\W?x", re.I)
UA_MAX = 1024  # patterns only ever see the first KiB of a user agent


@dataclass(frozen=True)
class Indicator:
    type: str
    value: str
    confidence: str
    contexts: tuple[str, ...] = ()
    reporters: tuple[str, ...] = ()
    reports: int = 1
    feeds: tuple[str, ...] = ()  # source ids, or "local"
    first_seen: str = ""
    report_url: str = ""
    review_by: str = ""
    actor: str = ""
    pattern: str = ""
    heuristic: bool = False
    port: str = ""
    generic: bool = False  # generic tooling: weak, never decides alone
    service: tuple[str, ...] = ()  # "<reporter> via <source>" for each source that calls it a shared service
    wildcard: bool = False
    legit: str = ""  # a source's note that the binary is legitimate: the hash also matches clean copies
    raised: bool = False  # independent reporters agreed: one level up
    grade: str = ""  # Admiralty grade from agentic-ioc-audit, such as B2
    grade_expired: str = ""  # the audit's expiry date, when it has passed: one confidence level lower
    hosting: str = ""  # a cloud-range warninglist the address sits in: a note, never a verdict

    # ------------------------------------------------------------ the old names

    @property
    def context(self) -> str:
        return self.contexts[0] if self.contexts else ""

    @property
    def source_url(self) -> str:
        return self.report_url

    @property
    def reported(self) -> str:
        return self.first_seen

    @property
    def feed(self) -> str:
        return self.feeds[0] if self.feeds else ""

    @property
    def feed_names(self) -> list[str]:
        return [_name(f) for f in self.feeds]

    @property
    def credit(self) -> str:
        """'CrowdStrike, Darktrace via CipherCortex artex-iocs, ThreatDefence agentic-attack-detections'."""
        who = ", ".join(self.reporters) or "unknown reporter"
        if self.feeds == ("local",):
            return f"{who} (local rules)"
        return f"{who} via {', '.join(self.feed_names)}"

    # ------------------------------------------------------------ weight

    def expired(self, today: str) -> bool:
        return bool(self.review_by) and self.review_by < today

    def weight(self, today: str) -> str:
        if self.expired(today):
            return "context"
        if self.generic or self.heuristic:
            return "weak"
        if self.type in CHECKED and self.confidence == "low":
            return "context"
        return WEIGHT.get(self.confidence, "weak")

    @property
    def alone(self) -> bool:
        """False when this must not decide a verdict without a second signal."""
        return not (self.generic or self.heuristic)

    def evidence(self, today: str, **extra: Any) -> dict[str, Any]:
        shown = f"*.{self.value}" if self.wildcard else self.value
        out = {"indicator": shown, "type": self.type, "confidence": self.confidence, "context": self.context,
               "contexts": list(self.contexts[:3]), "reporters": list(self.reporters), "reports": self.reports,
               "feeds": self.feed_names, "first_seen": self.first_seen, "source": self.credit,
               "source_url": self.report_url, "reported": self.first_seen}  # fmt: skip
        if self.raised:
            out["raised"] = "independent reporters agree: one level up"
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
        if self.legit:
            out["legit"] = f"the source notes a legitimate binary, so clean copies match too: {self.legit}"
        if self.grade:
            out["grade"] = f"graded {self.grade} by agentic-ioc-audit"
        if self.grade_expired:
            out["expired"] = f"expired {self.grade_expired} (agentic-ioc-audit): one confidence level lower"
        if self.hosting:
            out["hosting"] = f"in {self.hosting} ranges (MISP warninglist)"
        return {**out, **extra}

    def signal(self, name: str, family: str, short: str, today: str, **extra: Any) -> Signal:
        if self.expired(today):
            short = f"historical: {short}"
        elif self.weight(today) == "context" and self.type in CHECKED:
            short = f"{short} (low confidence: context only)"
        return Signal(name, self.weight(today), family, self.context or name, self.credit, self.report_url or None,
                      short, evidence=self.evidence(today, **extra), alone=self.alone)  # fmt: skip


def _name(sid: str) -> str:
    if sid == "local":
        return "local rules"
    try:
        return registry.get(sid).name
    except KeyError:
        return sid


def _community(sid: str) -> bool:
    try:
        return registry.get(sid).community
    except KeyError:
        return False


# ---------------------------------------------------------------- merging (rules 6 and 8)


@dataclass
class _Merge:
    rows: list[dict[str, str]] = field(default_factory=list)

    def build(self) -> Indicator:
        rows = self.rows
        best = max(rows, key=lambda r: (RANK.get(r.get("confidence", ""), 0), _date_key(r.get("reported", ""))))
        level = best.get("confidence") if best.get("confidence") in RANK else "low"
        reporters: list[str] = []
        independent: list[str] = []
        for r in rows:
            names = [n for n in (r.get("reporter") or "").split("|") if n]
            reporters += names
            independent += ["community"] if _community(r.get("feed", "")) else names
        reporters = quality.distinct_reporters(list(dict.fromkeys(reporters)))
        raised = quality.independent(independent) >= 2 and level != "high"
        if quality.independent(independent) >= 2:
            level = quality.higher(level)
        dates = sorted(r["reported"][:10] for r in rows if r.get("reported"))
        reviews = [r.get("review_by", "") for r in rows]
        service = [f"{(r.get('reporter') or '').split('|')[0] or _name(r['feed'])} via {_name(r['feed'])}"
                   for r in rows if r.get("service")]  # fmt: skip
        legit = next((r.get("context", "") for r in rows if r.get("legit")), "")
        return Indicator(
            type=best["type"], value=best["value"], confidence=level,
            contexts=tuple(dict.fromkeys(r.get("context", "") for r in [best, *rows] if r.get("context"))),
            reporters=tuple(reporters), reports=len(rows), feeds=tuple(dict.fromkeys(r.get("feed", "") for r in rows)),
            first_seen=dates[0] if dates else "", report_url=best.get("report_url", "") or next(
                (r.get("report_url", "") for r in rows if r.get("report_url")), ""),
            review_by="" if any(not v for v in reviews) else max(reviews), actor=best.get("actor", ""),
            pattern=best.get("pattern", ""), heuristic=all(r.get("heuristic") for r in rows),
            port=best.get("port", ""), service=tuple(dict.fromkeys(service)), wildcard=bool(best.get("wildcard")),
            legit=legit, raised=raised,
        )  # fmt: skip


def _date_key(text: str) -> int:
    """Earlier reports sort higher; an undated row sorts last."""
    digits = re.sub(r"\D", "", text[:10])
    return -int(digits) if digits else -(10**12)


def _local(entry: dict[str, Any], kind: str) -> Indicator:
    weight = entry.get("weight", "medium")
    return Indicator(kind, str(entry["value"]), CONFIDENCE.get(weight, "medium"),
                     (entry.get("meaning", "") or entry.get("note", ""),), (entry.get("source", "") or "local rules",),
                     1, ("local",), entry.get("added", ""), entry.get("source_url", ""))  # fmt: skip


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
class Shared:
    """Why a domain is a shared service: a source said so, or Tranco ranks it."""

    rule: str  # "source" or "tranco"
    text: str  # shown on the hit
    domain: str  # the name the classification is on
    rank: int = 0
    by: tuple[str, ...] = ()


@dataclass
class Index:
    today: str = field(default_factory=lambda: date.today().isoformat())
    exact: dict[str, dict[str, Indicator]] = field(default_factory=dict)  # type -> lower value -> indicator
    wildcards: dict[str, Indicator] = field(default_factory=dict)  # parent domain -> its *.parent row
    ua_prefixes: list[Indicator] = field(default_factory=list)
    ua_patterns: list[tuple[re.Pattern[str], Indicator]] = field(default_factory=list)
    networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, Indicator]] = field(default_factory=list)
    request: list[tuple[re.Pattern[str], Indicator]] = field(default_factory=list)  # uri, string, file name
    logins: list[Indicator] = field(default_factory=list)  # login-name prefixes
    consoles: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    markers: tuple = ()  # ARTEX console markers, from the sources (fingerprints.py)
    proxies: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    tor: frozenset[str] = frozenset()
    tranco: dict[str, int] = field(default_factory=dict)
    suppressed: set[str] = field(default_factory=set)
    caveats: dict[str, str] = field(default_factory=dict)
    generic_agents: tuple[str, ...] = ()
    feed: Feed = field(default_factory=Feed)
    local_count: int = 0
    # MISP warninglists: (version, prefix length) -> network address -> (list name, "shared" or "hosting")
    warn_networks: dict[tuple[int, int], dict[int, tuple[str, str]]] = field(default_factory=dict)
    warn_domains: dict[str, str] = field(default_factory=dict)

    @classmethod
    def build(cls, feed: Feed, raw: dict[str, Any], today: str | None = None) -> Index:
        index = cls(feed=feed, today=today or date.today().isoformat())
        guards = raw.get("guards", {})
        index.generic_agents = tuple(str(g).lower() for g in guards.get("generic_user_agents", []))
        index.suppressed = {str(s.get("value", "")).lower() for s in raw.get("suppress", []) if s.get("value")}
        index.caveats = {str(c["value"]).lower(): c["text"] for c in raw.get("caveat", []) if c.get("value")}
        index.tor, index.tranco = frozenset(feed.tor), dict(feed.tranco)
        groups: dict[tuple[str, str], _Merge] = {}
        for row in feed.indicators:
            kind = row.get("type", "")
            if kind in ("ipv4", "ipv6") and "/" in row.get("value", ""):
                key = ("network", row["value"].lower())
            elif kind == "user_agent" and row.get("pattern"):
                key = ("pattern", row["value"].lower())
            elif kind == "domain" and row.get("wildcard"):
                key = ("wildcard", row["value"].lower())
            else:
                key = (kind, row.get("value", "").lower())
            groups.setdefault(key, _Merge()).rows.append(row)
        for (kind, value), merge in groups.items():
            index.exact.setdefault(kind, {})[value] = merge.build()
        index.wildcards = index.exact.pop("wildcard", {})
        index._locals(raw)
        for row in feed.consoles:
            if row.get("address", "").lower() not in index.suppressed:
                index.consoles.setdefault(row["address"], []).append(row)
        for row in feed.proxies:
            if row.get("address", "").lower() not in index.suppressed:
                index.proxies.setdefault(row["address"], []).append(row)
        index.markers = tuple(feed.markers)
        index._grade(feed.grades)
        index._warninglists(feed.warninglist)
        index._compile()
        return index

    def _grade(self, grades: dict[tuple[str, str], dict]) -> None:
        """agentic-ioc-audit: the grade on hits, one level lower past its expiry, warninglist hits as context."""
        for (kind, value), g in grades.items():
            ind = self.exact.get(kind, {}).get(value)
            if ind is None:
                continue
            changes: dict[str, Any] = {"grade": str(g.get("admiralty") or "")}
            expires = str(g.get("expires") or "")
            if expires and expires < self.today:
                changes["confidence"] = quality.lower(ind.confidence)
                changes["grade_expired"] = expires
            shared = list(g.get("shared") or [])
            if shared and kind == "domain":
                changes["service"] = (*ind.service, f"the {shared[0]} warninglist via agentic-ioc-audit")
            elif shared:
                changes["confidence"] = "low"
                changes["contexts"] = (*ind.contexts, f"on the {shared[0]} warninglist (agentic-ioc-audit): "
                                                      "shared, context only")  # fmt: skip
            if g.get("hosting"):
                changes["hosting"] = ", ".join(g["hosting"])
            self.exact[kind][value] = replace(ind, **changes)

    def _warninglists(self, lists: dict) -> None:
        for text, name, role in lists.get("networks", []):
            try:
                net = ipaddress.ip_network(text, strict=False)
            except ValueError:
                continue
            bucket = self.warn_networks.setdefault((net.version, net.prefixlen), {})
            current = bucket.get(int(net.network_address))
            if current is None or (current[1] == "hosting" and role == "shared"):  # shared wins
                bucket[int(net.network_address)] = (name, role)
        self.warn_domains = dict(lists.get("domains", {}))

    def warninglist(self, address: str) -> tuple[str, str] | None:
        """(list name, role) for an address in a MISP warninglist range; shared lists before hosting ones."""
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return None
        found = None
        for (version, length), bucket in self.warn_networks.items():
            if version != ip.version:
                continue
            mask = ((1 << ip.max_prefixlen) - 1) ^ ((1 << (ip.max_prefixlen - length)) - 1)
            hit = bucket.get(int(ip) & mask)
            if hit and (found is None or hit[1] == "shared"):
                found = hit
                if hit[1] == "shared":
                    break
        return found

    def _locals(self, raw: dict[str, Any]) -> None:
        """Local rules replace any feed entry with the same value."""
        for kind, table in (("ipv4", "ip"), ("user_agent", "ua"), ("string", "string_marker")):
            for entry in raw.get(table, []):
                if "value" in entry:
                    ind = _local(entry, kind)
                    self.exact.setdefault(ind.type, {})[ind.value.lower()] = ind
                    self.local_count += 1
        for entry in raw.get("request", []):
            ind = _local(entry, "uri_string")
            self.request.append((_request_pattern(ind.value, entry.get("match", "contains")), ind))
            self.local_count += 1
        for entry in raw.get("login", []):
            self.logins.append(_local(entry, "account_name"))
            self.local_count += 1

    def _guard(self, ind: Indicator) -> Indicator:
        if ind.type != "user_agent":
            return ind
        low = ind.value.lower()
        generic = low.startswith(self.generic_agents) if self.generic_agents else False
        generic = generic or (bool(STOCK_BROWSER.search(ind.value)) and not ARTEXISH.search(ind.value))
        return replace(ind, generic=True) if generic else ind

    def _compile(self) -> None:
        """Turn the merged table into the structures lookups use, applying guards and suppressions."""
        for table in [*self.exact.values(), self.wildcards]:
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

    def hash(self, value: str) -> Indicator | None:
        kind = quality.hash_type(value)
        return self.get(kind, value) if kind else None

    def url(self, value: str) -> Indicator | None:
        normal = quality.url(value)
        return self.get("url", normal) if normal else None

    def shared(self, host: str) -> Shared | None:
        """Rule 2: is this name (or the registered domain it sits under) a shared service?

        A source's own note marks the exact name, or a wildcard *.parent, or a parent of it. Tranco marks
        the registered domain. An explicitly listed subdomain is checked by the caller first (rule 3).
        """
        host = host.lower().removeprefix("*.")
        for name in [host, *quality.parents(host)]:
            ind = self.get("domain", name) or self.wildcards.get(name)
            if ind and ind.service:
                who = ind.service[0]
                return Shared("source", f"service ARTEX agents are reported to use (legitimate per {who})", name,
                              by=ind.service)  # fmt: skip
        for name in [host, *quality.parents(host)]:
            listed = self.warn_domains.get(name)
            if listed:
                return Shared("warninglist", f"well-known service ({listed}, MISP warninglist)", name)
        top = quality.registered(host)
        rank = self.tranco.get(top)
        if rank and rank <= TRANCO_SHARED:
            return Shared("tranco", f"widely used domain (Tranco rank {rank:,})", top, rank=rank)
        return None

    def wildcard(self, host: str) -> Indicator | None:
        """The *.parent row nearest to this name, if a source lists one."""
        return next((self.wildcards[p] for p in quality.parents(host) if p in self.wildcards), None)

    def listed_parent(self, host: str) -> Indicator | None:
        return next((i for p in quality.parents(host) if (i := self.get("domain", p)) and not i.service), None)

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
            # A name next to a '*' ('*ARTEX*') must be a whole token: 'haveibeenartexed' is not ARTEX.
            hits = [i for rx, i in self.ua_patterns if rx.search(sample)
                    and all(quality.token(n).search(sample) for n in quality.names_in_wildcard(i.value))]  # fmt: skip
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

    def neighbours(self, address: str, asn: str = "") -> list[str]:
        """Consoles in the same IPv4 /24 and the same ASN as the address. Both ASNs must be known."""
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return []
        if ip.version != 4:
            return []
        by24 = getattr(self, "_by24", None)
        if by24 is None:
            by24 = {}
            for a in self.consoles:
                if a.count(".") == 3:
                    by24.setdefault(a.rsplit(".", 1)[0], []).append(a)
            self._by24 = by24
        want = asn.upper().removeprefix("AS")
        if not want:
            return []
        out = []
        for other in by24.get(address.rsplit(".", 1)[0], []):
            if other == address:
                continue
            theirs = {(r.get("asn") or "").upper().removeprefix("AS") for r in self.consoles[other]} - {""}
            if want not in theirs:
                continue
            out.append(other)
        return sorted(out, key=lambda a: int(a.rsplit(".", 1)[1]))

    def recent(self, seen: str) -> bool:
        try:
            return date.fromisoformat(self.today) - date.fromisoformat(seen[:10]) <= timedelta(days=CONSOLE_DAYS)
        except ValueError:
            return False

    # ------------------------------------------------------------ the merged set, for exports

    def artex(self, *, include_context: bool = False) -> list[Indicator]:
        """Every ip, domain, URL, hash and user agent indicator. Shared services only with include_context."""
        out = []
        for kind in ("ipv4", "ipv6", "domain", "url", *HASHES, "user_agent"):
            for ind in self.exact.get(kind, {}).values():
                if kind == "domain" and not include_context and self._shared_listing(ind):
                    continue
                out.append(ind)
        out += [i for _, i in self.networks]
        out += [i for i in self.wildcards.values() if include_context or not i.service]
        out += [i for _, i in self.ua_patterns]
        return out

    def _shared_listing(self, ind: Indicator) -> bool:
        """A listed domain that is a shared service: marked by a source, or a Tranco-ranked registered domain."""
        if ind.service:
            return True
        return ind.value == quality.registered(ind.value) and bool(self.shared(ind.value))

    # ------------------------------------------------------------ totals

    def totals(self) -> Counter:
        """Indicators by family: IPs, consoles, domains, URLs, hashes, user agents."""
        tally: Counter = Counter()
        tally["ip"] = len(self.exact.get("ipv4", {})) + len(self.exact.get("ipv6", {})) + len(self.networks)
        tally["console"] = len(self.consoles.keys() | self.proxies.keys())
        tally["domain"] = sum(1 for i in self.exact.get("domain", {}).values() if not self._shared_listing(i))
        tally["domain"] += sum(1 for i in self.wildcards.values() if not i.service)
        tally["url"] = len(self.exact.get("url", {}))
        tally["hash"] = sum(len(self.exact.get(k, {})) for k in HASHES)
        tally["user_agent"] = len(self.exact.get("user_agent", {})) + len(self.ua_patterns)
        return tally

    def per_source(self) -> tuple[dict[str, Counter], dict[str, Counter]]:
        """Unique indicators each source contributes to the merged index, by family, and how many of those
        no other source lists. Duplicate rows and values several feeds share count once per source."""
        listed: dict[str, Counter] = {}
        only: dict[str, Counter] = {}

        def add(feeds: set[str], family: str) -> None:
            for feed_id in feeds:
                listed.setdefault(feed_id, Counter())[family] += 1
                if len(feeds) == 1:
                    only.setdefault(feed_id, Counter())[family] += 1

        families = {"ipv4": "ip", "ipv6": "ip", "domain": "domain", "url": "url", "user_agent": "user_agent",
                    **{k: "hash" for k in HASHES}}  # fmt: skip
        for kind, family in families.items():
            for ind in self.exact.get(kind, {}).values():
                if not (kind == "domain" and self._shared_listing(ind)):
                    add(set(ind.feeds), family)
        for _, ind in self.networks:
            add(set(ind.feeds), "ip")
        for ind in self.wildcards.values():
            if not ind.service:
                add(set(ind.feeds), "domain")
        for _, ind in self.ua_patterns:
            add(set(ind.feeds), "user_agent")
        for address in self.consoles.keys() | self.proxies.keys():
            rows = self.consoles.get(address, []) + self.proxies.get(address, [])
            add({r.get("feed", "") for r in rows if r.get("feed")}, "console")
        return listed, only

    def contributing(self) -> list[str]:
        """Source ids with at least one indicator in the merged index (not local rules)."""
        listed, _ = self.per_source()
        return [f for f, n in listed.items() if f != "local" and sum(n.values())]

    @property
    def user_agents(self) -> int:
        return self.totals()["user_agent"]

    @property
    def count(self) -> int:
        return sum(self.totals().values())

    def describe(self) -> str:
        """'9,812 ARTEX indicators from 9 sources (4,120 IPs, 3,754 consoles, 61 domains, 24 URLs, 470 hashes,
        180 user agents), updated 2026-12-20'."""
        t = self.totals()
        sources = len(self.contributing())
        names = (
            ("ip", "IP", "IPs"),
            ("console", "console", "consoles"),
            ("domain", "domain", "domains"),
            ("url", "URL", "URLs"),
            ("hash", "hash", "hashes"),
            ("user_agent", "user agent", "user agents"),
        )
        parts = [f"{t[k]:,} {one if t[k] == 1 else many}" for k, one, many in names if t.get(k)]  # fmt: skip
        return (f"{self.count:,} ARTEX indicators from {sources} source{'s' if sources != 1 else ''} "
                f"({', '.join(parts)}), updated {self.feed.updated}")  # fmt: skip
