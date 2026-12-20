"""Optional searches of internet scan engines for ARTEX consoles, with your own keys.

The same console fingerprints as the Shodan refresh (fingerprints.py) are written in each engine's
syntax and sent through its official API, one query at a time and paced to its free tier. Hosts go into
a local list (~/.cache/haveibeenartexed/scans/consoles.csv) with the date, the engine and what matched,
and appear as "seen by your scans" in IP lookups and option 5. urlscan.io results are page captures, not
banners, so they are kept as context ("seen by your urlscan").

Every query uses the engine's credits. An empty result is normal: few consoles are online at once.
Validin answers passive DNS instead: the addresses listed ARTEX domains resolved to, as context.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, timedelta

from . import config, feed, fingerprints, net, parsers

PATH = "scans/consoles.csv"
COLUMNS = [*parsers.CONSOLE, "engine", "first_added", "context"]
MAX_QUERIES = 25  # per engine and refresh
WARNING = "These searches use your scan-engine credits, one query per fingerprint. An empty result is normal."


@dataclass
class Hit:
    address: str
    port: str = ""
    title: str = ""
    seen: str = ""


@dataclass
class Report:
    engine: str
    queries: int = 0
    ran: int = 0
    found: int = 0
    new: int = 0
    problems: list[str] = field(default_factory=list)

    @property
    def message(self) -> str:
        if not self.ran:
            why = f" ({self.problems[0]})" if self.problems else ""
            return f"{TITLES[self.engine]}: no query ran{why}"
        return f"{TITLES[self.engine]}: {self.ran} of {self.queries} queries, {self.found} hosts, +{self.new} new"


def _b64(text: str, *, url: bool = False) -> str:
    raw = text.encode("utf-8")
    return (base64.urlsafe_b64encode(raw) if url else base64.b64encode(raw)).decode("ascii")


def _pick(d: dict, *paths: str) -> str:
    """The first non-empty value among dotted paths: answers vary between API versions."""
    for path in paths:
        cur: object = d
        for part in path.split("."):
            cur = cur.get(part) if isinstance(cur, dict) else None
        if isinstance(cur, list):
            cur = cur[0] if cur else None
        if cur not in (None, ""):
            return str(cur)
    return ""


# ---------------------------------------------------------------- one function per engine: query -> hosts


def fofa(key: str, query: str) -> list[Hit]:
    data = net.get("https://fofa.info/api/v1/search/all", params={
        "key": key, "qbase64": _b64(query), "fields": "ip,port,title,lastupdatetime", "size": 100}).json()  # fmt: skip
    if data.get("error"):
        raise net.SourceError(str(data.get("errmsg") or "FOFA error"))
    return [Hit(str(r[0]), str(r[1]), str(r[2]), str(r[3])[:10]) for r in data.get("results") or [] if r]


def zoomeye(key: str, query: str) -> list[Hit]:
    data = net.post("https://api.zoomeye.ai/v2/search", headers={"API-KEY": key}, json={
        "qbase64": _b64(query), "page": 1, "pagesize": 50, "fields": "ip,port,title,update_time"}).json()  # fmt: skip
    return [Hit(_pick(r, "ip"), _pick(r, "port"), _pick(r, "title"), _pick(r, "update_time")[:10])
            for r in data.get("data") or [] if isinstance(r, dict)]  # fmt: skip


def hunter_how(key: str, query: str) -> list[Hit]:
    today = date.today()
    data = net.get("https://api.hunter.how/search", params={
        "api-key": key, "query": _b64(query, url=True), "page": 1, "page_size": 100,
        "start_time": (today - timedelta(days=30)).isoformat(), "end_time": today.isoformat()}).json()  # fmt: skip
    rows = (data.get("data") or {}).get("list") or []
    return [Hit(_pick(r, "ip"), _pick(r, "port"), _pick(r, "web_title"), _pick(r, "updated_at")[:10])
            for r in rows if isinstance(r, dict)]  # fmt: skip


def netlas(key: str, query: str) -> list[Hit]:
    data = net.get("https://app.netlas.io/api/responses/", headers={"X-API-Key": key},
                   params={"q": query, "start": 0}).json()  # fmt: skip
    out = []
    for item in data.get("items") or []:
        r = item.get("data") if isinstance(item, dict) else None
        if isinstance(r, dict):
            out.append(Hit(_pick(r, "ip"), _pick(r, "port"), _pick(r, "http.title"), _pick(r, "last_updated")[:10]))
    return out


def onyphe(key: str, query: str) -> list[Hit]:
    data = net.get("https://www.onyphe.io/api/v2/search/", headers={"Authorization": f"bearer {key}"},
                   params={"q": query}).json()  # fmt: skip
    return [Hit(_pick(r, "ip"), _pick(r, "port"), _pick(r, "app.http.title", "title"), _pick(r, "seen_date")[:10])
            for r in data.get("results") or [] if isinstance(r, dict)]  # fmt: skip


def criminalip(key: str, query: str) -> list[Hit]:
    data = net.get("https://api.criminalip.io/v1/banner/search", headers={"x-api-key": key},
                   params={"query": query, "offset": 0}).json()  # fmt: skip
    rows = (data.get("data") or {}).get("result") or []
    return [Hit(_pick(r, "ip_address"), _pick(r, "open_port_no"), _pick(r, "title"), _pick(r, "scan_dtime")[:10])
            for r in rows if isinstance(r, dict)]  # fmt: skip


def censys(key: str, query: str) -> list[Hit]:
    """Censys: the Platform API with CENSYS_API_TOKEN, else Search v2 with CENSYS_API_ID and _SECRET."""
    if key and key != "id+secret":
        data = net.post("https://api.platform.censys.io/v3/global/search/query",
                        headers={"Authorization": f"Bearer {key}", "Accept": "application/json"},
                        json={"query": query, "page_size": 100}).json()  # fmt: skip
        out = []
        for hit in (data.get("result") or {}).get("hits") or []:
            host = ((hit.get("host_v1") or {}).get("resource")) or {}
            for s in host.get("services") or [{}]:
                title = _pick((s.get("endpoints") or [{}])[0], "http.html_title")
                out.append(Hit(_pick(host, "ip"), _pick(s, "port"), title, _pick(s, "scan_time")[:10]))
        return out
    data = net.get("https://search.censys.io/api/v2/hosts/search", headers={"Accept": "application/json"},
                   auth=(config.key("censys_id"), config.key("censys_secret")),
                   params={"q": query, "per_page": 100}).json()  # fmt: skip
    out = []
    for host in (data.get("result") or {}).get("hits") or []:
        services = host.get("services") or [{}]
        out.append(Hit(_pick(host, "ip"), _pick(services[0], "port"), "", _pick(host, "last_updated_at")[:10]))
    return out


def censys_key() -> str:
    """The Platform token, 'id+secret' for Search v2, or '' when neither is set."""
    if config.key("censys"):
        return config.key("censys") or ""
    return "id+secret" if config.key("censys_id") and config.key("censys_secret") else ""


def urlscan(key: str, query: str) -> list[Hit]:
    data = net.get("https://urlscan.io/api/v1/search/", headers={"API-Key": key},
                   params={"q": query, "size": 100}).json()  # fmt: skip
    return [Hit(_pick(r, "page.ip"), "", _pick(r, "page.title"), _pick(r, "task.time")[:10])
            for r in data.get("results") or [] if isinstance(r, dict)]  # fmt: skip


ENGINES: dict[str, tuple[str, Callable[[str, str], list[Hit]]]] = {
    "fofa": ("FOFA_KEY", fofa), "zoomeye": ("ZOOMEYE_API_KEY", zoomeye),
    "hunter_how": ("HUNTER_HOW_API_KEY", hunter_how), "netlas": ("NETLAS_API_KEY", netlas),
    "onyphe": ("ONYPHE_API_KEY", onyphe), "criminalip": ("CRIMINALIP_API_KEY", criminalip),
    "urlscan": ("URLSCAN_API_KEY", urlscan), "censys": ("CENSYS_API_TOKEN", censys),
}  # fmt: skip
# The query that asks an engine for everything it recorded on one address.
HOST_QUERY = {"fofa": 'ip="{ip}"', "zoomeye": 'ip="{ip}"', "hunter_how": 'ip="{ip}"', "netlas": 'ip:"{ip}"',
              "onyphe": "category:datascan ip:{ip}", "criminalip": "ip: {ip}"}  # fmt: skip
SITES = {
    "fofa": "https://en.fofa.info",
    "zoomeye": "https://www.zoomeye.ai",
    "hunter_how": "https://hunter.how",
    "netlas": "https://app.netlas.io",
    "onyphe": "https://www.onyphe.io",
    "criminalip": "https://www.criminalip.io",
}
# Every engine that can check a live console: Shodan and Censys host lookups, and the engines above.
LIVE_KEYS = ("shodan", "censys", "censys_id", *HOST_QUERY)  # fmt: skip
TITLES = {**feed.SCAN_TITLES}


def configured() -> list[str]:
    """Engines with a key set, Validin included."""
    out = [name for name, (var, _) in ENGINES.items() if name != "censys" and config.key(var)]
    out += ["censys"] if censys_key() else []
    return out + (["validin"] if config.key("VALIDIN_API_KEY") else [])


def live_checks() -> bool:
    """Whether any key that can check an address for a live console is set."""
    return any(config.key(k) for k in LIVE_KEYS)


def host_services(engine: str, key: str, address: str) -> list[dict]:
    """What one engine recorded on an address, in the service shape console_signals reads."""
    _, run = ENGINES[engine]
    hits = run(key, HOST_QUERY[engine].format(ip=address))
    return [{"port": int(h.port) if str(h.port).isdigit() else h.port, "title": h.title, "seen": h.seen}
            for h in hits if h.address == address]  # fmt: skip


def _validin(key: str, rules) -> tuple[list[tuple[Hit, str]], Report]:  # noqa: ANN001
    """Passive DNS for listed ARTEX domains: the addresses they resolved to, as context."""
    report = Report("validin")
    domains = [i for i in rules.index.values("domain") if not i.service and i.confidence in ("high", "medium")]
    report.queries = min(len(domains), MAX_QUERIES)
    out = []
    for ind in domains[:MAX_QUERIES]:
        try:
            data = net.get(f"https://app.validin.com/api/axon/domain/dns/history/{ind.value}/A",
                           headers={"Authorization": f"BEARER {key}"}).json()  # fmt: skip
        except net.SourceError as error:
            report.problems.append(f"{ind.value}: {error}")
            if "key rejected" in str(error):
                break
            continue
        report.ran += 1
        records = ((data.get("records") or {}).get("A")) or []
        for r in records if isinstance(records, list) else []:
            address = _pick(r, "value")
            if parsers.quality.ip(address):
                hit = Hit(address, "", "", _pick(r, "last_seen")[:10])
                out.append((hit, f"resolved from listed domain {ind.value}"))
    return out, report


def refresh(rules, *, only: list[str] | None = None) -> list[Report]:  # noqa: ANN001
    """Run every configured engine over the fingerprints and merge the hosts into the local list."""
    with net.lookups():
        return _refresh(rules, only)


def _refresh(rules, only: list[str] | None) -> list[Report]:  # noqa: ANN001
    today = date.today().isoformat()
    path = feed.cache() / PATH
    known = {(r["address"], r.get("engine", "")): r for r in feed._read_csv(path)}
    before = set(known)
    fps = fingerprints.load(rules)
    reports = []
    for name in only or configured():
        if name == "validin":
            hits, report = _validin(config.key("VALIDIN_API_KEY") or "", rules)
            for hit, why in hits:
                _keep(known, hit, "validin", why, today, context=True)
            report.found = len(hits)
            reports.append(report)
            continue
        var, run = ENGINES[name]
        key = censys_key() if name == "censys" else config.key(var) or ""
        report = Report(name)
        syntax = "censys_platform" if name == "censys" and key != "id+secret" else name
        queries = [(fp, q) for fp in fps if (q := fingerprints.translate(syntax, fp))][:MAX_QUERIES]
        report.queries = len(queries)
        for fp, query in queries:
            try:
                hits = run(key, query)
            except net.SourceError as error:
                report.problems.append(f"{fp.matched_on}: {error}")
                if "key rejected" in str(error):
                    break
                continue
            except (ValueError, KeyError, TypeError, AttributeError, IndexError) as error:
                report.problems.append(f"{fp.matched_on}: unreadable answer ({type(error).__name__})")
                continue
            report.ran += 1
            for hit in hits:
                if parsers.quality.ip(hit.address):
                    report.found += 1
                    _keep(known, hit, name, fp.matched_on, today, context=name == "urlscan")
        reports.append(report)
    for report in reports:
        report.new = len({k for k in set(known) - before if k[1] == report.engine})
    if any(r.ran for r in reports):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(feed._csv(COLUMNS, list(known.values())), encoding="utf-8")
    return reports


def _keep(known: dict, hit: Hit, engine: str, matched_on: str, today: str, *, context: bool) -> None:
    key = (hit.address, engine)
    old = known.get(key)
    row = {"address": hit.address, "port": hit.port, "framework": "artex", "matched_on": matched_on,
           "page_title": hit.title[:120], "asn": "", "country": "", "last_seen": hit.seen or today, "honeypot": "",
           "engine": engine, "first_added": (old or {}).get("first_added") or today,
           "context": "yes" if context else ""}  # fmt: skip
    if not old or old.get("last_seen", "") <= row["last_seen"]:
        known[key] = row
