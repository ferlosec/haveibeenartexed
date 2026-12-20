"""Optional live refresh of the console list with your own Shodan key (source 15).

Runs the published ARTEX queries from ThreatDefence (exposure/shodan-queries.csv, framework artex,
downloaded with that source) through the official Shodan search API and merges the hosts into a
local list (~/.cache/haveibeenartexed/shodan/consoles.csv), with what matched and the date. The
list is labelled "seen by your Shodan" on every hit.

Never scrapes: only api.shodan.io with your key, one request a second. Each query pages through its
results (100 a page) until they end or the key's plan stops it: every page after the first costs a
query credit, and the favicon, title and HTML filters may need a paid plan. Answers are cached for a
day, so a second update the same day costs nothing. Markers learned from other sources (CipherCortex
titles and certificates) are translated into Shodan syntax and run too.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from datetime import date

from . import config, feed, net, parsers, registry

SEARCH = "https://api.shodan.io/shodan/host/search"
PAUSE = 1.0  # seconds between queries: Shodan allows one request a second
WARNING = ("These queries use Shodan query credits (one per query), and the filters they use "
           "(favicon, title and HTML) may need a paid Shodan plan.")  # fmt: skip


@dataclass
class Refresh:
    queries: int = 0
    ran: int = 0
    found: int = 0
    new: int = 0
    problems: list[str] = field(default_factory=list)

    @property
    def message(self) -> str:
        if not self.ran:
            return "Shodan: no query ran" + (f" ({self.problems[0]})" if self.problems else "")
        return (f"Shodan: {self.ran} of {self.queries} queries, {self.found} console hosts, "
                f"+{self.new} new in the list seen by your Shodan")  # fmt: skip


def key() -> str | None:
    return config.key("SHODAN_API_KEY")


MAX_PAGES = 100  # 10,000 results a query: far past any plan's limit, so the plan decides


def queries() -> list[dict[str, str]]:
    """The published queries from the ThreatDefence copy, plus the other markers in Shodan syntax."""
    from . import fingerprints

    found = feed.folder_for(registry.get("threatdefence"))
    if not found:
        raise parsers.FeedError("no copy of the ThreatDefence source yet: run --update first")
    out = parsers.shodan_queries(found[0])
    for fp in fingerprints.load():
        if not fp.query and (q := fingerprints.translate("shodan", fp)):
            out.append({"matched_on": fp.matched_on, "query": q, "marker": fp.text})
    return out


def _host(match: dict, matched_on: str, today: str) -> dict[str, str]:
    tags = [str(t).lower() for t in match.get("tags") or []]
    http = match.get("http") or {}
    return {"address": str(match.get("ip_str", "")), "port": str(match.get("port", "")), "framework": "artex",
            "matched_on": matched_on, "page_title": str(http.get("title") or "")[:120],
            "asn": str(match.get("asn") or ""),
            "country": str((match.get("location") or {}).get("country_code") or ""),
            "last_seen": str(match.get("timestamp") or today)[:10], "first_added": today,
            "honeypot": "yes" if "honeypot" in tags else ""}  # fmt: skip


def refresh(*, sleep=time.sleep, timeout: float = feed.TIMEOUT) -> Refresh:  # noqa: ANN001
    with net.lookups():
        return _refresh(sleep, timeout)


def _refresh(sleep, timeout: float) -> Refresh:  # noqa: ANN001
    result = Refresh()
    token = key()
    if not token:
        result.problems.append("no Shodan key configured")
        return result
    try:
        wanted = queries()
    except parsers.FeedError as error:
        result.problems.append(f"could not read the published queries ({error})")
        return result
    result.queries = len(wanted)
    today = date.today().isoformat()
    path = feed.cache() / feed.SHODAN_CONSOLES
    known = {(r["address"], r["port"]): r for r in feed._read_csv(path)}
    before = {a for a, _ in known}
    stop = False
    for n, q in enumerate(wanted):
        if stop:
            break
        matches, page, failed = [], 1, False
        while page <= MAX_PAGES:
            if n or page > 1:
                sleep(PAUSE)
            params = {"key": token, "query": q["query"], "minify": "false", "page": page}
            try:
                data = net.get(SEARCH, params=params, timeout=timeout).json()
            except net.SourceError as error:
                if page == 1:
                    failed = True
                    result.problems.append(f"{q['matched_on']}: {error}")
                    stop = "key rejected" in str(error)  # 401 or 403: a bad key, or a plan without these filters
                # a later page refused is the plan's limit: keep what came back
                break
            got = data.get("matches") or []
            matches += got
            if not got or page * 100 >= int(data.get("total") or 0):
                break
            page += 1
        if failed:
            continue
        result.ran += 1
        for match in matches:
            host = _host(match, q["matched_on"], today)
            if not host["address"]:
                continue
            result.found += 1
            old = known.get((host["address"], host["port"]))
            if old:
                host["first_added"] = old.get("first_added") or today
            if not old or old.get("last_seen", "") < host["last_seen"]:  # same date: the first marker stays
                known[(host["address"], host["port"])] = host
    result.new = len({a for a, _ in known} - before)
    if result.ran:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(feed._csv([*parsers.CONSOLE, "first_added"], list(known.values())), encoding="utf-8")
    return result
