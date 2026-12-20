"""Optional live refresh of the console list with your own Shodan key.

Runs the published ARTEX queries from ThreatDefence (exposure/shodan-queries.csv, framework artex)
through the official Shodan search API and merges the hosts into the local console cache
(~/.cache/haveibeenartexed/shodan/consoles.csv), with what matched and the date.

Never scrapes: only api.shodan.io with your key, one query a second, first page only. Every query
uses query credits, and the favicon, title and HTML filters may need a paid plan.
"""

from __future__ import annotations

import csv
import io
import time
from dataclasses import dataclass, field
from datetime import date

from . import config, feed, net

QUERIES = feed.TD_RAW + "exposure/shodan-queries.csv"
SEARCH = "https://api.shodan.io/shodan/host/search"
QUERY_HEADER = ["framework", "matched_on", "title_contains", "query"]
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
                f"+{self.new} new in your console list")  # fmt: skip


def key() -> str | None:
    return config.key("shodan")


def queries(timeout: float = feed.TIMEOUT) -> list[dict[str, str]]:
    text = net.get(QUERIES, timeout=timeout).text
    reader = csv.DictReader(io.StringIO(text))
    if list(reader.fieldnames or []) != QUERY_HEADER:
        raise feed.FeedError("unexpected columns in shodan-queries.csv")
    return [r for r in reader if (r.get("framework") or "").lower() == "artex" and r.get("query")]


def _host(match: dict, matched_on: str, today: str) -> dict[str, str]:
    tags = [str(t).lower() for t in match.get("tags") or []]
    http = match.get("http") or {}
    return {"address": str(match.get("ip_str", "")), "port": str(match.get("port", "")), "framework": "artex",
            "matched_on": matched_on, "page_title": str(http.get("title") or "")[:120],
            "asn": str(match.get("asn") or ""),
            "country": str((match.get("location") or {}).get("country_code") or ""),
            "last_seen": str(match.get("timestamp") or today)[:10],
            "honeypot": "yes" if "honeypot" in tags else ""}  # fmt: skip


def refresh(*, sleep=time.sleep, timeout: float = feed.TIMEOUT) -> Refresh:  # noqa: ANN001
    result = Refresh()
    token = key()
    if not token:
        result.problems.append("no Shodan key configured")
        return result
    try:
        wanted = queries(timeout)
    except (net.SourceError, feed.FeedError) as error:
        result.problems.append(f"could not read the published queries ({error})")
        return result
    result.queries = len(wanted)
    today = date.today().isoformat()
    path = feed.cache() / feed.SHODAN_CONSOLES
    known = {(r["address"], r["port"]): r for r in feed._read(path)}
    before = {a for a, _ in known}
    for n, q in enumerate(wanted):
        if n:
            sleep(PAUSE)
        try:
            data = net.get(SEARCH, params={"key": token, "query": q["query"], "minify": "true"}, timeout=timeout).json()
        except net.SourceError as error:
            result.problems.append(f"{q['matched_on']}: {error}")
            if "key rejected" in str(error):  # 401 or 403: a bad key, or a plan without these filters
                break
            continue
        result.ran += 1
        for match in data.get("matches") or []:
            host = _host(match, q["matched_on"], today)
            if not host["address"]:
                continue
            result.found += 1
            old = known.get((host["address"], host["port"]))
            if not old or old.get("last_seen", "") <= host["last_seen"]:
                known[(host["address"], host["port"])] = host
    result.new = len({a for a, _ in known} - before)
    if result.ran:
        feed._swap(path.parent, {path.name: feed._csv(feed.CONSOLE, list(known.values()))})
    return result
