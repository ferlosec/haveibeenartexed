"""End-to-end acceptance check of an installed HaveIBeenArtexed against its own merged index.

    python scripts/acceptance.py              with online lookups
    python scripts/acceptance.py --offline    cached sources only

Samples real rows from the merged index (per source and type, at high and medium confidence),
runs them through the installed `haveibeenartexed` command with --json, and checks each verdict
against what the data quality rules say it must be. Also: defanged input, shared services, Tranco
top-100 domains, a URL on a shared host, a dropped row, a recent console, an IP inside a host
name, the demo and the sample log, the --json fields and --dump-iocs.

Prints one table row per check and exits 1 if any check fails. A check with no suitable row in
the current data is SKIP, never PASS.
"""

from __future__ import annotations

import csv
import ipaddress
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from haveibeenartexed import feed, quality, registry
from haveibeenartexed.rules import load

RANK = ["no artex signal", "possible artex", "likely artex", "artex operator"]
AT_LEAST = {"high": "likely artex", "medium": "possible artex"}
FAMILY = {"ipv4": "ip", "ipv6": "ip", "domain": "domain", "url": "url", "sha256": "hash", "sha1": "hash",
          "md5": "hash", "user_agent": "user_agent"}  # fmt: skip
DEMO = Path(__file__).resolve().parent.parent / "src" / "haveibeenartexed" / "data" / "demo" / "u_ex261210.log"


@dataclass
class Check:
    name: str
    value: str
    expected: str
    got: str = ""
    result: str = "FAIL"
    note: str = ""


def command() -> str:
    found = shutil.which("haveibeenartexed")
    if not found:
        raise SystemExit("haveibeenartexed is not on PATH: install it first (pipx install --force .)")
    return found


def run(args: list[str], offline: bool, timeout: int = 900) -> subprocess.CompletedProcess:
    flags = ["--offline"] if offline else []
    env = {**os.environ, "HAVEIBEENARTEXED_NO_UPDATE": "1", "COLUMNS": "160"}
    return subprocess.run([command(), "--plain", *flags, *args], capture_output=True, text=True,  # noqa: S603
                          timeout=timeout, env=env)  # fmt: skip


def verdicts(values: list[str], offline: bool) -> list[dict]:
    """One --json run for many values; the results come back in input order."""
    out: list[dict] = []
    for start in range(0, len(values), 25):
        chunk = values[start : start + 25]
        done = run(["--json", *chunk], offline)
        try:
            results = json.loads(done.stdout)["results"]
        except (ValueError, KeyError):
            raise SystemExit(f"--json gave no JSON (exit {done.returncode}): {done.stderr[-400:]}") from None
        if len(results) != len(chunk):
            raise SystemExit(f"--json returned {len(results)} results for {len(chunk)} values")
        out += results
    return out


def defang(value: str) -> str:
    return value.replace("https://", "hxxps://").replace("http://", "hxxp://").replace(".", "[.]")


def at_least(got: str, floor: str) -> bool:
    return got in RANK and RANK.index(got) >= RANK.index(floor)


def plain(ind) -> bool:  # noqa: ANN001
    return not (ind.wildcard or ind.service or ind.legit or ind.pattern or ind.heuristic or ind.generic
                or "/" in ind.value and ind.type in ("ipv4", "ipv6"))  # fmt: skip


def sample(index, rng: random.Random) -> list[tuple[Check, str]]:  # noqa: ANN001
    """(check, min verdict) per source, type and confidence."""
    out = []
    items = [i for i in index.artex() if plain(i) and not i.expired(index.today)]
    for source in registry.load():
        if not source.indicators or source.id not in index.feed.origin:
            continue
        for family in ("ip", "domain", "url", "hash", "user_agent"):
            for level in ("high", "medium"):
                pool = [i for i in items if source.name in i.feed_names and FAMILY.get(i.type) == family
                        and i.confidence == level]  # fmt: skip
                if family == "ip":
                    pool = [i for i in pool if quality.ip(i.value) and ipaddress.ip_address(i.value).is_global]
                if not pool:
                    continue
                ind = rng.choice(sorted(pool, key=lambda i: i.value))
                floor = AT_LEAST[level]
                out.append((Check(f"{source.id} {family} {level}", ind.value, f">= {floor}"), floor))
    return out


def main(argv: list[str]) -> int:
    offline = "--offline" in argv
    rng = random.Random(date.today().isoformat())  # noqa: S311  (sampling, not security)
    rules = load()
    index = rules.index
    print(f"index: {index.describe()}")
    print(f"mode: {'offline' if offline else 'live lookups'}; command: {command()}")
    version = run(["--version"], offline=True).stdout.strip()
    print(f"installed: {version}\n")

    checks: list[tuple[Check, object]] = []  # (check, judge)

    # Per source, type and confidence
    for check, floor in sample(index, rng):
        checks.append((check, lambda r, f=floor: at_least(r["verdict"], f)))

    # Defanged input gives the same verdict as the plain value
    plain_values = [c.value for c, _ in checks if c.name.split()[1] in ("ip", "domain", "url")]
    for value in plain_values[:6]:
        checks.append((Check("defanged", defang(value), "same as plain"), ("same", value)))

    # Shared services named by a source
    shared = sorted({i.value for i in index.values("domain") if i.service and not i.wildcard})
    for value in rng.sample(shared, min(4, len(shared))):
        checks.append(
            (
                Check("shared service", value, "no artex signal, legitimate"),
                lambda r: r["verdict"] == "no artex signal" and "legitimate" in (r.get("shared_service") or ""),
            )
        )
    if not shared:
        checks.append((Check("shared service", "-", "a service row"), "skip"))

    # Tranco top 100
    top = sorted((rank, name) for name, rank in index.tranco.items() if rank <= 100)
    for _rank, name in [top[0], top[len(top) // 2], top[-1]] if top else []:
        checks.append(
            (
                Check("Tranco top 100", name, "no artex signal, Tranco rank"),
                lambda r: r["verdict"] == "no artex signal" and "Tranco rank" in (r.get("shared_service") or ""),
            )
        )
    if not top:
        checks.append((Check("Tranco top 100", "-", "a Tranco list"), "skip"))

    # A URL on a shared host: the URL matches, another path on the host does not
    on_shared = [
        i for i in index.values("url") if i.confidence in AT_LEAST and index.shared(quality.url_host(i.value) or "")
    ]
    if on_shared:
        ind = rng.choice(sorted(on_shared, key=lambda i: i.value))
        host = quality.url_host(ind.value)
        checks.append(
            (
                Check("URL on a shared host", ind.value, f">= {AT_LEAST[ind.confidence]}"),
                lambda r, f=AT_LEAST[ind.confidence]: at_least(r["verdict"], f),
            )
        )
        other = f"https://{host}/haveibeenartexed-acceptance-{rng.randrange(10**8)}"
        checks.append(
            (Check("other path, shared host", other, "no artex signal"), lambda r: r["verdict"] == "no artex signal")
        )
    else:
        checks.append((Check("URL on a shared host", "-", "a listed URL on a shared host"), "skip"))

    # A dropped row: a CipherCortex "suspected" row that no other source lists
    found = feed.folder_for(registry.get("ciphercortex"))
    dropped = []
    if found:
        with (found[0] / "iocs.csv").open(encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                value = row.get("indicator", "").strip()
                kind = quality.kind_of(value)
                if (row.get("confidence", "").lower() == "suspected" and kind in ("ipv4", "domain", "url")
                        and not index.get(kind, value) and not index.console(value)
                        and not (kind == "domain" and (index.listed_parent(value) or index.shared(value)))):  # fmt: skip
                    dropped.append(value)
    if dropped:
        checks.append(
            (
                Check("dropped row (suspected)", rng.choice(sorted(dropped)), "no artex signal"),
                lambda r: r["verdict"] == "no artex signal",
            )
        )
    else:
        checks.append((Check("dropped row (suspected)", "-", "a dropped row"), "skip"))

    # A console seen in the last 30 days, not a honeypot
    recent = sorted(a for a, rows in index.consoles.items()
                    if any(index.recent((r.get("last_seen") or "")[:10]) and not r.get("honeypot") for r in rows)
                    and quality.ip(a))  # fmt: skip
    if recent:
        checks.append(
            (Check("recent console", rng.choice(recent), "artex operator"), lambda r: r["verdict"] == "artex operator")
        )
    else:
        checks.append((Check("recent console", "-", "a recent console"), "skip"))

    # An IP inside a host name
    high_ips = [c.value for c, _ in checks if c.name.endswith("ip high")]
    if high_ips:
        checks.append(
            (
                Check("IP in a host name", f"{high_ips[0]}.sslip.io", ">= likely artex"),
                lambda r: at_least(r["verdict"], "likely artex"),
            )
        )

    # Run every value in one batch
    values = [c.value for c, judge in checks if judge != "skip"]
    results = dict(zip(values, verdicts(values, offline), strict=True)) if values else {}
    plain_verdicts = {}
    for check, judge in checks:
        if judge == "skip":
            check.result, check.got = "SKIP", "no such row in the current data"
            continue
        r = results[check.value]
        check.got = r["verdict"]
        plain_verdicts.setdefault(check.value, r["verdict"])
    for check, judge in checks:
        if judge == "skip":
            continue
        r = results[check.value]
        if isinstance(judge, tuple):
            ok = r["verdict"] == plain_verdicts.get(judge[1])
            check.note = f"plain: {plain_verdicts.get(judge[1])}"
        else:
            ok = judge(r)
        if r.get("reporters"):
            check.note = check.note or ", ".join(r["reporters"])[:60]
        elif r.get("shared_service"):
            check.note = r["shared_service"][:60]
        check.result = "PASS" if ok else "FAIL"

    # The demo and the sample log
    demo = run(["--demo"], offline)
    checks.append(
        (
            Check(
                "--demo",
                "bundled sample",
                "ARTEXED, exit 2",
                f"exit {demo.returncode}",
                "PASS" if demo.returncode == 2 and " ARTEXED " in demo.stdout else "FAIL",
            ),
            None,
        )
    )
    log = run(["-f", str(DEMO)], offline)
    checks.append(
        (
            Check(
                "-f sample log",
                DEMO.name,
                "ARTEXED, exit 2",
                f"exit {log.returncode}",
                "PASS" if log.returncode == 2 and " ARTEXED " in log.stdout else "FAIL",
            ),
            None,
        )
    )

    # --json fields for a domain
    domains = [c.value for c, _ in checks if c.name.split()[1:2] == ["domain"]]
    if domains:
        r = verdicts([domains[0]], offline)[0]
        fields = {"verdict", "type", "reporters", "confidence", "sources"}
        ok = fields <= r.keys() and r["type"] == "domain" and r["reporters"] and r["sources"]
        checks.append((Check("--json fields", domains[0], ", ".join(sorted(fields)),
                             f"{r['verdict']}, {r['confidence']}", "PASS" if ok else "FAIL",
                             f"reporters: {', '.join(r['reporters'])[:40]}; sources: {', '.join(r['sources'])[:40]}"),
                       None))  # fmt: skip

    # --dump-iocs: rows by type, no shared services
    with tempfile.TemporaryDirectory() as scratch:
        target = Path(scratch) / "artex.csv"
        done = run(["--dump-iocs", str(target)], offline)
        rows = list(csv.DictReader(target.open(encoding="utf-8"))) if target.is_file() else []
        leaked = {r["value"] for r in rows} & set(shared)
        by_type: dict[str, int] = {}
        for r in rows:
            by_type[r["type"]] = by_type.get(r["type"], 0) + 1
        ok = done.returncode == 0 and rows and not leaked and str(target) in done.stdout.replace("\n", "")
        checks.append((Check("--dump-iocs", "artex.csv", "rows, no shared services", f"{len(rows):,} rows",
                             "PASS" if ok else "FAIL",
                             ", ".join(f"{n:,} {k}" for k, n in sorted(by_type.items(), key=lambda x: -x[1]))
                             + (f"; leaked: {sorted(leaked)[:3]}" if leaked else "")), None))  # fmt: skip

    # The table
    rows = [c for c, _ in checks]
    head = ("Check", "Input", "Expected", "Got", "Result")
    table = [head] + [(c.name, c.value[:60], c.expected, c.got, c.result) for c in rows]
    widths = [max(len(line[i]) for line in table) for i in range(len(head))]
    for line, note in zip(table, ["Note"] + [c.note for c in rows], strict=True):
        print("  ".join(x.ljust(w) for x, w in zip(line, widths, strict=True)) + f"  {note}")
    counts = {k: sum(c.result == k for c in rows) for k in ("PASS", "FAIL", "SKIP")}
    print(f"\n{counts['PASS']} passed, {counts['FAIL']} failed, {counts['SKIP']} skipped")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
