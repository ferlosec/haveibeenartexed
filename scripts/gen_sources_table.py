"""Write the sources table in README.md from src/haveibeenartexed/sources.toml.

    python scripts/gen_sources_table.py           rewrite the table in place
    python scripts/gen_sources_table.py --check   exit 1 if the README is out of date (CI)

The table sits between the <!-- sources:start --> and <!-- sources:end --> markers. The registry is
the one place a source is described; the README never lists one by hand.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from haveibeenartexed import registry, scans  # noqa: E402

README = ROOT / "README.md"
START, END = "<!-- sources:start -->", "<!-- sources:end -->"
GROUPS = (
    ("bulk", "ARTEX feeds", "downloaded whole, matched locally"),
    ("repo", "Vendor repositories", "every file with ARTEX in its path, found through the GitHub trees API"),
    ("lookup", "Online lookups", "asked per value at check time"),
    (
        "scan",
        "Scan engines",
        "asked about each IP you check, and searched for ARTEX consoles on `--update`, with your keys",
    ),
    ("reference", "Reference lists", "context only, never an ARTEX verdict"),
)
WHAT = {"ip": "IPs", "domain": "domains", "url": "URLs", "hash": "hashes", "user_agent": "user agents",
        "console": "consoles", "shared_service": "shared services", "context": "context", "grade": "grades"}  # fmt: skip
EVERY = {"1d": "daily", "7d": "weekly", "12h": "twice a day", "6h": "every 6 hours"}


def cell(text: str) -> str:
    return text.replace("|", "\\|")


def table() -> str:
    lines = []
    for kind, title, how in GROUPS:
        lines += [
            f"**{title}**: {how}.",
            "",
            "| Source | Provides | Key | Licence | Refresh |",
            "|---|---|---|---|---|",
        ]
        engines = set(scans.ENGINES) - {"urlscan"}  # urlscan also answers per value: listed as a lookup
        listed = registry.of_kind("lookup" if kind == "scan" else kind)
        if kind in ("lookup", "scan"):
            listed = [s for s in listed if (s.id in engines) == (kind == "scan")]
        for s in listed:
            refresh = {"lookup": "per lookup", "scan": "per lookup and --update"}.get(kind) or EVERY.get(
                s.interval, s.interval
            )
            if s.id == "psl":
                refresh = "with the package"
            shipped = " (snapshot ships)" if s.bundled else ""
            provides = ", ".join(WHAT.get(p, p) for p in s.provides)
            key = f"`{s.key_label}`" if s.key_label else "none"
            lines.append(f"| [{cell(s.name)}]({s.site}) | {provides} | {cell(key)} | {cell(s.licence)}{shipped} | "
                         f"{refresh} |")  # fmt: skip
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render(text: str) -> str:
    head, start, rest = text.partition(START)
    _, end, tail = rest.partition(END)
    if not start or not end:
        raise SystemExit(f"README.md has no {START} ... {END} block")
    return f"{head}{START}\n{table()}{END}{tail}"


def main(argv: list[str]) -> int:
    current = README.read_text(encoding="utf-8")
    wanted = render(current)
    if "--check" in argv:
        if current != wanted:
            print("README.md sources table is out of date: run python scripts/gen_sources_table.py")
            return 1
        return 0
    README.write_text(wanted, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
