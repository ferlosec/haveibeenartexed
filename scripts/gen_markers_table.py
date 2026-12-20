"""Write the ARTEX console marker table in docs/detection.md from the current source copies.

    python scripts/gen_markers_table.py           rewrite the table in place
    python scripts/gen_markers_table.py --check   exit 1 if the table is out of date

The markers are built exactly as the tool builds them (fingerprints.py): from the cached copies after
an update, or the snapshots shipped in the package. The daily snapshot workflow runs this, so the
table follows the sources.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from haveibeenartexed import fingerprints, registry  # noqa: E402

DOC = ROOT / "docs" / "detection.md"
START, END = "<!-- markers:start -->", "<!-- markers:end -->"


def cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def table() -> str:
    markers = fingerprints.load()
    lines = [f"{len(markers)} markers: {fingerprints.counts(markers)}.", "",
             "| Marker | Type | Source | Confidence | Label |", "|---|---|---|---|---|"]  # fmt: skip
    for fp in markers:
        kinds = " + ".join(dict.fromkeys(fingerprints.KIND_NAMES[k] for k, _ in fp.terms))
        level = "strong" if fp.strong else "medium (probable)"
        lines.append(f"| `{cell(fp.text)}` | {kinds} | {cell(registry.get(fp.source).name)} | {level} | "
                     f"{cell(fp.matched_on)} |")  # fmt: skip
    return "\n".join(lines) + "\n"


def render(text: str) -> str:
    head, start, rest = text.partition(START)
    _, end, tail = rest.partition(END)
    if not start or not end:
        raise SystemExit(f"docs/detection.md has no {START} ... {END} block")
    return f"{head}{START}\n{table()}{END}{tail}"


def main(argv: list[str]) -> int:
    current = DOC.read_text(encoding="utf-8")
    wanted = render(current)
    if "--check" in argv:
        if current != wanted:
            print("docs/detection.md marker table is out of date: run python scripts/gen_markers_table.py")
            return 1
        return 0
    DOC.write_text(wanted, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
