"""Refresh the source snapshots shipped inside the package (src/haveibeenartexed/data/feed/<id>/).

    python scripts/feed_snapshot.py            every bundled source that can run
    python scripts/feed_snapshot.py fbi talos  only these

Run before a release, and from the daily workflow. A snapshot is what a first run without a network
uses. Only sources marked bundled = true in sources.toml are shipped (MIT, CC0 and US government
data), each with its licence next to it. A source that needs a key is skipped when the key is not
set, and its existing snapshot stays. Every snapshot is validated exactly as a live update is: a
download that fails to parse, or has fewer rows than the source's min_rows, is not shipped.
"""

from __future__ import annotations

import shutil
import sys
import tempfile
from pathlib import Path

from haveibeenartexed import feed, net, registry

NOTICE = {
    "fbi": "This data is a work of the United States government (FBI FLASH-20261113-001) and is not subject to "
    "copyright in the United States.\nSource: {url}\n",
    "threatfox": "abuse.ch ThreatFox data is published under CC0 1.0 Universal.\nSource: {url}\n",
    "malwarebazaar": "abuse.ch MalwareBazaar data is published under CC0 1.0 Universal.\nSource: {url}\n",
    "urlhaus": "abuse.ch URLhaus data is published under CC0 1.0 Universal.\nSource: {url}\n",
}


def licence(source: registry.Source) -> str:
    if source.id in NOTICE:
        return NOTICE[source.id].format(url=source.site)
    repo = source.repo or (source.homepage or "").removeprefix("https://github.com/").strip("/")
    for name in ("LICENSE", "LICENSE.md", "LICENSE.txt"):
        try:
            return net.get(f"https://raw.githubusercontent.com/{repo}/{source.branch or 'main'}/{name}").text
        except net.SourceError:
            continue
    raise SystemExit(f"{source.name}: no licence file found; a snapshot is shipped only with its licence")


def main(only: list[str]) -> int:
    failed = 0
    for source in registry.load():
        if not source.bundled or (only and source.id not in only):
            continue
        if not source.ready:
            print(f"{source.name}: skipped, needs {source.key_label}; the current snapshot stays")
            continue
        with tempfile.TemporaryDirectory() as scratch:
            folder = Path(scratch) / source.id
            line = feed.update_one(source, into=folder)
            if not line.ok or not folder.is_dir():
                print(f"{line.text}: not shipped")
                failed += 1
                continue
            (folder / "LICENSE").write_text(licence(source), encoding="utf-8")
            target = feed.BUNDLED / source.id
            shutil.rmtree(target, ignore_errors=True)
            shutil.copytree(folder, target)
        print(f"{source.name}: {line.text.removeprefix(source.name).strip(' :')}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
