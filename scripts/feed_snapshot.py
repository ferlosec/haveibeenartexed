"""Refresh the feed snapshots shipped inside the package (src/haveibeenartexed/data/feed/<feed>/).

    python scripts/feed_snapshot.py

Run before a release. The snapshots are what a first run without a network uses. Only feeds whose
licence allows it are shipped (the MIT aggregations, CC0 and public-domain data), each with its
licence next to the data. A feed that needs a key is skipped when the key is not set.
"""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime

from haveibeenartexed import feed, net


def main() -> None:
    for spec in feed.SPECS:
        if not spec.ship:
            continue
        if not spec.ready:
            print(f"{spec.name}: skipped, {spec.needs}")
            continue
        now = datetime.now(UTC).isoformat(timespec="seconds")
        files = feed.download(spec)
        if spec.repo:
            commit = net.get(spec.commits, headers={"Accept": "application/vnd.github+json"}).json()
            sha, upstream = commit["sha"], commit["commit"]["committer"]["date"][:10]
            files["LICENSE"] = net.get(f"https://raw.githubusercontent.com/{spec.repo}/main/LICENSE").text
        else:
            sha, upstream = feed._fingerprint(files), now[:10]
            files["LICENSE"] = spec.notice
        files["meta.json"] = json.dumps({"sha": sha, "fetched_at": now, "upstream_date": upstream,
                                         "source": spec.homepage}, indent=2) + "\n"  # fmt: skip
        folder = feed.BUNDLED / spec.id
        shutil.rmtree(folder, ignore_errors=True)
        feed._swap(folder, files)
        indicators, consoles, _ = spec.normalise(folder)
        print(f"{spec.name}: {len(indicators)} indicators, {len(consoles)} console rows, upstream {sha[:7]}")


if __name__ == "__main__":
    main()
