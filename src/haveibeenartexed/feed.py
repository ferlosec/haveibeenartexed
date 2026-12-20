"""The bulk sources: downloaded, validated, cached and refreshed on each source's interval.

Every source in sources.toml that is downloaded (bulk feeds, vendor repositories, reference lists)
gets its own folder under ~/.cache/haveibeenartexed/<id>/ holding the files as published plus a
meta.json:

  fetched_at     when the copy was last checked
  etag, last_modified   per file, for conditional GETs (If-None-Match / If-Modified-Since)
  commit         the commit SHA, for GitHub sources
  rows_by_type   what the copy holds, after the quality rules
  dropped        rows dropped by the quality rules, by reason

A download is parsed before it is kept. A failure, a malformed file or too few rows keeps the old
copy. A snapshot ships inside the package for each source whose licence allows it (bundled = true),
so a first run without a network still works.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import threading
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

from . import config, names, net, parsers, registry
from .parsers import FeedError, Parsed
from .registry import Source

TIMEOUT = 20.0
BUNDLED = Path(__file__).resolve().parent / "data" / "feed"
SHODAN_CONSOLES = Path("shodan") / "consoles.csv"  # hosts your own Shodan key found: see shodan.py
SCAN_TITLES = {
    "fofa": "FOFA", "zoomeye": "ZoomEye", "hunter_how": "Hunter.how", "netlas": "Netlas", "onyphe": "ONYPHE",
    "criminalip": "Criminal IP", "urlscan": "urlscan.io", "validin": "Validin", "censys": "Censys",
}  # fmt: skip
OTX_PAGES, OTX_PULSES, OTX_INDICATOR_PAGES = 5, 50, 10  # bounds, so one refresh stays small
REPO_FILES = 200  # at most this many matching files per repository
PLURAL = {
    "ip": ("IP", "IPs"), "domain": ("domain", "domains"), "url": ("url", "urls"), "sha256": ("sha256", "sha256"),
    "sha1": ("sha1", "sha1"), "md5": ("md5", "md5"), "user_agent": ("user agent", "user agents"),
    "console": ("console", "consoles"), "proxy": ("proxy", "proxies"), "tor": ("Tor exit", "Tor exits"),
    "tranco": ("ranked domain", "ranked domains"), "grades": ("grade", "grades"),
    "warninglist": ("warninglist entry", "warninglist entries"),
}  # fmt: skip


def cache() -> Path:
    return config.cache_dir()


def sources() -> list[Source]:
    return [s for s in registry.load() if s.downloads]


# ---------------------------------------------------------------- loading


@dataclass
class Feed:
    indicators: list[dict[str, str]] = field(default_factory=list)  # rows from every source, cleaned
    consoles: list[dict[str, str]] = field(default_factory=list)  # console hosts: the feeds and your Shodan
    proxies: list[dict[str, str]] = field(default_factory=list)
    tor: set[str] = field(default_factory=set)
    tranco: dict[str, int] = field(default_factory=dict)  # registered domain -> rank, top 10,000
    grades: dict[tuple[str, str], dict] = field(default_factory=dict)  # (type, value) -> agentic-ioc-audit grade
    warninglist: dict = field(default_factory=lambda: {"networks": [], "domains": {}})  # MISP warninglists
    markers: tuple = ()  # ARTEX console markers (fingerprints.py), built from the sources
    meta: dict[str, dict] = field(default_factory=dict)  # source id -> meta.json
    origin: dict[str, str] = field(default_factory=dict)  # source id -> "cache" or "bundled"
    counts: dict[str, dict[str, int]] = field(default_factory=dict)  # source id -> rows by type
    errors: dict[str, str] = field(default_factory=dict)  # source id -> why its copy could not be read

    @property
    def updated(self) -> str:
        dates = [str(m.get("fetched_at") or "")[:10] for sid, m in self.meta.items() if self.origin.get(sid)]
        return max((d for d in dates if d), default="unknown")

    @property
    def names(self) -> list[str]:
        """The indicator sources loaded, by name."""
        by_id = {s.id: s for s in registry.load()}
        return [by_id[sid].name for sid in self.origin if sid in by_id and by_id[sid].indicators]


def meta(folder: Path) -> dict:
    try:
        return json.loads((folder / "meta.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _has(folder: Path) -> bool:
    return folder.is_dir() and any(p.name != "meta.json" and not p.name.startswith(".") for p in folder.iterdir())


def folder_for(source: Source) -> tuple[Path, str] | None:
    for base, origin in ((cache(), "cache"), (BUNDLED, "bundled")):
        if _has(base / source.id):
            return base / source.id, origin
    return None


def load() -> Feed:
    """Every source: the cached copy if there is one, otherwise the snapshot in the package."""
    names.reset()
    result = Feed()
    for source in sources():
        found = folder_for(source)
        if not found:
            continue
        folder, origin = found
        try:
            parsed = parsers.parse(folder, source)
        except (FeedError, OSError) as error:
            result.errors[source.id] = str(error)
            continue
        result.indicators += parsed.rows
        result.consoles += parsed.consoles
        result.proxies += parsed.proxies
        result.tor |= parsed.reference.get("tor", set())
        result.tranco.update(parsed.reference.get("tranco", {}))
        result.grades.update(parsed.reference.get("grades", {}))
        if "warninglist" in parsed.reference:
            result.warninglist["networks"] += parsed.reference["warninglist"]["networks"]
            result.warninglist["domains"].update(parsed.reference["warninglist"]["domains"])
        result.meta[source.id] = meta(folder)
        result.origin[source.id] = origin
        result.counts[source.id] = parsed.by_type()
    for extra in sorted((cache() / "extra").glob("*.csv")):
        try:
            rows = parsers.td_indicators(extra.read_text(encoding="utf-8"), extra.stem)
        except (FeedError, OSError):
            continue
        result.indicators += parsers.quality.clean(rows)
    for r in _read_csv(cache() / SHODAN_CONSOLES):
        result.consoles.append({**r, "source": "Shodan", "feed": "shodan", "list": "seen by your Shodan"})
    for r in _read_csv(cache() / "scans" / "consoles.csv"):  # scans.py: your scan-engine keys
        engine = r.get("engine", "")
        label = {"urlscan": "seen by your urlscan", "validin": "Validin passive DNS"}.get(engine, "seen by your scans")
        result.consoles.append({**r, "source": SCAN_TITLES.get(engine, engine), "feed": "scans", "list": label})
    from . import fingerprints

    td, cc = folder_for(registry.get("threatdefence")), folder_for(registry.get("ciphercortex"))
    try:
        result.markers = fingerprints.build(td[0] if td else None, cc[0] if cc else None, names.all_names())
    except (OSError, ValueError, FeedError) as error:
        result.errors["markers"] = f"console markers: {error}"
    return result


def _read_csv(path: Path) -> list[dict[str, str]]:
    try:
        return parsers._csv(path.read_text(encoding="utf-8"))[1]
    except (OSError, FeedError, UnicodeDecodeError):
        return []


def _csv(header: list[str], rows: list[dict[str, str]]) -> str:
    import csv
    import io

    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=header, extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


def due(source: Source, now: datetime | None = None) -> bool:
    """True when the cached copy is missing or older than the source's interval."""
    now = now or datetime.now(timezone.utc)
    fetched = meta(cache() / source.id).get("fetched_at")
    try:
        return not fetched or now - datetime.fromisoformat(fetched) > source.max_age
    except ValueError:
        return True


def stale(now: datetime | None = None) -> bool:
    return any(due(s, now) for s in sources() if s.ready)


# ---------------------------------------------------------------- downloading


def _conditional(old: dict, name: str) -> dict[str, str]:
    stamp = (old.get("files") or {}).get(name) or {}
    headers = {}
    if stamp.get("etag"):
        headers["If-None-Match"] = stamp["etag"]
    if stamp.get("last_modified"):
        headers["If-Modified-Since"] = stamp["last_modified"]
    return headers


def _stamp(response) -> dict[str, str]:  # noqa: ANN001
    return {k: v for k, v in (("etag", response.headers.get("ETag")),
                              ("last_modified", response.headers.get("Last-Modified"))) if v}  # fmt: skip


@dataclass
class Download:
    files: dict[str, bytes] = field(default_factory=dict)  # new content, by cache name
    kept: list[str] = field(default_factory=list)  # names answered 304: the old copy stays
    stamps: dict[str, dict[str, str]] = field(default_factory=dict)
    commit: str = ""
    upstream_date: str = ""
    unchanged: bool = False  # nothing changed upstream: only fetched_at moves


def _github_commit(source: Source, old: dict, timeout: float) -> tuple[str, str, dict[str, str]] | None:
    """(sha, date, stamp) of the branch head, or None when GitHub answers 304 (no change)."""
    headers = {"Accept": "application/vnd.github+json"}
    stamp = old.get("commit_stamp") or {}
    if stamp.get("etag") and old.get("commit"):
        headers["If-None-Match"] = stamp["etag"]
    response = net.get(source.commits_url, headers=headers, ok=(200, 304), timeout=timeout)
    if response.status_code == 304:
        return None
    data = response.json()
    sha = str(data.get("sha", ""))
    when = str(((data.get("commit") or {}).get("committer") or {}).get("date", ""))[:10]
    return sha, when, _stamp(response)


def _files(source: Source, old: dict, folder: Path | None, timeout: float, *, at: str = "") -> Download:
    out = Download()
    for name, link in source.files:
        if at and source.repo and "raw.githubusercontent.com" in link:
            link = re.sub(rf"(raw\.githubusercontent\.com/{re.escape(source.repo)}/)[^/]+/", rf"\g<1>{at}/", link)
        stored = "top.csv" if source.parser == "tranco" else name
        cached = folder is not None and (folder / stored).is_file()
        headers = _conditional(old, name) if cached else {}
        response = net.get(link, headers=headers, ok=(200, 304), timeout=timeout)
        if response.status_code == 304 and cached:
            out.kept.append(stored)
            out.stamps[name] = (old.get("files") or {}).get(name, {})
            continue
        if source.parser == "tranco":
            out.files["top.csv"] = parsers.tranco_top(response.content).encode()
        else:
            out.files[name] = response.content
        out.stamps[name] = _stamp(response)
    out.unchanged = not out.files
    return out


def _api(source: Source, timeout: float) -> Download:
    headers = {source.key_header: source.key} if source.key_header and source.key else {}
    body = dict(source.json) if source.json else None
    form = dict(source.form) if source.form else None
    response = net.post(source.api, json=body, data=form, headers=headers, timeout=timeout)
    return Download(files={"response.json": response.content})


def _otx(source: Source, timeout: float) -> Download:
    headers = {source.key_header or "X-OTX-API-KEY": source.key}
    found: list[dict] = []
    link: str | None = source.api
    params: dict | None = {"q": "ARTEX", "limit": 50}
    for _ in range(OTX_PAGES):
        if not link:
            break
        data = net.get(link, headers=headers, params=params, timeout=timeout).json()
        results = data.get("results") if isinstance(data, dict) else None
        if not isinstance(results, list):
            raise FeedError("OTX sent no results list")
        found += [p for p in results if isinstance(p, dict) and p.get("id") and parsers.about_artex(p)]
        link, params = data.get("next") or None, None
    pulses = []
    for pulse in list({p["id"]: p for p in found}.values())[:OTX_PULSES]:
        indicators: list[dict] = []
        link, params = f"https://otx.alienvault.com/api/v1/pulses/{pulse['id']}/indicators", {"limit": 500}
        for _ in range(OTX_INDICATOR_PAGES):
            if not link:
                break
            data = net.get(link, headers=headers, params=params, timeout=timeout).json()
            indicators += [i for i in data.get("results") or [] if isinstance(i, dict)]
            link, params = data.get("next") or None, None
        keep = {k: pulse.get(k) for k in ("id", "name", "tags", "author_name", "created", "modified")}
        pulses.append({"pulse": keep, "indicators": indicators})
    return Download(files={"pulses.json": json.dumps(pulses, indent=1).encode()})


def _repo(source: Source, old: dict, folder: Path | None, timeout: float) -> Download:
    """List the tree at the branch head, keep files whose path names ARTEX or a fork the sources name
    (names.py, rebuilt from the current ThreatDefence and AOF copies), fetch them at that commit."""
    same_names = old.get("names") == names.all_names()  # a new fork name: list the tree again
    head = _github_commit(source, old, timeout)
    if head is None and folder is not None and same_names:
        return Download(unchanged=True, commit=old.get("commit", ""))
    sha, when, stamp = head or (old.get("commit", ""), old.get("upstream_date", ""), {})
    if sha and sha == old.get("commit") and folder is not None and same_names:
        return Download(unchanged=True, commit=sha, upstream_date=when, stamps={"commit": stamp})
    tree = net.get(f"https://api.github.com/repos/{source.repo}/git/trees/{sha or source.branch}?recursive=1",
                   headers={"Accept": "application/vnd.github+json"}, timeout=timeout).json()  # fmt: skip
    if not isinstance(tree.get("tree"), list):
        raise FeedError("the repository listing has no tree")
    exclude = re.compile(source.exclude) if source.exclude else None
    about = names.path_pattern()
    wanted = [
        e
        for e in tree["tree"]
        if e.get("type") == "blob"
        and about.search(e.get("path", ""))
        and not Path(e["path"]).name.upper().startswith(("LICENSE", "LICENCE", "COPYING"))
        and e["path"].lower().endswith(source.extensions)
        and not (exclude and exclude.search(e["path"]))
    ]
    wanted = wanted[:REPO_FILES]
    previous = {f["path"]: f for f in (_manifest(folder) if folder else [])}
    out = Download(commit=sha, upstream_date=when, stamps={"commit": stamp})
    entries = []
    for e in wanted:
        local = hashlib.sha256(e["path"].encode()).hexdigest()[:16] + Path(e["path"]).suffix.lower()
        entries.append({"path": e["path"], "blob": e.get("sha", ""), "local": local})
        before = previous.get(e["path"])
        if before and before.get("blob") == e.get("sha") and folder and (folder / "files" / before["local"]).is_file():
            out.files[f"files/{local}"] = (folder / "files" / before["local"]).read_bytes()
            continue
        raw = f"https://raw.githubusercontent.com/{source.repo}/{sha or source.branch}/{e['path']}"
        out.files[f"files/{local}"] = net.get(raw, timeout=timeout).content
    manifest = {"repo": source.repo, "commit": sha, "files": entries}
    out.files["manifest.json"] = json.dumps(manifest, indent=1).encode()
    return out


def _manifest(folder: Path | None) -> list[dict]:
    if folder is None:
        return []
    try:
        return json.loads((folder / "manifest.json").read_text(encoding="utf-8")).get("files", [])
    except (OSError, ValueError):
        return []


def download(source: Source, old: dict, folder: Path | None, timeout: float = TIMEOUT) -> Download:
    """Fetch one source. Unchanged files are not downloaded again."""
    if source.kind == "repo":
        return _repo(source, old, folder, timeout)
    if source.parser == "otx":
        return _otx(source, timeout)
    if source.api:
        return _api(source, timeout)
    if source.repo:
        head = _github_commit(source, old, timeout)
        if head is None and folder is not None:
            return Download(unchanged=True, commit=old.get("commit", ""))
        sha, when, stamp = head or ("", "", {})
        if sha and sha == old.get("commit") and folder is not None:
            return Download(unchanged=True, commit=sha, upstream_date=when, stamps={"commit": stamp})
        out = _files(source, old if folder else {}, folder, timeout, at=sha)
        out.commit, out.upstream_date, out.stamps["commit"] = sha, when, stamp
        return out
    return _files(source, old if folder else {}, folder, timeout)


# ---------------------------------------------------------------- updating


COUNTED = {"ip", "domain", "url", "sha256", "sha1", "md5", "user_agent"}  # what the change line reports


def _keys(parsed: Parsed) -> set[tuple[str, str]]:
    keys = {(parsers._family(r["type"]), r["value"].lower()) for r in parsed.rows}
    keys = {k for k in keys if k[0] in COUNTED}
    keys |= {("console", c["address"]) for c in parsed.consoles}
    for name, values in parsed.reference.items():
        if name == "warninglist":
            keys |= {("warninglist", n) for n, _, _ in values["networks"]} | {
                ("warninglist", d) for d in values["domains"]
            }
        else:
            keys |= {(name, str(v)) for v in values}
    return keys


def _tally(tally: Counter) -> str:
    """'7 domains, 5 urls', largest first."""
    order = {kind: i for i, kind in enumerate(PLURAL)}
    kinds = sorted(tally, key=lambda k: (-tally[k], order.get(k, len(order)), k))
    return ", ".join(f"{tally[k]} {PLURAL.get(k, (k, k))[tally[k] != 1]}" for k in kinds)


def change(old: set[tuple[str, str]], new: set[tuple[str, str]]) -> str:
    """'+4 sha256', '+12 (7 domains, 5 urls)', '+3 IPs, -1 domain', or 'no changes'."""
    parts = []
    for sign, keys in (("+", new - old), ("-", old - new)):
        tally = Counter(t for t, _ in keys)
        if not tally:
            continue
        total = sum(tally.values())
        parts.append(f"{sign}{_tally(tally)}" if len(tally) == 1 else f"{sign}{total} ({_tally(tally)})")
    return ", ".join(parts) or "no changes"


def _swap(folder: Path, files: dict[str, bytes], kept: list[str], meta_text: str) -> None:
    """Write the new copy next to the old one, then move it into place in one step."""
    staging = folder.with_name(f".{folder.name}.new")
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True)
    for name in kept:
        source = folder / name
        if source.is_file():
            (staging / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, staging / name)
    for name, data in files.items():
        (staging / name).parent.mkdir(parents=True, exist_ok=True)
        (staging / name).write_bytes(data)
    (staging / "meta.json").write_text(meta_text, encoding="utf-8")
    old = folder.with_name(f".{folder.name}.old")
    shutil.rmtree(old, ignore_errors=True)
    if folder.exists():
        os.replace(folder, old)
    os.replace(staging, folder)
    shutil.rmtree(old, ignore_errors=True)


@dataclass
class Line:
    source: Source
    text: str
    ok: bool = True
    changed: bool = False
    reached: bool = True


@dataclass
class Result:
    lines: list[Line] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def changed(self) -> bool:
        return any(line.changed for line in self.lines)

    @property
    def failed(self) -> bool:
        """No source could be reached at all."""
        return bool(self.lines) and not any(line.reached for line in self.lines)

    @property
    def message(self) -> str:
        return "\n".join(line.text for line in self.lines)


def _touch(folder: Path, old: dict, now: str, **more: object) -> None:
    data = {**old, "fetched_at": now, **{k: v for k, v in more.items() if v}}
    (folder / "meta.json").write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _where(found: tuple[Path, str] | None, old: dict) -> str:
    if not found:
        return "no copy yet"
    when = str(old.get("fetched_at") or "")[:10]
    return f"kept the {'cached' if found[1] == 'cache' else 'bundled'} copy" + (f" from {when}" if when else "")


def update_one(source: Source, timeout: float = TIMEOUT, *, into: Path | None = None) -> Line:
    """Download, validate and keep one source. Unchanged upstream changes nothing but fetched_at."""
    names.reset()  # ThreatDefence or AOF may name a new fork
    folder = into or cache() / source.id
    found = (folder, "cache") if _has(folder) else folder_for(source) if into is None else None
    old_meta = meta(found[0]) if found else {}
    cached = bool(found and found[1] == "cache")
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        before = parsers.parse(found[0], source) if found else Parsed()
    except (FeedError, OSError):
        before = Parsed()
    try:
        got = download(source, old_meta if cached else {}, found[0] if cached else None, timeout)
    except net.SourceError as error:
        return Line(source, f"{source.name}: failed ({error}); {_where(found, old_meta)}", ok=False,
                    reached="HTTP" in str(error) or "key" in str(error))  # fmt: skip
    except (FeedError, ValueError, KeyError, AttributeError) as error:
        return Line(source, f"{source.name}: failed ({error}); {_where(found, old_meta)}", ok=False)
    if got.unchanged and cached:
        _touch(folder, old_meta, now)
        upstream = f" (upstream {got.commit[:7]})" if got.commit else ""
        empty = source.kind == "repo" and not sum((old_meta.get("rows_by_type") or {}).values())
        return Line(source, f"{source.name}: {'no ARTEX files yet' if empty else 'not modified'}{upstream}")
    staging_meta = {
        "source": source.site, "fetched_at": now, "commit": got.commit,
        "upstream_date": got.upstream_date or now[:10],
        "files": {**{k: v for k, v in got.stamps.items() if k != "commit"}},
        "commit_stamp": got.stamps.get("commit") or {},
    }  # fmt: skip
    if source.kind == "repo":
        staging_meta["names"] = names.all_names()  # the names its file paths were matched against
    if not source.repo and not got.commit:
        digest = hashlib.sha256()
        for name in sorted(got.files):
            digest.update(name.encode() + b"\0" + got.files[name])
        staging_meta["content_sha"] = digest.hexdigest()[:40]
        if cached and staging_meta["content_sha"] == old_meta.get("content_sha") and not got.kept:
            _touch(folder, old_meta, now, files=staging_meta["files"])
            return Line(source, f"{source.name}: not modified")
    test = folder.with_name(f".{folder.name}.check")
    shutil.rmtree(test, ignore_errors=True)
    try:
        test.mkdir(parents=True)
        for name in got.kept:
            if found and (found[0] / name).is_file():
                (test / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(found[0] / name, test / name)
        for name, data in got.files.items():
            (test / name).parent.mkdir(parents=True, exist_ok=True)
            (test / name).write_bytes(data)
        try:
            after = parsers.parse(test, source)
        except (FeedError, OSError, UnicodeDecodeError) as error:
            return Line(source, f"{source.name}: rejected the download ({error}); {_where(found, old_meta)}", ok=False)
        if after.usable < source.min_rows:
            return Line(source, f"{source.name}: rejected the download (only {after.usable} rows, expected at least "
                                f"{source.min_rows}); {_where(found, old_meta)}", ok=False)  # fmt: skip
    finally:
        shutil.rmtree(test, ignore_errors=True)
    staging_meta["rows_by_type"] = after.by_type()
    staging_meta["dropped"] = dict(after.dropped)
    _swap(folder, got.files, got.kept, json.dumps(staging_meta, indent=2) + "\n")
    summary = change(_keys(before), _keys(after))
    upstream = f" (upstream {got.commit[:7]}, {got.upstream_date})" if got.commit else ""
    if source.kind == "repo" and not after.usable:
        return Line(source, f"{source.name}: no ARTEX files yet{upstream}")
    return Line(source, f"{source.name} {summary}{upstream}", changed=summary != "no changes")


def update(*, timeout: float = TIMEOUT, only: set[str] | None = None, due_only: bool = False) -> Result:
    """Every downloadable source that can run. One without its key is skipped quietly: option 6 says what it needs."""
    result = Result()
    for source in sources():
        if not source.ready or (only and source.id not in only) or (due_only and not due(source)):
            continue
        result.lines.append(update_one(source, timeout))
    if not only and any(line.reached for line in result.lines):
        result.warnings = _extras(timeout)
    return result


def _extras(timeout: float) -> list[str]:
    """Extra feeds in the ThreatDefence format from config.toml. A broken one is skipped with a warning."""
    warnings = []
    for extra in config.upstream_feeds():
        name = re.sub(r"[^a-z0-9-]", "-", str(extra["name"]).lower())[:40]
        try:
            text = net.get(extra["url"], timeout=timeout).text
            if not parsers.td_indicators(text, name):
                raise FeedError("no ARTEX rows")
        except (net.SourceError, FeedError) as error:
            warnings.append(f"feed {name}: {error}")
            continue
        target = cache() / "extra"
        target.mkdir(parents=True, exist_ok=True)
        (target / f"{name}.csv").write_text(text, encoding="utf-8")
    return warnings


class Background:
    """A refresh of the sources that are due, which never blocks: the menu asks for the outcome when it is ready."""

    def __init__(self) -> None:
        self.result: Result | None = None
        self.reported = False
        self.thread = threading.Thread(target=self._run, name="feed-update", daemon=True)

    def _run(self) -> None:
        try:
            self.result = update(timeout=TIMEOUT, due_only=True)
        except Exception as error:  # noqa: BLE001  (a background refresh must never crash the program)
            self.result = Result([Line(registry.load()[0], f"the update failed ({type(error).__name__}); using "
                                       "the cached copies", ok=False, reached=False)])  # fmt: skip

    def start(self) -> Background:
        self.thread.start()
        return self

    def outcome(self) -> Result | None:
        """The result once, when it is ready."""
        if self.result is None or self.reported:
            return None
        self.reported = True
        return self.result


def auto(*, offline: bool) -> Background | None:
    """Refresh, in the background, the sources past their interval. Never with --offline."""
    if offline or os.environ.get("HAVEIBEENARTEXED_NO_UPDATE") or not stale():
        return None
    return Background().start()


def today() -> str:
    return date.today().isoformat()
