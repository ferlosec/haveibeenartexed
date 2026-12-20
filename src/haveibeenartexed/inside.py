"""The server check: run on the IIS server, or point --root at a mounted disk image.

Strictly read-only. It lists files, reads logs, hashes files, and runs two read-only commands on
Windows (netstat -ano, and wevtutil qe for process creation events). It never writes, deletes,
quarantines or changes a setting: remediation is a checklist for the admin, not an action.

Files it flags, and every web script (.aspx .ashx .asmx .php .jsp) under the folders it walks, are
hashed (MD5, SHA-1, SHA-256; files over 50 MB are skipped) and matched against the hash index. The
outbound connections it collects are matched against the IP index and the console lists.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import shutil
import subprocess  # noqa: S404  (read-only system queries, fixed argument lists, no shell)
from dataclasses import dataclass, field
from pathlib import Path

from . import logs
from .models import Signal
from .rules import Rules

MAX_FILES = 200_000  # stop walking a huge tree
MAX_HASH = 50 * 1024 * 1024  # bytes: bigger files are not hashed
SCRIPTS = (".aspx", ".ashx", ".asmx", ".php", ".jsp")
HASH_WEIGHT = {"strong": "strong", "medium": "medium"}
WALK = ("inetpub", "ProgramData", "Users/Public", "Windows/Temp")
LOG_DIR = "inetpub/logs/LogFiles"
LOG_LIMIT = 30  # newest log files read
SHELLS = ("cmd.exe", "powershell.exe", "pwsh.exe", "certutil.exe", "rundll32.exe", "msiexec.exe")
CHECKLIST = (
    "isolate the server, and image the disk before removing anything",
    "install the NemesIIS fix, then check again",
    "rotate every machineKey: stolen keys keep access after patching",
    "rotate application secrets, connection strings and service account passwords",
    "remove the webshells and dropped files listed above",
    "hunt for reuse of credentials from this host: VPN, mail, other web servers",
)


@dataclass
class FileHit:
    path: str
    meaning: str
    weight: str
    source: str


@dataclass
class ServerReport:
    root: str
    verdict: str = "not artexed"
    reason: str = ""
    patch: str = "unknown"
    files: list[FileHit] = field(default_factory=list)
    listening: list[str] = field(default_factory=list)
    outbound: list[str] = field(default_factory=list)
    lineage: list[str] = field(default_factory=list)
    log: logs.LogReport | None = None
    hashed: int = 0
    contacts: list[Signal] = field(default_factory=list)  # outbound connections to listed ARTEX infrastructure
    signals: list[Signal] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    checklist: tuple[str, ...] = CHECKLIST


def _files(root: Path, rules: Rules, report: ServerReport) -> None:
    compiled = rules.file_rules()
    names = {Path(e["glob"]).name.lower(): e for e, _ in compiled if "glob" in e}
    notes = {n["name"].lower(): n for n in rules.get("ransom_note")}
    for e, _ in compiled:
        if "path" in e:
            target = root / e["path"].split(":", 1)[-1].lstrip("/")
            if target.exists():
                report.files.append(FileHit(str(target), e["meaning"], e["weight"], e["source"]))
    index = rules.index
    flagged: list[Path] = []
    feed_names = {i.value.lower(): i for i in index.values("file_name") if not i.value.endswith("-")}
    feed_prefixes = [i for i in index.values("file_name") if i.value.endswith("-")]
    weight = {"strong": "strong", "medium": "medium", "weak": "medium", "context": "medium"}
    for ind in index.values("file_path"):
        if ":" in ind.value[:3]:  # a Windows path such as C:\ProgramData\artx5v\
            target = root / ind.value.split(":", 1)[-1].replace("\\", "/").strip("/")
            if target.exists():
                level = weight[ind.weight(index.today)]
                report.files.append(FileHit(str(target), ind.context or "ARTEX file path", level, ind.credit))
    seen = 0
    for top in WALK:
        base = root / top
        if not base.is_dir():
            continue
        for folder, _dirs, files in os.walk(base, onerror=lambda _e: None):
            for name in files:
                seen += 1
                low = name.lower()
                path = Path(folder) / name
                rule = names.get(low) or next((e for e, rx in compiled if rx and rx.search(str(path))), None)
                if rule:
                    report.files.append(FileHit(str(path), rule["meaning"], rule["weight"], rule["source"]))
                elif low in feed_names or any(low.startswith(p.value.lower()) for p in feed_prefixes):
                    ind = feed_names.get(low) or next(p for p in feed_prefixes if low.startswith(p.value.lower()))
                    level = weight[ind.weight(index.today)]
                    report.files.append(FileHit(str(path), ind.context or "ARTEX file name", level, ind.credit))
                elif low in notes:
                    report.files.append(FileHit(str(path), f"{notes[low]['family']} ransom note", "strong",
                                                notes[low]["source"]))  # fmt: skip
            if seen > MAX_FILES:
                report.notes.append(f"stopped after {MAX_FILES} files under {top}")
                break
    if not any((root / t).is_dir() for t in WALK):
        report.notes.append(f"none of {', '.join(WALK)} found under {root}: is this the system drive?")
    flagged += [Path(h.path) for h in report.files if Path(h.path).is_file()]
    _hashes(root, rules, report, flagged)


def digests(path: Path) -> dict[str, str]:
    """MD5, SHA-1 and SHA-256 of one file, read once. Empty when it is too big or unreadable."""
    try:
        if path.stat().st_size > MAX_HASH:
            return {}
        hashes = {"md5": hashlib.md5(usedforsecurity=False), "sha1": hashlib.sha1(usedforsecurity=False),
                  "sha256": hashlib.sha256()}  # fmt: skip
        with path.open("rb") as handle:
            for block in iter(lambda: handle.read(1 << 20), b""):
                for h in hashes.values():
                    h.update(block)
    except OSError:
        return {}
    return {name: h.hexdigest() for name, h in hashes.items()}


def _hashes(root: Path, rules: Rules, report: ServerReport, flagged: list[Path]) -> None:
    """Flagged files and web scripts under the walked folders, against the hash index."""
    index = rules.index
    candidates = list(dict.fromkeys(flagged))
    for top in WALK:
        base = root / top
        if not base.is_dir():
            continue
        for folder, _dirs, files in os.walk(base, onerror=lambda _e: None):
            candidates += [Path(folder) / n for n in files if n.lower().endswith(SCRIPTS)]
            if len(candidates) > MAX_FILES:
                break
    known = {h.path for h in report.files}
    for path in dict.fromkeys(candidates):
        found = digests(path)
        if not found:
            continue
        report.hashed += 1
        for kind in ("sha256", "sha1", "md5"):
            ind = index.get(kind, found[kind])
            if not ind:
                continue
            weight = HASH_WEIGHT.get(ind.weight(index.today))
            if not weight:
                report.notes.append(f"{path}: hash listed at low confidence ({ind.credit}), context only")
                break
            meaning = f"listed ARTEX file hash: {ind.context or 'ARTEX file'}"
            if ind.legit:
                meaning += " (the source notes a legitimate binary: clean copies match too)"
            if str(path) in known:
                report.files = [h for h in report.files if h.path != str(path)]
            report.files.append(FileHit(str(path), meaning, weight, ind.credit))
            break


def _contacts(rules: Rules, report: ServerReport) -> None:
    from .sources.local import ip_signals

    for address in report.outbound:
        for signal in ip_signals(address, rules):
            if signal.weight in ("strong", "medium"):
                signal.short = f"outbound to {address}: {signal.short}"
                report.contacts.append(signal)


def _run(args: list[str]) -> str:
    if not shutil.which(args[0]):
        return ""
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=60, check=False).stdout  # noqa: S603
    except (OSError, subprocess.SubprocessError):
        return ""


def _network(rules: Rules, report: ServerReport) -> None:
    ports = {str(p) for p in rules.console.get("ports", [])}
    for line in _run(["netstat", "-ano"]).splitlines():
        parts = line.split()
        if len(parts) < 4 or parts[0] not in ("TCP", "TCPv6"):
            continue
        local, remote, state = parts[1], parts[2], parts[3]
        if state == "LISTENING" and local.rsplit(":", 1)[-1] in ports:
            report.listening.append(local)
        elif state == "ESTABLISHED":
            ip = remote.rsplit(":", 1)[0].strip("[]")
            if ip not in report.outbound:
                report.outbound.append(ip)


def _lineage(report: ServerReport) -> None:
    """w3wp.exe starting a shell: the web server running commands for someone."""
    queries = (
        ["wevtutil", "qe", "Microsoft-Windows-Sysmon/Operational", "/q:*[System[(EventID=1)]]", "/f:text", "/c:2000",
         "/rd:true"],
        ["wevtutil", "qe", "Security", "/q:*[System[(EventID=4688)]]", "/f:text", "/c:2000", "/rd:true"],
    )  # fmt: skip
    for query in queries:
        text = _run(query)
        for block in text.split("Event["):
            if re.search(r"w3wp\.exe", block, re.I) and any(s in block.lower() for s in SHELLS):
                stamp = re.search(r"Date: (\S+)", block)
                child = next((s for s in SHELLS if s in block.lower()), "a shell")
                report.lineage.append(f"{stamp.group(1) if stamp else '?'} w3wp.exe started {child}")
        if report.lineage:
            return


def _logs(root: Path, rules: Rules, report: ServerReport, engine) -> None:  # noqa: ANN001
    base = root / LOG_DIR
    files = (
        sorted(base.rglob("*.log"), key=lambda p: p.stat().st_mtime, reverse=True)[:LOG_LIMIT] if base.is_dir() else []
    )
    if not files:
        report.notes.append(f"no IIS logs under {base}")
        return
    text = "\n".join(p.read_text(errors="replace") for p in files)
    report.log = logs.analyse(text, rules, source=f"{len(files)} newest logs in {base}", engine=engine)


def check(root: str | None, rules: Rules, *, engine=None) -> ServerReport:  # noqa: ANN001
    windows = platform.system() == "Windows"
    base = Path(root or ("C:/" if windows else "/"))
    report = ServerReport(str(base))
    _files(base, rules, report)
    _logs(base, rules, report, engine)
    if windows and not root:
        _network(rules, report)
        _lineage(report)
        _contacts(rules, report)
    else:
        report.notes.append("live checks (ports, connections, process lineage) run only on the server itself")
    if report.outbound:
        report.notes.append(f"{len(report.outbound)} outbound connections checked against the IP index")
    if report.hashed:
        report.notes.append(f"{report.hashed:,} files hashed and checked against the hash index")
    _verdict(report)
    return report


def _verdict(report: ServerReport) -> None:
    strong = [f for f in report.files if f.weight == "strong"]
    log = report.log.server if report.log else "not artexed"
    contact = [c for c in report.contacts if c.weight == "strong"]
    if strong or report.lineage or report.listening or log == "artexed":
        report.verdict = "artexed"
        why = []
        if strong:
            why.append(f"{len(strong)} known attacker file(s)")
        if report.lineage:
            why.append("the web server started a shell")
        if report.listening:
            why.append("listening on an ARTEX port")
        if log == "artexed":
            why.append("a webshell answered requests")
        report.reason = "ARTEX got in: " + "; ".join(why)
    elif contact:
        report.verdict = "probably artexed"
        report.reason = f"an outbound connection to listed ARTEX infrastructure: {contact[0].short}"
    elif log == "probably artexed":
        report.verdict, report.reason = log, report.log.story if report.log else ""
    elif report.files or report.contacts or log == "artex knocked":
        report.verdict = "artex knocked"
        report.reason = report.log.story if report.log and log != "not artexed" else \
            "suspicious files, none of them a known payload"  # fmt: skip
    else:
        report.reason = "no attacker files, shells or exploit traffic found. This cannot rule out a memory-only implant"
