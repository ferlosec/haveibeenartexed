"""The server check: run on the IIS server, or point --root at a mounted disk image.

Strictly read-only. It lists files, reads logs, and runs two read-only commands on
Windows (netstat -ano, and wevtutil qe for process creation events). It never writes, deletes,
quarantines or changes a setting: remediation is a checklist for the admin, not an action.
"""

from __future__ import annotations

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
    else:
        report.notes.append("live checks (ports, connections, process lineage) run only on the server itself")
    report.notes.append("patch state: not checked yet (needs the fix's KB number in the rules)")
    if engine and report.outbound:
        report.notes.append(f"{len(report.outbound)} outbound connections from this server")
    _verdict(report)
    return report


def _verdict(report: ServerReport) -> None:
    strong = [f for f in report.files if f.weight == "strong"]
    log = report.log.server if report.log else "not artexed"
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
    elif log == "probably artexed":
        report.verdict, report.reason = log, report.log.story if report.log else ""
    elif report.files or log == "artex knocked":
        report.verdict = "artex knocked"
        report.reason = report.log.story if report.log and log != "not artexed" else \
            "suspicious files, none of them a known payload"  # fmt: skip
    else:
        report.reason = "no attacker files, shells or exploit traffic found. This cannot rule out a memory-only implant"
