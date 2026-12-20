"""Log paths as people type or paste them.

The menu takes a path pasted from anywhere: with quotes, with a leading -f copied from the command
line, with ~, or as a Windows path while running under WSL (C:\\logs becomes /mnt/c/logs).
"""

from __future__ import annotations

import os
import re
from functools import lru_cache
from pathlib import Path

DRIVE = re.compile(r"^([A-Za-z]):(?:[\\/]|$)(.*)$", re.S)
FLAG = re.compile(r"^(?:-f|--file)(?:\s+|=)", re.I)
URL = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)


@lru_cache(maxsize=1)
def is_wsl() -> bool:
    try:
        return "microsoft" in Path("/proc/version").read_text(encoding="utf-8", errors="replace").lower()
    except OSError:
        return False


def platform() -> str:
    """'wsl', 'windows' or 'linux' (macOS and other Unix count as linux here)."""
    if os.name == "nt":
        return "windows"
    return "wsl" if is_wsl() else "linux"


def _unquote(value: str) -> str:
    value = value.strip()
    while len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1].strip()
    return value


def local(value: str) -> str:
    """Quotes off, ~ expanded, and under WSL a Windows drive path moved to /mnt/<drive>."""
    value = _unquote(value)
    match = DRIVE.match(value)
    if match and is_wsl():
        rest = match.group(2).replace("\\", "/").lstrip("/")
        value = f"/mnt/{match.group(1).lower()}/{rest}".rstrip("/") if rest else f"/mnt/{match.group(1).lower()}"
    return os.path.expanduser(value)


def clean(value: str) -> str:
    """What the menu does with a typed path: also drops a leading -f or --file copied from a command line."""
    value = _unquote(value)
    value = FLAG.sub("", value, count=1)
    return local(value)


def looks_like_path(value: str) -> bool:
    """A drive letter, a leading / ~ . or \\, or a backslash anywhere. Not a URL, and not a user agent
    such as Mozilla/5.0, which has a slash but does not start with one."""
    value = FLAG.sub("", _unquote(value), count=1)
    if not value or URL.match(value):
        return False
    return bool(DRIVE.match(value)) or value.startswith(("/", "~", "./", "../", ".\\", "..\\")) or "\\" in value
