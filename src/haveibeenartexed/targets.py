"""Work out what the user gave us: an IP address, a user agent or a log.

Host names and hex digests are recognised and refused, instead of being read as user agents.
A URL is checked only when its host is an IP address.

One value is classified as a whole. A paste of several lines is read line by line, and a line
that looks like a log entry (IIS W3C, or a quoted "GET /path HTTP/1.1" request) makes the whole
paste a log.
"""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from urllib.parse import urlsplit

from .models import Target

HEXDIGEST = re.compile(r"^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$", re.I)
HOSTNAME = re.compile(r"^(?=.{1,253}$)(?:(?!-)[a-z0-9-]{1,63}(?<!-)\.)+[a-z][a-z0-9-]{1,62}$", re.I)
UA_SHAPE = re.compile(r"[A-Za-z][\w.\-]*/\d|\([^)]*;[^)]*\)|mozilla|bot|agent|crawler", re.I)
REQUEST = re.compile(r'"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND) \S+ HTTP/\d(?:\.\d)?"')
LOG_LINE = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \S+ (GET|POST|HEAD|PUT|DELETE|OPTIONS|PATCH) ", re.I)
FIND_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
NOT_CHECKED = "not an IP address, user agent or log"
DEFANG = (("[.]", "."), ("(.)", "."), ("[dot]", "."), ("hxxp", "http"), ("[:]", ":"))


def refang(value: str) -> str:
    for old, new in DEFANG:
        value = value.replace(old, new)
    return value


def public_ip(value: str) -> bool:
    try:
        return ipaddress.ip_address(value).is_global
    except ValueError:
        return False


def classify(raw: str, *, hint: str | None = None) -> Target:
    """One value. hint forces the kind, for --ua and the like."""
    value = raw.strip().strip("\"'")
    if hint:
        return Target(hint, value)
    if Path(value).is_file() if len(value) < 4096 and "\n" not in value else False:
        return Target("log", value, "file")
    plain = refang(value)
    try:
        address = ipaddress.ip_address(plain)
    except ValueError:
        pass
    else:
        note = "" if address.is_global else "private or reserved address: only the rules can say anything"
        return Target("ip", str(address), note)
    if HEXDIGEST.match(plain):
        return Target("unknown", plain.lower(), NOT_CHECKED)
    if re.match(r"^[a-z][a-z0-9+.-]*://", plain, re.I):
        host = (urlsplit(plain).hostname or "").lower()
        inner = classify(host)
        if inner.kind == "ip":
            return Target("ip", inner.value, f"from URL {value}")
        return Target("unknown", value, NOT_CHECKED)
    if " " not in plain and HOSTNAME.match(plain):
        return Target("unknown", plain.lower().rstrip("."), NOT_CHECKED)
    if UA_SHAPE.search(value) or " " in value:
        return Target("user_agent", value)
    if re.fullmatch(r"[\w./:;()*+-]{3,200}", value):  # a lone token such as artex-doris: only a UA fits
        return Target("user_agent", value, "checked as a user agent")
    return Target("unknown", value, NOT_CHECKED)


def split(text: str) -> list[Target]:
    """A paste: a log if it looks like one, otherwise one target per line."""
    lines = [line for line in text.splitlines() if line.strip()]
    if any(LOG_LINE.match(line) or REQUEST.search(line) or line.startswith("#Fields:") for line in lines):
        return [Target("log", text, "pasted")]
    if len(lines) == 1:
        return [classify(lines[0])]
    seen: set[str] = set()
    out = []
    for line in lines:
        target = classify(line)
        if target.value not in seen:
            seen.add(target.value)
            out.append(target)
    return out
