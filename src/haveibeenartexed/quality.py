"""The data quality rules, applied to every row from every source. Nothing in here names an
indicator: the rules read what the sources say about their own rows.

 1. ARTEX only: a row whose own notes say the ARTEX link is unconfirmed or overlap only, or that
    comes only from a NemesIIS list, is dropped and counted in meta.json
 2. shared services: a domain a source describes as legitimate, a service or an API (on a low
    confidence row), or as something to investigate or hunt only, is a shared service. So is a
    registered domain in the Tranco top 10,000 (reference.py). Alone, never an ARTEX signal
 3. subdomains and wildcards: an explicit subdomain row is its own indicator; a *.example row
    matches subdomains at its own confidence; a.b.c.d.<service> names carry an IP to check
 4. URLs are normalised and match only themselves, never their parent domain
 5. hashes: exact-length lowercase hex, never the hash of an empty file; a row whose notes say
    the file is a legitimate binary keeps that note, because the hash also matches clean copies
 6. one confidence scale from each source's own field; two independent reporters raise one level
 7. reporters come from the rows: source_name, or the report URL when that is a bare domain
 8. one indicator per (type, normalised value): reporters merged, the highest confidence and the
    earliest first sighting kept (indicators.py)
"""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from functools import lru_cache
from urllib.parse import urlsplit, urlunsplit

HEX = {"md5": 32, "sha1": 40, "sha256": 64}
# The hashes of zero bytes: a format constant, not intel. Any feed listing one has listed nothing.
EMPTY_FILE = {
    "d41d8cd98f00b204e9800998ecf8427e",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
}
DEFAULT_PORT = {"http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21}
LEVELS = ("low", "medium", "high")

# Rule 1: a source saying its own row is not (or not yet) tied to ARTEX.
UNCONFIRMED = re.compile(
    r"overlap[- ]only|artex (?:use|link|attribution) (?:is )?unconfirmed|unconfirmed artex|"
    r"not (?:confirmed|attributed) "
    r"(?:as|to) artex|no artex link",
    re.I,
)
NEMESIIS_LIST = re.compile(r"nemesiis", re.I)
# Rule 2: a source describing the value as a service people use, not as attacker infrastructure.
SERVICE_LOW = re.compile(r"\blegit(?:imate)?\b|\bservice\b|\bAPIs?\b|investigate only|hunt only", re.I)
SERVICE_ANY = re.compile(r"\blegitimate\b|\bpublic [\w -]{0,30}service\b|investigate only|hunt only", re.I)
# Rule 5: a hash row whose notes say the binary itself is legitimate.
LEGIT_BINARY = re.compile(r"\blegit(?:imate(?:ly)?)?\b|\bsigned\b|\bclean\b|\bbenign\b", re.I)
# Rule 6: words a source uses for its own confidence.
WORDS = {
    "confirmed": "high", "high": "high", "critical": "high", "strong": "high",
    "medium": "medium", "moderate": "medium", "probable": "medium", "likely": "medium",
    "suspected": "low", "low": "low", "community": "low", "weak": "low", "possible": "low", "unverified": "low",
}  # fmt: skip
LOWER = re.compile(r"monitor only|low[- ]fidelity|lower confidence", re.I)

HOSTNAME = re.compile(r"^(?=.{1,253}$)(?:(?!-)[a-z0-9_-]{1,63}(?<!-)\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
EMBEDDED_IP = re.compile(r"^((?:\d{1,3}[.-]){3}\d{1,3})[.-]")


# ---------------------------------------------------------------- defanging


def refang(text: str) -> str:
    """hxxp, hxxps, [.], (.), {.}, [dot], [:] and [://] back to their real form."""
    text = re.sub(r"\bhxxp(s?)\b", r"http\1", text, flags=re.I)
    text = re.sub(r"\bfxp\b", "ftp", text, flags=re.I)
    text = re.sub(r"\[\s*\.\s*\]|\(\s*\.\s*\)|\{\s*\.\s*\}|\[dot\]|\(dot\)", ".", text, flags=re.I)
    text = re.sub(r"\[\s*:\s*\]", ":", text)
    return text.replace("[://]", "://").replace("[:]//", "://")


def defanged(text: str) -> bool:
    return refang(text) != text


# ---------------------------------------------------------------- values


@lru_cache(maxsize=1)
def _psl():  # noqa: ANN202
    from publicsuffixlist import PublicSuffixList

    return PublicSuffixList(only_icann=False)


def ip(value: str) -> str | None:
    """'ipv4' or 'ipv6' for an address or a range, else None."""
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        return None
    return "ipv4" if network.version == 4 else "ipv6"


def domain(value: str) -> str | None:
    """A normalised host name with a known public suffix, or None. A leading *. is kept."""
    value = refang(value.strip().strip(".").lower())
    wildcard = value.startswith("*.")
    host = value[2:] if wildcard else value
    if not HOSTNAME.match(host) or ip(host):
        return None
    if _psl().publicsuffix(host, accept_unknown=False) is None or _psl().publicsuffix(host) == host:
        return None
    return ("*." + host) if wildcard else host


def registered(host: str) -> str:
    """The registered domain (example.co.uk for a.b.example.co.uk), private suffixes included."""
    host = host.removeprefix("*.").lower()
    return _psl().privatesuffix(host) or host


def parents(host: str) -> list[str]:
    """a.b.example.com -> [b.example.com, example.com]: each parent down to the registered domain."""
    host = host.removeprefix("*.")
    top = registered(host)
    if host == top or not host.endswith("." + top):
        return []
    parts = host.split(".")
    out = []
    for i in range(1, len(parts)):
        candidate = ".".join(parts[i:])
        out.append(candidate)
        if candidate == top:
            break
    return out


def embedded_ip(host: str) -> str | None:
    """203.0.113.7.nip.io or 203-0-113-7.sslip.io -> 203.0.113.7: a name that resolves to the IP in it."""
    match = EMBEDDED_IP.match(host.removeprefix("*."))
    if not match:
        return None
    candidate = match.group(1).replace("-", ".")
    try:
        return str(ipaddress.IPv4Address(candidate))
    except ValueError:
        return None


def url(value: str) -> str | None:
    """Lowercase scheme and host, default port dropped, trailing slash ignored, query kept, fragment dropped."""
    value = refang(value.strip().strip("\"'<>"))
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if not scheme or not host or scheme not in (*DEFAULT_PORT, "tcp", "udp"):
        return None
    if not (ip(host) or domain(host)):
        return None
    shown = f"[{host}]" if ":" in host else host
    netloc = shown if port in (None, DEFAULT_PORT.get(scheme)) else f"{shown}:{port}"
    path = parts.path.rstrip("/")
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def url_host(value: str) -> str:
    try:
        return (urlsplit(value).hostname or "").lower()
    except ValueError:
        return ""


def hash_type(value: str) -> str | None:
    value = value.strip().lower()
    for kind, length in HEX.items():
        if len(value) == length and re.fullmatch(r"[0-9a-f]+", value):
            return kind
    return None


def kind_of(value: str) -> str | None:
    """What a bare value is: ipv4, ipv6, url, domain, md5, sha1, sha256, or None."""
    plain = refang(value.strip())
    return hash_type(plain) or ip(plain) or ("url" if url(plain) else None) or ("domain" if domain(plain) else None)


# ---------------------------------------------------------------- confidence (rule 6)


def confidence(text: str, default: str = "low") -> str:
    """'reported-medium+pivot' -> medium, 'pivot-high' -> medium (a pivot is not a report), 'confirmed' -> high."""
    low = (text or "").strip().lower()
    if not low:
        return default
    level = next((v for w, v in WORDS.items() if re.search(rf"\b{w}\b", low)), default)
    if low.startswith("pivot"):
        level = lower(level)
    return level


def lower(level: str) -> str:
    return LEVELS[max(0, LEVELS.index(level) - 1)] if level in LEVELS else "low"


def higher(level: str) -> str:
    return LEVELS[min(2, LEVELS.index(level) + 1)] if level in LEVELS else "medium"


def best(*levels: str) -> str:
    return max((lv for lv in levels if lv in LEVELS), key=LEVELS.index, default="low")


# ---------------------------------------------------------------- reporters (rule 7)


def bare_domain(text: str) -> bool:
    return bool(domain(text.strip())) and " " not in text.strip()


def reporter_from_url(link: str) -> str:
    """GitHub: the repository owner. Anything else: the site's registered domain."""
    try:
        parts = urlsplit(link.strip())
    except ValueError:
        return ""
    host = (parts.hostname or "").lower()
    if not host:
        return ""
    if host in ("github.com", "raw.githubusercontent.com", "gist.github.com"):
        owner = parts.path.strip("/").split("/", 1)[0]
        return owner or host
    return registered(host.removeprefix("www."))


def reporters(source_name: str, report_url: str = "") -> list[str]:
    """'CrowdStrike | Darktrace' -> both. A bare domain becomes the reporter of the report URL.
    Scanner pivots ('Shodan (pivot)') are not reports and are left out."""
    links = [u.strip() for u in re.split(r"\s+[|;]\s+|\s+;\s*|\s*\|\s*", report_url or "") if u.strip()]
    out: list[str] = []
    for part in re.split(r"\s*\|\s*|\s*;\s*", source_name or ""):
        part = part.strip()
        if not part or "(pivot)" in part.lower():
            continue
        if bare_domain(part):
            own = registered(part.lower())
            link = next((u for u in links if url_host(u) and registered(url_host(u)) == own), "")
            part = (reporter_from_url(link) if link else "") or own
        out.append(part)
    if not out and links:
        derived = reporter_from_url(links[0])
        if derived:
            out.append(derived)
    return list(dict.fromkeys(out))


def reporter_key(name: str) -> str:
    """For independence: 'FBI FLASH-20261113-001 (CSV)' and 'FBI FLASH-20261113-001' are one reporter."""
    name = re.sub(r"\([^)]*\)", "", name.lower())
    return re.sub(r"[^a-z0-9]", "", name)


def _first_word(name: str) -> str:
    words = re.findall(r"[a-z0-9]+", re.sub(r"\([^)]*\)", "", name.lower()))
    return words[0] if words and len(words[0]) >= 3 else ""


def same_reporter(a: str, b: str) -> bool:
    """'Cisco Talos' and 'talos', 'Palo Alto Unit 42' and 'Palo Alto Networks Unit 42', 'Google' and
    'Google Threat Intelligence Group' are one reporter each."""
    ka, kb = reporter_key(a), reporter_key(b)
    if not ka or not kb:
        return False
    short, long_ = sorted((ka, kb), key=len)
    if len(short) >= 4 and short in long_:
        return True
    first = _first_word(a)
    return bool(first) and first == _first_word(b)


def distinct_reporters(names: list[str] | tuple[str, ...]) -> list[str]:
    """The names with repeats of one reporter removed, first spelling kept."""
    out: list[str] = []
    for name in names:
        if name and not any(same_reporter(name, kept) for kept in out):
            out.append(name)
    return out


def independent(names: list[str] | tuple[str, ...]) -> int:
    """How many different reporters agree."""
    return len(distinct_reporters(names))


# ---------------------------------------------------------------- the rules on one row


def unconfirmed(notes: str) -> bool:
    return bool(UNCONFIRMED.search(notes or ""))


def nemesiis_only(report_url: str) -> bool:
    """Every report the row cites is a NemesIIS list that does not mention ARTEX."""
    links = [u for u in re.split(r"\s*[|;]\s*|\s+", report_url or "") if u.startswith("http")]
    if not links:
        return False
    return all(NEMESIIS_LIST.search(u) and "artex" not in u.lower() for u in links)


def service_note(kind: str, level: str, notes: str) -> bool:
    """Rule 2a: the source itself describes this domain as a service people use."""
    if kind != "domain" or not notes:
        return False
    return bool(SERVICE_ANY.search(notes) or (level == "low" and SERVICE_LOW.search(notes)))


def legit_binary(kind: str, notes: str) -> bool:
    return kind in HEX and bool(LEGIT_BINARY.search(notes or ""))


def clean(rows: list[dict[str, str]], dropped: Counter | None = None) -> list[dict[str, str]]:
    """Normalise every value and apply rules 1, 3, 4 and 5. Dropped rows are counted by reason."""
    dropped = dropped if dropped is not None else Counter()
    out = []
    for row in rows:
        kind, value = row.get("type", ""), str(row.get("value") or "").strip()
        notes = row.get("context", "")
        if not value:
            dropped["empty value"] += 1
            continue
        if unconfirmed(notes):
            dropped["ARTEX link unconfirmed or overlap only"] += 1
            continue
        if nemesiis_only(row.get("report_url", "")):
            dropped["only from a NemesIIS list"] += 1
            continue
        if kind in ("ipv4", "ipv6"):
            found = ip(refang(value))
            if not found:
                dropped["malformed IP"] += 1
                continue
            value, kind = str(ipaddress.ip_network(refang(value), strict=False)).removesuffix(
                "/32" if found == "ipv4" else "/128"), found  # fmt: skip
        elif kind == "domain":
            found = domain(value)
            if not found:
                dropped["malformed domain"] += 1
                continue
            if found.startswith("*."):
                row["wildcard"] = "1"
                found = found[2:]
            value = found
        elif kind == "url":
            found = url(value)
            if not found:
                dropped["malformed URL"] += 1
                continue
            value = found
        elif kind in HEX:
            value = value.lower()
            if hash_type(value) != kind:
                dropped[f"malformed {kind}"] += 1
                continue
            if value in EMPTY_FILE:
                dropped["hash of an empty file"] += 1
                continue
            if legit_binary(kind, notes):
                row["legit"] = "1"
        if row.get("confidence") not in LEVELS:
            row["confidence"] = confidence(row.get("confidence", ""))
        if LOWER.search(notes or ""):
            row["confidence"] = lower(row["confidence"])
        if service_note(kind, row["confidence"], notes):
            row["service"] = "1"
        row["type"], row["value"] = kind, value
        out.append(row)
    return out


# ---------------------------------------------------------------- names as whole tokens

LEET_CLASS = {"a": "a4@", "e": "e3", "i": "i1!", "o": "o0", "s": "s5$", "t": "t7", "l": "l1"}


def token(word: str) -> re.Pattern[str]:
    """A name as a whole token, case-insensitive: 'ARTEX' matches 'ARTeX/1.0' and 'artex-verify', never
    'haveibeenartexed'. Letters may not touch it on either side; digits and punctuation may."""
    return re.compile(rf"(?<![a-z]){re.escape(word)}(?![a-z])", re.I)


def disguised(word: str) -> re.Pattern[str]:
    """The name with separators or digit swaps between its letters ('A.R.T.3.X'), still a whole token."""
    parts = [f"[{re.escape(LEET_CLASS.get(c, c))}]" if c.isalpha() else re.escape(c) for c in word.lower()]
    return re.compile(r"(?<![a-z])" + r"[\W_]{0,2}".join(parts) + r"(?![a-z])", re.I)


def names_in_wildcard(value: str) -> list[str]:
    """Words in a listed wildcard that touch a '*' ('Mozilla/5.0 *ARTEX*' gives ['ARTEX']): the names it is about."""
    out = []
    for m in re.finditer(r"[A-Za-z]{3,}", value):
        if value[m.start() - 1 : m.start()] == "*" or value[m.end() : m.end() + 1] == "*":
            out.append(m.group())
    return list(dict.fromkeys(out))


def normal_value(kind: str, value: str) -> str:
    """The key a value has in the merged index: URLs normalised, everything lower case."""
    if kind == "url":
        return (url(value) or value).lower()
    return value.strip().lower()
