"""User-agent analysis.

A user agent proves only what the request called itself: anyone can send any string. In order:

1. the feed's user agents: exact and case-insensitive, or a prefix when the listed value ends in
   '-' (artex-canary-). Their weight comes from the feed's confidence: a high one is strong
   (LIKELY ARTEX on its own), a medium one such as norma/0.4 is medium (POSSIBLE ARTEX)
2. local regexes from rules/iocs.toml, for variants the feed lacks. The weak ones need a second signal
3. framework names anywhere in the string, also disguised with separators and digit swaps
4. scanners, HTTP libraries and AI agent libraries, and browser strings no browser sends: weak
"""

from __future__ import annotations

import re

from . import quality
from .models import Signal
from .parsers import FORKS
from .rules import Rules

LEET = str.maketrans("4310572@$", "aeiostras")
AGENT_LIBS = (
    "langchain", "llamaindex", "autogen", "crewai", "browser-use", "openai", "anthropic", "litellm",
    "smolagents", "agentops", "mcp-client", "gpt-", "llm", "ai-agent", "pentestgpt",
)  # fmt: skip
BROWSERS = re.compile(r"(Chrome|Firefox|Safari|Edg|OPR)/\d+")


def squash(text: str) -> str:
    """Lower case, digits read as letters, separators gone: 'A.R.T.3.X' becomes 'artex'."""
    return re.sub(r"[^a-z]", "", text.lower().translate(LEET))


def analyse(ua: str, rules: Rules) -> list[Signal]:
    index = rules.index
    if index.suppressed_ua(ua):
        return []
    out: list[Signal] = []
    for ind in index.user_agent(ua):
        if ind.pattern:
            short = f"user agent matches {ind.value}" + (" (heuristic)" if ind.heuristic else "")
        elif ind.value.endswith("-"):
            short = f"user agent starts with {ind.value}"
        else:
            short = "generic client named in a feed" if ind.generic else "known ARTEX user agent"
        if ind.actor in FORKS.values() and not ind.generic:
            short += f" ({ind.actor}, an ARTEX fork)"
        signal = ind.signal("ARTEX user agent in the feed", "identity", short, index.today)
        caveat = index.caveat(ind.value)
        if caveat:
            signal.evidence["caveat"] = caveat
        out.append(signal)
    if not any(s.alone for s in out):
        out += _regexes(ua, rules) or _names(ua, rules)
    low = ua.lower()
    tool = next((t for t in rules.tooling if t.lower() in low), None)
    if tool and not any(s.evidence.get("guard") for s in out):
        generic = any(g in low for g in index.generic_agents)
        why = ("a generic HTTP client: needs a second signal" if generic
               else "a scanner that agent frameworks drive")  # fmt: skip
        out.append(Signal("offensive or scripted client", "weak", "identity", f"'{tool}' is {why}", "ua rules",
                          short=f"{tool.strip('/')} client", alone=not generic))  # fmt: skip
    lib = next((t for t in AGENT_LIBS if t in low), None)
    if lib:
        out.append(Signal("AI agent library", "weak", "identity",
                          f"'{lib}' is an LLM or agent library, which ARTEX-style tools are built on", "heuristic",
                          short=f"{lib} agent library", alone=False))  # fmt: skip
    return out + _odd_browser(ua)


def _regexes(ua: str, rules: Rules) -> list[Signal]:
    out = []
    for entry in rules.get("ua_regex"):
        if re.search(entry["pattern"], ua):
            weight = entry.get("weight", "weak")
            out.append(Signal("ARTEX user-agent pattern", weight, "identity", entry["meaning"],
                              entry.get("source", "local rules"), short=f"user agent pattern: {entry['meaning']}",
                              evidence={"pattern": entry["pattern"]}, alone=weight != "weak"))  # fmt: skip
    return out


def _names(ua: str, rules: Rules) -> list[Signal]:
    """A framework name anywhere in the string, plain or disguised."""
    out = []
    for entry in rules.get("user_agent"):
        token = entry["pattern"]
        if quality.token(token).search(ua):
            out.append(Signal("framework user agent", "medium", "identity",
                              f"names {entry['framework']}. Spoofable: proves only that the request carried the name",
                              "ua rules", short=f"user agent names {entry['framework']}",
                              evidence={"token": token}))  # fmt: skip
        elif quality.disguised(token).search(ua):
            out.append(Signal("disguised framework name", "medium", "identity",
                              f"'{token}' written with separators or digit swaps, which hides it from plain matching",
                              "heuristic", short=f"user agent hides the name {token}",
                              evidence={"token": token}))  # fmt: skip
    return out


def _odd_browser(ua: str) -> list[Signal]:
    out = []
    if ua.startswith("Mozilla/") and not BROWSERS.search(ua) and "compatible;" not in ua:
        out.append(Signal("browser string with no browser", "weak", "identity",
                          "starts like a browser but names none: typical of a hand-set header", "heuristic",
                          short="browser string with no browser"))  # fmt: skip
    if "HeadlessChrome" in ua:
        out.append(Signal("headless browser", "weak", "identity", "an automated Chrome, not a person", "heuristic"))
    if re.search(r"Windows NT [^1]\d?\.\d.*Mac OS X|iPhone.*Windows NT", ua):
        out.append(Signal("impossible platform", "weak", "identity", "claims two operating systems at once",
                          "heuristic"))  # fmt: skip
    if ua.strip() in ("", "-", "Mozilla/5.0", "Mozilla/4.0"):
        out.append(Signal("empty or bare user agent", "weak", "identity", "real browsers always send a full string",
                          "heuristic"))  # fmt: skip
    return out
