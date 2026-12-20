"""Settings and API keys: environment first, then ~/.config/haveibeenartexed/config.toml.

Every key is named by its environment variable. HAVEIBEENARTEXED_<VAR> wins over <VAR>, so this
tool can have keys of its own. In config.toml the same keys go under [keys], by short name:

[keys]
shodan = "..."           # SHODAN_API_KEY
censys_id = "..."        # CENSYS_API_ID     (with censys_secret: the Censys Search API)
censys_secret = "..."    # CENSYS_API_SECRET
censys = "..."           # CENSYS_API_TOKEN  (a Censys Platform personal access token)
abuseipdb = "..."        # ABUSEIPDB_API_KEY
spur = "..."             # SPUR_TOKEN
greynoise = "..."        # GREYNOISE_API_KEY (optional: the community API works without one)
otx = "..."              # OTX_API_KEY
threatfox = "..."        # ABUSECH_AUTH_KEY  (one abuse.ch Auth-Key serves ThreatFox, MalwareBazaar and URLhaus)
github = "..."           # GITHUB_TOKEN      (optional: raises the GitHub API limit for repository discovery)
"""

from __future__ import annotations

import os
import sys
from functools import lru_cache
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

HOME = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "haveibeenartexed"
FILE = HOME / "config.toml"
# Environment variable -> short name in config.toml.
NAMES = {
    "SHODAN_API_KEY": "shodan",
    "CENSYS_API_ID": "censys_id",
    "CENSYS_API_SECRET": "censys_secret",
    "CENSYS_API_TOKEN": "censys",
    "ABUSEIPDB_API_KEY": "abuseipdb",
    "SPUR_TOKEN": "spur",
    "GREYNOISE_API_KEY": "greynoise",
    "OTX_API_KEY": "otx",
    "ABUSECH_AUTH_KEY": "threatfox",
    "GITHUB_TOKEN": "github",
}
PLAIN = {name: var for var, name in NAMES.items()}  # short name -> environment variable
ENV = {name: (f"HAVEIBEENARTEXED_{var}", var) for var, name in NAMES.items()}


@lru_cache(maxsize=1)
def _file() -> dict:
    try:
        with FILE.open("rb") as handle:
            return tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError):
        return {}


def cache_dir() -> Path:
    """Where the downloaded sources live. Read at call time, so tests can point it elsewhere."""
    return Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "haveibeenartexed"


def upstream_feeds() -> list[dict[str, str]]:
    """Extra indicator feeds in the ThreatDefence column format, from config.toml:

    [[upstream_feeds]]
    name = "my-team"
    url = "https://example.org/indicators.csv"
    """
    feeds = _file().get("upstream_feeds", [])
    return [f for f in feeds if isinstance(f, dict) and f.get("name") and str(f.get("url", "")).startswith("https://")]


def key(name: str) -> str | None:
    """A key by short name (shodan) or environment variable (SHODAN_API_KEY)."""
    name = NAMES.get(name, name)
    for var in ENV.get(name, ()):
        if os.environ.get(var, "").strip():
            return os.environ[var].strip()
    keys = _file().get("keys", {})
    for spelling in (name, PLAIN.get(name, ""), PLAIN.get(name, "").lower()):  # shodan, SHODAN_API_KEY
        value = keys.get(spelling) if spelling else None
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None
