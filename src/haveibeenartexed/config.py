"""Settings and API keys: environment first, then ~/.config/haveibeenartexed/config.toml.

[keys]
shodan = "..."
censys = "..."        # a Censys Platform personal access token
abuseipdb = "..."
spur = "..."
greynoise = "..."     # optional: the community API works without one
otx = "..."           # optional
threatfox = "..."     # an abuse.ch Auth-Key
"""

from __future__ import annotations

import os
import tomllib
from functools import lru_cache
from pathlib import Path

HOME = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "haveibeenartexed"
FILE = HOME / "config.toml"
PLAIN = {
    "shodan": "SHODAN_API_KEY",
    "censys": "CENSYS_API_TOKEN",
    "abuseipdb": "ABUSEIPDB_API_KEY",
    "spur": "SPUR_TOKEN",
    "greynoise": "GREYNOISE_API_KEY",
    "otx": "OTX_API_KEY",
    "threatfox": "ABUSECH_AUTH_KEY",
}
# HAVEIBEENARTEXED_SHODAN_API_KEY wins over SHODAN_API_KEY, so this tool can have its own keys.
ENV = {name: (f"HAVEIBEENARTEXED_{var}", var) for name, var in PLAIN.items()}


@lru_cache(maxsize=1)
def _file() -> dict:
    try:
        with FILE.open("rb") as handle:
            return tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError):
        return {}


def cache_dir() -> Path:
    """Where the downloaded feed lives. Read at call time, so tests can point it elsewhere."""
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
    for var in ENV.get(name, ()):
        if os.environ.get(var):
            return os.environ[var].strip()
    value = _file().get("keys", {}).get(name)
    return value.strip() if isinstance(value, str) and value.strip() else None
