"""HTTP to threat-intel services only. Nothing here ever connects to the indicator being checked."""

from __future__ import annotations

import hashlib
import json as jsonlib
import threading
import time
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from . import __version__

if TYPE_CHECKING:
    import requests

TIMEOUT = (5, 15)
AGENT = f"haveibeenartexed/{__version__}"
GITHUB_API = "https://api.github.com/"


class SourceError(Exception):
    pass


# ---------------------------------------------------------------- online lookups: 24-hour cache, rate limits

ANSWER_TTL = 24 * 3600  # an online lookup's answer is reused for a day
# Seconds between requests to one API, from each service's free-tier limit. Unlisted hosts: no pause.
INTERVAL = {
    "www.virustotal.com": 15.0,  # 4 a minute
    "www.hybrid-analysis.com": 2.0,
    "tria.ge": 1.0,
    "yaraify-api.abuse.ch": 1.0,
    "pulsedive.com": 2.0,  # 30 a minute
    "urlscan.io": 2.0,
    "fofa.info": 1.0,
    "api.zoomeye.ai": 1.0,
    "api.hunter.how": 2.0,
    "app.netlas.io": 1.0,
    "www.onyphe.io": 1.0,
    "api.criminalip.io": 1.0,
    "app.validin.com": 1.0,
    "ipinfo.io": 0.2,
    "api.shodan.io": 1.0,
    "api.abuseipdb.com": 1.0,
    "otx.alienvault.com": 0.5,
}
_state = threading.local()
_last: dict[str, float] = {}
_lock = threading.Lock()


@contextmanager
def lookups():
    """Inside this block GET and POST answers are cached for a day and paced per API. Feed downloads are not."""
    _state.on = True
    try:
        yield
    finally:
        _state.on = False


def _caching() -> bool:
    return getattr(_state, "on", False)


def _pace(url: str) -> None:
    host = urlsplit(url).hostname or ""
    gap = INTERVAL.get(host, 0.0)
    if not gap:
        return
    with _lock:
        now = time.monotonic()
        wait = _last.get(host, 0.0) + gap - now
        _last[host] = max(now, _last.get(host, 0.0) + gap)
    if wait > 0:
        time.sleep(wait)


class Cached:
    """A stored answer, shaped like the parts of a response the sources read."""

    status_code = 200

    def __init__(self, content: bytes) -> None:
        self.content, self.headers = content, {}

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", "replace")

    def json(self) -> Any:
        return jsonlib.loads(self.content)


def _answer_path(method: str, url: str, params: Any, body: Any):  # noqa: ANN202
    from . import config

    # The key itself never goes into the name: params named like a key are dropped from the digest.
    plain = {k: v for k, v in (params or {}).items() if "key" not in k.lower() and k.lower() != "token"}
    digest = hashlib.sha256(jsonlib.dumps([method, url, plain, body], sort_keys=True, default=str).encode())
    return config.cache_dir() / "lookups" / f"{digest.hexdigest()[:32]}.bin"


def _from_cache(path) -> Cached | None:  # noqa: ANN001
    try:
        if time.time() - path.stat().st_mtime < ANSWER_TTL:
            return Cached(path.read_bytes())
    except OSError:
        return None
    return None


def _store(path, response) -> None:  # noqa: ANN001
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(response.content)
    except OSError:
        pass


def _headers(url: str, headers: dict[str, str] | None) -> dict[str, str]:
    out = {"User-Agent": AGENT, **(headers or {})}
    if url.startswith(GITHUB_API) and "Authorization" not in out:
        from . import config

        token = config.key("GITHUB_TOKEN")
        if token:
            out["Authorization"] = f"Bearer {token}"
    return out


def _check(response: requests.Response, ok: tuple[int, ...]) -> requests.Response:
    if response.status_code in ok:
        return response
    if response.status_code == 403 and response.headers.get("X-RateLimit-Remaining") == "0":
        raise SourceError("rate limited (set GITHUB_TOKEN for a higher limit)")
    if response.status_code in (401, 403):
        raise SourceError("key rejected")
    if response.status_code == 429:
        raise SourceError("rate limited")
    raise SourceError(f"HTTP {response.status_code}")


def get(url: str, *, headers: dict[str, str] | None = None, params: dict | None = None,
        auth: Any = None, ok: tuple[int, ...] = (200,), timeout: float | tuple[float, float] = TIMEOUT,
        ) -> requests.Response:  # fmt: skip
    import requests  # here, not at the top: it takes a noticeable part of startup

    path = _answer_path("GET", url, params, None) if _caching() else None
    if path is not None and (hit := _from_cache(path)):
        return hit
    _pace(url)
    try:
        response = requests.get(url, headers=_headers(url, headers), params=params, auth=auth, timeout=timeout)
    except requests.RequestException as error:
        raise SourceError(type(error).__name__) from error
    response = _check(response, ok)
    if path is not None and response.status_code == 200:
        _store(path, response)
    return response


def post(url: str, *, json: Any = None, data: dict | None = None, headers: dict[str, str] | None = None,
         timeout: float | tuple[float, float] = TIMEOUT) -> requests.Response:  # fmt: skip
    """A JSON body, or a form with data=."""
    import requests

    path = _answer_path("POST", url, None, json if json is not None else data) if _caching() else None
    if path is not None and (hit := _from_cache(path)):
        return hit
    _pace(url)
    try:
        response = requests.post(url, json=json, data=data, headers=_headers(url, headers), timeout=timeout)
    except requests.RequestException as error:
        raise SourceError(type(error).__name__) from error
    response = _check(response, (200,))
    if path is not None:
        _store(path, response)
    return response
