"""HTTP to threat-intel services only. Nothing here ever connects to the indicator being checked."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from . import __version__

if TYPE_CHECKING:
    import requests

TIMEOUT = (5, 15)
AGENT = f"haveibeenartexed/{__version__}"
GITHUB_API = "https://api.github.com/"


class SourceError(Exception):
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

    try:
        response = requests.get(url, headers=_headers(url, headers), params=params, auth=auth, timeout=timeout)
    except requests.RequestException as error:
        raise SourceError(type(error).__name__) from error
    return _check(response, ok)


def post(url: str, *, json: Any = None, data: dict | None = None, headers: dict[str, str] | None = None,
         timeout: float | tuple[float, float] = TIMEOUT) -> requests.Response:  # fmt: skip
    """A JSON body, or a form with data=."""
    import requests

    try:
        response = requests.post(url, json=json, data=data, headers=_headers(url, headers), timeout=timeout)
    except requests.RequestException as error:
        raise SourceError(type(error).__name__) from error
    return _check(response, (200,))
