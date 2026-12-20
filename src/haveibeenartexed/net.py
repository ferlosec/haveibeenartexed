"""HTTP to threat-intel services only. Nothing here ever connects to the indicator being checked."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from . import __version__

if TYPE_CHECKING:
    import requests

TIMEOUT = (5, 15)
AGENT = f"haveibeenartexed/{__version__}"


class SourceError(Exception):
    pass


def get(url: str, *, headers: dict[str, str] | None = None, params: dict | None = None,
        auth: Any = None, ok: tuple[int, ...] = (200,), timeout: float | tuple[float, float] = TIMEOUT,
        ) -> requests.Response:  # fmt: skip
    import requests  # here, not at the top: it takes a noticeable part of startup

    try:
        response = requests.get(url, headers={"User-Agent": AGENT, **(headers or {})}, params=params,
                                auth=auth, timeout=timeout)  # fmt: skip
    except requests.RequestException as error:
        raise SourceError(type(error).__name__) from error
    if response.status_code in (401, 403):
        raise SourceError("key rejected")
    if response.status_code == 429:
        raise SourceError("rate limited")
    if response.status_code not in ok:
        raise SourceError(f"HTTP {response.status_code}")
    return response


def post(url: str, *, json: Any = None, data: dict | None = None, headers: dict[str, str] | None = None,
         timeout: float | tuple[float, float] = TIMEOUT) -> requests.Response:  # fmt: skip
    """A JSON body, or a form with data=."""
    import requests

    try:
        response = requests.post(url, json=json, data=data, headers={"User-Agent": AGENT, **(headers or {})},
                                 timeout=timeout)  # fmt: skip
    except requests.RequestException as error:
        raise SourceError(type(error).__name__) from error
    if response.status_code in (401, 403):
        raise SourceError("key rejected")
    if response.status_code == 429:
        raise SourceError("rate limited")
    if response.status_code != 200:
        raise SourceError(f"HTTP {response.status_code}")
    return response
