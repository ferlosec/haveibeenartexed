"""Local web interface and JSON API, on the standard library alone.

The page is plain HTML drawn here; no script runs in the browser. By default it listens on
loopback only. On any other address every request needs the token printed at startup, because
an open instance would let strangers spend your API quota. The startup link carries the token
once; the server swaps it for a cookie that only this site can send.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import secrets
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from . import logs
from .engine import Engine
from .targets import split
from .web import page, style

MAX_BODY = 5_000_000  # a day of logs from a quiet server
MAX_TARGETS = 50
COOKIE = "haveibeenartexed_token"
HTML = "text/html; charset=utf-8"
CSP = "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def results(engine: Engine, text: str) -> str:
    """The cards for whatever was pasted."""
    cards = []
    for target in split(text)[:MAX_TARGETS]:
        if target.kind == "log":
            local = Engine(engine.rules, offline=True)  # a pasted log is your data: local indicators only
            cards.append(page.log_card(logs.analyse(target.value, engine.rules, source="pasted log", engine=local)))
        else:
            cards.append(page.card(engine.check(target)))
    return "".join(cards)


class Handler(BaseHTTPRequestHandler):
    engine: Engine
    token: str
    server_version = "haveibeenartexed"
    sys_version = ""
    timeout = 60

    def log_message(self, *args: Any) -> None:
        """Stay quiet: access logs would record which indicators were looked up."""

    def _send(self, code: int, body: bytes, kind: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, data: Any) -> None:
        self._send(code, json.dumps(data, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def _allowed(self) -> bool:
        if self.headers.get("Sec-Fetch-Site", "none") not in ("none", "same-origin"):
            return False  # another website trying to spend your quota
        if self.token:
            given = self.headers.get("X-HaveIBeenArtexed-Token", "") or self._cookie()
            return hmac.compare_digest(given.encode(), self.token.encode())
        try:  # no token: answer loopback names only, which stops DNS rebinding
            return _loopback(urlsplit(f"//{self.headers.get('Host', '')}").hostname or "")
        except ValueError:
            return False

    def _cookie(self) -> str:
        jar = SimpleCookie()
        try:
            jar.load(self.headers.get("Cookie", ""))
        except Exception:  # a malformed cookie header is no token  # noqa: BLE001
            return ""
        return jar[COOKIE].value if COOKIE in jar else ""

    def _page(self, cards: str = "", code: int = 200, status: str = "") -> None:
        body = page.head() + page.header() + page.form(status) + cards + page.footer()
        self._send(code, body.encode(), HTML)

    def do_GET(self) -> None:
        address = urlsplit(self.path)
        if address.path == "/":
            given = parse_qs(address.query).get("token", [""])[0]
            if self.token and given and hmac.compare_digest(given.encode(), self.token.encode()):
                cookie = f"{COOKIE}={self.token}; Path=/; HttpOnly; SameSite=Strict"
                return self._send(303, b"", HTML, {"Location": "/", "Set-Cookie": cookie})
            if not self._allowed():
                return self._page(code=403, status="Open the link with the token that haveibeenartexed printed.")
            return self._page()
        if address.path == "/app.css":
            return self._send(200, style.CSS.encode(), "text/css; charset=utf-8")
        if not self._allowed():
            return self._json(403, {"error": "missing or wrong token"})
        if address.path == "/api/check":
            value = parse_qs(address.query).get("value", [""])[0]
            targets = split(value)
            if len(targets) != 1 or targets[0].kind == "log":
                return self._json(400, {"error": "send one IP address or user agent"})
            return self._json(200, self.engine.check(targets[0]).as_dict())
        return self._json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if not self._allowed():
            return self._json(403, {"error": "missing or wrong token"})
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            return self._json(413, {"error": "send at most 5 MB"})
        body = self.rfile.read(length).decode("utf-8", "replace")
        if urlsplit(self.path).path != "/check":
            return self._json(404, {"error": "not found"})
        text = parse_qs(body).get("text", [""])[0]
        if not text.strip():
            return self._page(status="Paste something to check.")
        return self._page(results(self.engine, text))


def serve(engine: Engine, host: str = "127.0.0.1", port: int = 8737) -> tuple[ThreadingHTTPServer, str]:
    token = "" if _loopback(host) else secrets.token_urlsafe(24)
    handler = type("BoundHandler", (Handler,), {"engine": engine, "token": token})
    httpd = ThreadingHTTPServer((host, port), handler)
    shown = f"[{host}]" if ":" in host else host
    url = f"http://{shown}:{httpd.server_address[1]}/" + (f"?token={token}" if token else "")
    return httpd, url
