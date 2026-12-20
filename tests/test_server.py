import threading
import urllib.request

from haveibeenartexed.engine import Engine
from haveibeenartexed.server import serve


def test_loopback_page_and_check(rules):
    httpd, url = serve(Engine(rules, offline=True), "127.0.0.1", 0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        body = urllib.request.urlopen(url, timeout=5).read().decode()
        assert "haveibeenartexed" in body and "<script" not in body
        data = b"text=203.0.113.214%0AMozilla%2F5.0+ARTEX"
        result = urllib.request.urlopen(urllib.request.Request(url + "check", data=data), timeout=5).read().decode()
        assert "PEG TECH" in result and "user agent names ARTEX" in result
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_token_off_loopback(rules):
    httpd, url = serve(Engine(rules, offline=True), "0.0.0.0", 0)  # noqa: S104
    try:
        assert "?token=" in url
    finally:
        httpd.server_close()
