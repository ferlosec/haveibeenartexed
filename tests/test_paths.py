from pathlib import Path

import pytest

from haveibeenartexed import paths


@pytest.fixture
def wsl(monkeypatch):
    monkeypatch.setattr(paths, "is_wsl", lambda: True)


@pytest.fixture
def linux(monkeypatch):
    monkeypatch.setattr(paths, "is_wsl", lambda: False)


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        (r"C:\Users\x\file.log", "/mnt/c/Users/x/file.log"),
        ("C:/Users/x/file.log", "/mnt/c/Users/x/file.log"),
        (r"d:\Web Logs\u_ex261210.log", "/mnt/d/Web Logs/u_ex261210.log"),
        (r'"C:\inetpub\logs\LogFiles\W3SVC1"', "/mnt/c/inetpub/logs/LogFiles/W3SVC1"),
        (r"-f C:\inetpub\logs\LogFiles\W3SVC1\\", "/mnt/c/inetpub/logs/LogFiles/W3SVC1"),
        ("--file '/var/log/nginx/access.log'", "/var/log/nginx/access.log"),
        ("--file=/var/log/nginx/access.log", "/var/log/nginx/access.log"),
        ("E:", "/mnt/e"),
    ],
)
def test_clean_under_wsl(wsl, typed, expected):
    assert paths.clean(typed) == expected


def test_windows_paths_are_left_alone_outside_wsl(linux):
    assert paths.clean(r"C:\Users\x\file.log") == r"C:\Users\x\file.log"


def test_home_is_expanded(linux, monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))  # what expanduser reads on Windows
    assert Path(paths.clean("-f ~/u_ex261210.log")) == tmp_path / "u_ex261210.log"  # Windows keeps the "/"


@pytest.mark.parametrize(
    ("typed", "is_path"),
    [
        (r"C:\logs\a.log", True),
        ("/var/log/nginx/access.log", True),
        ("~/u_ex261210.log", True),
        ("./u_ex261210.log", True),
        (r"logs\u_ex261210.log", True),
        ("-f /var/log/nginx/access.log", True),
        ("Mozilla/5.0 (compatible; ARTEX/2.1)", False),
        ("norma/0.4", False),
        ("hxxps://panel[.]example[.]net/login", False),
        ("https://example.com/login", False),
        ("203.0.113.42", False),
        ("203.0.113.0/24", False),
        ("example.com", False),
    ],
)
def test_looks_like_path(typed, is_path):
    assert paths.looks_like_path(typed) is is_path


def test_is_wsl_reads_proc_version(monkeypatch, tmp_path):
    from pathlib import Path

    version = tmp_path / "version"
    version.write_text("Linux version 6.18.58.1-microsoft-standard-WSL2", encoding="utf-8")
    real = Path

    def fake(path, *a):
        return version if str(path) == "/proc/version" else real(path, *a)

    paths.is_wsl.cache_clear()
    monkeypatch.setattr(paths, "Path", fake)
    try:
        assert paths.is_wsl() is True
    finally:
        paths.is_wsl.cache_clear()
