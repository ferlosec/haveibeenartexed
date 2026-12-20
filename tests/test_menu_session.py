"""The interactive menu, end to end, in a real terminal: the installed command under pexpect.
POSIX only (pexpect needs a pty). Offline, with an empty cache, on the bundled data."""

import os
import re
import shutil
import sys

import pytest

from .conftest import ROOT

pexpect = pytest.importorskip("pexpect")
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="pexpect needs a pty")

LOG = str(ROOT / "src" / "haveibeenartexed" / "data" / "demo" / "u_ex261210.log")
PROMPT = "haveibeenartexed> "


@pytest.fixture
def session(tmp_path):
    command = shutil.which("haveibeenartexed", path=os.path.dirname(sys.executable)) or shutil.which("haveibeenartexed")
    if not command:
        pytest.skip("the haveibeenartexed command is not installed in this environment")
    env = {**os.environ, "XDG_CACHE_HOME": str(tmp_path / "cache"), "HAVEIBEENARTEXED_NO_UPDATE": "1",
           "HOME": str(tmp_path), "COLUMNS": "140", "LINES": "60", "NO_COLOR": "1", "TERM": "xterm"}  # fmt: skip
    child = pexpect.spawn(command, ["--offline"], env=env, cwd=str(tmp_path), encoding="utf-8", timeout=30,
                          dimensions=(60, 140))  # fmt: skip
    child.expect_exact(PROMPT)
    yield child, tmp_path
    if child.isalive():
        child.terminate(force=True)


def answer(child, *lines, until=PROMPT):
    for line in lines:
        child.sendline(line)
    child.expect_exact(until)
    return re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\r", "", child.before)


def test_menu_walkthrough(session):
    child, home = session
    out = answer(child, "1", "flash-panel.example.net")
    assert "Domain" in out and ("NO ARTEX SIGNAL" in out or "ARTEX" in out)
    out = answer(child, "1", "0" * 64)
    assert "SHA-256" in out and "malware answer" not in out
    out = answer(child, "1", "192.0.2.1")
    assert "NO ARTEX SIGNAL" in out and "private or reserved address" in out
    out = answer(child, "2", "Mozilla/5.0 (compatible; ARTEX/2.1)")
    assert "ARTEX" in out and "UA" in out
    out = answer(child, "3", LOG, "")
    assert "ARTEXED" in out
    out = answer(child, "d")
    assert "ARTEXED" in out
    out = answer(child, "e")
    assert "saved " in out and str(home) in out  # absolute paths
    assert list(home.glob("haveibeenartexed-*/report.html"))
    out = answer(child, "6")
    assert "ThreatFox" in out and "Tranco" in out and "needs a key" in out
    out = answer(child, "7")
    assert "offline" in out
    child.sendline("q")
    child.expect(pexpect.EOF)
    child.close()
    assert child.exitstatus == 0
