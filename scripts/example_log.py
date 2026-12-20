"""Write the demo log, src/haveibeenartexed/data/demo/u_ex261210.log: a synthetic IIS log on documentation addresses (RFC 5737).

A person browsing (192.0.2.10), a mass scanner (203.0.113.77), and an agent-driven NemesIIS
attack (198.51.100.23): recon bursts with think pauses, an exploit, a follow-up a second later,
then a webshell that answers.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "src" / "haveibeenartexed" / "data" / "demo" / "u_ex261210.log"
FIELDS = (
    "date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) "
    "sc-status sc-substatus sc-win32-status time-taken"
)
BROWSER = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)
AGENT = "Mozilla/5.0 (compatible; ARTEX/2.1)"


def line(when: datetime, ip: str, method: str, stem: str, query: str, agent: str, status: int) -> str:
    return f"{when:%Y-%m-%d %H:%M:%S} 10.0.0.5 {method} {stem} {query} 443 - {ip} {agent.replace(' ', '+')} - {status} 0 0 12"


def main() -> None:
    rows = ["#Software: Microsoft Internet Information Services 10.0", "#Version: 1.0", "#Date: 2026-12-10 00:00:00",
            f"#Fields: {FIELDS}"]  # fmt: skip
    start = datetime(2026, 12, 10, 8, 0, 0)
    for i in range(12):
        rows.append(
            line(start + timedelta(minutes=7 * i), "192.0.2.10", "GET", f"/products/{i}.aspx", "-", BROWSER, 200)
        )
    for i in range(30):
        rows.append(line(start + timedelta(hours=1, seconds=i), "203.0.113.77", "GET", f"/admin{i}/", "-",
                         "Mozilla/5.0 zgrab/0.x", 404))  # fmt: skip
    when, ip = start + timedelta(hours=2), "198.51.100.23"
    recon = ("/.env", "/web.config", "/appsettings.json", "/admin/", "/backup/", "/api/", "/upload/", "/config.xml",
             "/aspnet_client/", "/owa/", "/ecp/", "/test.aspx", "/login.aspx", "/.git/config", "/debug/", "/old/",
             "/bin/", "/temp/", "/files/", "/install/")  # fmt: skip
    for burst in range(5):
        for k in range(4):
            rows.append(line(when + timedelta(seconds=k), ip, "GET", recon[burst * 4 + k], "-", AGENT, 404))
        when += timedelta(seconds=14)
    rows.append(line(when, ip, "POST", "/upload.aspx", "p=NEMESIIS-7f3a", AGENT, 500))
    when += timedelta(seconds=1)
    rows.append(line(when, ip, "GET", "/aspnet_client/w3f9a21c7.aspx", "cmd=whoami", AGENT, 200))
    when += timedelta(seconds=2)
    rows.append(line(when, ip, "POST", "/aspnet_client/w3f9a21c7.aspx", "-", AGENT, 200))
    OUT.write_text("\n".join(rows) + "\n")


if __name__ == "__main__":
    main()
