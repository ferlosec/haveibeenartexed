# Usage

**Contents:** [The menu](#the-menu) · [Command line](#command-line) · [Checking indicators](#checking-indicators) ·
[Triaging logs](#triaging-logs) · [The server check](#the-server-check) · [Your ranges](#your-ranges) ·
[Updating the sources](#updating-the-sources) · [Exports](#exports) · [Exit codes](#exit-codes) ·
[Configuration](#configuration) · [Web interface](#web-interface) · [Troubleshooting](#troubleshooting)

## The menu

`haveibeenartexed` with no arguments opens the menu. Pick an option by its key, or type an
indicator, a user agent, a log path or pasted log lines straight at the `haveibeenartexed>` prompt.

| Key | Option | Prompt |
|---|---|---|
| `1` | Check an IP, domain, URL or hash | `ioc>` one value, defanged or not |
| `2` | Check a user agent string | `ua>` the string, quoted or not |
| `3` | Triage a web server log (IIS, nginx, Apache) | `log>` a file or folder path, pasted as is (no `-f`, no quotes). Then `follow one address (Enter for all)>` |
| `4` | Check this server (read-only) | `root>` Enter for this machine, or a mounted image |
| `5` | Check my public IP ranges | `range>` such as `203.0.113.0/24` |
| `6` | Sources and API keys | every source: status, last update, rows by type, the key it needs |
| `7` | Update the sources | one change line per source, then the console searches of every scan engine you have a key for |
| `d` | Try a demo | triages the bundled sample IIS log, as option 3 does |
| `e` | Export | saves the last result as `report.html`, `timeline.csv` and `iocs.stix.json`, and prints their full paths. Shown once there is a result |
| `v` | Verdict guide | |
| `h` | Help | every option, and the command-line syntax with examples |
| `q` | Quit | |

At the main prompt:

- **A log line**, or several ended by a blank line: triaged as a log, so its address, path and
  user agent are all checked. The same works at `ua>`.
- **A path** to a file or folder: triaged as a log. A path that does not exist says
  `no such file or folder` and is not checked as an indicator.
- **Anything else**: classified as an IP, domain, URL, hash or user agent, and checked.

`m` shows the menu again, and Ctrl-C goes back one step.

## Command line

```text
haveibeenartexed [VALUE ...] [--ua STRING] [-f PATH [--ip ADDRESS]] [--demo] [--server [--root PATH]]
                 [--ranges CIDR] [--web] [--sources] [--guide] [--update] [--offline] [--online-lookups]
                 [--only NAMES] [--rules FILE] [--dump-iocs FILE [--include-context]]
                 [-o FILE] [--json] [-v] [--plain] [--version]
```

| Option | What it does |
|---|---|
| `VALUE` | IPs, domains, URLs, file hashes or user agents, defanged or not. `-` reads them, or a whole log, from stdin |
| `--ua STRING` | read a value as a user agent. Quote it: `--ua "norma/0.4"` |
| `-f, --file PATH` | a web server log, or a folder of them (the newest 30). Repeatable |
| `--ip ADDRESS` | with `-f` or `--demo` only: follow one address through the logs |
| `--demo` | triage the bundled sample IIS log, which contains an ARTEX intrusion |
| `--server` | check this server, read-only |
| `--root PATH` | with `--server` only: a mounted system drive or image |
| `--ranges CIDR` | your own public ranges, up to 1,024 addresses; comma-separated for several |
| `--web` | start the local web interface (`--host`, `--port`) |
| `--sources` | every source: status, last update, rows by type and key |
| `--guide` | what each verdict means |
| `--update` | update every source now and print what changed in each. With scan-engine keys set (Shodan, Censys, FOFA, ZoomEye, Hunter.how, Netlas, ONYPHE, Criminal IP, urlscan.io, Validin), also searches each for ARTEX consoles, which uses their credits. `-v` adds the console marker counts |
| `--shodan`, `--scans` | accepted for older scripts: `--update` already runs the searches when the keys are set |
| `--offline` | cached sources and local analysis only. Nothing touches the network |
| `--online-lookups` | let log triage and the server check send the addresses they find to the online lookups. Off by default: your logs and server stay local |
| `--only NAMES` | ask only these online lookups, such as `shodan,censys` |
| `--rules FILE` | another local rules file |
| `--dump-iocs FILE` | write the merged ARTEX indicator set: `.csv`, or `.stix.json` for a STIX 2.1 bundle |
| `--include-context` | with `--dump-iocs`: also write the shared services, marked as such |
| `-o, --output FILE` | write a report; the extension picks the format. Repeatable |
| `--json` | JSON instead of the terminal view |
| `-v, --verbose` | the detail behind every signal, and the lookups skipped for lack of a key |
| `--plain` | no colour |

`haveibeenartexed --help` prints these with examples.

## Checking indicators

Option 1, a value on the command line and the web form all take:

| Type | Accepted as | Normalised to |
|---|---|---|
| IPv4, IPv6 | `192.0.2.7`, `192[.]0[.]2[.]7` | the address |
| Domain | `c2.example.com`, `c2[.]example[.]com`, `c2(.)example{.}com`, `c2[dot]example.com` | lower case, checked against the Public Suffix List |
| URL | `https://...`, `hxxps://...`, `fxp://...`, with `[.]` and `[:]` | lower-case scheme and host, default port and fragment dropped, trailing slash removed, query kept |
| Hash | 32, 40 or 64 hex characters | lower case; reported as MD5, SHA-1 or SHA-256 |

A hit shows the evidence behind it:

```text
 LIKELY ARTEX    listed ARTEX indicator | 1 strong signal
 Listed ARTEX address  high confidence

IP           192.0.2.231
Reported by  ReversingLabs, Cisco Talos via ReversingLabs ARTEX IOCs, Cisco Talos IOCs   (2 reports, 2 feeds)
Used for     ARTEX & Forks Infrastructure
Report       https://www.reversinglabs.com/blog/...
             independent reporters agree: one level up
```

- **Reported by** names the reporters (taken from the source's own attribution, or from the
  report URL), the feeds the value came through, and how many reports and feeds agree.
- **Used for** is the reporter's own context for the value.
- **First seen** is the earliest date any report gives.
- **Report** links the primary write-up. Read it before acting on a single-source hit.

A hash lookup answers whether a file is tied to ARTEX reporting, not whether it is malware in
general.

`--json` leads every result with the fields a script needs:

```json
{"value": "c2.example.com", "type": "domain", "verdict": "likely artex", "confidence": "high",
 "reporters": ["Example Labs"], "sources": ["CipherCortex artex-iocs"], "first_seen": "2026-12-17",
 "report": "https://example.com/report", "used_for": "...", "shared_service": null, "score": "...",
 "detail": {"signals": [...], "asked": [...]}}
```

## Triaging logs

From the menu: press `3`, paste the path of a log file or a folder at `log>` (no `-f`, no quotes),
then type an address to follow or press Enter for all. A wrong path asks again.

From the command line:

```text
haveibeenartexed -f PATH [-f PATH ...] [--ip ADDRESS] [-o FILE ...] [-v]
```

| Part | Meaning |
|---|---|
| `-f PATH` | a log file, or a folder of logs. Repeat `-f` for more |
| a folder | the newest 30 files ending in `.log` or `.txt`, or with no extension, including subfolders. For IIS, point at a site's folder such as `W3SVC1`, or at `LogFiles` for every site |
| a file | any name, such as `access.log.1`. Unpack `.gz` logs first, or pipe them in: `zcat access.log.2.gz \| haveibeenartexed -` |
| paths with spaces | quote them on the command line. The menu needs no quotes |
| `--ip ADDRESS` | works only with `-f` (or a log on stdin): what that one address did |
| formats | IIS W3C (any field order, from the `#Fields:` line), nginx and Apache common or combined, also with a leading ISO-8601 time as container runtimes and collectors write it. The format is detected. Lines that are not log lines are counted and skipped |

```powershell
# Windows: one site, every site, a path with spaces
haveibeenartexed -f C:\inetpub\logs\LogFiles\W3SVC1
haveibeenartexed -f C:\inetpub\logs\LogFiles
haveibeenartexed -f "C:\Web Logs\u_ex261210.log"
```

```sh
# Linux: the current and the rotated nginx log, then one address
haveibeenartexed -f /var/log/nginx/access.log -f /var/log/nginx/access.log.1
haveibeenartexed -f /var/log/nginx/access.log --ip 198.51.100.23
```

Each client address with something to show gets its own verdict. Its IP is matched against the IP
index, and every full request URL the log can rebuild (an absolute request target, `cs-host` plus
the path, an absolute referer) against the URL indicators. A log with no readable lines gets no
verdict and exit code 2: an unreadable log is never reported as NOT ARTEXED.

| You typed | You get |
|---|---|
| `--ip 198.51.100.23` without `-f` | `--ip follows one address through a log: add -f PATH` (exit code 3) |
| `--ip example.com` | `--ip needs an IP address, such as --ip 198.51.100.23` |
| a missing path, or a path with spaces and no quotes | `cannot read …: -f takes a log file or a folder of logs; quote paths with spaces` |
| a file in another format | `no web server log lines found (IIS W3C, or nginx and Apache common or combined)`, no verdict, exit code 2 |

## The server check

```sh
haveibeenartexed --server                 # this machine, as an administrator
haveibeenartexed --server --root E:\      # a mounted image (Windows)
haveibeenartexed --server --root /mnt/e   # a mounted image (Linux, WSL)
```

Strictly read-only: it lists and hashes files, reads logs, and on Windows runs `netstat -ano` and
`wevtutil qe`. It never writes, deletes, quarantines or changes a setting. It reports:

- known webshells, payload paths and ransom notes from the local rules;
- the MD5, SHA-1 and SHA-256 of every flagged file and of every `.aspx`, `.ashx`, `.asmx`, `.php`
  and `.jsp` file under `inetpub`, `ProgramData`, `Users\Public` and `Windows\Temp` (files over
  50 MB are skipped), matched against the hash index;
- `w3wp.exe` starting `cmd`, PowerShell, `certutil`, `rundll32` or `msiexec` (Sysmon event 1, or
  Security event 4688);
- a listener on an ARTEX port, and outbound connections to addresses on the IP index or console lists;
- the server's own IIS logs, triaged as above.

With `--root`, only the files and logs are read; the live checks need the running server.

## Your ranges

```sh
haveibeenartexed --ranges 203.0.113.0/24,198.51.100.0/28
```

Every address (up to 1,024 in all) is checked against the console lists and Shodan InternetDB, and
any address of yours where an ARTEX console was seen is flagged. This finds a forgotten red-team
console, or a host of yours that has become operator infrastructure. Nothing is scanned.

## Updating the sources

Each source refreshes in the background on its own schedule (daily for most, weekly for Tranco)
when the tool starts, without making the menu wait. Option 7 and `--update` refresh every source
now and print one line each:

```text
[+] CipherCortex artex-iocs +10 (6 IPs, 4 sha256) (upstream 8185dc8, 2026-12-19)
[+] ReversingLabs ARTEX IOCs +3096 IPs
[+] ThreatFox +12 (7 domains, 5 urls)
[+] FBI FLASH-20261113-001: not modified
[+] ESET malware-ioc: no ARTEX files yet (upstream 4c1d9e2)
[!] URLhaus: failed (HTTP 503); kept the cached copy from 2026-12-19
    skipped, no key: AlienVault OTX pulses (OTX_API_KEY)
```

A download is validated before it replaces anything: it has to parse, have the expected columns
and reach the source's minimum row count. Otherwise the previous copy stays and the line says so.
`HAVEIBEENARTEXED_NO_UPDATE=1` turns the background refresh off; `--offline` never touches the
network.

## Exports

| File | For | Contents |
|---|---|---|
| `report.html` | people | the verdicts, timeline and sources, one self-contained file |
| `timeline.csv` | spreadsheets | one row per event: time (UTC), IP, event, tag, status, weight |
| `iocs.stix.json` | SIEMs and TIPs | a STIX 2.1 bundle of the indicators the check found |
| `report.json` | scripts | everything, including every signal and the sources asked |

`e` in the menu writes the first three into a new `haveibeenartexed-<date>-<time>/` folder; `-o`
writes any of them. Both print absolute paths. On a server, write reports outside the web root.

`--dump-iocs FILE` writes the whole merged ARTEX indicator set rather than one check's findings:
one row per (type, value) with confidence, reporters, report count, sources, first seen, use and
report link. Shared services are left out, because blocking a model API or a public DNS service
breaks legitimate traffic; `--include-context` adds them with a `shared_service` column saying why.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | no signal, or POSSIBLE ARTEX |
| `1` | LIKELY ARTEX, PROBABLY ARTEXED or ARTEX KNOCKED |
| `2` | ARTEX OPERATOR or ARTEXED; also a log with no readable lines |
| `3` | a usage error |

With several checks in one run, the highest code wins.

## Configuration

| Setting | Where |
|---|---|
| API keys | environment variables, or `[keys]` in `~/.config/haveibeenartexed/config.toml` (`%USERPROFILE%\.config\haveibeenartexed\` on Windows). See [sources.md](sources.md#api-keys) |
| Cache | `~/.cache/haveibeenartexed/` (or `$XDG_CACHE_HOME`): one folder per source with its `meta.json`, and `index.pickle`, the built index (safe to delete) |
| More feeds | `[[upstream_feeds]]` in `config.toml`, in the ThreatDefence column format, `https` only |
| Local rules | `rules/iocs.toml` ships with the tool. A copy in `~/.config/haveibeenartexed/iocs.toml` wins when newer; `--rules FILE` overrides both. See [rules.md](rules.md) |
| Colour | `--plain`, or the `NO_COLOR` environment variable |

## Web interface

```sh
haveibeenartexed --web
```

serves a local page at `http://127.0.0.1:8737/` in the same design as the terminal (`--port` for
another port). Paste IPs, domains, URLs, hashes, user agents or log lines and press Check. The
page runs no JavaScript and stores nothing.

It listens on your own machine by default. With `--host 0.0.0.0`, every request needs the token
printed at startup, because an open instance would let anyone spend your API quota.
`GET /api/check?value=...` returns one verdict as JSON.

## Troubleshooting

| Problem | What to do |
|---|---|
| `haveibeenartexed: command not found` after installing | `pipx ensurepath`, then open a new terminal |
| The block letters look broken | the terminal font lacks box-drawing characters: use Windows Terminal or a font such as Cascadia Mono |
| `-v` lists a lookup as "not checked (no key)" | add its key, see [sources.md](sources.md#api-keys) |
| A source says "rate limited" | wait, or add a key. For the vendor repositories, set `GITHUB_TOKEN` |
| A source keeps "failed" | its cached copy, or the bundled snapshot, is still used. Check that `api.github.com`, `raw.githubusercontent.com`, `aof.s4.nz`, `www.ic3.gov` and the abuse.ch API hosts are reachable |
| "no web server log lines found" | the file is not IIS W3C, or nginx and Apache common or combined |
| The server check finds no logs | it reads only `C:\inetpub\logs\LogFiles`. Triage logs elsewhere with `-f PATH` |
| The process lineage is empty | neither Sysmon nor process creation auditing (event 4688) is on |
| A known-good value is flagged | add it to `[[suppress]]` in your rules, and [report the false positive](https://github.com/ferlosec/haveibeenartexed/issues/new/choose) |
| The web page asks for a token | it listens beyond your machine; open the link `--web` printed |
