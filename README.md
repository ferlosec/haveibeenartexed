![HaveIBeenArtexed: ARTEX infrastructure and activity checker](https://raw.githubusercontent.com/ferlosec/haveibeenartexed/main/docs/images/haveibeenartexed.png)

[![ci](https://github.com/ferlosec/haveibeenartexed/actions/workflows/ci.yml/badge.svg)](https://github.com/ferlosec/haveibeenartexed/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-e5484d)
[![MIT licence](https://img.shields.io/badge/licence-MIT-e5484d)](https://github.com/ferlosec/haveibeenartexed/blob/main/LICENSE)
![Server check: read-only](https://img.shields.io/badge/server%20check-read--only-e5484d)
![Lookups: passive](https://img.shields.io/badge/lookups-passive-e5484d)

HaveIBeenArtexed checks IP addresses, user agents, web server logs and IIS servers for traces
of ARTEX activity, and tells you whether you were hit.

```sh
pipx install git+https://github.com/ferlosec/haveibeenartexed
```

## Try it

```sh
haveibeenartexed --demo
```

This triages a sample IIS log that ships with the tool. It contains a full ARTEX intrusion on
documentation addresses: recon sweep, exploit, webshell.

![Log triage](https://raw.githubusercontent.com/ferlosec/haveibeenartexed/main/docs/images/log-triage.png)

**Contents:** [What is HaveIBeenArtexed?](#what-is-haveibeenartexed) ·
[Screenshots](#screenshots) ·
[Features](#features) ·
[Example output](#example-output) ·
[Requirements](#requirements) ·
[Installation](#installation) ·
[Getting started](#getting-started) ·
[Running in WSL](#running-in-wsl) ·
[Without keys](#without-keys) ·
[API keys](#api-keys) ·
[Interactive menu](#interactive-menu) ·
[Typical command lines](#typical-command-lines) ·
[Triaging logs](#triaging-logs) ·
[Verdicts](#verdicts) ·
[What it looks at](#what-it-looks-at) ·
[Indicator feeds](#indicator-feeds) ·
[Usage](#usage) ·
[Exports](#exports) ·
[Configuration](#configuration) ·
[Web interface](#web-interface) ·
[Before you use it on a live case](#before-you-use-it-on-a-live-case) ·
[Troubleshooting](#troubleshooting) ·
[Author](#author) ·
[Contributing and licence](#contributing-and-licence)

## What is HaveIBeenArtexed?

ARTEX is an open-source agentic offensive framework. Threat actors use it to automate recon,
exploitation and post-exploitation: the operator sets a target and a goal, and the agents do the
rest. The FBI described its use in a [FLASH alert](https://www.ic3.gov/csa/2026/261113.pdf), and
Microsoft documented it in [its report on ARTEX abuse by Storm-0940 and other
actors](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

HaveIBeenArtexed answers one question, **was I hit?**, and the ones that follow from it:

| You give it | It tells you |
|---|---|
| an **IP address** | whether it is ARTEX infrastructure: a listed console, a console fingerprint, the Sub2API gateway, a reused operator certificate |
| a **user agent** | whether it is a known ARTEX user agent from the merged feeds, or names an agentic pentest framework, also disguised |
| a **web server log** (IIS, nginx, Apache) | whether ARTEX got in, a timeline of the attack, and a verdict for each attacking address |
| **the server itself**, or a mounted image | webshells, dropped payloads, ransomware, shells started by `w3wp.exe`, and a listening ARTEX console |
| **your public IP ranges** | whether any of your own addresses runs an ARTEX console or is on a console list |

Every verdict lists its evidence and the source behind it.

## Screenshots

Design mockups with example data on documentation addresses (RFC 5737). The main menu, an IP
checked against all sources, and the verdict guide:

![Main menu](https://raw.githubusercontent.com/ferlosec/haveibeenartexed/main/docs/images/main-menu.png)

![IP verdict](https://raw.githubusercontent.com/ferlosec/haveibeenartexed/main/docs/images/ip-verdict.png)

![Verdict guide](https://raw.githubusercontent.com/ferlosec/haveibeenartexed/main/docs/images/verdict-guide.png)

## Features

- **Stacked evidence, not single indicators.** IPs rotate and anyone can set any user agent. A
  single signal never decides. Signals are grouped by kind, and the verdict rises only when
  independent kinds agree. See [docs/detection.md](https://github.com/ferlosec/haveibeenartexed/blob/main/docs/detection.md).
- **8,300+ indicators out of the box, updated daily.** Three aggregated feeds plus the FBI and
  Talos lists ship with the tool. ThreatFox, URLhaus, OTX, ReversingLabs and Unit 42 are added on
  the first update. Everything is merged into one index: when feeds agree, every
  source is listed on the hit. See [Indicator feeds](#indicator-feeds).
- **Knows the exposed consoles.** Over 4,000 addresses where Shodan or Censys recorded an ARTEX
  console. A sighting in the last 30 days makes an address an ARTEX operator; an older one is a
  weak lead, because hosting addresses get reassigned.
- **Guards against false positives.** Generic clients such as `python-requests` and `curl`,
  legitimate services such as `dnslog.cn`, and broad heuristic patterns never decide a verdict
  on their own. The ArtexeAtlasBot crawler is suppressed by default, wherever its name appears in
  the user agent.
- **Recognises the console itself.** It matches the ARTEX console's page title, favicon and
  certificate, and the Sub2API gateway on a second port, in what Shodan and Censys recorded.
- **Recognises the agent's behaviour.** Agents don't browse like people. Bursts of tool calls
  split by pauses while the model thinks, a follow-up one second after the exploit, sweeps for
  paths, configs and `.env` files.
- **Sees through disguises.** Framework names in user agents are found through separators,
  case and digit swaps (`4.R.T.3.X`), alongside scanners and AI agent libraries.
- **Log triage.** An IIS, nginx or Apache log gives a verdict, a timeline of the attack and a
  verdict for each attacking address. `--demo` shows it on a bundled sample.
- **A read-only server check.** It looks for webshells, ARTEX payloads, Mallox ransomware,
  `w3wp.exe` starting a shell and a listening ARTEX console, and triages the server's own IIS logs.
- **Your own ranges.** Checks up to 1,024 of your addresses for ARTEX consoles, passively.
- **Works without keys.** The rules, Shodan InternetDB, GreyNoise and OTX need no account.
- **Exports.** `report.html` for people, `timeline.csv` for a spreadsheet,
  `iocs.stix.json` (STIX 2.1) for a SIEM, `report.json` for scripts.
- **Sourced and dated.** Every hit prints the indicator, its confidence, the upstream context,
  the original source (such as "Microsoft via ThreatDefence feed") and a link.
- **A web page without JavaScript.** `haveibeenartexed --web` serves a local page in the same design.

## Example output

The bundled demo log, with no API keys and no colour:

```text
$ haveibeenartexed --plain --offline --demo
Demo: a sample IIS log with an ARTEX intrusion (documentation IPs)
[+] 65 requests | 3 IPs | 2026-12-10 08:00 to 10:01 UTC
[!] the X-P header is not logged, so loader deliveries cannot be seen

 ARTEXED    ARTEX got in: recon, exploit, then a webshell

Timeline   10:00:00  198.51.100.23  user agent names an agentic pentest framework
           10:00:00  198.51.100.23  20 recon requests in 1 min: paths, configs, .env  recon sweep
           10:01:10  198.51.100.23  exploit attempt on /upload.aspx                   500
           10:01:11  198.51.100.23  follow-up command 1 s later                       agent speed
           10:01:11  198.51.100.23  GET /aspnet_client/w3f9a21c7.aspx, new webshell   200

Sources    198.51.100.23   LIKELY ARTEX   NemesIIS exploit marker, webshell answered, new page after exploit,
                                          agent timing
           203.0.113.77    scanner        recon sweep, machine speed, probes only 4xx
```

The exit code is `2`. The same triage runs from the menu with `d`, followed by an `Export` row:
press `e` to save the reports.

Note that the attacker is **likely ARTEX**, not an **ARTEX operator**. Its behaviour and user
agent point to ARTEX, but only a console fingerprint on the address itself confirms it. Without
`--offline`, the attacking addresses are also looked up in the sources. With Shodan or Censys
keys, a console fingerprint can raise the verdict to ARTEX OPERATOR.

## Requirements

- Python 3.11 or later, on Windows, Linux or macOS
- Network access to the threat-intelligence services, for lookups (not needed with `--offline`)
- For the server check: run it on the IIS server as an administrator, or point `--root` at a
  mounted copy of its system drive

## Installation

With [pipx](https://pipx.pypa.io), which keeps it apart from other Python tools:

```sh
pipx install git+https://github.com/ferlosec/haveibeenartexed
```

Or with pip:

```sh
pip install git+https://github.com/ferlosec/haveibeenartexed
```

From a checkout, for development:

```sh
git clone https://github.com/ferlosec/haveibeenartexed
cd haveibeenartexed
python -m venv .venv && . .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

On WSL or Ubuntu, install pipx from apt, then install from a checkout:

```sh
sudo apt install -y pipx
pipx ensurepath                      # then open a new terminal
git clone https://github.com/ferlosec/haveibeenartexed
cd haveibeenartexed
pipx install --force .
```

To update it later, from the same folder:

```sh
git pull && pipx install --force .
```

## Getting started

Run it without arguments to open the menu:

```sh
haveibeenartexed
```

Pick an option by its key, or type an IP address, user agent or log path directly at the
prompt. Press `d` to see a triage on the bundled sample log.

On an IIS server, the two checks that answer "was I hit?" are the log triage and the server check:

```powershell
haveibeenartexed -f C:\inetpub\logs\LogFiles\W3SVC1          # (Windows)
haveibeenartexed -f /mnt/c/inetpub/logs/LogFiles/W3SVC1      # (WSL)
haveibeenartexed --server
```

## Running in WSL

HaveIBeenArtexed runs in WSL (Windows Subsystem for Linux) as it does on any Linux. Your Windows
drives are under `/mnt`: `C:\` is `/mnt/c`, `D:\` is `/mnt/d`.

- **`C:\` paths are converted automatically.** Paste `C:\Users\<you>\Downloads\u_ex261210.log`
  at the `log>` prompt and it reads `/mnt/c/Users/<you>/Downloads/u_ex261210.log`. The same works
  with `-f`, if you quote the path so the shell keeps the backslashes.
- Or type the WSL path yourself:

```sh
haveibeenartexed -f /mnt/c/Users/<you>/Downloads/u_ex261210.log
```

- `~` is your WSL home, not your Windows one: `~/u_ex261210.log` is `/home/<you>/u_ex261210.log`.
- The server check (`--server`, option 4) looks at the WSL system itself. To check the Windows
  server, run HaveIBeenArtexed on Windows, or point `--root` at the drive: `--root /mnt/c`.

## Without keys

Without any keys, HaveIBeenArtexed still uses its own rules (known addresses, operator ranges,
exploit markers, webshells and payloads), Shodan InternetDB (open ports and CVE matches),
GreyNoise community (mass scanner or not) and AlienVault OTX (pulses). Log triage and the
server check need no keys at all.

## API keys

Keys add the strongest evidence: the console fingerprints that Shodan and Censys recorded.
Every source here has a free tier except Spur.

| Source | Adds | Free key | Environment variable |
|---|---|---|---|
| Shodan | console title, favicon and certificate per port | [sign up](https://account.shodan.io/register) | `SHODAN_API_KEY` |
| Censys | the same, plus Censys's ARTEX and ScopeWeaver labels | [sign up](https://accounts.censys.io/register) | `CENSYS_API_TOKEN` |
| AbuseIPDB | abuse reports and their categories | [sign up](https://www.abuseipdb.com/register) | `ABUSEIPDB_API_KEY` |
| abuse.ch | ThreatFox lookups, and the ThreatFox and URLhaus feeds | [sign up](https://auth.abuse.ch) | `ABUSECH_AUTH_KEY` |
| Spur | VPN, residential proxy, or the operator's own box | paid | `SPUR_TOKEN` |
| GreyNoise | higher limits | optional | `GREYNOISE_API_KEY` |
| AlienVault OTX | higher limits, and the OTX pulse feed | optional | `OTX_API_KEY` |

Set them as environment variables, or put them in `~/.config/haveibeenartexed/config.toml`:

```toml
[keys]
shodan = "..."
censys = "..."
abuseipdb = "..."
```

Option 6 in the menu, or `haveibeenartexed --sources`, shows which sources are ready. A source
skipped for lack of a key is listed under a result only with `-v`. Details are in
[docs/sources.md](https://github.com/ferlosec/haveibeenartexed/blob/main/docs/sources.md).

## Interactive menu

| Key | Option | Asks for |
|---|---|---|
| `1` | Check an IP address | `ip>` an address |
| `2` | Check a user agent string | `ua>` the string |
| `3` | Triage a web server log (IIS, nginx, Apache) | `log>` the path of a file or a folder of logs, pasted as is: no `-f`, no quotes needed. A wrong path asks again; Enter goes back. Then `follow one address (Enter for all)>` |
| `4` | Check this server (read-only) | `root>` Enter for this machine, or a mounted image |
| `5` | Check my public IP ranges | `range>` such as `203.0.113.0/24` |
| `6` | Sources and API keys | |
| `7` | Update detection rules: the indicator feeds, one line of changes per feed | with a Shodan key: whether to run the published Shodan queries |
| `d` | Try a demo: triage the bundled sample IIS log, as option 3 does | |
| `e` | Export: save the last result as `report.html`, `timeline.csv` and `iocs.stix.json`. Shown in the footer once there is a result | |
| `v` | Verdict guide | |
| `h` | Help: every option, and the command-line syntax with examples | |
| `q` | Quit | |

At `haveibeenartexed>` you can also type input directly:

- **A log line**, or several ended by a blank line, also at `ua>`: triaged as a log, so its
  address, path and user agent are all checked.
- **A log path**: triaged straight away. A path that does not exist says `no such file or
  folder`, and is not checked as an indicator.
- **Anything else**: checked as an indicator.

`m` shows the menu again, and Ctrl-C goes back.

## Typical command lines

```sh
# The bundled sample log, to see what a hit looks like
haveibeenartexed --demo

# An IP address, defanged is fine, or several at once
haveibeenartexed 203.0.113.42
haveibeenartexed 203.0.113[.]42 198.51.100.23

# A user agent
haveibeenartexed --ua "Mozilla/5.0 (compatible; ARTEX/2.1)"

# A log, or the newest 30 logs in a folder, then one address through them
# (more in "Triaging logs" below)
haveibeenartexed -f u_ex261210.log
haveibeenartexed -f C:\inetpub\logs\LogFiles\W3SVC1 --ip 198.51.100.23       # (Windows)
haveibeenartexed -f /mnt/c/inetpub/logs/LogFiles/W3SVC1 --ip 198.51.100.23   # (WSL)

# This server, or a mounted image, read-only
haveibeenartexed --server
haveibeenartexed --server --root E:\        # (Windows)
haveibeenartexed --server --root /mnt/e     # (WSL)

# Your own ranges
haveibeenartexed --ranges 203.0.113.0/24

# Reports
haveibeenartexed -f W3SVC1 -o report.html -o timeline.csv -o iocs.stix.json

# In a script: JSON on stdout, the exit code says how bad
haveibeenartexed --json 203.0.113.42 > verdict.json
```

`haveibeenartexed --help` lists every option with these examples, and `h` in the menu shows
the same syntax.

## Triaging logs

You can triage a log from the menu or from the command line. They take the path differently:
**`-f` is for the command line only.**

### From the menu

1. Run `haveibeenartexed` with nothing else.
2. Press `3`.
3. At `log>`, paste the path of a log file or a folder of logs. No `-f`, no quotes needed.
4. At `follow one address (Enter for all)>`, type an address, or press Enter for everyone.

```text
haveibeenartexed> 3
log> /mnt/c/inetpub/logs/LogFiles/W3SVC1
```

A wrong path shows the error and asks again, and an empty line goes back to the main prompt. A
path typed straight at `haveibeenartexed>` is triaged too. To save the reports, press `e` after
the triage.

### From the command line

```text
haveibeenartexed -f PATH [-f PATH ...] [--ip ADDRESS] [-o FILE ...] [-v]
```

`-o` writes reports, and the file name picks the format: `report.html`, `timeline.csv`,
`iocs.stix.json` or `report.json`. `-o` is command line only; in the menu, use `e`.

```sh
haveibeenartexed -f u_ex261210.log -o report.html -o timeline.csv -o iocs.stix.json
```

| Part | Meaning |
|---|---|
| `-f PATH` | a log file, or a folder of logs. Repeat `-f` for more files or folders |
| a folder | the newest 30 files ending in `.log` or `.txt`, or with no extension, in the folder and its subfolders. For IIS, point at a site's folder such as `W3SVC1`, or at `LogFiles` for every site |
| a file | any name, such as `access.log.1`. Compressed (`.gz`) logs are not read: unpack them first |
| paths with spaces | quote them on the command line. The menu needs no quotes |
| `--ip ADDRESS` | only works together with `-f` (or a log on stdin): shows what that one address did |
| `-` | reads a log from standard input instead of a file |
| formats | IIS W3C (any field order, read from the `#Fields:` line), and nginx or Apache common or combined, also with a leading ISO-8601 time as `docker logs --timestamps`, Kubernetes and most collectors write it (that time is used). The format is detected, not chosen. Lines that are not log lines are counted and skipped |

```powershell
# (Windows): one site, all sites, a file with spaces in its path
haveibeenartexed -f C:\inetpub\logs\LogFiles\W3SVC1
haveibeenartexed -f C:\inetpub\logs\LogFiles
haveibeenartexed -f "C:\Web Logs\u_ex261210.log"
```

```sh
# (WSL): the same three
haveibeenartexed -f /mnt/c/inetpub/logs/LogFiles/W3SVC1
haveibeenartexed -f /mnt/c/inetpub/logs/LogFiles
haveibeenartexed -f "/mnt/c/Web Logs/u_ex261210.log"
```

```sh
# Linux: the current and the rotated nginx log, one address, a log piped in
haveibeenartexed -f /var/log/nginx/access.log -f /var/log/nginx/access.log.1
haveibeenartexed -f /var/log/nginx/access.log --ip 198.51.100.23
zcat /var/log/nginx/access.log.2.gz | haveibeenartexed -
```

Common mistakes, and what the tool says:

| You typed | You get |
|---|---|
| `--ip 198.51.100.23` without `-f` | `--ip follows one address through a log: add -f PATH` (exit code 3) |
| `--ip example.com` | `--ip needs an IP address, such as --ip 198.51.100.23` |
| a path that does not exist, or a path with spaces and no quotes | `cannot read …: -f takes a log file or a folder of logs; quote paths with spaces` |
| `-f /var/log/nginx/access.log` at the menu's `log>` prompt | it works: the `-f` is dropped, but you only need the path there |
| a file in another format | `no web server log lines found (IIS W3C, or nginx and Apache common or combined)`, no verdict, exit code 2 |

## Verdicts

There are two scales: one for what is yours, and one for someone else's address or user agent.

**Your server, logs or IP ranges**

| Verdict | Meaning |
|---|---|
| **ARTEXED** | ARTEX got in: an exploit worked, commands ran or a webshell answered |
| **PROBABLY ARTEXED** | ARTEX traffic plus a success signal that can't be fully confirmed |
| **ARTEX KNOCKED** | ARTEX probed you, but nothing got through |
| **NOT ARTEXED** | no ARTEX signals in what was checked |

**An IP address or user agent**

| Verdict | Meaning |
|---|---|
| **ARTEX OPERATOR** | ARTEX console confirmed: a fingerprint (title, favicon, cert, Sub2API) or a console list sighting in the last 30 days |
| **LIKELY ARTEX** | a high-confidence indicator, or a medium one plus a second signal |
| **POSSIBLE ARTEX** | one weak signal only, such as an ARTEX management console port open |
| **NO ARTEX SIGNAL** | nothing links it to ARTEX |

Each signal is **strong**, **medium**, **weak** or **context**. Context (hosting, abuse reports,
scanner noise) never changes a verdict, but it shows how urgent a hit is.

The exit code follows the verdict:

| Code | Meaning |
|---|---|
| `0` | no signal, or a weak lead (POSSIBLE ARTEX) |
| `1` | LIKELY ARTEX, PROBABLY ARTEXED or ARTEX KNOCKED |
| `2` | ARTEX OPERATOR or ARTEXED; also a log with no readable lines |
| `3` | a usage error |

With several checks in one run, the highest code wins.

A log with no readable lines gets no verdict, so an unreadable log is never reported as NOT
ARTEXED.

## What it looks at

| Check | Evidence |
|---|---|
| IP | the feeds' addresses and ranges; the console lists (ThreatDefence exposure list, CipherCortex hosts, your own Shodan search); console page title, favicon, certificate, API routes and Sub2API gateway (Shodan, Censys); Censys threat labels; the ARTEX management console, traffic proxy and Sub2API ports; known operator ranges; pulses and IOC feeds about ARTEX; mass scanner or targeted; hosting, VPN or proxy; abuse reports |
| User agent | the feeds' exact values, prefixes and wildcards (`artex/*`); ARTEX, AntiFox, ScopeWeaver, CyberStrikeAI and HexStrike, also disguised; scanners and HTTP libraries; AI agent libraries; browser strings no browser sends |
| Log | the feeds' URI strings, strings, file names and headers; ARTEX probe paths and login names; ARTEX exploit markers; the X-P loader header (when logged); webshells answering; a new page answering right after an exploit; recon sweeps; agent rhythm; machine-speed follow-ups; the norma fetch pattern (GET only, no static assets); user-agent rotation. An attacking address that is also on a console list goes up one level |
| Server | known webshells and payload paths, the feeds' file names and paths, `.q7x` and `.rox` files, ransom notes, `w3wp.exe` starting a shell (Sysmon or Security log), a listener on an ARTEX port, and the server's own IIS logs |

How each one is scored, and why, is in
[docs/detection.md](https://github.com/ferlosec/haveibeenartexed/blob/main/docs/detection.md).

## Indicator feeds

HaveIBeenArtexed builds on public ARTEX intelligence. Thank you to everyone who publishes it.

**Aggregated feeds.** No key needed, checked by commit, a snapshot ships with the tool.

| Feed | What it gives | Key | Licence |
|---|---|---|---|
| [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | ARTEX indicators (`iocs/indicators.csv`), the exposed-console list and the ARTEX proxy pool (`exposure/`), and the published Shodan queries | none | MIT, © ThreatDefence Pty Ltd and contributors |
| [AOF User-Agent Tracker](https://github.com/SakshamInABox/aof-ua-tracker) | ARTEX user agents, exact and wildcard, with how each was chosen (hard-coded or picked at run time) | none | MIT, © SakshamInABox and contributors |
| [CipherCortex artex-iocs](https://github.com/CipherCortex/artex-iocs) | a daily sweep of public ARTEX reporting: addresses, paths, markers, user agents and console hosts | none | MIT, © Cipher Cortex |

**Direct feeds.** First-hand addresses and user agents. They keep working when an aggregator is
late.

| Feed | What it gives | Key | Licence |
|---|---|---|---|
| [abuse.ch ThreatFox](https://threatfox.abuse.ch/browse/tag/ARTEX/) | addresses tagged ARTEX (ip:port), with malware, reporter, first and last seen | `ABUSECH_AUTH_KEY` | CC0 |
| [abuse.ch URLhaus](https://urlhaus.abuse.ch/browse/tag/ARTEX/) | the addresses that served URLs tagged ARTEX | `ABUSECH_AUTH_KEY` | CC0 |
| [AlienVault OTX](https://otx.alienvault.com) | addresses from pulses about ARTEX, credited by pulse name and author | `OTX_API_KEY` | OTX terms, cache only |
| [FBI FLASH 20261113-001](https://www.ic3.gov/csa/2026/261113.pdf) | the addresses in the IOC CSV published with the alert | none | US government work, no copyright |
| [ReversingLabs ARTEX IOCs](https://3375217.fs1.hubspotusercontent-na1.net/hubfs/3375217/ReveringLabs_IOCs_artex.csv) | addresses, with who else reported each | none | cache only |
| [Cisco Talos IOCs](https://github.com/Cisco-Talos/IOCs/blob/main/2026/11/artex-and-beyond.txt) | the ARTEX and beyond address list | none | CC0 |
| [Unit 42 timely threat intel](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel) | every write-up with ARTEX in its name: addresses and user agents. New write-ups are picked up automatically | none | GPL-3.0, cache only |

One free abuse.ch Auth-Key ([auth.abuse.ch](https://auth.abuse.ch)) covers both abuse.ch
feeds. The abuse.ch exports have needed a key since 21 October 2026, so the feeds use the API.
A feed without its key is skipped quietly. Option 6 shows what it needs.

- **Merged.** The same type and value from several feeds is one indicator. The highest
  confidence wins, and every source is listed on the hit.
- **Agreement counts, re-publishing does not.** A Talos, ReversingLabs, URLhaus or OTX entry is medium on its own and becomes high when an independent source lists the same
  value. CipherCortex re-publishing a Talos address is not a second source. Two OTX pulses are.
- **Confidence.** High is strong, medium is medium, low is weak. ThreatFox confidence 75 and up
  is high, 50 to 74 medium, below that low. FBI and Unit 42 entries are high. Low rows are kept
  as weak signals. An indicator whose review date has passed is
  shown as history, not evidence.
- **Up to date.** On start, if the cache is more than a day old, the feeds update in the
  background with a 10 second timeout, so the menu never waits. A feed whose commit or content
  has not changed is left alone. Option 7 and `--update` update now and print one line per feed,
  such as `ThreatFox +212 (212 IPs)`.
- **Checked before use.** A download is kept only if it parses: the right columns, enough rows
  (100 for ThreatDefence, 50 for AOF, 1,000 for CipherCortex, 500 for ReversingLabs, 100 for
  Talos, 10 for the FBI), and valid addresses. An empty answer from abuse.ch is valid.
  Otherwise the old copy stays and you are told.
- **Works offline.** Snapshots ship only where the licence allows it: the three aggregations,
  the FBI CSV and the Talos list. The rest are cached after the first update. `--offline` never
  touches the network.
- **Your own Shodan key, optionally.** With a Shodan key, option 7 (or `--update --shodan`) can
  also run ThreatDefence's published ARTEX queries through the Shodan search API and add new
  consoles to your local list. Each query uses query credits, and the filters may need a paid
  Shodan plan. HaveIBeenArtexed never fetches shodan.io web pages.

Local additions and overrides are in
[rules/iocs.toml](https://github.com/ferlosec/haveibeenartexed/blob/main/rules/iocs.toml); see
[docs/rules.md](https://github.com/ferlosec/haveibeenartexed/blob/main/docs/rules.md).

## Usage

```text
haveibeenartexed [VALUE ...] [--ua STRING] [-f PATH [--ip ADDRESS]] [--demo] [--server [--root PATH]]
                 [--ranges CIDR] [--web] [--sources] [--guide] [--update [--shodan]] [--offline]
                 [--only NAMES] [--rules FILE] [-o FILE] [--json] [-v] [--plain] [--version]
```

| Option | What it does |
|---|---|
| `VALUE` | IP addresses or user agents. `-` reads them, or a whole log, from stdin |
| `--ua STRING` | read a value as a user agent. Quote it: `--ua "norma/0.4"` |
| `-f, --file PATH` | a web server log, or a folder of them (the newest 30). Repeatable. See [Triaging logs](#triaging-logs) |
| `--demo` | triage the bundled sample IIS log, which contains an ARTEX intrusion |
| `--ip ADDRESS` | with `-f` or `--demo` only: follow one address through the logs |
| `--server` | check this server, read-only |
| `--root PATH` | with `--server` only: a mounted system drive or image |
| `--ranges CIDR` | check your own public ranges, up to 1,024 addresses; comma-separated for more than one |
| `--web` | start the local web interface (`--host`, `--port`) |
| `--sources` | show which sources are ready, and the rules' age |
| `--guide` | show what each verdict means |
| `--update` | update the indicator feeds now and print what changed in each |
| `--shodan` | with `--update`: also run the published ARTEX Shodan queries with your key (uses query credits) |
| `--offline` | rules and local analysis only, no lookups |
| `--only NAMES` | comma-separated source names to ask, such as `shodan,censys` |
| `--rules FILE` | use another rules file |
| `-o, --output FILE` | write a report; the name picks the format. Repeatable |
| `--json` | print JSON instead of the terminal view |
| `-v, --verbose` | show the detail behind every signal, and the sources not checked for lack of a key |
| `--plain` | no colour |
| `--version` | print the version |

## Exports

| File | For | Contents |
|---|---|---|
| `report.html` | people | the verdicts, timeline and sources, in the same design, one file |
| `timeline.csv` | spreadsheets | one row per event: time (UTC), IP, event, tag, status, weight |
| `iocs.stix.json` | SIEMs and TIPs | a STIX 2.1 bundle: likely and confirmed ARTEX addresses and user agents, and webshell names |
| `report.json` | scripts | everything, including every signal and source |

Nothing is written unless you ask: `e` in the menu or `-o` on the command line. On a server,
write reports outside the web root.

## Configuration

| Setting | Where |
|---|---|
| API keys | environment variables, or `[keys]` in `~/.config/haveibeenartexed/config.toml` (`%USERPROFILE%\.config\haveibeenartexed` on Windows) |
| Feeds | cached in `~/.cache/haveibeenartexed/` (or `$XDG_CACHE_HOME`), one folder per feed with a `meta.json`, and `index.pickle`, the built index that makes the start fast (safe to delete). Add more feeds in the ThreatDefence format under `[[upstream_feeds]]` in `config.toml` |
| Local rules | `rules/iocs.toml` ships with the tool: local indicators, `[[suppress]]` for false positives, guards and caveats. A copy in `~/.config/haveibeenartexed/iocs.toml` wins when it is newer. `--rules FILE` overrides both |
| Colour | `--plain`, or the `NO_COLOR` environment variable |

## Web interface

```sh
haveibeenartexed --web
```

serves a local page at `http://127.0.0.1:8737/` in the same design as the terminal (`--port`
picks another port). Paste IPs, user agents or log lines and press Check. The page runs
no JavaScript, and nothing you paste is stored.

By default it listens on your own machine only. With `--host 0.0.0.0`, every request needs the
token printed at startup, because an open instance would let anyone spend your API quota. `GET
/api/check?value=...` returns one verdict as JSON.

## Before you use it on a live case

- Every hit names its original source and links to it. A low-confidence indicator from a single
  source is a lead, not a finding: read the write-up before you act on it. Local indicators marked
  `verified = false` in `rules/iocs.toml` come from secondary reporting.
- A console list says an address ran ARTEX, not that it attacked you. Hosting addresses get
  reassigned: an old sighting is only a weak lead.
- A clean log does not rule out a memory-only implant. When a log says **ARTEX KNOCKED** or
  worse, run the server check too.
- IIS does not log request headers by default. Add `X-P` as a custom logging field to see
  ARTEX loader deliveries.

## Troubleshooting

| Problem | What to do |
|---|---|
| `haveibeenartexed: command not found` after installing | Run `pipx ensurepath`, then open a new terminal |
| The block letters look broken | Your terminal font lacks the box-drawing characters. Use Windows Terminal or a font such as Cascadia Mono |
| `-v` lists a source as "not checked (no key)" | Add its key, see [API keys](#api-keys) |
| A source says "rate limited" | Wait a minute, or add a key for higher limits |
| "no web server log lines found" | The file is not IIS W3C, or nginx and Apache common or combined. Custom formats are not read yet |
| The server check finds no logs | It looks only in `C:\inetpub\logs\LogFiles` (`/mnt/c/inetpub/logs/LogFiles` with `--root /mnt/c`). If your logs are elsewhere, triage them with `-f PATH` |
| `cannot read` a `C:\` path in WSL | Check the drive is mounted: `ls /mnt/c`. On the command line, quote the path, or use the `/mnt/c/...` form |
| The process lineage is empty | Neither Sysmon nor process creation auditing (event 4688) is on. Turn one on for next time |
| A feed says "could not reach it" | The cached copy, or else the bundled snapshot, is used instead. Run option 7 later, and check that `api.github.com`, `raw.githubusercontent.com` and `aof.s4.nz` are reachable |
| A known-good value is flagged | Add it to `[[suppress]]` in your rules. For a user agent, the value matches anywhere in the string, see [docs/rules.md](https://github.com/ferlosec/haveibeenartexed/blob/main/docs/rules.md) |
| The web page asks for a token | It was started with `--host` set to listen beyond your own machine. Open the link that `--web` printed |
| Something else | [Open an issue](https://github.com/ferlosec/haveibeenartexed/issues) |

## Author

HaveIBeenArtexed is written and maintained by **Benjamin Ferlauto**
([@ferlosec](https://github.com/ferlosec)). Bug reports, new indicators and ideas are welcome in
[issues](https://github.com/ferlosec/haveibeenartexed/issues). Report security problems
privately, as described in [SECURITY.md](https://github.com/ferlosec/haveibeenartexed/blob/main/SECURITY.md).

## Contributing and licence

See [CONTRIBUTING.md](https://github.com/ferlosec/haveibeenartexed/blob/main/CONTRIBUTING.md) and
[CHANGELOG.md](https://github.com/ferlosec/haveibeenartexed/blob/main/CHANGELOG.md).
HaveIBeenArtexed is [MIT licensed](https://github.com/ferlosec/haveibeenartexed/blob/main/LICENSE),
© 2026 Benjamin Ferlauto. The bundled snapshots of ThreatDefence agentic-attack-detections,
the AOF User-Agent Tracker and CipherCortex artex-iocs keep their own MIT licences, and the FBI
(US government work) and Talos (CC0) snapshots their notices, next to the data in
`src/haveibeenartexed/data/feed/`. HaveIBeenArtexed is not affiliated with the feeds or
with the services it queries.
