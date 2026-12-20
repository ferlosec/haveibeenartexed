# How HaveIBeenArtexed decides

**Contents:** [The problem](#the-problem) · [How ARTEX works](#how-artex-works) ·
[Signal families](#signal-families) · [Scoring](#scoring) · [IP addresses](#ip-addresses) ·
[User agents](#user-agents) · [Logs](#logs) · [The server check](#the-server-check) ·
[Your IP ranges](#your-ip-ranges) · [Limits](#limits)

## The problem

Nothing identifies ARTEX for sure from one indicator:

- **IP addresses rotate**, and many attacks come through VPNs and residential proxies.
- **User agents are set by the operator.** A framework's name in a user agent proves only that
  the request carried that name.
- **Ports are shared.** The ARTEX console's default port is also the default of other software.

What holds up is **agreement between independent kinds of evidence**. Indicators raise a lead;
behaviour and fingerprints confirm it.

## How ARTEX works

ARTEX runs a penetration test on its own. The operator names a target and a goal in a web
console, and LLM agents plan the steps and call tools such as scanners, HTTP clients and exploit
modules. That shapes what it leaves behind:

| Trait | Where it shows |
|---|---|
| A web console, port 8787 by default, often moved to 8790, 443 or 80 behind a proxy | the console's page title, favicon and certificate in Shodan and Censys records |
| A "Sub2API – AI API Gateway" on a second port of the same host | Shodan and Censys records |
| One self-signed certificate reused across many operator hosts | certificate fingerprints in Censys |
| Hosting concentrated in a few blocks | the ranges in the rules, as context |
| Tool calls in bursts, then a pause while the model reads the output and decides | request timing in web server logs |
| A command within a second or two of a working exploit | request timing in web server logs |
| A framework name in the user agent, unless the operator changes it | user agents in logs |

When ARTEX exploits an IIS server it leaves traces of its own. For example, its NemesIIS exploit
leaves marker strings in requests, Base64 .NET assemblies in the `X-P` header, webshells such as `w<8 hex>.aspx` and
`inject_memshell.aspx`, and payloads under `C:\ProgramData` and `C:\Users\Public\Music`.

## Signal families

Every signal belongs to one family, and each family counts once, at its strongest signal. Ten
signals of the same kind are still one kind of evidence.

| Family | Examples | Strongest weight |
|---|---|---|
| infrastructure | console page title, favicon, certificate or API routes on the host; Sub2API gateway; Censys ARTEX label; a console list sighting in the last 30 days | strong |
| exploit | an ARTEX exploit marker; X-P loader header; a webshell answering; a new page answering right after an exploit | strong |
| intel | an indicator from the feeds or the local rules; a pulse or IOC listing about ARTEX | strong |
| behaviour | agent rhythm; a follow-up within 2 seconds of an exploit; a recon sweep; machine-speed requests | medium |
| identity | a framework name in the user agent, plain or disguised; scanners; AI agent libraries; odd browser strings | medium |
| exposure | an ARTEX management console, traffic proxy or Sub2API port open (evidence: 8787, 8788, 8790); an old console list sighting; the CVE ARTEX exploits matched to a banner | weak |
| network | hosting, VPN, residential proxy, the operator ranges | context |
| reputation | abuse reports, mass scanner, known business service | context |

## Scoring

For an IP address or a user agent:

| Verdict | Rule |
|---|---|
| ARTEX OPERATOR | a strong **infrastructure** signal: a console fingerprint on the host itself |
| LIKELY ARTEX | any other strong signal, or a medium signal plus a signal from a second family |
| POSSIBLE ARTEX | weak signals, or signals from one family only |
| NO ARTEX SIGNAL | nothing but context |

Context never changes a verdict. Generic clients (`python-requests`, `curl`, `aws-cli`),
legitimate services (`dnslog.cn`, `api.x.ai`, `webhook.site`) and heuristic user-agent patterns
are shown, but never decide a verdict on their own: they count only next to another signal. A
shared default user agent such as `norma/0.4` carries a caveat and is medium at most.

A benign signal, such as a known business service, lowers a verdict built only from weak or
medium evidence by one step. The grey line next to the verdict counts the signals behind it,
such as `confirmed | 3 strong signals`.

In log triage, an attacking address that is also on a console list goes up one level, such as
POSSIBLE to LIKELY. An address that is only on a list, and never attacked you, changes nothing.

Output never shows a bare port number as the finding. The terminal, web page, reports and the
JSON `summary` say what the port means, such as "ARTEX management console port open". The number
appears only in `-v` output and in the JSON `evidence` object.

For your own server, logs and ranges:

| Verdict | Rule |
|---|---|
| ARTEXED | a webshell answered, a new page answered right after an exploit, a known payload is on disk, `w3wp.exe` started a shell, or the server listens on the console port |
| PROBABLY ARTEXED | an exploit request answered 200, or a command followed an exploit within 2 seconds |
| ARTEX KNOCKED | exploit traffic, webshell probes or a likely ARTEX address, with nothing showing success |
| NOT ARTEXED | none of the above in what was checked |

## IP addresses

Every source is asked at once. What each adds is in [sources.md](sources.md). The address itself
is never contacted.

## User agents

- **Framework names**: ARTEX, AntiFox, ScopeWeaver, CyberStrikeAI and HexStrike, from the rules.
  A match is medium: real, but spoofable.
- **Disguised names**: the string is folded to lower case, digits are read as letters
  (`4` as `a`, `3` as `e`) and separators are dropped, so `4.R.T.3.X` still reads `artex`.
- **Scanners and HTTP libraries** such as nuclei, sqlmap, httpx or python-requests: weak, because
  admins use them too.
- **AI agent libraries** such as LangChain or AutoGen: weak.
- **Odd browser strings**: `Mozilla/5.0` with no browser named, headless Chrome, two operating
  systems at once, an empty string. Weak.

## Logs

Logs are the strongest evidence, because they record what actually happened. Requests are
grouped by client address, and each address with something to show gets its own verdict.

| Detector | Rule |
|---|---|
| Exploit marker | a marker string from the rules anywhere in the request |
| Loader header | a non-empty `cs(X-P)` field. IIS logs it only when added as a custom field |
| Webshell | a request to `w<8 hex>.aspx` or a known webshell name. Answered 2xx: used. Otherwise: probed |
| New page after exploit | within 15 minutes of an exploit, a `.aspx`, `.ashx`, `.asmx`, `.php` or `.jsp` page that nobody requested before answers 2xx |
| Recon sweep | 20 or more requests before the first exploit, at least half not found |
| Agent rhythm | 4 or more bursts of requests under 2 seconds apart, split by 3 or more pauses of 3 to 60 seconds |
| Instant follow-up | the next request within 2 seconds of an exploit |
| Machine speed | 20 or more requests with a median gap of 1 second or less (weak: scanners do this too) |
| User-agent rotation | 4 or more user agents from one address |

Addresses with only weak signals that got nothing but errors are shown as **scanners** and kept
out of the timeline. Unless `--offline` is set, the ten addresses with the most evidence are also
looked up in the sources, which can raise LIKELY ARTEX to ARTEX OPERATOR.

IIS logs are in UTC. nginx and Apache times are converted to UTC from their offset.

## The server check

Read-only. It lists files, reads logs, and on Windows runs two read-only commands: `netstat -ano` and `wevtutil qe`.

| Check | Where |
|---|---|
| Known payload paths | `C:\ProgramData\netsvc\`, `C:\ProgramData\WinHost\winhost.exe`, `C:\Users\Public\Music\`, `C:\ProgramData\winsvc.exe` |
| Webshells and odd files | `inetpub`, `ProgramData`, `Users\Public` and `Windows\Temp`: `inject_memshell.aspx`, `w<8 hex>.aspx`, `.q7x`, the ARTEX AV-killer zip, `.rox` files and ransom notes |
| Process lineage | Sysmon event 1, or Security event 4688: `w3wp.exe` starting `cmd`, PowerShell, `certutil`, `rundll32` or `msiexec` |
| Console port | a listener on an ARTEX port (management console 8787, traffic proxy 8788, Sub2API 8790) |
| Feed files | the feeds' file names and paths |
| Logs | the newest 30 files under `C:\inetpub\logs\LogFiles`, triaged as above |

With `--root`, it reads a mounted image instead, and skips the live checks.

## Your IP ranges

Every address in the ranges (up to 1,024 in all) is looked up in Shodan InternetDB, the feeds
and the rules, and any address on a console list is flagged: "an ARTEX console is exposed on your
address". Only addresses with something to show are checked against the full set of sources.
This finds a forgotten red-team console, or a server of yours that has become operator
infrastructure. Nothing is scanned.

## Limits

- The rules cover ARTEX: its console, user agents, behaviour and the exploits it runs. More host
  artefacts will be added as public reporting appears.
- A clean log or disk cannot rule out a memory-only implant.
- Timing detectors need second-resolution timestamps; IIS and the common log formats have them.
- Patch state is not checked yet.
