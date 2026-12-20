# How HaveIBeenArtexed decides

**Contents:** [The problem](#the-problem) · [How ARTEX works](#how-artex-works) ·
[Signal families](#signal-families) · [Scoring](#scoring) · [IP addresses](#ip-addresses) ·
[Domains and URLs](#domains-and-urls) · [File hashes](#file-hashes) · [User agents](#user-agents) ·
[Logs](#logs) · [The server check](#the-server-check) · [Your IP ranges](#your-ip-ranges) ·
[Limits](#limits)

## The problem

Nothing identifies ARTEX for sure from one indicator:

- **IP addresses rotate**, and many attacks come through VPNs and residential proxies.
- **Agents use the same services everyone uses.** Model APIs, request-collection sites and
  out-of-band DNS services appear in ARTEX reporting because the agents call them, and they carry
  legitimate traffic everywhere else.
- **User agents are set by the operator.** A framework's name in a user agent proves only that
  the request carried that name.
- **Ports are shared.** The ARTEX console's default port is also the default of other software.

What holds up is **agreement between independent kinds of evidence, and between independent
reporters**. Indicators raise a lead; behaviour and fingerprints confirm it.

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
| intel | a listed ARTEX IP, domain, URL, hash or user agent from the sources or the local rules; an IOC listing about ARTEX | strong |
| behaviour | agent rhythm; a follow-up within 2 seconds of an exploit; a recon sweep; machine-speed requests | medium |
| identity | a framework name in the user agent, plain or disguised; scanners; AI agent libraries; odd browser strings | medium |
| exposure | an ARTEX management console, traffic proxy or Sub2API port open (evidence: 8787, 8788, 8790); an old console list sighting; the CVE ARTEX exploits matched to a banner | weak |
| network | hosting, VPN, residential proxy, a Tor exit, the operator ranges | context |
| reputation | abuse reports, mass scanner, known business service; a shared service; a low-confidence or community-only listing | context |

## Scoring

For an IP address or a user agent:

| Verdict | Rule |
|---|---|
| ARTEX OPERATOR | a strong **infrastructure** signal: a console fingerprint on the host itself |
| LIKELY ARTEX | any other strong signal, or a medium signal plus a signal from a second family |
| POSSIBLE ARTEX | weak signals, or signals from one family only |
| NO ARTEX SIGNAL | nothing but context |

Context never changes a verdict. Generic clients (`python-requests`, `curl`, `aws-cli`),
shared services (decided by the source's own notes or the Tranco top 10,000, see
[rules.md](rules.md#2-shared-services)) and heuristic user-agent patterns are shown, but never
decide a verdict on their own. A shared default user agent such as `norma/0.4` carries a caveat
and is medium at most.

A listed indicator is graded by its confidence after the [data quality
rules](rules.md#data-quality-rules): high is a strong signal (LIKELY ARTEX on its own), medium is
a medium signal (POSSIBLE ARTEX alone), low is context. Two independent reporters raise it one
level. A Tor exit raises a verdict that already has an ARTEX signal one level, never past LIKELY:
only a console makes an operator.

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

The IP index (exact addresses and listed ranges) and the console lists are checked locally; then
every online lookup is asked at once, unless the address is private or reserved. What each adds is
in [sources.md](sources.md). The address itself is never contacted.

| Evidence | Weight |
|---|---|
| a console marker (page title, page HTML or favicon) on a scan from the last 30 days | strong infrastructure: ARTEX OPERATOR |
| a listed console seen in the last 30 days at high confidence, or whose recorded title carries a strong marker, not a honeypot | strong infrastructure: ARTEX OPERATOR |
| a listed ARTEX address at high confidence | strong intel: LIKELY ARTEX |
| an auth realm, auth header or certificate marker; a probable title; a strong marker on a scan older than 30 days; a medium-confidence listed console | medium: POSSIBLE ARTEX alone |
| a listed address at medium confidence; an older console sighting | medium or weak: POSSIBLE ARTEX |
| an ARTEX port open, with no page recorded | weak, shown as the port's meaning, never the number |
| an ARTEX port open, with another page recorded on it | context: the scanner saw the page, and it is not the console |
| the same /24 and ASN as known consoles | context; one level up next to another ARTEX signal, never to ARTEX OPERATOR |
| low-confidence or OTX-only listings, Tor exit, hosting, abuse reports | context |

When no list has the address and no key that can look at it live is set (Shodan, Censys, FOFA,
ZoomEye, Hunter.how, Netlas, ONYPHE, Criminal IP), the result says so under the verdict: a console
that went up after the last published list is only visible to a live scan.

### Console markers

A console is identified by what it serves, not by its port. The markers are built on every update
from the sources, never kept in the code:

- **ThreatDefence `exposure/shodan-queries.csv`**, rows with `framework` artex. Each published query
  is split into its positive terms: `http.title` a page title, `http.html` page HTML,
  `http.favicon.hash` a favicon (one marker per hash in a list), `ssl.cert.subject.cn` a certificate
  name, a quoted `realm="..."` a basic-auth realm, and a bare quoted header name a response header.
  Negated terms are dropped. `title_contains`, when set, is a title too. A label ending in
  "(probable)" is kept as a lower-confidence flag.
- **CipherCortex `HOSTS.md`**: every host in the table is a console with the table's confidence
  (`pivot-high` high, `pivot-medium` medium, `reported-*` the reported level). Hosts reported but
  never seen serving a console are left as IP indicators. Titles in the "ARTEX tie" column add a
  marker only when they read "<ARTEX or a fork name> — <ending>" and the ending is new, and those are
  probable: the column also records whatever else the host served, such as "Welcome to nginx!".
- **CipherCortex `iocs.csv`** `tls_cert_cn` rows about the ARTEX panel or console. Webshell and
  loader headers in its `http_header` rows are not console markers and are not used here.

Every service a scanner returns is matched: the Shodan and Censys host records, and FOFA, ZoomEye,
Hunter.how, Netlas, ONYPHE and Criminal IP asked for the address. A title or HTML marker that starts
or ends with a Latin letter needs a word boundary there, so `ARTEX` does not match inside `Kartexo`.
Page title, page HTML and favicon markers are strong; auth realm, auth header and certificate markers
are medium. A hit shows the scan date, the port, the marker and the source it came from. `-v` with
`--update` prints the marker counts by type. The Sub2API gateway title, listed favicons, the reused
certificate fingerprint and the console API routes are checked as before.

With a key, `--update` also runs every marker through the engine as a search (Shodan pages through
each published query as far as the key's plan allows), and keeps the hosts in the local console
lists, so later lookups catch them offline.

The current markers, generated from the sources by `scripts/gen_markers_table.py`:

<!-- markers:start -->
32 markers: 16 page title, 5 page HTML, 5 favicon hash, 3 auth realm, 1 response header, 2 certificate CN.

| Marker | Type | Source | Confidence | Label |
|---|---|---|---|---|
| `-1898746557` | favicon hash | ThreatDefence agentic-attack-detections | strong | favicon |
| `81682008` | favicon hash | ThreatDefence agentic-attack-detections | strong | favicon |
| `-576220750` | favicon hash | ThreatDefence agentic-attack-detections | strong | favicon |
| `-1356779733` | favicon hash | ThreatDefence agentic-attack-detections | strong | favicon |
| `-397770841` | favicon hash | ThreatDefence agentic-attack-detections | strong | favicon |
| `ARTEX` | page title | ThreatDefence agentic-attack-detections | strong | page title |
| `自主渗透测试控制台` | page title | ThreatDefence agentic-attack-detections | strong | page title ending (Chinese) |
| `Autonomous Penetration Testing Console` | page title | ThreatDefence agentic-attack-detections | strong | page title ending (English) |
| `자율 침투 테스트 콘솔` | page title | ThreatDefence agentic-attack-detections | strong | page title ending (Korean) |
| `LLM 驱动的自主渗透测试系统控制台` | page HTML | ThreatDefence agentic-attack-detections | strong | page description |
| `AI 驱动的自主渗透测试平台` | page HTML | ThreatDefence agentic-attack-detections | strong | page description (AntiFox) |
| `We are coming to root your server` | page HTML | ThreatDefence agentic-attack-detections | strong | page text (renamed build) |
| `ScopeWeaver` | page title | ThreatDefence agentic-attack-detections | strong | ScopeWeaver title |
| `FORANG` | page title | ThreatDefence agentic-attack-detections | strong | FORANG title |
| `月落 + 渗透` | page title | ThreatDefence agentic-attack-detections | strong | YUELuo title |
| `WSARTEX` | page title | ThreatDefence agentic-attack-detections | strong | WSARTEX title |
| `自律型ペネトレーションテストコンソール` | page title | ThreatDefence agentic-attack-detections | strong | page title ending (Japanese) |
| `自主滲透測試控制台` | page title | ThreatDefence agentic-attack-detections | strong | page title ending (Traditional Chinese) |
| `Authorized operations console` | page HTML | ThreatDefence agentic-attack-detections | strong | Pojun description |
| `LLM-driven autonomous penetration testing system` | page HTML | ThreatDefence agentic-attack-detections | strong | page description (English) |
| `ARTEX` | auth realm | ThreatDefence agentic-attack-detections | medium (probable) | basic auth realm (probable) |
| `X-Artex-Auth` | response header | ThreatDefence agentic-attack-detections | medium (probable) | auth header X-Artex-Auth |
| `pojun` | auth realm | ThreatDefence agentic-attack-detections | medium (probable) | basic auth realm Pojun (probable) |
| `antifox` | auth realm | ThreatDefence agentic-attack-detections | medium (probable) | basic auth realm AntiFox (probable) |
| `artex.local` | certificate CN | ThreatDefence agentic-attack-detections | medium (probable) | certificate artex.local (probable) |
| `Autonomous Pentest Console` | page title | CipherCortex artex-iocs | medium (probable) | console title in CipherCortex HOSTS.md (probable) |
| `Autonomous security assessment console` | page title | CipherCortex artex-iocs | medium (probable) | console title in CipherCortex HOSTS.md (probable) |
| `Console de teste de penetração autônomo` | page title | CipherCortex artex-iocs | medium (probable) | console title in CipherCortex HOSTS.md (probable) |
| `IP 代理池` | page title | CipherCortex artex-iocs | medium (probable) | console title in CipherCortex HOSTS.md (probable) |
| `mailops 控制台` | page title | CipherCortex artex-iocs | medium (probable) | console title in CipherCortex HOSTS.md (probable) |
| `自主逆向分析控制台` | page title | CipherCortex artex-iocs | medium (probable) | console title in CipherCortex HOSTS.md (probable) |
| `artex-panel` | certificate CN | CipherCortex artex-iocs | medium (probable) | certificate artex-panel (esentire.com) |
<!-- markers:end -->

## Domains and URLs

| Case | Result |
|---|---|
| an exact listed domain | graded by its confidence |
| a wildcard listing (`*.relay.example.net`) | matches subdomains at the row's confidence |
| a subdomain of a listed domain | context: `under listed ARTEX domain <parent>` |
| a shared service, by the source's note or the Tranco top 10,000 | NO ARTEX SIGNAL, with the reason |
| an IP in the host name | the IP is checked too, its hits prefixed `embedded IP …` |
| a URL | matches only the identical normalised URL. Its host is then checked as a domain or IP, prefixed `host …` |

The rules behind each case are in [rules.md](rules.md#3-subdomains-wildcards-and-ips-in-host-names).

## File hashes

MD5, SHA-1 and SHA-256 are matched against the hash index. Empty-file hashes are never indexed.
When the source notes a legitimate binary, the hit says that clean copies match too. A hash that
is not tied to ARTEX reporting gives NO ARTEX SIGNAL, which says nothing about whether the file is
malware.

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
| Listed client | the client address is on the IP index (high or medium confidence) |
| Listed URL | a full request URL (absolute target, `cs-host` plus path, or an absolute referer) is a listed ARTEX URL |

Addresses with only weak signals that got nothing but errors are shown as **scanners** and kept
out of the timeline. Unless `--offline` is set, the ten addresses with the most evidence are also
looked up in the sources, which can raise LIKELY ARTEX to ARTEX OPERATOR.

IIS logs are in UTC. nginx and Apache times are converted to UTC from their offset.

## The server check

Read-only. It lists and hashes files, reads logs, and on Windows runs two read-only commands:
`netstat -ano` and `wevtutil qe`.

| Check | Where |
|---|---|
| Known payload paths | `C:\ProgramData\netsvc\`, `C:\ProgramData\WinHost\winhost.exe`, `C:\Users\Public\Music\`, `C:\ProgramData\winsvc.exe` |
| Webshells and odd files | `inetpub`, `ProgramData`, `Users\Public` and `Windows\Temp`: `inject_memshell.aspx`, `w<8 hex>.aspx`, `.q7x`, the ARTEX AV-killer zip, `.rox` files and ransom notes |
| Process lineage | Sysmon event 1, or Security event 4688: `w3wp.exe` starting `cmd`, PowerShell, `certutil`, `rundll32` or `msiexec` |
| Console port | a listener on an ARTEX port (management console 8787, traffic proxy 8788, Sub2API 8790) |
| Feed files | the sources' file names and paths |
| File hashes | MD5, SHA-1 and SHA-256 of every flagged file and every `.aspx`, `.ashx`, `.asmx`, `.php` and `.jsp` file under the walked folders (up to 50 MB), against the hash index |
| Outbound connections | the remote addresses from `netstat`, against the IP index and the console lists. A strong match makes the server PROBABLY ARTEXED |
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
