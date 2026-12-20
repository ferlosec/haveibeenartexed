![HaveIBeenArtexed: ARTEX infrastructure and activity checker](https://raw.githubusercontent.com/ferlosec/haveibeenartexed/main/docs/images/haveibeenartexed.png)

[![ci](https://github.com/ferlosec/haveibeenartexed/actions/workflows/ci.yml/badge.svg)](https://github.com/ferlosec/haveibeenartexed/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/haveibeenartexed?color=e5484d)](https://pypi.org/project/haveibeenartexed/)
![Python 3.10 to 3.13](https://img.shields.io/badge/python-3.10%E2%80%933.13-e5484d)
[![MIT licence](https://img.shields.io/badge/licence-MIT-e5484d)](https://github.com/ferlosec/haveibeenartexed/blob/main/LICENSE)
![Server check: read-only](https://img.shields.io/badge/server%20check-read--only-e5484d)
![Lookups: passive](https://img.shields.io/badge/lookups-passive-e5484d)

HaveIBeenArtexed triages indicators, web server logs and IIS hosts for ARTEX activity. ARTEX is an
open-source agentic offensive framework: an operator sets a target and a goal in a web console,
and LLM agents run the recon, exploitation and post-exploitation. Its use is described in the
[FBI FLASH-20261113-001](https://www.ic3.gov/csa/2026/261113.pdf) and in
[Microsoft's report on Storm-0940 and other actors](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/).

The tool answers one question, **was I hit by ARTEX?**, against the public reporting on it. It
merges every ARTEX indicator set it can attribute (vendor feeds, government alerts, vendor IOC
repositories, abuse.ch) into one index, keeps who reported each value and how confident they
were, and scores evidence so that a single indicator never decides a verdict on its own.

![A triage of the bundled sample log](https://raw.githubusercontent.com/ferlosec/haveibeenartexed/main/docs/images/log-triage.svg)

**Contents:** [Install](#install) · [Try it](#try-it) · [Examples](#examples) ·
[What it checks](#what-it-checks) · [Verdicts](#verdicts) · [Sources](#sources) ·
[API keys](#api-keys) · [FAQ](#faq) · [Contributing, credits and licence](#contributing-credits-and-licence)

## Install

With [pipx](https://pipx.pypa.io), which keeps the tool and its dependencies apart from other
Python software. Python 3.10 or later.

```sh
# Linux, macOS, WSL
pipx install haveibeenartexed
```

```powershell
# Windows (PowerShell)
py -m pip install --user pipx
py -m pipx ensurepath        # then open a new terminal
pipx install haveibeenartexed
```

The latest commit, or a checkout:

```sh
pipx install git+https://github.com/ferlosec/haveibeenartexed
git clone https://github.com/ferlosec/haveibeenartexed && cd haveibeenartexed && pipx install --force .
```

On Ubuntu and WSL, `sudo apt install -y pipx` installs pipx. WSL specifics, such as `C:\` paths,
are in [docs/wsl.md](docs/wsl.md).

## Try it

```sh
haveibeenartexed --demo
```

This triages a sample IIS log that ships with the package: a complete ARTEX intrusion against
documentation addresses (RFC 5737), from recon sweep to exploit to webshell.

```text
$ haveibeenartexed --plain --offline --demo
Demo: a sample IIS log with an ARTEX intrusion (documentation IPs)
[+] 65 requests | 3 IPs | 2026-12-10 08:00 to 10:01 UTC
[!] the X-P header is not logged, so loader deliveries cannot be seen

 ARTEXED    ARTEX got in: recon, exploit, then a webshell

Timeline     10:00:00  198.51.100.23  user agent names an agentic pentest framework
             10:00:00  198.51.100.23  20 recon requests in 1 min: paths, configs, .env  recon sweep
             10:01:10  198.51.100.23  exploit attempt on /upload.aspx                   500
             10:01:11  198.51.100.23  follow-up command 1 s later                       agent speed
             10:01:11  198.51.100.23  GET /aspnet_client/w3f9a21c7.aspx, new webshell   200

Sources      198.51.100.23   LIKELY ARTEX   NemesIIS exploit marker, webshell answered, new page
                                            after exploit, user agent matches Mozilla/5.0 *ARTEX*
             203.0.113.77    scanner        recon sweep, machine speed, probes only 4xx
```

Run `haveibeenartexed` with no arguments for the interactive menu. The full reference is in
[docs/usage.md](docs/usage.md).

## Examples

```sh
# An indicator: IP, domain, URL or file hash (MD5, SHA-1, SHA-256). Defanged input is fine
haveibeenartexed 203.0.113.42
haveibeenartexed staging.example[.]com
haveibeenartexed "hxxps://cdn.example[.]net/i/run.sh"
haveibeenartexed 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f

# A user agent (quote it)
haveibeenartexed --ua "Mozilla/5.0 (compatible; ARTEX/2.1)"

# A web server log, or the newest 30 logs in a folder; then one address through them
haveibeenartexed -f /var/log/nginx/access.log
haveibeenartexed -f C:\inetpub\logs\LogFiles\W3SVC1 --ip 198.51.100.23

# This IIS server, or a mounted image of it, read-only
haveibeenartexed --server
haveibeenartexed --server --root /mnt/e

# Your own public ranges: is any address of yours running an ARTEX console?
haveibeenartexed --ranges 203.0.113.0/24

# Update every source now, and print what changed in each
haveibeenartexed --update

# Export the merged ARTEX indicator set for a SIEM or a blocklist review
haveibeenartexed --dump-iocs artex.csv
haveibeenartexed --dump-iocs artex.stix.json

# For scripts: JSON on stdout; the exit code follows the verdict
haveibeenartexed --json staging.example.com
```

A listed indicator prints where the verdict comes from:

```text
 LIKELY ARTEX    listed ARTEX indicator | 1 strong signal
 Listed ARTEX domain  high confidence

Domain       staging.example.com
Reported by  Example Labs via CipherCortex artex-iocs
Used for     phishing relay in an ARTEX intrusion
First seen   2026-12-17
Report       https://example.com/report
```

(Synthetic values. Real hits carry the reporter's name and a link to the original report.)

## What it checks

| Input | What is checked |
|---|---|
| **IP address** | the merged IP index and ranges; the ARTEX console lists, with the sighting date; with keys, console fingerprints (page title, favicon, certificate, API routes, the Sub2API gateway) in Shodan and Censys records; Tor exit, scanner, hosting and abuse context |
| **Domain** | exact and wildcard indicators; a listed parent domain; an IP embedded in the host name (`192-0-2-1.example.net`); shared services named by the source or ranked in the Tranco top 10,000 |
| **URL** | the URL itself after normalisation (a listed URL matches only itself), then its host as a domain or IP |
| **File hash** | MD5, SHA-1 and SHA-256 indicators. Empty-file hashes are never matched |
| **User agent** | the feeds' exact values, prefixes and wildcards; framework names, also disguised (`4.R.T.3.X`); scanner, HTTP library and AI agent tooling |
| **Web server log** (IIS W3C, nginx, Apache) | client IPs against the IP index; full request URLs against the URL indicators; exploit markers, probe paths and headers; webshells answering; recon sweeps; agent timing; a verdict and a timeline per attacking address |
| **The server** (read-only) | known webshells and payload paths; the hashes of flagged files and of every `.aspx .ashx .asmx .php .jsp` file under the web and data folders; `w3wp.exe` starting a shell; a listener on an ARTEX port; outbound connections to listed infrastructure; its own IIS logs |
| **Your ranges** | every address (up to 1,024) against the console lists and InternetDB, passively |

Every lookup is passive: nothing connects to the indicator being checked. The detection logic and
its thresholds are in [docs/detection.md](docs/detection.md).

## Verdicts

Two scales: one for an indicator, one for what is yours.

**An IP, domain, URL, hash or user agent**

| Verdict | Meaning |
|---|---|
| **ARTEX OPERATOR** | an ARTEX console seen on the IP in the last 30 days (not a honeypot), or a console fingerprint on the host |
| **LIKELY ARTEX** | a listed ARTEX indicator at high confidence, or a medium signal plus a second independent one |
| **POSSIBLE ARTEX** | a medium-confidence indicator, or one weak signal: a lead to investigate, not a finding |
| **NO ARTEX SIGNAL** | nothing ties it to ARTEX. Shared services and low-confidence rows are shown as context |

**Your server, logs or ranges**

| Verdict | Meaning |
|---|---|
| **ARTEXED** | ARTEX got in: an exploit worked, commands ran or a webshell answered |
| **PROBABLY ARTEXED** | ARTEX traffic plus a success signal that cannot be fully confirmed |
| **ARTEX KNOCKED** | ARTEX probed you and nothing shows that it got through |
| **NOT ARTEXED** | no ARTEX signal in what was checked |

A service that ARTEX agents are reported to use (a model API, a request-collection site, an
out-of-band DNS service) is never a verdict on its own. It answers NO ARTEX SIGNAL with the reason,
such as `service ARTEX agents are reported to use (legitimate per FBI FLASH-20261113-001 via FBI
FLASH-20261113-001)`, because the same service is in use on clean networks.

Exit codes: `0` no signal or POSSIBLE, `1` LIKELY, PROBABLY ARTEXED or ARTEX KNOCKED, `2` ARTEX
OPERATOR, ARTEXED or an unreadable log, `3` a usage error. With several checks, the highest wins.

## Sources

Only sources that attribute their data to ARTEX are used: there are no generic malware feeds or
blocklists. Each row keeps its reporter and report, so a hit says who published it. Rows a source
marks unconfirmed or overlap-only are dropped and counted. Two independent reporters raise an
indicator one confidence level; the same reporter seen through two feeds does not.

<!-- sources:start -->
**ARTEX feeds**: downloaded whole, matched locally.

| Source | Provides | Key | Licence | Refresh |
|---|---|---|---|---|
| [CipherCortex artex-iocs](https://github.com/CipherCortex/artex-iocs) | IPs, domains, URLs, hashes, user agents, consoles, shared services | none | MIT (snapshot ships) | daily |
| [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | IPs, domains, URLs, hashes, user agents, consoles, shared services | none | MIT (snapshot ships) | daily |
| [AOF User-Agent Tracker](https://github.com/SakshamInABox/aof-ua-tracker) | user agents | none | MIT (snapshot ships) | daily |
| [Defensive Networks ARTEX IOC Feed](https://github.com/Defensive-Networks/ARTEX_IOC_FEED) | IPs, domains, URLs, hashes, consoles | none | CC BY-NC 4.0 with permission to defend your own organisation, cache only | daily |
| [SecureDataSolutions artex-hunting-pack](https://github.com/SecureDataSolutions/artex-hunting-pack) | IPs, domains, URLs, hashes, user agents | none | MIT (snapshot ships) | daily |
| [ReversingLabs ARTEX IOCs](https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks) | IPs, domains, URLs, hashes | none | ReversingLabs, cache only | daily |
| [FBI FLASH-20261113-001](https://www.ic3.gov/csa/2026/261113.pdf) | IPs, domains, URLs, hashes, shared services | none | US government work, no copyright (snapshot ships) | daily |
| [ThreatFox](https://threatfox.abuse.ch/browse/tag/ARTEX/) | IPs, domains, URLs, hashes | `ABUSECH_AUTH_KEY` | CC0-1.0 (snapshot ships) | daily |
| [MalwareBazaar](https://bazaar.abuse.ch/browse/tag/ARTEX/) | hashes | `ABUSECH_AUTH_KEY` | CC0-1.0 (snapshot ships) | daily |
| [URLhaus](https://urlhaus.abuse.ch/browse/tag/ARTEX/) | URLs | `ABUSECH_AUTH_KEY` | CC0-1.0 (snapshot ships) | daily |
| [AlienVault OTX pulses](https://otx.alienvault.com/browse/global/pulses?q=ARTEX) | IPs, domains, URLs, hashes | `OTX_API_KEY` | OTX terms, cache only | daily |

**Vendor repositories**: every file with ARTEX in its path, found through the GitHub trees API.

| Source | Provides | Key | Licence | Refresh |
|---|---|---|---|---|
| [Unit 42 timely threat intel](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel) | IPs, domains, URLs, hashes, user agents | none | GPL-3.0, cache only | daily |
| [Cisco Talos IOCs](https://github.com/Cisco-Talos/IOCs) | IPs, domains, URLs, hashes | none | CC0-1.0 (snapshot ships) | daily |
| [Arctic Wolf wolf-tools](https://github.com/rtkwlf/wolf-tools) | IPs, domains, URLs, hashes | none | no licence stated, cache only | daily |
| [ESET malware-ioc](https://github.com/eset/malware-ioc) | IPs, domains, URLs, hashes | none | BSD-2-Clause, cache only | daily |
| [Sophos X-Ops IoCs](https://github.com/sophoslabs/IoCs) | IPs, domains, URLs, hashes | none | no licence stated, cache only | daily |

**Online lookups**: asked per value at check time.

| Source | Provides | Key | Licence | Refresh |
|---|---|---|---|---|
| [Shodan](https://www.shodan.io) | IPs, consoles | `SHODAN_API_KEY` | Shodan terms, your account | per lookup |
| [Shodan InternetDB](https://internetdb.shodan.io) | IPs, context | none | Shodan terms | per lookup |
| [GreyNoise Community](https://viz.greynoise.io) | IPs, context | `GREYNOISE_API_KEY (optional)` | GreyNoise terms | per lookup |
| [AbuseIPDB](https://www.abuseipdb.com) | IPs, context | `ABUSEIPDB_API_KEY` | AbuseIPDB terms, your account | per lookup |
| [Spur](https://spur.us) | IPs, context | `SPUR_TOKEN` | Spur terms, your account | per lookup |
| [AlienVault OTX lookup](https://otx.alienvault.com) | IPs, domains, URLs, hashes | `OTX_API_KEY (optional)` | OTX terms | per lookup |
| [ThreatFox lookup](https://threatfox.abuse.ch) | IPs, domains, URLs, hashes | `ABUSECH_AUTH_KEY` | CC0-1.0 | per lookup |
| [VirusTotal](https://www.virustotal.com) | IPs, domains, URLs, hashes | `VT_API_KEY` | VirusTotal terms, your account | per lookup |
| [Hybrid Analysis](https://www.hybrid-analysis.com) | hashes | `HYBRID_ANALYSIS_API_KEY` | Hybrid Analysis terms, your account | per lookup |
| [Triage (tria.ge)](https://tria.ge) | hashes | `TRIAGE_API_KEY` | Recorded Future Triage terms, your account | per lookup |
| [YARAify](https://yaraify.abuse.ch) | hashes | `ABUSECH_AUTH_KEY` | CC0-1.0 | per lookup |
| [Pulsedive](https://pulsedive.com) | IPs, domains, URLs | `PULSEDIVE_API_KEY` | Pulsedive terms, your account | per lookup |
| [urlscan.io](https://urlscan.io) | IPs, domains, consoles | `URLSCAN_API_KEY` | urlscan.io terms, your account | per lookup |
| [Validin](https://www.validin.com) | domains, consoles | `VALIDIN_API_KEY` | Validin terms, your account | per lookup |
| [IPinfo](https://ipinfo.io) | IPs, context | `IPINFO_TOKEN (optional)` | IPinfo terms | per lookup |

**Scan engines**: asked about each IP you check, and searched for ARTEX consoles on `--update`, with your keys.

| Source | Provides | Key | Licence | Refresh |
|---|---|---|---|---|
| [Censys](https://search.censys.io) | IPs, consoles | `CENSYS_API_ID + CENSYS_API_SECRET (or CENSYS_API_TOKEN)` | Censys terms, your account | per lookup and --update |
| [FOFA](https://en.fofa.info) | IPs, consoles | `FOFA_KEY` | FOFA terms, your account | per lookup and --update |
| [ZoomEye](https://www.zoomeye.ai) | IPs, consoles | `ZOOMEYE_API_KEY` | ZoomEye terms, your account | per lookup and --update |
| [Hunter.how](https://hunter.how) | IPs, consoles | `HUNTER_HOW_API_KEY` | Hunter.how terms, your account | per lookup and --update |
| [Netlas](https://netlas.io) | IPs, consoles | `NETLAS_API_KEY` | Netlas terms, your account | per lookup and --update |
| [ONYPHE](https://www.onyphe.io) | IPs, consoles | `ONYPHE_API_KEY` | ONYPHE terms, your account | per lookup and --update |
| [Criminal IP](https://www.criminalip.io) | IPs, consoles | `CRIMINALIP_API_KEY` | Criminal IP terms, your account | per lookup and --update |

**Reference lists**: context only, never an ARTEX verdict.

| Source | Provides | Key | Licence | Refresh |
|---|---|---|---|---|
| [Tor bulk exit list](https://check.torproject.org) | context | none | Tor Project, cache only | daily |
| [Tranco top sites](https://tranco-list.eu) | shared services | none | Tranco terms, cache only | weekly |
| [agentic-ioc-audit](https://github.com/saiedatef/agentic-ioc-audit) | grades | none | MIT (snapshot ships) | weekly |
| [MISP warninglists](https://github.com/MISP/misp-warninglists) | shared services, context | none | CC0-1.0 | weekly |
| [Public Suffix List](https://publicsuffix.org) | context | none | MPL-2.0, shipped in the publicsuffixlist package | with the package |
<!-- sources:end -->

![Option 6: every source with its status, last update, rows by type and key](https://raw.githubusercontent.com/ferlosec/haveibeenartexed/main/docs/images/sources.svg)

Option 6 in the menu, or `haveibeenartexed --sources`, shows each source's status, last update,
rows by type and key. Every source refreshes in the background on its own schedule; `--update`
refreshes them now. How each source is read is in [docs/sources.md](docs/sources.md), and the
data quality rules in [docs/rules.md](docs/rules.md).

## API keys

None are required. Log triage, the server check and every bundled source work without keys. Each
key adds one service on its free tier: a feed, a per-value lookup, or a scan engine searched for
ARTEX consoles. Option 6 shows which are set and where to get the rest.

| Variable | Adds | Free key |
|---|---|---|
| `ABUSECH_AUTH_KEY` | ThreatFox, MalwareBazaar and URLhaus feeds; ThreatFox and YARAify lookups | [auth.abuse.ch](https://auth.abuse.ch) |
| `SHODAN_API_KEY` | console title, favicon and certificate per port; the published ARTEX Shodan queries | [account.shodan.io](https://account.shodan.io/register) |
| `CENSYS_API_ID`, `CENSYS_API_SECRET` | the same from Censys, plus threat labels (`CENSYS_API_TOKEN` for the Platform API) | [accounts.censys.io](https://accounts.censys.io/register) |
| `OTX_API_KEY` | the OTX pulse feed (community: weak unless another source agrees) | [otx.alienvault.com](https://otx.alienvault.com) |
| `VT_API_KEY` | VirusTotal labels and tags; detections as context | [virustotal.com](https://www.virustotal.com/gui/join-us) |
| `HYBRID_ANALYSIS_API_KEY`, `TRIAGE_API_KEY` | sandbox families and tags for hashes | [hybrid-analysis.com](https://www.hybrid-analysis.com/signup), [tria.ge](https://tria.ge/signup) |
| `PULSEDIVE_API_KEY` | Pulsedive threats and risk | [pulsedive.com](https://pulsedive.com/register) |
| `URLSCAN_API_KEY`, `VALIDIN_API_KEY` | page captures and passive DNS, as context | [urlscan.io](https://urlscan.io/user/signup), [validin.com](https://app.validin.com/signup) |
| `FOFA_KEY`, `ZOOMEYE_API_KEY`, `HUNTER_HOW_API_KEY`, `NETLAS_API_KEY`, `ONYPHE_API_KEY`, `CRIMINALIP_API_KEY` | live console checks per IP, and console searches on `--update` | see [docs/sources.md](docs/sources.md#api-keys) |
| `IPINFO_TOKEN`, `ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY`, `SPUR_TOKEN` | network context: ASN, hosting, VPN, abuse reports | see [docs/sources.md](docs/sources.md#api-keys) |
| `GITHUB_TOKEN` | a higher GitHub API limit for the vendor repositories | optional |

```sh
# Linux and WSL: add to ~/.bashrc or ~/.zshrc
export VT_API_KEY="..."
export ABUSECH_AUTH_KEY="..."
```

```powershell
# Windows: persists for new terminals
setx VT_API_KEY "..."
setx ABUSECH_AUTH_KEY "..."
```

Or put them in `~/.config/haveibeenartexed/config.toml` (`%USERPROFILE%\.config\haveibeenartexed\config.toml`
on Windows), which keeps them out of your shell history:

```toml
[keys]
VT_API_KEY = "..."
ABUSECH_AUTH_KEY = "..."
```

Only the value being checked is sent to an online lookup, and answers are cached for 24 hours.
Nothing from your logs or your server leaves the machine unless you pass `--online-lookups`. More
in [docs/sources.md](docs/sources.md#api-keys).

## FAQ

**A domain from my proxy logs is on a vendor list. Why NO ARTEX SIGNAL?**
Because the source itself calls it a service ARTEX agents use (such as a model API), or it is in
the Tranco top 10,000. Those domains carry real traffic from clean networks. The output says which
it is and who said so.

**Why LIKELY and not OPERATOR for a listed IP?**
An IOC list says an address was used by ARTEX. Only a console sighting or fingerprint on the
address itself makes it operator infrastructure. Hosting IPs are reassigned; see
[docs/detection.md](docs/detection.md).

**Can I use it offline?**
Yes. `--offline` never touches the network and uses the cached sources, or the bundled snapshots
on a first run.

More answers in [docs/faq.md](docs/faq.md).

## Contributing, credits and licence

Bug reports, false positives, missed detections and new ARTEX sources are welcome: use the
[issue templates](https://github.com/ferlosec/haveibeenartexed/issues/new/choose). Adding a
source is one registry entry, a parser if its format is new, a fixture and a test; see
[CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, as described in
[SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

HaveIBeenArtexed exists because researchers publish what they find. Thank you to CipherCortex,
ThreatDefence, the AOF User-Agent Tracker, the FBI, ReversingLabs, Palo Alto Networks Unit 42,
Cisco Talos, Arctic Wolf, ESET, Sophos X-Ops, abuse.ch, AlienVault OTX, the Tor Project, Tranco
and the Public Suffix List, and to every reporter whose name appears on a hit.

HaveIBeenArtexed is written and maintained by Benjamin Ferlauto ([@ferlosec](https://github.com/ferlosec))
and is [MIT licensed](LICENSE). The bundled snapshots keep their own licences, next to the data in
`src/haveibeenartexed/data/feed/<source>/LICENSE`. HaveIBeenArtexed is not affiliated with the
sources or with the services it queries.
