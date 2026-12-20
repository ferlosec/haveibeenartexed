# Sources

**Contents:** [Selection](#selection) · [The registry](#the-registry) · [ARTEX feeds](#artex-feeds) ·
[Vendor repositories](#vendor-repositories) · [abuse.ch and OTX](#abusech-and-otx) ·
[Online lookups](#online-lookups) · [Scan engines](#scan-engines) · [Reference lists](#reference-lists) ·
[API keys](#api-keys) ·
[Cache and updates](#cache-and-updates) · [What is sent](#what-is-sent)

## Selection

A source is used only if it attributes its data to ARTEX: an ARTEX-specific feed, a government
alert, a vendor write-up or IOC file about ARTEX, or abuse.ch and OTX entries tagged ARTEX. Generic
malware feeds and blocklists are not used, however good, because a hit on them says nothing about
ARTEX and would turn every commodity C2 into an ARTEX verdict.

Every row keeps its reporter, report link, first-seen date and the source's own context, so a hit
can always be traced to the write-up behind it. How rows are cleaned, merged and graded is in
[rules.md](rules.md).

## The registry

Every source is one entry in
[`src/haveibeenartexed/sources.toml`](../src/haveibeenartexed/sources.toml): its id, name, kind,
what it provides, URL or API, key, licence, refresh interval, parser, minimum row count and
whether a snapshot may ship with the package. The README table, option 6 and the update loop all
read it; nothing lists a source by hand. Adding a source is described in
[CONTRIBUTING.md](../CONTRIBUTING.md#adding-a-source).

| Kind | Meaning |
|---|---|
| `bulk` | a feed downloaded whole and matched locally. Nothing you check is sent to it |
| `repo` | a vendor GitHub repository: every file with ARTEX in its path, at a pinned commit |
| `lookup` | an online service asked per value, at check time |
| `reference` | context lists: Tor exits, Tranco, the Public Suffix List. Never ARTEX indicators |

## ARTEX feeds

| Source | Read from | Notes |
|---|---|---|
| [CipherCortex artex-iocs](https://github.com/CipherCortex/artex-iocs) | `iocs.csv` | a daily sweep of public ARTEX reporting. `source_name` and `source_url` give the reporters. `host` rows are console sightings. `suspected` rows (the feed's "unconfirmed leads") and rows whose notes say the ARTEX link is unconfirmed or overlap-only are dropped |
| [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | `iocs/indicators.csv`, `exposure/consoles.csv`, `exposure/artex-proxy-pool.csv`, `exposure/shodan-queries.csv` | rows whose `framework` includes ARTEX or its forks. The exposure files are the console and proxy lists; the queries feed the optional Shodan search. Rows described as legitimate services are shared services |
| [AOF User-Agent Tracker](https://github.com/SakshamInABox/aof-ua-tracker) | `aof.s4.nz/data/user-agents.json` | ARTEX user agents, exact, wildcard and heuristic, with how each was chosen |
| [ReversingLabs ARTEX IOCs](https://www.reversinglabs.com/blog/threat-researchers-notebook-detection-strategies-for-artex-and-related-forks) | the IOC CSV linked from the write-up | medium by default. Its `source` column (`talos\|reversinglabs`) names the other reporters |
| [Defensive Networks ARTEX IOC Feed](https://github.com/Defensive-Networks/ARTEX_IOC_FEED) | `data/iocs.csv`, `sources/exclusions.csv` | the feed's own `confidence` where set, else its tier: `block` and `block_ranges` medium, `monitor` and `compromised` low. `artex-console` rows on the block tier are consoles. `compromised` rows are victim hosts and say so; they are never read as operator infrastructure. Named public reporters are kept as reporters; partner and scan rows are credited to Defensive Networks. Values in `exclusions.csv` are never indexed. CC BY-NC 4.0 with permission to defend your own organisation, so it is cached, not shipped |
| [SecureDataSolutions artex-hunting-pack](https://github.com/SecureDataSolutions/artex-hunting-pack) | `iocs.csv` | IPs, domains, hashes and user agents with the original reporter and report link per row. MIT, shipped |
| [FBI FLASH-20261113-001](https://www.ic3.gov/csa/2026/261113.pdf) | `261113.csv` | high. Rows described by type (`IP Address`, `Domain`) are indicators; rows described by behaviour (`Outbound API calls`) are shared services, as the alert's own closing note warns |

## Vendor repositories

For each repository the tool reads the branch head through the GitHub commits API (an unchanged
head costs no rate limit), lists the tree at that commit, keeps every `.txt`, `.csv`, `.json` and
`.md` file whose path contains `artex` (any case), and downloads those files at the commit SHA.
Unchanged files are reused by blob SHA.

| Source | Branch | Notes |
|---|---|---|
| [Unit 42 timely threat intel](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel) | main | high. New ARTEX write-ups are picked up as they are published |
| [Cisco Talos IOCs](https://github.com/Cisco-Talos/IOCs) | main | medium. Text lists and STIX bundles |
| [Arctic Wolf wolf-tools](https://github.com/rtkwlf/wolf-tools) | main | medium. No ARTEX files at the time of writing; listed so they are read when they appear |
| [ESET malware-ioc](https://github.com/eset/malware-ioc) | master | medium. Also `.adoc`, `.md5`, `.sha1` and `.sha256` files, the formats ESET publishes in |
| [Sophos X-Ops IoCs](https://github.com/sophoslabs/IoCs) | master | medium. Files about NemesIIS are excluded: they are not ARTEX attribution |

Files are read as free text. Sections headed as indicators or IOCs are read; reference, resource
and credit sections are not, and neither are links to the repository itself. Defanged values
(`[.]`, `hxxp`) are refanged. Plain values in prose are taken only from indicator sections, so a
domain mentioned in a sentence does not become an indicator. STIX bundles are read by pattern.

## abuse.ch and OTX

| Source | Query | Confidence |
|---|---|---|
| [ThreatFox](https://threatfox.abuse.ch/browse/tag/ARTEX/) | `taginfo`, tag `ARTEX` | `confidence_level` 75 and up high, 50 to 74 medium, below 50 low |
| [MalwareBazaar](https://bazaar.abuse.ch/browse/tag/ARTEX/) | `get_taginfo`, tag `ARTEX` | medium. SHA-256, SHA-1 and MD5 of each sample |
| [URLhaus](https://urlhaus.abuse.ch/browse/tag/ARTEX/) | `tag`, tag `ARTEX` | medium |
| [AlienVault OTX](https://otx.alienvault.com/browse/global/pulses?q=ARTEX) | pulse search for ARTEX, then each pulse's indicators | low. Pulses are community submissions: an OTX-only value never decides a verdict; it counts, as weak, only when another source agrees. Pulses not about ARTEX by name or tag are dropped |

The three abuse.ch services need one free `ABUSECH_AUTH_KEY`; OTX needs `OTX_API_KEY`. Without
them the sources are skipped quietly and option 6 says what they need. abuse.ch data is CC0, so its
snapshots may ship; the release snapshot includes them when the key is available.

## Online lookups

Asked for the value being checked by option 1, the command line and the web form, unless
`--offline` is set. Log triage and the server check stay local unless `--online-lookups` is passed
(see [What is sent](#what-is-sent)). Private and documentation addresses are never sent. Each
answer is cached for 24 hours under `lookups/` in the cache folder, and requests to each API are
spaced to its free-tier limit (VirusTotal: one every 15 seconds). An empty answer is normal.

| Source | Key | Checks | Adds | Weight |
|---|---|---|---|---|
| [Shodan](https://www.shodan.io) | `SHODAN_API_KEY` | IP | per port: HTTP title, favicon, TLS certificate, console API routes; ASN and organisation | strong for a console fingerprint |
| [Censys](https://search.censys.io) | `CENSYS_API_ID` + `CENSYS_API_SECRET`, or `CENSYS_API_TOKEN` | IP | the same, plus Censys threat labels | strong for a fingerprint or label |
| [Shodan InternetDB](https://internetdb.shodan.io) | none | IP | open ports, CVE matches, tags | weak, context |
| [GreyNoise Community](https://viz.greynoise.io) | optional | IP | mass scanner, known business service | context, benign |
| [AbuseIPDB](https://www.abuseipdb.com) | `ABUSEIPDB_API_KEY` | IP | abuse reports and categories | context |
| [Spur](https://spur.us) | `SPUR_TOKEN` | IP | VPN, residential proxy or hosting | context |
| [AlienVault OTX](https://otx.alienvault.com) | optional | IP, domain, URL, hash | pulses about ARTEX that name the value | one weak signal, only next to another source |
| [ThreatFox](https://threatfox.abuse.ch) | `ABUSECH_AUTH_KEY` | IP, domain, URL, hash | IOCs tagged ARTEX, graded by abuse.ch confidence. Other malware families are context | strong to context |
| [VirusTotal](https://www.virustotal.com) | `VT_API_KEY` | IP, domain, URL, hash | detection ratio and popular threat label; tags; community comments | medium for an ARTEX label or tag; detections are context; a comment naming ARTEX is weak, only next to another source |
| [Hybrid Analysis](https://www.hybrid-analysis.com) | `HYBRID_ANALYSIS_API_KEY` | hash | sandbox family, tags and verdict | medium for an ARTEX family or tag; the verdict is context |
| [Triage](https://tria.ge) | `TRIAGE_API_KEY` | hash | sandbox family, tags and score | medium for an ARTEX family or tag; the score is context |
| [YARAify](https://yaraify.abuse.ch) | `ABUSECH_AUTH_KEY` | hash | YARA rules the file matched | medium for a rule or tag naming ARTEX |
| [Pulsedive](https://pulsedive.com) | `PULSEDIVE_API_KEY` | IP, domain, URL | linked threats and risk | weak for an ARTEX threat, only next to another source; risk is context |
| [urlscan.io](https://urlscan.io) | `URLSCAN_API_KEY` | IP, domain | page captures whose title is an ARTEX console fingerprint, with the date | context: "seen by your urlscan" |
| [Validin](https://www.validin.com) | `VALIDIN_API_KEY` | domain | passive DNS: whether the name resolved to a listed ARTEX address | context |
| [IPinfo](https://ipinfo.io) | optional `IPINFO_TOKEN` | IP | ASN, organisation, hosting, VPN, proxy or Tor | context |

Detections are not attribution. A file 60 engines flag is malicious, not necessarily ARTEX, so a
detection count never raises a verdict on its own. Only a vendor naming ARTEX or one of its forks,
as a whole word, counts. Fork names are those the sources themselves name (see
[docs/rules.md](rules.md)), so a family such as `Kartexo` is not read as ARTEX.

## Scan engines

Each scan engine you have a key for is used two ways. An IP you check is looked up in it, and what
it recorded there is matched against the console markers (see
[detection.md](detection.md#console-markers)). And `--update`, or option 7, searches it for every
marker, written in the engine's own syntax; a marker an engine has no filter for is skipped there.
The markers are built from ThreatDefence's published ARTEX Shodan queries, CipherCortex `HOSTS.md`
and CipherCortex certificate rows. At most 25 searches run per engine and update, each costs that
engine's credits, and answers are cached for a day, so a second update the same day costs nothing. A
rejected key stops that engine after one query. Shodan runs the published queries as written and
pages through each as far as the key's plan allows. Censys takes `CENSYS_API_TOKEN` (Platform API)
or `CENSYS_API_ID` and `CENSYS_API_SECRET` (Search v2).

| Engine | Key | Searches on |
|---|---|---|
| [Shodan](https://www.shodan.io) | `SHODAN_API_KEY` | the published queries, every page the plan allows |
| [Censys](https://search.censys.io) | `CENSYS_API_TOKEN`, or `CENSYS_API_ID` + `CENSYS_API_SECRET` | title, body, certificate |
| [FOFA](https://en.fofa.info) | `FOFA_KEY` | title, body, favicon hash, certificate, auth realm, header |
| [ZoomEye](https://www.zoomeye.ai) | `ZOOMEYE_API_KEY` | title, body, favicon hash, certificate |
| [Hunter.how](https://hunter.how) | `HUNTER_HOW_API_KEY` | title, body; the last 30 days |
| [Netlas](https://netlas.io) | `NETLAS_API_KEY` | title, body, certificate |
| [ONYPHE](https://www.onyphe.io) | `ONYPHE_API_KEY` | title |
| [Criminal IP](https://www.criminalip.io) | `CRIMINALIP_API_KEY` | title |
| [urlscan.io](https://urlscan.io) | `URLSCAN_API_KEY` | page title |
| [Validin](https://www.validin.com) | `VALIDIN_API_KEY` | passive DNS of the listed ARTEX domains (high and medium confidence) |

Hosts are written to `~/.cache/haveibeenartexed/scans/consoles.csv` with the engine, what matched,
the date the engine last saw them and the date they were first added. They join the console list as
**seen by your scans**, and show in IP lookups and option 5 like the Shodan list. urlscan.io rows
are page captures and Validin rows are resolutions, not banners, so both are context:
**seen by your urlscan** and **Validin passive DNS**. Few consoles are online at any one time, so an
empty result is normal.
An open ARTEX port alone is never shown as a bare number: the finding reads "ARTEX management
console port open", and the port appears only in `-v` output and the JSON evidence.

## Reference lists

| Source | Use |
|---|---|
| [agentic-ioc-audit](https://github.com/saiedatef/agentic-ioc-audit) | a quality layer over published ARTEX indicators. A hit shows its Admiralty grade (`graded B2 by agentic-ioc-audit`). Past the audit's expiry date the indicator drops one confidence level and says so. Values the audit traced to shared services or cloud ranges carry that note. It adds no indicators |
| [MISP warninglists](https://github.com/MISP/misp-warninglists) | 23 lists of CDNs, public DNS resolvers and well-known services, and 15 cloud and hosting range lists. An address or name on a shared list is a shared service, context only, and any non-infrastructure signal on it drops to context. A cloud range is a note on the IP lookup, since operators rent there too. CC0, cached on first update |
| [Tor bulk exit list](https://check.torproject.org/torbulkexitlist) | a Tor exit is context. Next to another ARTEX signal it raises the verdict one level, never to ARTEX OPERATOR |
| [Tranco](https://tranco-list.eu) | a registered domain in the top 10,000 is a widely used domain: `widely used domain (Tranco rank <n>)`, never a verdict. An explicitly listed subdomain of it is still matched |
| [Public Suffix List](https://publicsuffix.org) | registered-domain matching, private suffixes included, so `abc.trycloudflare.com` is its own registered domain. Shipped with the `publicsuffixlist` package |

## API keys

None are required. The bundled sources, log triage and the server check work without any. A key
adds a feed, a per-value lookup or a scan engine, each with that service's free tier. Option 6 shows
which keys are set and, for each one missing, the sign-up page.

| Variable | `config.toml` key | Adds | Free key |
|---|---|---|---|
| `ABUSECH_AUTH_KEY` | `ABUSECH_AUTH_KEY` or `threatfox` | ThreatFox, MalwareBazaar and URLhaus feeds; ThreatFox and YARAify lookups | [auth.abuse.ch](https://auth.abuse.ch) |
| `SHODAN_API_KEY` | `shodan` | console title, favicon and certificate per port; the published ARTEX Shodan queries on `--update` | [account.shodan.io](https://account.shodan.io/register) |
| `CENSYS_API_ID`, `CENSYS_API_SECRET` | `censys_id`, `censys_secret` | the same from Censys Search v2, plus Censys threat labels | [accounts.censys.io](https://accounts.censys.io/register) |
| `CENSYS_API_TOKEN` | `censys` | Censys Platform API instead of v2 | as above |
| `OTX_API_KEY` | `otx` | the OTX pulse feed; higher lookup limits | [otx.alienvault.com](https://otx.alienvault.com) |
| `VT_API_KEY` | `virustotal` | VirusTotal labels, tags and detections | [virustotal.com](https://www.virustotal.com/gui/join-us) |
| `HYBRID_ANALYSIS_API_KEY` | `hybrid_analysis` | Hybrid Analysis sandbox reports for hashes | [hybrid-analysis.com](https://www.hybrid-analysis.com/signup) |
| `TRIAGE_API_KEY` | `triage` | tria.ge sandbox runs for hashes | [tria.ge](https://tria.ge/signup) |
| `PULSEDIVE_API_KEY` | `pulsedive` | Pulsedive threats and risk | [pulsedive.com](https://pulsedive.com/register) |
| `URLSCAN_API_KEY` | `urlscan` | urlscan.io page captures, per value and on `--update` | [urlscan.io](https://urlscan.io/user/signup) |
| `FOFA_KEY` | `fofa` | FOFA console search | [en.fofa.info](https://en.fofa.info) |
| `ZOOMEYE_API_KEY` | `zoomeye` | ZoomEye console search | [zoomeye.ai](https://www.zoomeye.ai) |
| `HUNTER_HOW_API_KEY` | `hunter_how` | Hunter.how console search | [hunter.how](https://hunter.how) |
| `NETLAS_API_KEY` | `netlas` | Netlas console search | [app.netlas.io](https://app.netlas.io/registration/) |
| `ONYPHE_API_KEY` | `onyphe` | ONYPHE console search | [onyphe.io](https://www.onyphe.io/signup) |
| `CRIMINALIP_API_KEY` | `criminalip` | Criminal IP console search | [criminalip.io](https://www.criminalip.io/register) |
| `VALIDIN_API_KEY` | `validin` | passive DNS, per domain and on `--update` | [app.validin.com](https://app.validin.com/signup) |
| `IPINFO_TOKEN` | `ipinfo` | higher IPinfo limits (works without one) | [ipinfo.io](https://ipinfo.io/signup) |
| `ABUSEIPDB_API_KEY` | `abuseipdb` | AbuseIPDB report context | [abuseipdb.com](https://www.abuseipdb.com/register) |
| `GREYNOISE_API_KEY` | `greynoise` | higher GreyNoise limits | [viz.greynoise.io](https://viz.greynoise.io/signup) |
| `SPUR_TOKEN` | `spur` | VPN, residential proxy and hosting context | paid: [spur.us](https://spur.us) |
| `GITHUB_TOKEN` | `github` | 5,000 GitHub API requests an hour instead of 60, for the vendor repositories | [github.com/settings/tokens](https://github.com/settings/tokens) (no scopes needed) |

### Linux and WSL

Add the keys to `~/.bashrc` (or `~/.zshrc`) and open a new terminal:

```sh
export VT_API_KEY="..."
export ABUSECH_AUTH_KEY="..."
```

### Windows

`setx` stores a variable for new terminals; the current one does not see it:

```powershell
setx VT_API_KEY "..."
setx ABUSECH_AUTH_KEY "..."
```

### The config file

Keys in the file stay out of shell history and apply in every shell. On Linux and WSL it is
`~/.config/haveibeenartexed/config.toml`; on Windows,
`%USERPROFILE%\.config\haveibeenartexed\config.toml`. Keep it readable by you only
(`chmod 600` on Linux and WSL):

```toml
[keys]
VT_API_KEY = "..."
ABUSECH_AUTH_KEY = "..."
FOFA_KEY = "..."
```

Environment variables win over the file, and `HAVEIBEENARTEXED_<VARIABLE>` wins over the plain
name. Keys are sent only to the service they belong to, in the header or parameter its API
documents, and never appear in the answer cache's file names.

## Cache and updates

| | |
|---|---|
| Where | `~/.cache/haveibeenartexed/<id>/` (or `$XDG_CACHE_HOME`), one folder per source |
| `meta.json` | `fetched_at`, ETag and Last-Modified per file, the upstream commit, `rows_by_type`, and `dropped` with the reason for each dropped row |
| When | in the background at start, for each source whose interval has passed. Option 7 and `--update` refresh every source now |
| How | conditional requests (`If-None-Match`, `If-Modified-Since`); for repositories, the branch head commit. Nothing changed upstream, nothing downloaded |
| Validation | the download is parsed in a scratch folder first. Wrong columns, a web page instead of data, or fewer rows than the source's `min_rows`, and the download is rejected and the previous copy kept |
| First run | the bundled snapshots in `src/haveibeenartexed/data/feed/`, where the licence allows; the rest after the first update |
| Index | all sources merge into one index, rebuilt only when a source file changes, and saved as `index.pickle` |

## What is sent

To an online lookup: only the value being checked, from option 1, the command line or the web
form. To a bulk source or repository: nothing; the tool downloads public files. To a scan engine:
only the published console fingerprints, never anything of yours.

Nothing from your logs or your server leaves the machine by default: log triage and the server
check use the local indicators only. `--online-lookups` (on the command line, or when starting the
menu) lets them send the client addresses and outbound connections they find to the online
lookups, which helps with an address no feed lists. A log pasted into the web interface always
stays local. The web interface keeps no record of what was checked.
