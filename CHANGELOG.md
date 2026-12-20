# Changelog

## 0.2.2 (2026-12-21)

- Documentation updates.

## 0.2.1 (2026-12-20)

Console detection from source markers, CipherCortex HOSTS.md, neighbour context.

### Console detection

- **Console markers are built from the sources on every update**, never kept in the code: the
  positive terms of ThreatDefence's published ARTEX Shodan queries (page title, page HTML, favicon
  hash, basic-auth realm, response header, certificate name), new console titles from CipherCortex
  `HOSTS.md`, and CipherCortex certificate rows about the ARTEX panel. The empty `page_title` and
  `favicon` rules are gone. The marker list is in docs/detection.md, generated from the sources.
- **Every service a scanner returns is matched against them**: Shodan and Censys host records, and
  Hunter.how, Netlas, ONYPHE and Criminal IP asked about the address. A page title,
  HTML or favicon marker on a scan from the last 30 days is ARTEX OPERATOR, shown with the scan date,
  port, marker and source. Auth realm, header and certificate markers are medium (probable). An
  address serving a live console that no list had yet, such as a host titled
  "ARTEX — 自主渗透测试控制台", now reads ARTEX OPERATOR instead of NO ARTEX SIGNAL.
- A console port with another page recorded on it (a default nginx page on 8787) is context, not a
  weak signal.
- **CipherCortex HOSTS.md** is read: each host is a console with the table's confidence
  (`pivot-high` high, `pivot-medium` medium, `reported-*` the reported level), raised to strong when
  its recorded title carries a published marker. Hosts reported but never seen serving a console
  stay IP indicators.
- **Neighbour context**: an IP in the same /24 and ASN as known consoles says so. Context only; it
  raises a verdict one level only next to another ARTEX signal.
- When no list has an IP and no live-check key is set, the result says so and points to option 6.
- **`--update` runs the console searches** of every scan engine with a key: Shodan pages through
  each published query as far as the plan allows, and Censys joins the other engines. `--shodan` and
  `--scans` are still accepted. `-v` prints the marker counts by type.

### Sources

- **Defensive Networks ARTEX IOC Feed**: IPs, domains, consoles, URLs and hashes, graded by the
  feed's confidence or tier. Compromised hosts are labelled as victims, never operator
  infrastructure, and values in its exclusions list are never indexed. Cached, not shipped (CC BY-NC).
- **SecureDataSolutions artex-hunting-pack**: IPs, domains, hashes and user agents with the
  original reporter per row. Shipped.
- **agentic-ioc-audit**: Admiralty grades on hits (`graded B2 by agentic-ioc-audit`). Past the
  audit's expiry an indicator drops one confidence level and says so.
- **MISP warninglists**: CDNs, public DNS and well-known services are shared services, context
  only; cloud and hosting ranges are a note on IP lookups.
- **Fork names are learned from the sources** (ThreatDefence and the AOF tracker) instead of a
  fixed list, and drive repository discovery, user-agent labels and intel keyword matching.
- A repository with no ARTEX files yet says so in option 6 and is not counted as a source.

### Online lookups and scan engines

- **New per-value lookups**, each with your own key: VirusTotal, Hybrid Analysis, Triage,
  YARAify, Pulsedive, urlscan.io, Validin and IPinfo. Detections, scores and risk ratings are
  context; only a label, family, tag or YARA rule naming ARTEX or a fork counts.
- **Console searches** of Hunter.how, Netlas, ONYPHE, Criminal IP, urlscan.io and
  Validin, using the console markers written in each engine's syntax. Hosts join the console list as
  `seen by your scans`; urlscan.io and Validin rows are context.
- Online answers are cached for 24 hours and requests are spaced to each API's free tier.
- **`--online-lookups`**: log triage and the server check now use the local indicators only
  unless this is passed. A log pasted into the web interface always stays local.
- Option 6 groups scan engines separately and gives a sign-up link for every missing key.
  docs/sources.md has an API keys section covering every key and how to set it on Linux, WSL and
  Windows.

### Fixes

- Option 6 counts unique indicators from the merged index, with how many are only in that
  source, instead of raw rows. Totals now agree with the launch line.
- Option 6 layout: one line per source, counts and keys indented beneath it.
- Typing a command line (`haveibeenartexed --update`, `-f access.log`) at the menu prompt runs
  the matching option instead of being read as an indicator.
- ARTEX and fork names in user agents and intel text match as whole words, so a name inside a
  longer word is no longer a hit.

## 0.2.0 (2026-12-20)

### Indicators and lookups

- **IPs, domains, URLs and file hashes.** Option 1, the command line and the web form take an IP,
  domain, URL, MD5, SHA-1 or SHA-256, defanged or not (`[.]`, `(.)`, `{.}`, `[dot]`, `hxxp`,
  `fxp`). Option 1 is now "Check an IP, domain, URL or hash".
- **What a hit shows:** `Reported by` (reporters, the feeds they came through, and how many
  reports and feeds agree), `Used for`, `First seen` and `Report`. Results end there, with no
  trailing notes.
- **Shared services** answer NO ARTEX SIGNAL with the reason:
  `service ARTEX agents are reported to use (legitimate per <reporter> via <feed>)` or
  `widely used domain (Tranco rank <n>)`.
- **Log triage** matches client IPs against the IP index and full request URLs against the URL
  indicators. **The server check** hashes flagged files and every `.aspx .ashx .asmx .php .jsp`
  file under the walked folders (up to 50 MB), and matches outbound connections against the IP
  index.
- **`--dump-iocs FILE`** writes the merged ARTEX indicator set as CSV or STIX 2.1, without shared
  services unless `--include-context`.
- **`--json`** leads each result with `verdict`, `type`, `reporters`, `confidence`, `sources`,
  `first_seen`, `report`, `used_for` and `shared_service`; the full result is under `detail`.
  The terminal result type moved from `type` to `result`.
- Exports print absolute paths.

### Sources

- **A source registry**, `src/haveibeenartexed/sources.toml`: every source with its kind, what it
  provides, key, licence, refresh interval, parser and whether a snapshot ships. The README table
  is generated from it (`scripts/gen_sources_table.py`).
- **Per-source cache** with `meta.json` (fetch time, ETag and Last-Modified, upstream commit, rows
  by type, rows dropped and why). Each source refreshes in the background on its own interval
  with conditional requests. A download is validated before it replaces anything, and the old copy
  is kept on any failure.
- **New sources:** the ReversingLabs and FBI FLASH CSVs in full (domains and URLs too), vendor
  repositories discovered through the GitHub trees API (Unit 42, Cisco Talos, Arctic Wolf, ESET,
  Sophos X-Ops; NemesIIS files excluded), abuse.ch ThreatFox, MalwareBazaar and URLhaus with
  `ABUSECH_AUTH_KEY`, AlienVault OTX pulses with `OTX_API_KEY`, and the Tor exit list, Tranco and
  the Public Suffix List as context. No generic malware feeds.
- **Online lookups:** OTX pulses are one weak signal that never decides a verdict alone; ThreatFox lookups are graded by abuse.ch confidence and
  cover domains, URLs and hashes; Censys accepts `CENSYS_API_ID` and `CENSYS_API_SECRET` (Search
  API v2) as well as `CENSYS_API_TOKEN`. `GITHUB_TOKEN` raises the GitHub API limit.
- **Option 6** lists every source with its status, last update, rows by type and key. **Option 7**
  and `--update` print one line per source, such as `ThreatFox +12 (7 domains, 5 urls)`, and
  `no ARTEX files yet` for a repository without ARTEX files. Option 7 does nothing under
  `--offline`.
- The menu heading is the banner alone; the indicator counts are in option 6 and after an update.
  After each option the menu lists the options again.
- The bundled snapshots are stored in the sources' own formats, each with its licence.
- `config.toml` accepts key names as environment variables (`ABUSECH_AUTH_KEY = "..."`) or short
  names.

### Data quality rules

Documented in `docs/rules.md` and tested on synthetic data.

- Dropped and counted: rows a source marks unconfirmed or overlap-only (CipherCortex `suspected`
  rows are its unconfirmed leads), rows cited only by NemesIIS lists, empty-file hashes, malformed
  values.
- Shared services are decided only by the source's notes or the Tranco top 10,000, never by a
  list in the code.
- Subdomains of a listed domain are context; wildcards match subdomains; an IP embedded in a host
  name is checked as an IP; a URL matches only itself after normalisation.
- One confidence scale across sources. Two independent reporters raise an indicator one level;
  one reporter through several feeds does not; community pulses count as one reporter.
- Reporters come from the source's attribution or the report URL (GitHub owner or registered
  domain).
- A Tor exit raises a verdict that already has an ARTEX signal one level, never to ARTEX OPERATOR.

### Project

- Python 3.10 to 3.13, tested on Ubuntu, Windows and macOS.
- New docs: `docs/usage.md`, `docs/wsl.md`, `docs/faq.md`; `docs/sources.md`, `docs/rules.md` and
  `docs/detection.md` rewritten. The README is shorter and leads with install, the demo and
  examples.
- Issue templates (false positive, missed detection, new source, bug) and a pull request template.
- Releases publish to PyPI from a `v*` tag with trusted publishing. A daily workflow refreshes the
  bundled snapshots and opens a pull request.
- `scripts/acceptance.py` checks a live or offline install end to end against samples from the
  merged index.

### Also since 0.1.0

- **Pasted log lines** at `haveibeenartexed>` or `ua>` are triaged as a log. Lines with a leading
  ISO-8601 time (container runtimes, collectors) are read and that time is used; skipped lines are
  counted.
- **No verdict without log lines:** an unreadable log says `no web server log lines found`, gives
  no verdict (never NOT ARTEXED) and exit code 2.
- **One marker per request:** when markers contain each other, only the most specific is kept.
- **Log paths in the menu** are taken as pasted: quotes, `~` and a leading `-f` are fine, and under
  WSL `C:\` paths become `/mnt/c/...`. A missing path says `no such file or folder`.
- **`[[suppress]]`** matches anywhere in a user agent, case ignored. ArtexeAtlasBot is suppressed
  by default.
- **Console lists:** a sighting in the last 30 days makes an IP an ARTEX OPERATOR, older is
  POSSIBLE with the date, honeypots are context. An optional Shodan refresh runs the published
  ARTEX queries with your key.
- **Demo:** `--demo` and menu key `d` triage a sample IIS log that ships in the package.
- Ports are described, never shown bare: "ARTEX management console port open".
- Output reports findings only, with no remediation lists. Lookups skipped for lack of a key are
  listed only with `-v`.
- The built index is cached and reused until a source changes, which halves start time.

## 0.1.0 (2026-12-18)

First release.

- Checks IP addresses and user agents against the rules and passive sources,
  and scores stacked evidence into ARTEX OPERATOR, LIKELY ARTEX, POSSIBLE ARTEX or NO ARTEX SIGNAL
- Recognises the ARTEX console, the Sub2API gateway and the reused operator certificate in
  Shodan and Censys records
- Finds framework names in user agents, also disguised, plus scanners and AI agent libraries
- Triages IIS, nginx and Apache logs: NemesIIS markers, the X-P loader header, webshells, recon
  sweeps, agent rhythm and machine-speed follow-ups, with a timeline, sources and actions
- Read-only server check: webshells, payloads, ransomware, `w3wp.exe` process lineage, the
  console port and the server's own logs
- Checks your own public ranges for ARTEX consoles
- Terminal menu and a local web page in the HaveIBeenArtexed design
- Exports `report.html`, `timeline.csv`, `iocs.stix.json` (STIX 2.1) and `report.json`
- Dated rules with `--update`
