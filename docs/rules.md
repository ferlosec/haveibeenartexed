# The rules

HaveIBeenArtexed reads indicators from two places:

1. **Upstream feeds**, merged into one index and refreshed daily: three aggregations
   (ThreatDefence agentic-attack-detections, the AOF User-Agent Tracker, CipherCortex artex-iocs)
   and the direct feeds (abuse.ch ThreatFox and URLhaus, AlienVault OTX pulses, and
   the FBI, ReversingLabs, Cisco Talos and Unit 42 files). See [Feeds](#feeds) below.
2. **Local rules** in [`rules/iocs.toml`](../rules/iocs.toml): what the feeds lack (exploit
   markers, payload paths, heuristics), false-positive guards, caveats, and your own overrides.

A local entry wins over the feeds for the same value. `--rules FILE` uses another local rules
file. A copy in `~/.config/haveibeenartexed/iocs.toml` wins when its `[meta] updated` is newer.

## Feeds

| Feed | Files | Rows used |
|---|---|---|
| [ThreatDefence agentic-attack-detections](https://github.com/ThreatDefence/agentic-attack-detections) | `iocs/indicators.csv`, `exposure/consoles.csv`, `exposure/artex-proxy-pool.csv` | `framework` includes `artex` (or the forks `antifox` and `scopeweaver`) |
| [AOF User-Agent Tracker](https://github.com/SakshamInABox/aof-ua-tracker) | `https://aof.s4.nz/data/user-agents.json`, or the `.csv` when the JSON fails | `tool` is `artex`, `antifox` or `scopeweaver`. Forks are labelled as such |
| [CipherCortex artex-iocs](https://github.com/CipherCortex/artex-iocs) | `iocs.csv` | every row: the whole feed is ARTEX |
| abuse.ch ThreatFox | API `taginfo`, tag `ARTEX`, up to 1,000 | `ip:port` entries tagged ARTEX: the address, with its port as evidence |
| abuse.ch URLhaus | API `tag`, tag `ARTEX` | the address that served each URL, when the URL is on an address |
| AlienVault OTX | pulse search for `ARTEX`, then each pulse's indicators | the addresses in pulses with ARTEX in the name or tags |
| FBI FLASH 20261113-001 | `https://www.ic3.gov/CSA/2026/261113.csv` | every address; the closing note is skipped |
| ReversingLabs | the ARTEX IOC CSV (`ip,source`) | every row |
| Cisco Talos | `2026/11/artex-and-beyond.txt` in Cisco-Talos/IOCs | every address |
| Unit 42 | every `.txt` with ARTEX in its name in Unit42-timely-threat-intel | the addresses in the INDICATORS section, and user agents under a User-Agent heading |

HaveIBeenArtexed checks addresses and user agents, so the feeds' other rows that no check uses
are left out as the feeds are read.

The direct feeds are stored in one shape, `indicators.csv`, in their cache folder. The abuse.ch
feeds need `ABUSECH_AUTH_KEY` and OTX needs `OTX_API_KEY`. Without them, those feeds are skipped.

Snapshots ship only where the licence allows: the three MIT aggregations, the FBI CSV (a US
government work, no copyright) and the Talos list (CC0), each with its licence or notice in
`src/haveibeenartexed/data/feed/<feed>/LICENSE`. abuse.ch data is CC0 too, and the snapshot
script includes it when a key is set. OTX, ReversingLabs and Unit 42 (GPL-3.0) are cache only.

### How the feeds are read

| Upstream | Becomes |
|---|---|
| confidence `high` (ThreatDefence, AOF); `confirmed`, `reported-confirmed`, `reported-confirmed+pivot`, `high`, `reported-high`, `reported-high+pivot` (CipherCortex) | **strong** |
| `medium`; `reported-medium+pivot`, `pivot-high` | **medium** |
| `low`; `suspected`, `reported-suspected+pivot`, `pivot-medium` | **weak** |
| a `review_by` date that has passed | **context**, printed as "historical: review date … passed" |
| an AOF wildcard such as `artex/*` | an anchored, case-insensitive pattern. The feed's own regex is used when it is short and safe, otherwise the wildcard |
| an AOF heuristic such as `*-i*`, `*authorized*` or `pentest-*` | **weak**, and never decides a verdict alone |
| a stock desktop browser string from a random pool | not matched at all: it tells nothing |
| a ThreatDefence user agent ending in `-`, such as `artex-canary-` | a prefix |
| CipherCortex `host` rows | console sightings, like the ThreatDefence exposure list |
| CipherCortex `ip_port`, `cidr`, `url_path`, `string_marker`, `container_image`, `exploited_cve`, `account` | an address (port kept as evidence), a range, a URI string, a string, an image, a CVE, an account |
| ThreatFox `confidence_level` 75 and up, 50 to 74, below 50 | **strong**, **medium**, **weak** |
| an FBI or Unit 42 entry | **strong**. The FBI's outbound calls to AI services are **weak**, and guarded |
| a Talos, ReversingLabs, URLhaus or OTX entry | **medium**, and **strong** once an independent source lists the same value (two OTX pulses count as two) |
| a URLhaus host name | **context**: shared hosting is common. A host address is **medium** |

The same type and value from several feeds is one indicator: the highest confidence wins and
every source is listed on the hit, such as "Datadog Security Labs via ThreatDefence feed;
Datadog Security Labs via AOF User-Agent Tracker".

### Console lists

The ThreatDefence exposure list, CipherCortex `host` rows, the ThreatDefence proxy pool, and
optionally your own Shodan search say where an ARTEX console or proxy has answered.

| Sighting | IP lookup | Log triage |
|---|---|---|
| last seen within 30 days, not a honeypot | **ARTEX OPERATOR**: "ARTEX management console seen on this IP on … (matched on …, Shodan via ThreatDefence exposure list)" | an address that attacked you goes up one level |
| last seen more than 30 days ago | **POSSIBLE ARTEX**: "console seen …; hosting IPs get reassigned" | the same: up one level |
| flagged as a honeypot | context only: "listed console is flagged as a honeypot" | context only |

An address that is only on a console list, and never attacked you, does nothing in log triage.
In option 5, any of your own addresses on a list is flagged: "an ARTEX console is exposed on your
address".

### Updates and the cache

- **Where:** `~/.cache/haveibeenartexed/` (or `$XDG_CACHE_HOME/haveibeenartexed/`), one folder per
  feed with a `meta.json` holding the upstream commit SHA, `fetched_at` and the upstream date.
- **When:** on start, if any feed's cache is more than 24 hours old. The update runs in the
  background with a 10 second timeout, so the menu never waits, and a failure prints one dim line.
- **Change detection:** the feed's latest commit on GitHub, or for the direct feeds the content
  itself. No change, nothing replaced.
- **Validation:** the columns must match; at least 100 ARTEX rows for ThreatDefence, 50 for AOF
  and 1,000 for CipherCortex; every address and range must parse. Otherwise the old copy
  stays and you are told.
- **Now:** option 7 or `--update`, which print a line per feed, such as
  `ThreatDefence feed +15 (12 IPs, 3 user agents), 4 expired, upstream a1b2c3d, 2026-12-18`.
- **Never:** `--offline` does not touch the network. Set `HAVEIBEENARTEXED_NO_UPDATE=1` to turn off
  the background refresh.

### More feeds

Add feeds in the ThreatDefence column format to `~/.config/haveibeenartexed/config.toml`. Only
`https` URLs are used, and a feed that fails validation is skipped with a warning.

```toml
[[upstream_feeds]]
name = "our-intel"
url = "https://intel.example.com/artex/indicators.csv"
```

### Your own Shodan search

With a Shodan key configured, option 7 asks whether to also run ThreatDefence's published ARTEX
queries (`exposure/shodan-queries.csv`) through the Shodan search API (`--update --shodan` on the
command line). New hosts go into `~/.cache/haveibeenartexed/shodan/consoles.csv`, with what
matched and the date.

- Each query uses one query credit. The favicon, title and HTML filters may need a paid Shodan
  plan.
- One query a second, first page only. A rejected key stops the run.
- Only `api.shodan.io` with your key. Shodan web pages are never fetched.

## Local rules

### Every entry is dated

| Field | Meaning |
|---|---|
| `source`, `source_url` | who published it, and where |
| `added` | the day it went in, as YYYY-MM-DD |
| `verified` | `false` until it has been checked against the primary write-up |
| `weight` | `strong`, `medium`, `weak` or `context`, see below |

Bump `[meta] updated` whenever the file changes.

### Weights

| Weight | Use it for |
|---|---|
| `strong` | ties the indicator to ARTEX on its own: a webshell name, a payload path, an exploit marker |
| `medium` | points that way but has innocent explanations |
| `weak` | a lead that needs company |
| `context` | changes urgency, never the verdict: hosting ranges |

### Tables

| Table | Matches | Used by |
|---|---|---|
| `[[log_marker]]` | text anywhere in a log line | log triage |
| `[[log_header]]` | a logged request header, such as `cs(X-P)` | log triage |
| `[[request]]` | a request path: `match` is `prefix`, `exact` or `contains` | log triage |
| `[[login]]` | the start of a login name in the log's username field | log triage |
| `[[string_marker]]` | a string in a request path or query string | log triage |
| `[[file]]` | `path` (an exact path), `glob` (a file name) or `regex` (the whole path) | server check, log triage for `.aspx` names |
| `[[ransom_note]]` | a ransom note's file name | server check |
| `[[ua]]` | an exact user agent; wins over the feeds | user agents, log triage |
| `[[ua_regex]]` | a user-agent regex; `weak` ones need a second signal | user agents, log triage |
| `[[user_agent]]` | a framework name, also disguised | user agents, log triage |
| `[[ip]]`, `[[range]]` | IOC addresses and operator ranges; win over the feeds | IP checks |
| `[[caveat]]` | a note printed next to any hit on `value`. A caveated user agent is medium at most, whatever a feed says | everywhere |
| `[[suppress]]` | silences `value` everywhere; for a user agent, the value matches anywhere in the string, case ignored | everywhere |
| `[guards]` | `generic_user_agents`: weak at most and never decide a verdict alone | user agents |
| `[console]` | ports, page title, favicon, certificate, Sub2API title, console API paths, Censys labels | Shodan, Censys |
| `[tooling]` | scanner and HTTP library user agents | user agents |
| `[keywords]` | words that tie a pulse or IOC listing to this activity | OTX, ThreatFox |

### Silencing a false positive

```toml
[[suppress]]
value = "203.0.113.9"
reason = "our own scanner"
added = "2026-12-20"
```

`ArtexeAtlasBot`, an unrelated web crawler whose name starts like ARTEX, is suppressed by default.

### Adding an indicator

```toml
[[ip]]
value = "192.0.2.77"
meaning = "ARTEX exploitation source"
weight = "strong"
source = "Vendor X report"
source_url = "https://example.com/report"
added = "2026-12-20"
verified = true
```

Then run the tests (`pytest -q`) and open a pull request that links the source. Indicators that
belong in a feed are best sent upstream, so everyone gets them.

### Refreshing the bundled snapshots

Before a release, run `python scripts/feed_snapshot.py`. It downloads and validates every feed
whose licence allows a snapshot, and writes it with its licence to
`src/haveibeenartexed/data/feed/`. The abuse.ch feeds are included only when a key is set.
