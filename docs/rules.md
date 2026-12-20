# Rules

**Contents:** [Where indicators come from](#where-indicators-come-from) ·
[Data quality rules](#data-quality-rules) · [Console lists](#console-lists) ·
[Local rules](#local-rules)

## Where indicators come from

1. **The sources** in the [registry](sources.md): ARTEX feeds, vendor repositories, abuse.ch and
   OTX. Every row passes the data quality rules below and is merged into one index.
2. **Local rules** in [`rules/iocs.toml`](../rules/iocs.toml): what the sources lack (exploit
   markers, payload paths, heuristics), false-positive guards, caveats, and your own overrides.

A local entry wins over the sources for the same value. `--rules FILE` uses another local rules
file, and a copy in `~/.config/haveibeenartexed/iocs.toml` wins when its `[meta] updated` is newer.

No indicator is hard-coded in the tool. The code holds format rules only: hash lengths, the
empty-file hashes, URL normalisation, and how each source's columns are read.

## Data quality rules

Public IOC sets mix confirmed infrastructure, shared services, pivots and leads. These rules
decide what each row is worth. Each is covered by a test on synthetic data in
[`tests/test_rules_quality.py`](../tests/test_rules_quality.py).

### 1. Rows that are dropped

| Row | Why | Counted as |
|---|---|---|
| marked unconfirmed by its source: CipherCortex `suspected` (its "unconfirmed leads"), or notes such as "ARTEX link unconfirmed", "overlap only", "not attributed to ARTEX" | the reporter does not stand behind the ARTEX link | `unconfirmed lead (suspected)`, `ARTEX link unconfirmed or overlap only` |
| cited only by NemesIIS lists that do not mention ARTEX | NemesIIS is exploited by many actors; the list is not ARTEX attribution | `only from a NemesIIS list` |
| the MD5, SHA-1 or SHA-256 of an empty file | matches every empty file | `hash of an empty file` |
| malformed values, wrong types, note text in a value column | not an indicator | `malformed …`, `not an indicator (note text)` |

Every drop is counted per source in `meta.json` under `dropped`, with its reason.

### 2. Shared services

A domain is a shared service when **the source itself says so**, in its confidence or notes
("legitimate", "public … service", "investigate only when…", "hunt only"; at low confidence also
"service" or "API"), or when its registered domain is in the **Tranco top 10,000**. The tool never
decides this from its own list of domains.

A shared service answers **NO ARTEX SIGNAL** with one of:

- `service ARTEX agents are reported to use (legitimate per <reporter> via <feed>)`
- `widely used domain (Tranco rank <n>)`

It is context: it never raises a verdict, and `--dump-iocs` leaves it out unless
`--include-context` is given. An explicitly listed subdomain of a widely used domain (one
operator's tunnel under a shared suffix, say) is still matched as listed.

### 3. Subdomains, wildcards and IPs in host names

| Case | Result |
|---|---|
| a subdomain of a listed domain, not itself listed | context: `under listed ARTEX domain <parent>`. A parent listing is a lead for its children, not a verdict |
| a wildcard (`*.relay.example.net`) | matches every subdomain, at the row's confidence; a wildcard on a shared service is context |
| an IP in a host name (`192-0-2-7.example.net`, `192.0.2.7.sslip.io`) | the embedded IP is also checked, and its hits shown as `embedded IP 192.0.2.7: …` |
| the registered domain | from the Public Suffix List, private suffixes included, so `abc.trycloudflare.com` and `abc.github.io` are separate registered domains |

### 4. A URL matches only itself

URLs are normalised (lower-case scheme and host, default port, fragment and trailing slash
dropped, query kept) and compared whole. A listed URL on a shared host, such as one collection
token on a request-catcher site, matches that URL only; the host stays a shared service. The host
of an unlisted URL is still checked as a domain or IP.

### 5. Hashes

MD5, SHA-1 and SHA-256 are matched in lower case. Empty-file hashes are never indexed (rule 1).
When the source notes that the file is a legitimate binary (a signed admin tool, say), the hit
says so: clean copies of that file match too, so the hash alone does not prove compromise.

### 6. One confidence scale

| Source wording | Confidence | Weight |
|---|---|---|
| `confirmed`, `high`, `critical`; FBI and Unit 42 rows | high | strong |
| `medium`, `moderate`, `probable`; Talos, ReversingLabs, MalwareBazaar, URLhaus, ESET, Sophos, Arctic Wolf rows | medium | medium |
| `low`, `community`, `possible`; OTX rows | low | context for IPs, domains, URLs and hashes; weak for user agents |
| a `pivot-` prefix (a scanner pivot, not a report) | one level lower | |
| "monitor only", "low fidelity" in the notes | one level lower | |
| ThreatFox `confidence_level` 75+, 50 to 74, below 50 | high, medium, low | |
| a `review_by` date that has passed | | context, shown as `historical: review date … passed` |

**Two independent reporters raise an indicator one level**, shown as `independent reporters agree:
one level up`. The same reporter through two feeds is one reporter: a value CipherCortex
re-publishes from Talos is still only Talos. Community sources (OTX) count as one reporter however
many pulses there are. The OTX lookup gives one weak signal that never decides a verdict alone:
an OTX-only value stays NO ARTEX SIGNAL, with the pulses listed as needing a second source.

### 7. Who reported it

The reporter is the source's own attribution: the `source_name` column (`CrowdStrike | Darktrace`
is two), a fixed reporter for single-vendor sources (the FBI, ReversingLabs, Talos), or the
abuse.ch or OTX user. A bare domain as a name, or no name at all, is resolved from the report URL:
the GitHub owner for a GitHub link, otherwise the registered domain. Spellings of one reporter
(`Cisco Talos` and `talos`, `FBI FLASH-20261113-001 (CSV)` and `FBI FLASH-20261113-001`) are one
reporter. Scanner pivots such as `Shodan (pivot)` are not reporters.

### 8. What a hit shows

```text
Reported by  <reporters> via <feeds>   (<n> reports, <n> feeds)
Used for     <the reporter's context>
First seen   <the earliest date any report gives>
Report       <the primary write-up>
```

### 9. One indicator per type and value

Rows merge by (type, value). The merged indicator keeps the best confidence, the earliest first
seen, every distinct reporter, every feed and up to three contexts.

### 10. Consoles and user agents

See [Console lists](#console-lists) below for console dates. User agents keep their own rules:
exact values, prefixes, anchored wildcards, heuristics that never decide alone, caveats such as the
shared `norma/0.4` default (medium at most), and `[[suppress]]` matching anywhere in the string.

## Console lists

The ThreatDefence exposure list, CipherCortex `host` rows, the ThreatDefence proxy pool, and
optionally your own Shodan search say where an ARTEX console or proxy has answered.

| Sighting | IP lookup | Log triage |
|---|---|---|
| last seen within 30 days, not a honeypot | **ARTEX OPERATOR**: `ARTEX management console seen on this IP on <date> (matched on <pivot>, <reporter> via <list>)` | an address that attacked you goes up one level |
| last seen more than 30 days ago | **POSSIBLE ARTEX**, with the date: hosting IPs are reassigned | up one level |
| flagged as a honeypot | context only | context only |

An address that is only on a console list, and never attacked you, changes nothing in log triage.
In option 5, any of your own addresses on a list is flagged.

### Your own Shodan search

With a Shodan key, `--update` and option 7 run ThreatDefence's published ARTEX queries, and the
markers learned from CipherCortex in Shodan syntax, through the Shodan search API, paging through
each as far as the key's plan allows. Hosts go into `~/.cache/haveibeenartexed/shodan/consoles.csv`
with the scan date, port, title, the marker that matched and the date they were first added, and are
shown as `seen by your Shodan`. Every page costs a query credit and some filters need a paid plan.
Only `api.shodan.io` is called; Shodan web pages are never fetched.

### Your other scan engines

`--update` runs the same markers through Censys, FOFA, ZoomEye, Hunter.how, Netlas, ONYPHE,
Criminal IP and urlscan.io, and Validin passive DNS over the listed domains, for each key you have
set. Hosts go into `~/.cache/haveibeenartexed/scans/consoles.csv` with the engine and dates, shown
as `seen by your scans`; urlscan.io and Validin rows are context. How each engine is queried is in
[sources.md](sources.md#scan-engines).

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

Then run the tests (`pytest -q`) and open a pull request that links the source. The local file is
for what the sources lack (exploit markers, payload paths, heuristics) and for your own overrides.
An indicator that belongs in a published feed is best sent upstream, so every consumer gets it.

### Refreshing the bundled snapshots

Before a release, `python scripts/feed_snapshot.py` downloads and validates every source marked
`bundled = true` in the registry, and writes each with its licence to
`src/haveibeenartexed/data/feed/`. The abuse.ch sources are included only when `ABUSECH_AUTH_KEY` is
set. A daily workflow runs the same script and opens a pull request when a snapshot changed.
