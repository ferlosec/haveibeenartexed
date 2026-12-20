# Changelog

## Unreleased

- **IP addresses, user agents, logs, the server and your ranges.** That is what HaveIBeenArtexed
  checks. Anything else typed in gets "not an IP address, user agent or log". The urlscan.io
  source and the MalwareBazaar feed are gone, the feeds keep addresses and user agents only, and
  the server check no longer fingerprints the files it flags.
- **Direct ARTEX feeds**, merged into the one index and refreshed daily: abuse.ch ThreatFox and
  URLhaus (tag ARTEX, with `ABUSECH_AUTH_KEY`), AlienVault OTX pulses about
  ARTEX (with `OTX_API_KEY`), and the FBI FLASH CSV, the ReversingLabs IOC CSV, the Cisco Talos
  list and every Unit 42 ARTEX write-up (no key). A feed without its key is skipped quietly, and
  option 6 says what it needs. The FBI and Talos snapshots ship with the tool. OTX,
  ReversingLabs and Unit 42 are cache only.
- **Agreement raises confidence.** A Talos, ReversingLabs, URLhaus or OTX entry is
  medium alone, and high when an independent source lists the same value. A feed that
  re-publishes the same reporter does not count twice.
- **Per-feed update lines:** `ThreatFox +212 (212 IPs)`.
- **Headline for a listed indicator.** A verdict that rests on one feed hit says "Listed ARTEX
  indicator", with its confidence and source, instead of "ARTEX traffic".
- **Suppression fix.** A `[[suppress]]` value now matches anywhere in a user agent, case
  ignored, not only at the start. `Mozilla/5.0 (compatible; ArtexeAtlasBot/1.0; ...)` gives NO
  ARTEX SIGNAL, with `--ua` and in log triage.
- **Demo.** `--demo` and menu key `d` triage a sample IIS log that now ships inside the package
  (`src/haveibeenartexed/data/demo/`), so it works after a pipx install.
- **Menu labels.** Option 4 reads
  "(read-only)". The footer shows `[d] Try a demo`, and `[e] Export` once there is a result.
- **Docs:** the README opens with install and `--demo`, and the introduction cites the FBI FLASH
  and Microsoft's ARTEX report.

- **Pasted log lines.** A log line pasted at `haveibeenartexed>` or `ua>` (a quoted
  `"GET /path HTTP/1.1"` request, or any line the log parsers read) is triaged as a log, so its
  address, path markers and user agent are all checked. Several lines are read until a blank line.
  A quoted user agent at `ua>` is unquoted before matching.
- **Log formats:** common and combined lines with a leading ISO-8601 time (`docker logs
  --timestamps`, Kubernetes, collectors); that time is used. Skipped lines are counted.
- **No verdict without log lines.** A log with no readable lines says `no web server log lines
  found`, gives no verdict (never NOT ARTEXED) and exit code 2.
- **One marker per request:** when one request matches markers that contain each other
  (`zzz-nonexistent` inside `/zzz-nonexistent-xyz123`, two JWT prefixes), only the most specific
  is kept.
- **Log paths in the menu.** The `log>` prompt takes a path as pasted: quotes, `~` and a leading
  `-f` or `--file` are fine, and under WSL `C:\` paths become `/mnt/c/...` (also with `-f`). A
  wrong path shows the error and asks again; Enter goes back. A log path typed at
  `haveibeenartexed>` is triaged, and a missing one says `no such file or folder` instead of
  being checked as an indicator. The option 3 hint shows examples for WSL, Windows or Linux.
- **Docs:** the README separates triage from the menu and from the command line (`-f` and `-o`
  are command line only), adds Running in WSL and WSL install steps, and labels every `C:\`
  example (Windows) next to its (WSL) form, also in `--help`.
  The README example output, the "no key" note (now only with `-v`), the exit codes and
  the troubleshooting table match the current behaviour, and unclear wording is rewritten.
- **Faster start.** The built indicator index is saved in the cache folder and reused until a
  feed, the rules file, the date or the program changes, and the HTTP library loads only when a
  lookup needs it. The menu opens in about half the time.
- **Three upstream feeds**, merged into one index and refreshed daily in the background (MIT
  licensed, credited on every hit): ThreatDefence agentic-attack-detections, the AOF User-Agent
  Tracker and CipherCortex artex-iocs. When feeds agree, the highest confidence wins and every
  source is listed. Validated before use, cached in `~/.cache/haveibeenartexed/`, with a bundled
  snapshot for offline use. Option 7 and `--update` print a change summary per feed.
- **Console lists:** the ThreatDefence exposure list, CipherCortex host rows and the proxy pool.
  A sighting in the last 30 days makes an IP an ARTEX OPERATOR; older is POSSIBLE; honeypots are
  context. In log triage, an attacker on a list goes up one level. Option 5 flags your own
  addresses on a list.
- **Optional Shodan refresh** with your own key: the published ARTEX queries through the Shodan
  search API (`--update --shodan`, or option 7).
- Every hit prints the value, confidence, upstream context, original source and link.
- User agents: wildcards (`artex/*`), prefixes (`artex-canary-`), forks labelled, local regexes,
  and the `norma/0.4` caveat. Log triage: the feeds' URI strings, strings, file names and
  headers, ARTEX probe paths and login names, and the norma fetch pattern.
- **False-positive guards:** generic clients and heuristic patterns never
  decide a verdict alone. `[[suppress]]` silences a value; ArtexeAtlasBot is suppressed by default.
- `[[upstream_feeds]]` in `config.toml` adds feeds in the ThreatDefence format.
- Ports are described, never shown bare: "ARTEX management console port open". The numbers are in
  `-v` and the JSON `evidence`.
- Output reports findings only: no "Next" steps, follow-up commands or remediation lists in the
  terminal, web page or HTML report, for any check. The log's `actions` and the server check's
  `checklist` stay in the JSON output for scripts.
- Sources skipped for lack of a key are shown only with `-v`, as one dim line:
  "not checked (no key): shodan, censys, ...".
- Clearer log syntax. `--help` is grouped and ends with worked examples. `h` in the menu
  lists the command-line syntax. Option 3 explains what to type and asks for an address to
  follow (the menu's `--ip`). Usage errors say how to fix them: `--ip` without `-f`, an
  `--ip` that is not an address, `--shodan` without `--update`, `--root` without `--server`.
  The README has a new "Triaging logs" section.
- The banner shows the rules in use, such as "8,326 ARTEX indicators from 5 feeds + local".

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
