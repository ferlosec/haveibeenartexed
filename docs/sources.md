# Sources

Every source is **passive**: it is asked what it already recorded about an indicator. Nothing
connects to the indicator itself. Weights are explained in [detection.md](detection.md).

| Source | Key | Checks | What it adds | Weight |
|---|---|---|---|---|
| indicators | none | IP | the merged feeds and local rules: addresses and ranges; console lists; and in logs and on disk: markers, paths, webshells, payloads. See [rules.md](rules.md) | strong to context |
| [Shodan InternetDB](https://internetdb.shodan.io) | none | IP | open ports (the ARTEX management console, traffic proxy and Sub2API ports), CVE matches, tags | weak, context |
| [Shodan](https://www.shodan.io) | free tier | IP | per port: HTTP title, favicon (matched against the feeds), TLS certificate, console API routes in the page; ASN and organisation. Optionally, the published ARTEX search queries with your key (option 7) | strong |
| [Censys](https://platform.censys.io) | free tier | IP | per port: HTML title, certificate; Censys threat labels; ASN | strong |
| [GreyNoise](https://viz.greynoise.io) | optional | IP | mass scanner, known business service, or neither; last seen | context, benign |
| [AbuseIPDB](https://www.abuseipdb.com) | free | IP | abuse reports and categories, ISP, usage type | context |
| [Spur](https://spur.us) | paid | IP | VPN or proxy exit, residential proxy, or a hosting box with neither | context |
| [AlienVault OTX](https://otx.alienvault.com) | optional | IP | pulses that mention ARTEX; first and last seen | strong to context |
| [ThreatFox](https://threatfox.abuse.ch) | free | IP | IOC listings and their malware, C2 listings | strong, medium |

The indicator feeds are not lookups: they are downloaded once a day and matched locally, so
nothing you check is sent to them. See [rules.md](rules.md#feeds).

## Keys

| Source | Environment variable | `config.toml` key | Sign up |
|---|---|---|---|
| Shodan | `SHODAN_API_KEY` | `shodan` | <https://account.shodan.io/register> |
| Censys | `CENSYS_API_TOKEN` (a Platform personal access token) | `censys` | <https://accounts.censys.io/register> |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | `abuseipdb` | <https://www.abuseipdb.com/register> |
| ThreatFox | `ABUSECH_AUTH_KEY` | `threatfox` | <https://auth.abuse.ch> |
| Spur | `SPUR_TOKEN` | `spur` | <https://spur.us> |
| GreyNoise | `GREYNOISE_API_KEY` | `greynoise` | <https://viz.greynoise.io> |
| AlienVault OTX | `OTX_API_KEY` | `otx` | <https://otx.alienvault.com> |

The abuse.ch key also turns on the ThreatFox and URLhaus indicator feeds, and the OTX key the OTX
pulse feed. See [rules.md](rules.md#feeds).

Each variable can also be written with the `HAVEIBEENARTEXED_` prefix, such as
`HAVEIBEENARTEXED_SHODAN_API_KEY`, which wins over the plain name. The config file is
`~/.config/haveibeenartexed/config.toml`:

```toml
[keys]
shodan = "..."
censys = "..."
```

## When a source fails

A source that failed says why under the result ("rate limited", "key rejected", "HTTP 500"). A
failure never counts as a clean answer. Sources skipped for lack of a key are listed only with
`-v`, on one line: "not checked (no key): …".

## What is sent

Only the indicator itself: the IP address. Nothing from your logs or your server is
sent anywhere. The feed updates download public files from GitHub and `aof.s4.nz`, and send
nothing. The web interface keeps no record of what was checked.
