# FAQ

## Verdicts

**A domain from my proxy logs is in an ARTEX IOC list. Why NO ARTEX SIGNAL?**
The source itself describes it as a service ARTEX agents use (a model API, a request-collection
site, an out-of-band DNS service), or its registered domain is in the Tranco top 10,000. Those
services carry legitimate traffic on clean networks, so a hit on them says nothing on its own. The
output names the reason and who gave it. If the same host also shows a listed URL, an ARTEX user
agent or exploit traffic in your logs, those signals carry the verdict.

**An IP is on two vendor lists. Why only LIKELY ARTEX, not ARTEX OPERATOR?**
An IOC list says the address was used in ARTEX activity. ARTEX OPERATOR needs the console itself:
a recent console sighting or a console fingerprint on the address. Operator infrastructure is
mostly rented VPS capacity and is reassigned, so a listing is evidence about the past, and a
console is evidence about the present.

**Why is an old console sighting only POSSIBLE?**
Hosting addresses change hands. A console seen more than 30 days ago is a lead with a date, not
proof that the current tenant is an operator.

**Why did a value listed by two feeds not go up a level?**
Agreement counts only between independent reporters. A feed that re-publishes another vendor's
list adds a copy, not a second observation. The hit shows the reporters and the number of reports
and feeds, so you can see which case it is.

**Why is an OTX-only hit context?**
OTX pulses are community submissions of varying quality. An OTX-only value is a lead, not a
finding: the hit is shown, the verdict stays NO ARTEX SIGNAL, and the pulse counts as one weak
signal once a second, independent source names the value. Ten pulses are still one reporter.

**A hash I submitted is NO ARTEX SIGNAL. Is the file clean?**
No conclusion either way. This tool answers whether a value is tied to ARTEX reporting, not
whether a file is malware in general.

**What does "the source notes a legitimate binary" mean?**
The reporter listed the hash of a legitimate tool that ARTEX operators dropped. Clean copies of the
tool have the same hash, so the hit is a reason to look at where and when the file appeared, not
proof of compromise.

## Data

**Where do the indicators come from?**
Only from sources that attribute them to ARTEX: the ARTEX feeds, the FBI FLASH, vendor IOC
repositories, and abuse.ch and OTX entries tagged ARTEX. The full list, with licences, is in the
[README](../README.md#sources) and [sources.md](sources.md). Nothing is hard-coded in the tool.

**How fresh is the data?**
Each source refreshes in the background on its own schedule, daily for most. Option 6 shows the
last update of each; option 7 or `--update` refreshes them now. A first run without a network uses
the snapshots bundled with the package.

**Why are some sources not bundled?**
A snapshot ships only where the licence allows redistribution (MIT, CC0, US government work).
GPL, unlicensed and terms-of-service data is downloaded into your own cache instead.

**Can I export the indicator set to a SIEM?**
`haveibeenartexed --dump-iocs artex.csv` (or `.stix.json`) writes the merged set with confidence,
reporters and report links. Shared services are left out of the export so that a blocklist built
from it does not break legitimate traffic; `--include-context` adds them, marked.

**I found a false positive or a missed detection.**
Please open an issue with the
[false positive](https://github.com/ferlosec/haveibeenartexed/issues/new?template=false_positive.yml)
or [missed detection](https://github.com/ferlosec/haveibeenartexed/issues/new?template=missed_detection.yml)
template. If the row comes from an upstream feed, the fix usually belongs upstream too: the hit's
`Report` and `via` lines say where.

## Privacy and safety

**What leaves my machine?**
Only the value you check, sent to the online lookups, and only when it is a public value (private
and documentation addresses are never sent). Log contents, file contents and server details stay
local: log triage and the server check match against the local indicators only, unless you pass
`--online-lookups`. Scan engines receive the published console fingerprints, nothing of yours.
`--offline` sends nothing at all.

**Why does a hash with 50 VirusTotal detections still say NO ARTEX SIGNAL?**
Detections say a file is malicious, not who uses it. They are shown as context. A vendor label,
sandbox family or YARA rule that names ARTEX or one of its forks is what counts.

**Is the server check safe to run on a production server?**
It is read-only: it lists and hashes files, reads logs, and runs `netstat -ano` and `wevtutil qe`.
It writes nothing unless you export a report, and it never deletes, quarantines or changes a
setting. Write reports outside the web root.

**Does it scan anything?**
No. Every lookup asks a service what it has already recorded. Nothing connects to the indicator,
and the range check only reads what scanners have published.
