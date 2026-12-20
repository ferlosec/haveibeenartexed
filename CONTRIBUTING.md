# Contributing

Thanks for helping. ARTEX reporting moves fast, so the most useful contributions are false-positive
reports, missed detections and new sources that attribute their data to ARTEX.

## Reporting

Use the [issue templates](https://github.com/ferlosec/haveibeenartexed/issues/new/choose):

- **False positive**: a value or log that gets a verdict it should not. Include the `--json`
  output; its `reporters`, `sources` and `report` fields show where the row came from.
- **Missed detection**: ARTEX activity the tool did not flag. Link the public report.
- **New source**: a feed, repository or alert that attributes indicators to ARTEX.
- **Bug**: anything else that misbehaves.

Do not paste live customer data, credentials or non-public intelligence (TLP:AMBER or RED) into an
issue. Defang indicators (`example[.]com`) in prose.

## Set up

```sh
git clone https://github.com/ferlosec/haveibeenartexed
cd haveibeenartexed
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

Before a pull request:

```sh
ruff check . && ruff format --check . && pytest -q
python scripts/gen_sources_table.py --check
```

## Principles

- **No hard-coded indicators.** No IP, domain, URL, hash or user agent goes into the code or the
  tests as detection data. Indicators come from the sources in the registry, or from
  `rules/iocs.toml` with a source and a date. The code holds format rules only (hash lengths,
  empty-file hashes, URL normalisation, how a source's columns are read).
- **ARTEX attribution only.** A source is added only if it ties its data to ARTEX. Generic malware
  feeds and blocklists are out of scope, however good.
- **Every claim names its source.** A hit must be traceable to a reporter and a report.
- **Read-only and passive.** The server check never writes or changes anything. Lookups never
  connect to the indicator being checked.
- **Synthetic test data.** Fixtures use documentation addresses (RFC 5737: 192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24) and reserved domains (`example.com`, `example.net`,
  `example.org`). `tests/test_update.py` fails on any other address in the fixtures.
- **Python only.** The web page is server-rendered HTML and CSS without JavaScript.

## Adding a source

1. **Registry.** Add an entry to `src/haveibeenartexed/sources.toml`. The field reference is at
   the top of the file. Set `bundled = true` only when the licence allows redistribution, and give
   `reporter` when the rows do not name one.
2. **Parser.** If the format is new, add a function to `src/haveibeenartexed/parsers.py` that reads
   the downloaded files into rows (`row(kind, value, confidence, source.id, context=...,
   reporter=..., report_url=..., reported=...)`) and register it in `PARSERS`. Count every row
   you skip in `out.dropped` with a reason. A vendor repository usually needs no parser: the
   `repo` parser reads text, CSV, JSON, Markdown and STIX.
3. **Fixture.** Put a small synthetic copy of the source's files in `tests/data/sources/<id>/`, in
   the layout the downloader saves.
4. **Test.** Add tests for the rows it yields, the rows it drops and the confidence it assigns
   (see `tests/test_update.py` and `tests/test_rules_quality.py`).
5. **Docs.** Run `python scripts/gen_sources_table.py` to regenerate the README table, and describe
   the source in `docs/sources.md`.

## Changing the scoring or the quality rules

Describe the false positive or miss that motivates the change in the pull request, and add a
regression test with synthetic data. Update `docs/rules.md` or `docs/detection.md` in the same
pull request.

## Releases

1. Update `CHANGELOG.md` and `__version__` in `src/haveibeenartexed/__init__.py`.
2. Refresh the snapshots: `python scripts/feed_snapshot.py` (with `ABUSECH_AUTH_KEY` set to
   include abuse.ch).
3. Run `python scripts/acceptance.py` and `python scripts/acceptance.py --offline` against a clean
   install.
4. Tag `vX.Y.Z` on `main` and push the tag. The publish workflow builds and uploads to PyPI with
   trusted publishing.
