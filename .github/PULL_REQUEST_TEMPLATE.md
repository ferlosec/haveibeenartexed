## What and why

<!-- The change, and the false positive, miss or problem behind it. Link the issue. -->

## Evidence

<!-- For detection, scoring or source changes: the public report, or the before and after output on synthetic data. -->

## Checklist

- [ ] `ruff check . && ruff format --check . && pytest -q` pass
- [ ] No indicator is hard-coded in the code or the tests; fixtures use documentation addresses and reserved domains
- [ ] A new source is in `sources.toml` with its licence, a fixture in `tests/data/sources/<id>/` and a test
- [ ] `python scripts/gen_sources_table.py --check` passes
- [ ] Docs and `CHANGELOG.md` are updated
