# Contributing

Thanks for helping. New indicators are the most useful contribution: ARTEX reporting moves fast.

## Set up

```sh
git clone https://github.com/ferlosec/haveibeenartexed
cd haveibeenartexed
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Before a pull request

```sh
ruff check . && ruff format --check . && pytest -q
```

## Rules

- **New indicators** go in `rules/iocs.toml` with a source and a date. See [docs/rules.md](docs/rules.md).
- **Python only.** The web page is server-rendered HTML and CSS, with no JavaScript.
- **Read-only and passive.** The server check stays read-only. Lookups stay passive: nothing may
  connect to the indicator being checked.
- **Every claim names its source.** A new signal needs a `source` and a one-line `short` label.
- **Example data uses documentation addresses** (RFC 5737: 192.0.2.0/24, 198.51.100.0/24,
  203.0.113.0/24).
- The README screenshots in `docs/images/` are design mockups (PNG), not generated.
  `python scripts/example_log.py` rebuilds the example log.
