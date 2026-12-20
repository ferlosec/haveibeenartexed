# Security

Report a vulnerability privately through
[GitHub security advisories](https://github.com/ferlosec/haveibeenartexed/security/advisories/new).
Please do not open a public issue for it.

HaveIBeenArtexed is built so that:

- the server check never writes to the machine it inspects
- lookups never contact the indicator being checked
- the web interface listens on your own machine only, unless told otherwise, and then needs a token
- nothing from a source, a log or a user agent is shown as markup or terminal control codes
- spreadsheet formulas in log text are neutralised in `timeline.csv`
