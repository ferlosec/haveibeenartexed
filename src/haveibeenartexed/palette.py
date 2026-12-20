"""The one place colours are chosen, taken from the HaveIBeenArtexed design.

Red and white are the brand: ARTEX in red, ED in white. The interface itself stays neutral:
white text, grey prompts and hints. Colour otherwise carries meaning only: red is the worst
verdict and strong evidence, orange and amber the middle, green clean, grey nothing found.
"""

from __future__ import annotations

# Brand
RED = "#e5484d"
WHITE = "#f4f4f5"
SHADOW_RED = "#7a2a2e"  # the block letters' outline
SHADOW_GREY = "#5b616e"

# Interface
TEXT = "#e6e9f0"
SOFT = "#8b949e"  # prompts, hints, sources, secondary text
OK = "#46a758"  # the [+] mark
ERROR = RED

# Meaning
ORANGE = "#f76b15"
AMBER = "#f5a524"
GREEN = "#46a758"
GREY = "#6b7280"
INK = "#111318"  # text on a coloured band

BAND_COLOUR = {
    # an IP, a domain or a user agent
    "artex operator": RED,
    "likely artex": ORANGE,
    "possible artex": AMBER,
    "no artex signal": GREY,
    # a server, a log or your IP ranges
    "artexed": RED,
    "probably artexed": ORANGE,
    "artex knocked": AMBER,
    "not artexed": GREEN,
}
BAND = {name: f"bold {'white' if colour == GREY else INK} on {colour}" for name, colour in BAND_COLOUR.items()}
WEIGHT = {"strong": RED, "medium": AMBER, "weak": SOFT, "context": SOFT, "benign": GREEN}
TAG = AMBER  # timeline tags such as 'recon sweep' and 'agent speed'
